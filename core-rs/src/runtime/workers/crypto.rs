//! Shared parallel AEAD worker pool for transport encryption/decryption.

use super::spawn_guarded;
use crate::engine::{IncomingPrep, OutgoingPrep};
use crate::session::TransportError;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, SyncSender};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

pub(super) enum CryptoJob {
    Decrypt {
        prep: IncomingPrep,
        packet: Vec<u8>,
        now_ms: u64,
    },
    Encrypt {
        prep: OutgoingPrep,
        packet: Vec<u8>,
    },
}

pub(super) enum CryptoResult {
    Decrypt {
        prep: IncomingPrep,
        packet: Vec<u8>,
        result: Result<usize, TransportError>,
    },
    Encrypt {
        prep: OutgoingPrep,
        packet: Vec<u8>,
        result: Result<(), TransportError>,
    },
}

struct CryptoWork {
    index: usize,
    jobs: Vec<CryptoJob>,
    reply: Sender<(usize, Vec<CryptoResult>)>,
}

pub(super) struct CryptoBatch {
    rx: Option<Receiver<(usize, Vec<CryptoResult>)>>,
    slots: Vec<Option<Vec<CryptoResult>>>,
    chunks: usize,
}

impl CryptoBatch {
    fn ready(results: Vec<CryptoResult>) -> Self {
        Self {
            rx: None,
            slots: vec![Some(results)],
            chunks: 1,
        }
    }

    pub(super) fn finish(mut self) -> Vec<CryptoResult> {
        if let Some(rx) = self.rx.take() {
            let mut received = 0usize;
            while received < self.chunks {
                match rx.recv() {
                    Ok((index, results)) => {
                        if index < self.slots.len() {
                            self.slots[index] = Some(results);
                        }
                        received += 1;
                    }
                    Err(_) => break,
                }
            }
        }
        let mut out = Vec::new();
        for slot in self.slots.into_iter().flatten() {
            out.extend(slot);
        }
        out
    }
}

fn execute_job(job: CryptoJob) -> CryptoResult {
    match job {
        CryptoJob::Decrypt {
            prep,
            mut packet,
            now_ms,
        } => {
            let result = prep.decrypt(now_ms, &mut packet);
            CryptoResult::Decrypt {
                prep,
                packet,
                result,
            }
        }
        CryptoJob::Encrypt { prep, mut packet } => {
            let result = prep.encrypt(&mut packet);
            CryptoResult::Encrypt {
                prep,
                packet,
                result,
            }
        }
    }
}

pub(super) struct CryptoPool {
    senders: Vec<SyncSender<CryptoWork>>,
}

impl CryptoPool {
    pub(super) fn spawn(
        count: usize,
        stop: Arc<AtomicBool>,
        panicked: Arc<AtomicBool>,
        ready: Option<Arc<AtomicBool>>,
    ) -> io::Result<(Self, Vec<JoinHandle<()>>)> {
        let count = std::env::var("WG_CRYPTO_THREADS")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or_else(|| count.min(2))
            .clamp(1, count.max(1));
        let mut senders = Vec::with_capacity(count);
        let mut handles = Vec::with_capacity(count);
        for i in 0..count {
            let (tx, rx) = mpsc::sync_channel::<CryptoWork>(8);
            let stop_w = stop.clone();
            let handle = spawn_guarded(
                &format!("wg-crypto-{i}"),
                stop.clone(),
                panicked.clone(),
                ready.clone(),
                move || crypto_worker(rx, stop_w),
            )?;
            senders.push(tx);
            handles.push(handle);
        }
        Ok((Self { senders }, handles))
    }

    /// Submit a batch of crypto jobs asynchronously. Call `finish` on the
    /// returned handle to collect results in original order. Small batches run
    /// inline and return an already-completed handle.
    pub(super) fn submit(&self, jobs: Vec<CryptoJob>) -> Option<CryptoBatch> {
        if jobs.is_empty() {
            return None;
        }
        if jobs.len() <= 1 || self.senders.len() <= 1 {
            return Some(CryptoBatch::ready(
                jobs.into_iter().map(execute_job).collect(),
            ));
        }
        let total = jobs.len();
        let workers = self.senders.len().min(total);
        let chunk_size = total.div_ceil(workers);
        let mut iter = jobs.into_iter();
        let mut slots: Vec<Option<Vec<CryptoResult>>> = Vec::with_capacity(workers);
        let (tx_global, rx_global) = mpsc::channel::<(usize, Vec<CryptoResult>)>();
        let mut async_chunks = 0usize;
        for index in 0..workers {
            let chunk: Vec<CryptoJob> = iter.by_ref().take(chunk_size).collect();
            if chunk.is_empty() {
                break;
            }
            slots.push(None);
            let reply = tx_global.clone();
            let work = CryptoWork {
                index,
                jobs: chunk,
                reply,
            };
            match self.senders[index % self.senders.len()].send(work) {
                Ok(()) => async_chunks += 1,
                Err(err) => {
                    let work = err.0;
                    let mut results = Vec::with_capacity(work.jobs.len());
                    for job in work.jobs {
                        results.push(execute_job(job));
                    }
                    if let Some(slot) = slots.get_mut(index) {
                        *slot = Some(results);
                    }
                }
            }
        }
        // Drop the extra sender so the receiver can detect completion if
        // workers exit unexpectedly.
        drop(tx_global);
        if async_chunks == 0 {
            let mut out = Vec::new();
            for slot in slots.into_iter().flatten() {
                out.extend(slot);
            }
            return Some(CryptoBatch::ready(out));
        }
        Some(CryptoBatch {
            rx: Some(rx_global),
            slots,
            chunks: async_chunks,
        })
    }
}

fn crypto_worker(rx: Receiver<CryptoWork>, stop: Arc<AtomicBool>) {
    loop {
        let work = match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(work) => work,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                continue;
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        };
        let mut results = Vec::with_capacity(work.jobs.len());
        for job in work.jobs {
            results.push(execute_job(job));
        }
        let _ = work.reply.send((work.index, results));
    }
}

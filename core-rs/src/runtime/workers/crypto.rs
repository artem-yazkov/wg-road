//! Shared parallel AEAD worker pool for transport encryption/decryption.

use super::spawn_guarded;
use crate::engine::{IncomingPrep, OutgoingPrep};
use crate::session::TransportError;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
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
    jobs: Vec<CryptoJob>,
    reply: SyncSender<Vec<CryptoResult>>,
}

enum ChunkHandle {
    Receiver(Receiver<Vec<CryptoResult>>),
    Inline(Vec<CryptoResult>),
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
        let count = count.max(1);
        let mut senders = Vec::with_capacity(count);
        let mut handles = Vec::with_capacity(count);
        for i in 0..count {
            let (tx, rx) = mpsc::sync_channel::<CryptoWork>(4);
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

    /// Run a batch of crypto jobs across the pool, preserving input order in
    /// the returned results. Small batches run inline to avoid channel
    /// round-trip overhead.
    pub(super) fn run_batch(&self, jobs: Vec<CryptoJob>) -> Vec<CryptoResult> {
        if jobs.is_empty() {
            return Vec::new();
        }
        if jobs.len() <= 1 || self.senders.len() <= 1 {
            return jobs.into_iter().map(execute_job).collect();
        }
        let total = jobs.len();
        let workers = self.senders.len().min(total);
        let chunk_size = total.div_ceil(workers);
        let mut iter = jobs.into_iter();
        let mut handles = Vec::with_capacity(workers);
        for tx in self.senders.iter().take(workers) {
            let chunk: Vec<CryptoJob> = iter.by_ref().take(chunk_size).collect();
            if chunk.is_empty() {
                break;
            }
            let (reply_tx, reply_rx) = mpsc::sync_channel(1);
            match tx.send(CryptoWork {
                jobs: chunk,
                reply: reply_tx,
            }) {
                Ok(()) => handles.push(ChunkHandle::Receiver(reply_rx)),
                Err(err) => {
                    let work = err.0;
                    let results: Vec<CryptoResult> =
                        work.jobs.into_iter().map(execute_job).collect();
                    handles.push(ChunkHandle::Inline(results));
                }
            }
        }
        let mut out = Vec::with_capacity(total);
        for handle in handles {
            match handle {
                ChunkHandle::Receiver(rx) => {
                    if let Ok(mut chunk) = rx.recv() {
                        out.append(&mut chunk);
                    }
                }
                ChunkHandle::Inline(mut results) => out.append(&mut results),
            }
        }
        // Any jobs left over if the sender list was shorter than expected.
        for job in iter {
            out.push(execute_job(job));
        }
        out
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
        let results: Vec<CryptoResult> = work.jobs.into_iter().map(execute_job).collect();
        let _ = work.reply.send(results);
    }
}

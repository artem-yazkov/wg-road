//! Generic bounded batch pool for fast-path transport crypto.
//!
//! The pool executes independent jobs on worker threads while preserving the
//! original order of results when `Batch::finish` is called. Small batches and
//! disabled pools are executed inline by the submitting thread to avoid
//! cross-thread wakeup and cache-coherency overhead for latency-sensitive
//! traffic.

use super::spawn_guarded;
use std::io;
use std::sync::atomic::AtomicBool;
use std::sync::mpsc::{self, Receiver, Sender, SyncSender};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

struct Work<J, R> {
    index: usize,
    jobs: Vec<J>,
    reply: Sender<(usize, Vec<R>)>,
}

pub(super) struct Batch<R> {
    rx: Option<Receiver<(usize, Vec<R>)>>,
    slots: Vec<Option<Vec<R>>>,
    chunks: usize,
}

impl<R> Batch<R> {
    fn ready(results: Vec<R>) -> Self {
        Self {
            rx: None,
            slots: vec![Some(results)],
            chunks: 1,
        }
    }

    /// Wait for all chunks and return results in original batch order.
    pub(super) fn finish(mut self) -> Vec<R> {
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

pub(super) struct BatchPool<J, R> {
    senders: Vec<SyncSender<Work<J, R>>>,
    execute: fn(J) -> R,
    min_jobs: usize,
}

impl<J: Send + 'static, R: Send + 'static> BatchPool<J, R> {
    /// Construct a pool that always executes inline (used by unit tests).
    #[cfg(test)]
    pub(super) fn inline(execute: fn(J) -> R, min_jobs: usize) -> Self {
        Self {
            senders: Vec::new(),
            execute,
            min_jobs,
        }
    }

    /// Spawn `count` workers. A zero count creates an inline-only pool.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn spawn(
        name_prefix: &str,
        count: usize,
        min_jobs: usize,
        execute: fn(J) -> R,
        stop: Arc<AtomicBool>,
        panicked: Arc<AtomicBool>,
        ready: Option<Arc<AtomicBool>>,
    ) -> io::Result<(Self, Vec<JoinHandle<()>>)> {
        let mut senders = Vec::with_capacity(count);
        let mut handles = Vec::with_capacity(count);
        for i in 0..count {
            let (tx, rx) = mpsc::sync_channel::<Work<J, R>>(8);
            let stop_w = stop.clone();
            let handle = spawn_guarded(
                &format!("{name_prefix}-{i}"),
                stop.clone(),
                panicked.clone(),
                ready.clone(),
                move || worker_loop(rx, stop_w, execute),
            )?;
            senders.push(tx);
            handles.push(handle);
        }
        Ok((
            Self {
                senders,
                execute,
                min_jobs: min_jobs.max(1),
            },
            handles,
        ))
    }

    /// Submit jobs asynchronously. Jobs smaller than `min_jobs` or pools with
    /// at most one worker run inline and return an already completed batch.
    pub(super) fn submit(&self, jobs: Vec<J>) -> Option<Batch<R>> {
        if jobs.is_empty() {
            return None;
        }
        if jobs.len() < self.min_jobs || self.senders.len() <= 1 {
            let execute = self.execute;
            return Some(Batch::ready(jobs.into_iter().map(execute).collect()));
        }
        let total = jobs.len();
        let workers = self.senders.len().min(total);
        let chunk_size = total.div_ceil(workers);
        let mut iter = jobs.into_iter();
        let mut slots: Vec<Option<Vec<R>>> = Vec::with_capacity(workers);
        let (tx_global, rx_global) = mpsc::channel::<(usize, Vec<R>)>();
        let mut async_chunks = 0usize;
        for index in 0..workers {
            let chunk: Vec<J> = iter.by_ref().take(chunk_size).collect();
            if chunk.is_empty() {
                break;
            }
            slots.push(None);
            let reply = tx_global.clone();
            let work = Work {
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
                        results.push((self.execute)(job));
                    }
                    if let Some(slot) = slots.get_mut(index) {
                        *slot = Some(results);
                    }
                }
            }
        }
        drop(tx_global);
        if async_chunks == 0 {
            let mut out = Vec::new();
            for slot in slots.into_iter().flatten() {
                out.extend(slot);
            }
            return Some(Batch::ready(out));
        }
        Some(Batch {
            rx: Some(rx_global),
            slots,
            chunks: async_chunks,
        })
    }
}

fn worker_loop<J: Send + 'static, R: Send + 'static>(
    rx: Receiver<Work<J, R>>,
    stop: Arc<AtomicBool>,
    execute: fn(J) -> R,
) {
    loop {
        let work = match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(work) => work,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if stop.load(std::sync::atomic::Ordering::Relaxed) {
                    break;
                }
                continue;
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        };
        let mut results = Vec::with_capacity(work.jobs.len());
        for job in work.jobs {
            results.push(execute(job));
        }
        let _ = work.reply.send((work.index, results));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::Ordering;

    fn square(value: u32) -> u32 {
        value * value
    }

    #[test]
    fn parallel_batch_preserves_submission_order() {
        let stop = Arc::new(AtomicBool::new(false));
        let panicked = Arc::new(AtomicBool::new(false));
        let (pool, handles) = BatchPool::spawn(
            "test-fast-crypto",
            4,
            8,
            square,
            stop.clone(),
            panicked,
            None,
        )
        .unwrap();
        let jobs: Vec<u32> = (0..64).collect();
        let results = pool.submit(jobs.clone()).unwrap().finish();
        assert_eq!(results, jobs.iter().map(|&v| v * v).collect::<Vec<_>>());
        let small: Vec<u32> = (0..4).collect();
        let small_results = pool.submit(small.clone()).unwrap().finish();
        assert_eq!(
            small_results,
            small.iter().map(|&v| v * v).collect::<Vec<_>>()
        );
        stop.store(true, Ordering::Relaxed);
        for handle in handles {
            handle.join().unwrap();
        }
    }

    #[test]
    fn inline_pool_executes_jobs_without_workers() {
        let pool = BatchPool::<u32, u32>::inline(square, 4);
        let results = pool.submit((0..16).collect()).unwrap().finish();
        assert_eq!(results, (0..16).map(|v| v * v).collect::<Vec<_>>());
    }
}

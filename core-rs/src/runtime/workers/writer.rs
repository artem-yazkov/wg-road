//! Parallel TUN writer workers (one per TUN multiqueue fd).

use super::super::io::write_tun;
use super::spawn_guarded;
use std::io;
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

const TUN_WRITER_QUEUE_CAPACITY: usize = 4096;

pub(super) struct TunWriterPool {
    pub(super) senders: Vec<SyncSender<Vec<Vec<u8>>>>,
}

impl TunWriterPool {
    pub(super) fn spawn(
        tun_fds: &[RawFd],
        workers: usize,
        stop: Arc<AtomicBool>,
        panicked: Arc<AtomicBool>,
        ready: Option<Arc<AtomicBool>>,
        queue_drops: Arc<AtomicU64>,
    ) -> io::Result<(Self, Vec<JoinHandle<()>>)> {
        let count = workers.max(1);
        if tun_fds.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "no TUN fd for writer pool",
            ));
        }
        let mut senders = Vec::with_capacity(count);
        let mut handles = Vec::with_capacity(count);
        for i in 0..count {
            let fd = tun_fds[i % tun_fds.len()];
            let (tx, rx) = mpsc::sync_channel::<Vec<Vec<u8>>>(TUN_WRITER_QUEUE_CAPACITY);
            let stop_w = stop.clone();
            let drops_w = queue_drops.clone();
            let handle = spawn_guarded(
                &format!("wg-tun-writer-{i}"),
                stop.clone(),
                panicked.clone(),
                ready.clone(),
                move || tun_writer_loop(fd, rx, stop_w, drops_w),
            )?;
            senders.push(tx);
            handles.push(handle);
        }
        Ok((Self { senders }, handles))
    }

    pub(super) fn writer_count(&self) -> usize {
        self.senders.len()
    }

    pub(super) fn writer_index(&self, packet: &[u8]) -> usize {
        if self.senders.is_empty() {
            0
        } else {
            flow_writer_index(packet, self.senders.len())
        }
    }

    pub(super) fn try_send_batch(
        &self,
        idx: usize,
        packets: Vec<Vec<u8>>,
        queue_drops: &AtomicU64,
    ) -> bool {
        if packets.is_empty() {
            return true;
        }
        let Some(tx) = self.senders.get(idx) else {
            queue_drops.fetch_add(packets.len() as u64, Ordering::Relaxed);
            return false;
        };
        let dropped = packets.len() as u64;
        match tx.try_send(packets) {
            Ok(()) => true,
            Err(_) => {
                queue_drops.fetch_add(dropped, Ordering::Relaxed);
                false
            }
        }
    }
}

fn tun_writer_loop(
    fd: RawFd,
    rx: Receiver<Vec<Vec<u8>>>,
    stop: Arc<AtomicBool>,
    queue_drops: Arc<AtomicU64>,
) {
    loop {
        let packets = match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(p) => p,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                continue;
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        };
        for packet in packets {
            let mut attempts = 0usize;
            loop {
                match write_tun(fd, &packet) {
                    Ok(true) => break,
                    Ok(false) => {
                        attempts += 1;
                        if attempts < 64 {
                            thread::yield_now();
                            continue;
                        }
                        queue_drops.fetch_add(1, Ordering::Relaxed);
                        break;
                    }
                    Err(_) => {
                        queue_drops.fetch_add(1, Ordering::Relaxed);
                        break;
                    }
                }
            }
        }
    }
}

#[inline]
fn fnv1a(bytes: &[u8], mut hash: u64) -> u64 {
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x100_0000_01b3);
    }
    hash
}

/// Hash the inner IP flow so packets belonging to the same flow always go
/// through the same writer (preserving per-flow ordering) while independent
/// TCP/UDP flows are written to different TUN queues in parallel.
fn flow_writer_index(packet: &[u8], writers: usize) -> usize {
    if writers <= 1 || packet.is_empty() {
        return 0;
    }
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    match packet[0] >> 4 {
        4 if packet.len() >= 20 => {
            let ihl = ((packet[0] & 0x0f) as usize) * 4;
            let proto = packet[9];
            hash = fnv1a(&packet[12..20], hash);
            hash = fnv1a(&[proto], hash);
            if ihl >= 20 && packet.len() >= ihl + 4 && (proto == 6 || proto == 17) {
                hash = fnv1a(&packet[ihl..ihl + 4], hash);
            }
        }
        6 if packet.len() >= 40 => {
            let proto = packet[6];
            hash = fnv1a(&packet[8..40], hash);
            hash = fnv1a(&[proto], hash);
            if packet.len() >= 44 && (proto == 6 || proto == 17) {
                hash = fnv1a(&packet[40..44], hash);
            }
        }
        _ => {
            hash = fnv1a(&packet[..packet.len().min(40)], hash);
        }
    }
    (hash as usize) % writers
}

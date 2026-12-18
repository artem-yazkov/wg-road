//! RX data-plane lanes with snapshot session lookup, batched replay and
//! zero-copy receive buffers shared across GRO segments.
//!
//! Sessions are pinned to lanes by receiver index, preserving per-session
//! packet ordering and keeping replay-window updates uncontended across lanes.

use super::fast_crypto::BatchPool;
use super::pool::{PacketPool, SharedPacket};
use super::spawn_guarded;
use super::tuning;
use super::writer::{TunPacket, TunWriterPool};
use super::ShardTask;
use crate::constants::{REJECT_AFTER_MESSAGES, REJECT_AFTER_TIME_MS};
use crate::crypto::{aead_decrypt_in_place_combined, Key32};
use crate::engine::{EpochSlot, SessionEpoch};
use crate::messages::TransportData;
use crate::runtime::uapi::DynamicState;
use crate::session::strip_padding_len;
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::sync::{Arc, RwLock};
use std::thread::JoinHandle;
use std::time::Instant;
use zeroize::Zeroizing;

#[derive(Clone)]
pub(super) struct RxSession {
    pub(super) epoch: Arc<SessionEpoch>,
    pub(super) peer_global: usize,
}

pub(super) struct RxSnapshot {
    pub(super) sessions: HashMap<u32, RxSession>,
}

/// One received UDP datagram; when `gso > 0` it contains several coalesced
/// WireGuard transport packets of `gso` bytes each at offsets `0, gso, ...`.
pub(super) struct RxDatagram {
    pub(super) src: SocketAddr,
    pub(super) buf: Vec<u8>,
    pub(super) len: usize,
    pub(super) gso: usize,
    pub(super) tos: u8,
}

impl RxDatagram {
    fn segment_count(&self) -> usize {
        if self.gso > 0 {
            self.len.div_ceil(self.gso)
        } else {
            1
        }
    }
}

pub(super) struct RxBatch {
    pub(super) items: Vec<RxDatagram>,
}

pub(super) struct RxDecryptJob {
    cipher_ptr: *mut u8,
    cipher_len: usize,
    key: Arc<Zeroizing<Key32>>,
    counter: u64,
}

// SAFETY: jobs are created by an RX lane for disjoint ciphertext slices of
// buffers that remain alive and immovable until `Batch::finish` returns.
unsafe impl Send for RxDecryptJob {}

pub(super) struct RxDecryptResult {
    plain_len: Option<usize>,
}

pub(super) type RxCryptoPool = BatchPool<RxDecryptJob, RxDecryptResult>;

fn execute_rx_decrypt(job: RxDecryptJob) -> RxDecryptResult {
    // SAFETY: see `RxDecryptJob`'s Send invariant and `rx_lane_loop`, which
    // keeps every backing `RxDatagram` alive until all jobs complete.
    let cipher = unsafe { std::slice::from_raw_parts_mut(job.cipher_ptr, job.cipher_len) };
    match aead_decrypt_in_place_combined(&job.key, job.counter, cipher, &[]) {
        Ok(plain_len) => RxDecryptResult {
            plain_len: Some(strip_padding_len(&cipher[..plain_len])),
        },
        Err(_) => RxDecryptResult { plain_len: None },
    }
}

pub(super) fn spawn_crypto_pool(
    workers: usize,
    stop: Arc<AtomicBool>,
    panicked: Arc<AtomicBool>,
    ready: Option<Arc<AtomicBool>>,
) -> io::Result<(Arc<RxCryptoPool>, Vec<JoinHandle<()>>)> {
    let count = tuning::rx_crypto_threads(workers);
    let (pool, handles) = BatchPool::spawn(
        "wg-rx-crypto",
        count,
        tuning::fast_crypto_min_batch(),
        execute_rx_decrypt,
        stop,
        panicked,
        ready,
    )?;
    Ok((Arc::new(pool), handles))
}

struct RxPending {
    datagram_idx: usize,
    off: usize,
    ridx: u32,
    counter: u64,
    src: SocketAddr,
    peer_global: usize,
}

pub(super) struct RxLanes {
    senders: Vec<SyncSender<RxBatch>>,
    pool: Arc<PacketPool>,
}

impl RxLanes {
    pub(super) fn lane_count(&self) -> usize {
        self.senders.len()
    }

    pub(super) fn lane_for_datagram(&self, data: &[u8]) -> usize {
        if self.senders.len() <= 1 {
            return 0;
        }
        if data.len() >= 8 && data[0] == 4 {
            let ridx = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);
            let mut h = ridx.wrapping_mul(0x9E37_79B1);
            h ^= h >> 16;
            (h as usize) % self.senders.len()
        } else {
            0
        }
    }

    pub(super) fn send_batch(&self, lane: usize, batch: RxBatch, queue_drops: &AtomicU64) {
        if batch.items.is_empty() {
            return;
        }
        let dropped = batch.items.len() as u64;
        let Some(tx) = self.senders.get(lane) else {
            self.recycle_batch(batch);
            queue_drops.fetch_add(dropped, Ordering::Relaxed);
            return;
        };
        if let Err(mpsc::TrySendError::Full(batch) | mpsc::TrySendError::Disconnected(batch)) =
            tx.try_send(batch)
        {
            self.recycle_batch(batch);
            queue_drops.fetch_add(dropped, Ordering::Relaxed);
        }
    }

    fn recycle_batch(&self, batch: RxBatch) {
        let bufs: Vec<Vec<u8>> = batch.items.into_iter().map(|d| d.buf).collect();
        self.pool.give_batch(bufs);
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn spawn(
    workers: usize,
    snapshot: Arc<RwLock<Arc<RxSnapshot>>>,
    state: Arc<RwLock<DynamicState>>,
    shard_senders: Vec<SyncSender<ShardTask>>,
    tun_writers: Arc<TunWriterPool>,
    packet_pool: Arc<PacketPool>,
    queue_drops: Arc<AtomicU64>,
    crypto: Arc<RxCryptoPool>,
    stop: Arc<AtomicBool>,
    panicked: Arc<AtomicBool>,
    ready: Option<Arc<AtomicBool>>,
    start: Instant,
) -> io::Result<(Arc<RxLanes>, Vec<JoinHandle<()>>)> {
    let count = tuning::rx_lane_count(workers);
    if count == 0 {
        return Ok((
            Arc::new(RxLanes {
                senders: Vec::new(),
                pool: packet_pool,
            }),
            Vec::new(),
        ));
    }
    let mut senders = Vec::with_capacity(count);
    let mut handles = Vec::with_capacity(count);
    for i in 0..count {
        let (tx, rx) = mpsc::sync_channel::<RxBatch>(16);
        let snap = snapshot.clone();
        let st = state.clone();
        let shards = shard_senders.clone();
        let writers = tun_writers.clone();
        let pool = packet_pool.clone();
        let drops = queue_drops.clone();
        let stop_l = stop.clone();
        let crypto_l = crypto.clone();
        let workers_c = shard_senders.len().max(1);
        let handle = spawn_guarded(
            &format!("wg-rx-lane-{i}"),
            stop.clone(),
            panicked.clone(),
            ready.clone(),
            move || {
                rx_lane_loop(
                    rx, snap, st, shards, writers, pool, crypto_l, workers_c, drops, stop_l, start,
                )
            },
        )?;
        senders.push(tx);
        handles.push(handle);
    }
    Ok((
        Arc::new(RxLanes {
            senders,
            pool: packet_pool,
        }),
        handles,
    ))
}

struct Decrypted {
    datagram_idx: usize,
    off: usize,
    plain_len: usize,
    ridx: u32,
    counter: u64,
    src: SocketAddr,
    peer_global: usize,
}

fn apply_outer_ecn(datagram: &mut RxDatagram, off: usize, plain_len: usize) {
    let ecn = datagram.tos & 0x03;
    crate::engine::apply_ip_ecn(&mut datagram.buf[off..off + plain_len], ecn);
}

fn route_fallback_shard(segment: &[u8], workers: usize) -> usize {
    let shard = match segment.first().copied() {
        Some(2) if segment.len() >= 12 => {
            u32::from_le_bytes(segment[8..12].try_into().unwrap()) >> 24
        }
        Some(3) | Some(4) if segment.len() >= 8 => {
            u32::from_le_bytes(segment[4..8].try_into().unwrap()) >> 24
        }
        _ => 0,
    };
    (shard as usize) % workers.max(1)
}

fn session_fallback_shard(ridx: u32, workers: usize) -> usize {
    (ridx >> 24) as usize % workers.max(1)
}

#[allow(clippy::too_many_arguments)]
fn rx_lane_loop(
    rx: mpsc::Receiver<RxBatch>,
    snapshot: Arc<RwLock<Arc<RxSnapshot>>>,
    state: Arc<RwLock<DynamicState>>,
    shard_senders: Vec<SyncSender<ShardTask>>,
    tun_writers: Arc<TunWriterPool>,
    packet_pool: Arc<PacketPool>,
    crypto: Arc<RxCryptoPool>,
    workers: usize,
    queue_drops: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    start: Instant,
) {
    let lane_batch = tuning::rx_batch();
    let writer_count = tun_writers.writer_count();
    let mut writer_batches: Vec<Vec<TunPacket>> = (0..writer_count).map(|_| Vec::new()).collect();
    let mut fallback: Vec<Vec<(SocketAddr, Vec<u8>, u8)>> =
        (0..workers).map(|_| Vec::new()).collect();
    let mut datagrams: Vec<Option<RxDatagram>> = Vec::new();
    let mut decrypted: Vec<Decrypted> = Vec::new();
    let mut replay_groups: HashMap<u32, Vec<usize>> = HashMap::new();
    let mut decrypt_jobs: Vec<RxDecryptJob> = Vec::new();
    let mut pending: Vec<RxPending> = Vec::new();
    let mut valid: Vec<bool> = Vec::new();
    let mut events: Vec<(usize, usize, u64, u64, Option<SocketAddr>)> = Vec::new();
    let mut ready: Vec<(usize, usize, usize, usize)> = Vec::new();
    let mut outgoing: Vec<TunPacket> = Vec::new();
    while !stop.load(Ordering::Relaxed) {
        let batch = match rx.recv_timeout(std::time::Duration::from_millis(100)) {
            Ok(b) => b,
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        };
        let mut items = batch.items;
        let mut segments = items.iter().map(RxDatagram::segment_count).sum::<usize>();
        while segments < lane_batch {
            match rx.try_recv() {
                Ok(mut more) => {
                    segments += more
                        .items
                        .iter()
                        .map(RxDatagram::segment_count)
                        .sum::<usize>();
                    items.append(&mut more.items);
                }
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => break,
            }
        }
        let snap = match snapshot.read() {
            Ok(g) => g.clone(),
            Err(p) => p.into_inner().clone(),
        };
        let state_guard = state.read().ok();
        let state_ref = state_guard.as_deref();
        let now_ms = start.elapsed().as_millis() as u64;
        datagrams.clear();
        datagrams.extend(items.into_iter().map(Some));
        let total_segments = segments;
        decrypted.clear();
        decrypted.reserve(total_segments.saturating_sub(decrypted.capacity()));
        decrypt_jobs.clear();
        pending.clear();
        let mut cached_ridx = u32::MAX;
        let mut cached_session: Option<&RxSession> = None;
        for (di, dg_opt) in datagrams.iter_mut().enumerate() {
            let Some(dg) = dg_opt.as_mut() else {
                continue;
            };
            let src = dg.src;
            let outer_tos = dg.tos;
            let len = dg.len.min(dg.buf.len());
            let gso = dg.gso;
            let mut off = 0usize;
            while off < len {
                let seg_len = if gso > 0 { gso.min(len - off) } else { len };
                let segment = &mut dg.buf[off..off + seg_len];
                let Some(msg) = (segment.first() == Some(&4))
                    .then(|| TransportData::parse(segment))
                    .flatten()
                else {
                    let shard = route_fallback_shard(segment, workers);
                    fallback[shard].push((src, segment.to_vec(), outer_tos));
                    off += seg_len;
                    continue;
                };
                let ridx = msg.receiver_index;
                let counter = msg.counter;
                if ridx != cached_ridx {
                    cached_ridx = ridx;
                    cached_session = snap.sessions.get(&ridx);
                }
                let Some(entry) = cached_session else {
                    let shard = session_fallback_shard(ridx, workers);
                    fallback[shard].push((src, segment.to_vec(), outer_tos));
                    off += seg_len;
                    continue;
                };
                let epoch = &entry.epoch;
                if epoch.slot == EpochSlot::Next
                    || !epoch.confirmed.load(Ordering::Relaxed)
                    || now_ms.saturating_sub(epoch.created_ms) >= REJECT_AFTER_TIME_MS
                {
                    let shard = session_fallback_shard(ridx, workers);
                    fallback[shard].push((src, segment.to_vec(), outer_tos));
                    off += seg_len;
                    continue;
                }
                if counter >= REJECT_AFTER_MESSAGES || seg_len < 32 {
                    queue_drops.fetch_add(1, Ordering::Relaxed);
                    off += seg_len;
                    continue;
                }
                // SAFETY: `datagrams` owns every backing buffer and is not
                // mutated or reallocated until the decrypt batch below has
                // completed. Each GSO segment occupies a disjoint slice.
                let cipher_ptr = unsafe { dg.buf.as_mut_ptr().add(off + 16) };
                decrypt_jobs.push(RxDecryptJob {
                    cipher_ptr,
                    cipher_len: seg_len - 16,
                    key: epoch.recv_key.clone(),
                    counter,
                });
                pending.push(RxPending {
                    datagram_idx: di,
                    off: off + 16,
                    ridx,
                    counter,
                    src,
                    peer_global: entry.peer_global,
                });
                off += seg_len;
            }
        }
        if !decrypt_jobs.is_empty() {
            if let Some(batch) = crypto.submit(std::mem::take(&mut decrypt_jobs)) {
                let results = batch.finish();
                for (idx, meta) in pending.iter().enumerate() {
                    let plain_len = results.get(idx).and_then(|result| result.plain_len);
                    match plain_len {
                        Some(plain_len) => decrypted.push(Decrypted {
                            datagram_idx: meta.datagram_idx,
                            off: meta.off,
                            plain_len,
                            ridx: meta.ridx,
                            counter: meta.counter,
                            src: meta.src,
                            peer_global: meta.peer_global,
                        }),
                        None => {
                            queue_drops.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            } else {
                queue_drops.fetch_add(pending.len() as u64, Ordering::Relaxed);
            }
        }
        pending.clear();
        valid.clear();
        valid.resize(decrypted.len(), false);
        if !decrypted.is_empty() {
            let first_ridx = decrypted[0].ridx;
            let uniform = decrypted.iter().all(|d| d.ridx == first_ridx);
            if uniform {
                if let Some(entry) = snap.sessions.get(&decrypted[0].ridx) {
                    let shared = &entry.epoch.replay_shared;
                    let mut replay = match shared.lock() {
                        Ok(g) => g,
                        Err(p) => p.into_inner(),
                    };
                    for (idx, item) in decrypted.iter().enumerate() {
                        if replay.check_and_mark(item.counter) {
                            valid[idx] = true;
                        }
                    }
                }
            } else {
                replay_groups.clear();
                for (idx, item) in decrypted.iter().enumerate() {
                    replay_groups.entry(item.ridx).or_default().push(idx);
                }
                for indices in replay_groups.drain().map(|(_, v)| v) {
                    if let Some(first) = indices.first() {
                        let Some(entry) = snap.sessions.get(&decrypted[*first].ridx) else {
                            continue;
                        };
                        let shared = &entry.epoch.replay_shared;
                        let mut replay = match shared.lock() {
                            Ok(g) => g,
                            Err(p) => p.into_inner(),
                        };
                        for idx in indices {
                            let counter = decrypted[idx].counter;
                            if replay.check_and_mark(counter) {
                                valid[idx] = true;
                            }
                        }
                    }
                }
            }
        }
        events.clear();
        ready.clear();
        let mut cached_src_ip: Option<std::net::IpAddr> = None;
        let mut cached_src_route: Option<usize> = None;
        for (idx, item) in decrypted.drain(..).enumerate() {
            if !valid[idx] {
                queue_drops.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            let peer = item.peer_global;
            if item.plain_len > 0 {
                let src_ip = datagrams[item.datagram_idx].as_ref().and_then(|dg| {
                    crate::engine::ip_source(&dg.buf[item.off..item.off + item.plain_len])
                });
                let routed = if src_ip == cached_src_ip {
                    cached_src_route
                } else {
                    cached_src_ip = src_ip;
                    cached_src_route =
                        state_ref.and_then(|st| src_ip.and_then(|ip| st.route_table.lookup(ip)));
                    cached_src_route
                };
                if routed != Some(peer) {
                    queue_drops.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
            }
            let shard_target = peer % workers.max(1);
            let ev = if let Some(ev) = events
                .iter_mut()
                .find(|e| e.0 == peer && e.1 == shard_target)
            {
                ev
            } else {
                events.push((peer, shard_target, 0, 0, None));
                events.last_mut().unwrap()
            };
            ev.2 += 1;
            ev.3 += item.plain_len as u64;
            ev.4 = Some(item.src);
            if item.plain_len > 0 {
                ready.push((
                    item.datagram_idx,
                    item.off,
                    item.plain_len,
                    item.peer_global,
                ));
            }
        }
        outgoing.clear();
        let mut r = 0usize;
        while r < ready.len() {
            let first = r;
            let di = ready[r].0;
            while r < ready.len() && ready[r].0 == di {
                r += 1;
            }
            if let Some(dg) = datagrams[di].as_mut() {
                for &(_, off, plain_len, _) in &ready[first..r] {
                    apply_outer_ecn(dg, off, plain_len);
                }
            }
            let Some(dg) = datagrams[di].take() else {
                continue;
            };
            if r - first == 1 {
                let (_, off, plain_len, peer) = ready[first];
                outgoing.push(TunPacket::new_with_peer(dg.buf, off, plain_len, peer));
            } else {
                let shared = Arc::new(SharedPacket::new(dg.buf, packet_pool.clone()));
                for &(_, off, plain_len, peer) in &ready[first..r] {
                    outgoing.push(TunPacket::shared(shared.clone(), off, plain_len, peer));
                }
            }
        }
        for dg in datagrams.drain(..).flatten() {
            packet_pool.give_batch(vec![dg.buf]);
        }
        for pkt in outgoing.drain(..) {
            let idx = tun_writers.writer_index(pkt.as_slice());
            if let Some(bucket) = writer_batches.get_mut(idx) {
                bucket.push(pkt);
            } else {
                queue_drops.fetch_add(1, Ordering::Relaxed);
            }
        }
        for (idx, bucket) in writer_batches.iter_mut().enumerate() {
            if !bucket.is_empty() {
                let batch = std::mem::take(bucket);
                tun_writers.try_send_batch(idx, batch, &queue_drops);
            }
        }
        for (shard, packets) in fallback.iter_mut().enumerate() {
            if packets.is_empty() {
                continue;
            }
            let batch = std::mem::take(packets);
            let dropped = batch.len() as u64;
            if let Some(tx) = shard_senders.get(shard) {
                if tx.try_send(ShardTask::UdpBatch { items: batch }).is_err() {
                    queue_drops.fetch_add(dropped, Ordering::Relaxed);
                }
            } else {
                queue_drops.fetch_add(dropped, Ordering::Relaxed);
            }
        }
        for (peer, shard, packets, bytes, endpoint) in events.drain(..) {
            if let Some(tx) = shard_senders.get(shard) {
                let _ = tx.try_send(ShardTask::RxOffloaded {
                    global_id: peer,
                    packets,
                    bytes,
                    endpoint,
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn datagram_with_ridx(ridx: u32, tail: u8) -> Vec<u8> {
        let mut data = vec![4u8, 0, 0, 0];
        data.extend_from_slice(&ridx.to_le_bytes());
        data.extend_from_slice(&[tail; 16]);
        data
    }

    #[test]
    fn rx_datagram_segment_count_handles_plain_and_gro() {
        let plain = RxDatagram {
            src: "127.0.0.1:1".parse().unwrap(),
            buf: vec![0; 10],
            len: 10,
            gso: 0,
            tos: 0,
        };
        assert_eq!(plain.segment_count(), 1);
        let gro = RxDatagram {
            src: "127.0.0.1:1".parse().unwrap(),
            buf: vec![0; 250],
            len: 250,
            gso: 100,
            tos: 0,
        };
        assert_eq!(gro.segment_count(), 3);
    }

    #[test]
    fn lane_for_datagram_pins_receiver_index() {
        let (tx0, _rx0) = mpsc::sync_channel::<RxBatch>(1);
        let (tx1, _rx1) = mpsc::sync_channel::<RxBatch>(1);
        let lanes = RxLanes {
            senders: vec![tx0, tx1],
            pool: Arc::new(PacketPool::new()),
        };
        let ridx = 0x0500_0001u32;
        let a = datagram_with_ridx(ridx, 1);
        let b = datagram_with_ridx(ridx, 2);
        let lane_a = lanes.lane_for_datagram(&a);
        assert_eq!(lane_a, lanes.lane_for_datagram(&b));
        assert!(lane_a < lanes.lane_count());
        assert_eq!(lanes.lane_for_datagram(&[4, 0, 0]), 0);
    }

    #[test]
    fn full_rx_lane_channel_recycles_datagram_buffer() {
        let pool = Arc::new(PacketPool::new());
        let (tx, _rx) = mpsc::sync_channel::<RxBatch>(1);
        let lanes = RxLanes {
            senders: vec![tx],
            pool: pool.clone(),
        };
        let drops = AtomicU64::new(0);
        let make_batch = || RxBatch {
            items: vec![RxDatagram {
                src: "127.0.0.1:1".parse().unwrap(),
                buf: vec![0xAA; 2048],
                len: 2048,
                gso: 0,
                tos: 0,
            }],
        };
        lanes.send_batch(0, make_batch(), &drops);
        assert_eq!(drops.load(Ordering::Relaxed), 0);
        lanes.send_batch(0, make_batch(), &drops);
        assert_eq!(drops.load(Ordering::Relaxed), 1);
        let recycled = pool.take_batch(8);
        assert_eq!(recycled.len(), 1);
        assert!(recycled[0].is_empty());
    }

    #[test]
    fn outer_ecn_is_copied_into_inner_ipv4_and_ipv6_packets() {
        let mut v4 = vec![0u8; 20];
        v4[0] = 0x45;
        v4[1] = 0xB8;
        let mut dg = RxDatagram {
            src: "127.0.0.1:1".parse().unwrap(),
            buf: v4,
            len: 20,
            gso: 0,
            tos: 0x03,
        };
        apply_outer_ecn(&mut dg, 0, 20);
        assert_eq!(dg.buf[1], 0xBB);

        let mut v6 = vec![0u8; 40];
        v6[0] = 0x60;
        v6[1] = 0x90;
        let mut dg6 = RxDatagram {
            src: "127.0.0.1:1".parse().unwrap(),
            buf: v6,
            len: 40,
            gso: 0,
            tos: 0x02,
        };
        apply_outer_ecn(&mut dg6, 0, 40);
        assert_eq!(dg6.buf[1], 0xA0);
    }

    #[test]
    fn fallback_shards_use_embedded_session_and_message_index() {
        assert_eq!(session_fallback_shard(0x0500_0056, 8), 5);
        assert_eq!(session_fallback_shard(0x0500_0056, 4), 1);
        let type4 = [4u8, 0, 0, 0, 0x56, 0, 0, 0x05];
        assert_eq!(route_fallback_shard(&type4, 8), 5);
        let type2 = [2u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x03];
        assert_eq!(route_fallback_shard(&type2, 8), 3);
        assert_eq!(route_fallback_shard(&[1, 2], 8), 0);
    }
}

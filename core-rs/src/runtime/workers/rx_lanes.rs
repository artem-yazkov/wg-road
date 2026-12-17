//! RX data-plane lanes with snapshot session lookup, batched replay and a
//! centralized TUN writer batcher (preserving GRO batching across lanes).

use super::pool::PacketPool;
use super::spawn_guarded;
use super::writer::{TunPacket, TunWriterPool};
use super::ShardTask;
use crate::constants::{REJECT_AFTER_MESSAGES, REJECT_AFTER_TIME_MS};
use crate::crypto::aead_decrypt_in_place_combined;
use crate::engine::{EpochSlot, SessionEpoch};
use crate::messages::TransportData;
use crate::runtime::uapi::DynamicState;
use crate::session::strip_padding_len;
use crate::tcp::TcpPacket;
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const RX_LANE_MAX: usize = 4;

#[derive(Clone)]
pub(super) struct RxSession {
    pub(super) epoch: Arc<SessionEpoch>,
    pub(super) peer_global: usize,
}

pub(super) struct RxSnapshot {
    pub(super) sessions: HashMap<u32, RxSession>,
}

pub(super) struct RxBatch {
    pub(super) items: Vec<(SocketAddr, Vec<u8>)>,
}

type RxEvent = (u64, u64, Vec<TcpPacket>, Option<SocketAddr>);

pub(super) struct RxLanes {
    senders: Vec<SyncSender<RxBatch>>,
}

impl RxLanes {
    pub(super) fn lane_count(&self) -> usize {
        self.senders.len()
    }

    pub(super) fn lane_for(&self, data: &[u8]) -> usize {
        if self.senders.len() <= 1 || data.is_empty() {
            return 0;
        }
        let mut hash = 0xcbf2_9ce4_8422_2325u64;
        for &b in &data[..data.len().min(32)] {
            hash ^= b as u64;
            hash = hash.wrapping_mul(0x100_0000_01b3);
        }
        (hash as usize) % self.senders.len()
    }

    pub(super) fn send_batch(&self, lane: usize, batch: RxBatch, queue_drops: &AtomicU64) {
        if batch.items.is_empty() {
            return;
        }
        let dropped = batch.items.len() as u64;
        let Some(tx) = self.senders.get(lane) else {
            queue_drops.fetch_add(dropped, Ordering::Relaxed);
            return;
        };
        if tx.try_send(batch).is_err() {
            queue_drops.fetch_add(dropped, Ordering::Relaxed);
        }
    }
}

enum RxWriterSink {
    Direct {
        writers: Arc<TunWriterPool>,
        batches: Vec<Vec<TunPacket>>,
    },
    Channel(SyncSender<Vec<TunPacket>>),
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
    stop: Arc<AtomicBool>,
    panicked: Arc<AtomicBool>,
    ready: Option<Arc<AtomicBool>>,
    start: Instant,
) -> io::Result<(Arc<RxLanes>, Vec<JoinHandle<()>>)> {
    let count = std::env::var("WG_RX_LANES")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(1)
        .min(workers.max(1))
        .min(RX_LANE_MAX);
    if count == 0 {
        return Ok((
            Arc::new(RxLanes {
                senders: Vec::new(),
            }),
            Vec::new(),
        ));
    }
    let (writer_tx, writer_rx) = mpsc::sync_channel::<Vec<TunPacket>>(64);
    let writer_handle = if count > 1 {
        let w_writers = tun_writers.clone();
        let w_drops = queue_drops.clone();
        let w_stop = stop.clone();
        Some(spawn_guarded(
            "wg-rx-writer-batch",
            stop.clone(),
            panicked.clone(),
            ready.clone(),
            move || rx_writer_batcher(writer_rx, w_writers, w_drops, w_stop),
        )?)
    } else {
        None
    };
    let writer_count = tun_writers.writer_count();
    let mut senders = Vec::with_capacity(count);
    let mut handles = Vec::with_capacity(count + 1);
    for i in 0..count {
        let (tx, rx) = mpsc::sync_channel::<RxBatch>(16);
        let snap = snapshot.clone();
        let st = state.clone();
        let shards = shard_senders.clone();
        let sink = if count == 1 {
            RxWriterSink::Direct {
                writers: tun_writers.clone(),
                batches: (0..writer_count).map(|_| Vec::new()).collect(),
            }
        } else {
            RxWriterSink::Channel(writer_tx.clone())
        };
        let pool = packet_pool.clone();
        let drops = queue_drops.clone();
        let stop_l = stop.clone();
        let workers_c = shard_senders.len().max(1);
        let handle = spawn_guarded(
            &format!("wg-rx-lane-{i}"),
            stop.clone(),
            panicked.clone(),
            ready.clone(),
            move || {
                rx_lane_loop(
                    rx, snap, st, shards, sink, pool, workers_c, drops, stop_l, start,
                )
            },
        )?;
        senders.push(tx);
        handles.push(handle);
    }
    if let Some(h) = writer_handle {
        handles.push(h);
    }
    Ok((Arc::new(RxLanes { senders }), handles))
}

fn rx_writer_batcher(
    rx: Receiver<Vec<TunPacket>>,
    writers: Arc<TunWriterPool>,
    queue_drops: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
) {
    let linger_us = std::env::var("WG_RX_LINGER_US")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(200);
    let target_batch = std::env::var("WG_RX_BATCH")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(256)
        .clamp(16, 1024);
    let writer_count = writers.writer_count();
    let mut pending: Vec<TunPacket> = Vec::with_capacity(256);
    let mut per_writer: Vec<Vec<TunPacket>> = (0..writer_count).map(|_| Vec::new()).collect();
    let flush = |pending: &mut Vec<TunPacket>, per_writer: &mut Vec<Vec<TunPacket>>| {
        if pending.is_empty() {
            return;
        }
        for pkt in pending.drain(..) {
            let idx = writers.writer_index(pkt.as_slice());
            if let Some(bucket) = per_writer.get_mut(idx) {
                bucket.push(pkt);
            } else {
                queue_drops.fetch_add(1, Ordering::Relaxed);
            }
        }
        for (idx, bucket) in per_writer.iter_mut().enumerate() {
            if !bucket.is_empty() {
                let batch = std::mem::take(bucket);
                writers.try_send_batch(idx, batch, &queue_drops);
            }
        }
    };
    loop {
        if pending.is_empty() {
            match rx.recv_timeout(Duration::from_millis(100)) {
                Ok(batch) => pending.extend(batch),
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    if stop.load(Ordering::Relaxed) {
                        break;
                    }
                    continue;
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        while pending.len() < target_batch * 2 {
            match rx.try_recv() {
                Ok(mut batch) => pending.append(&mut batch),
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => break,
            }
        }
        if pending.len() < target_batch && !stop.load(Ordering::Relaxed) {
            let deadline = Instant::now() + Duration::from_micros(linger_us);
            while pending.len() < target_batch {
                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                match rx.recv_timeout(deadline - now) {
                    Ok(mut batch) => pending.append(&mut batch),
                    Err(mpsc::RecvTimeoutError::Timeout) => break,
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                }
            }
        }
        flush(&mut pending, &mut per_writer);
    }
    flush(&mut pending, &mut per_writer);
}

#[allow(clippy::too_many_arguments)]
fn rx_lane_loop(
    rx: mpsc::Receiver<RxBatch>,
    snapshot: Arc<RwLock<Arc<RxSnapshot>>>,
    state: Arc<RwLock<DynamicState>>,
    shard_senders: Vec<SyncSender<ShardTask>>,
    mut sink: RxWriterSink,
    packet_pool: Arc<PacketPool>,
    workers: usize,
    queue_drops: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    start: Instant,
) {
    let tcp_analytics = std::env::var("WG_DISABLE_TCP_ANALYTICS")
        .map(|v| v != "1")
        .unwrap_or(true);
    let lane_batch = std::env::var("WG_RX_BATCH")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(256)
        .clamp(16, 1024);
    let mut fallback: Vec<Vec<(SocketAddr, Vec<u8>)>> = (0..workers).map(|_| Vec::new()).collect();
    let mut dropped_bufs: Vec<Vec<u8>> = Vec::new();
    while !stop.load(Ordering::Relaxed) {
        let batch = match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(b) => b,
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        };
        let mut items = batch.items;
        while items.len() < lane_batch {
            match rx.try_recv() {
                Ok(mut more) => items.append(&mut more.items),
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
        struct Decrypted {
            ridx: u32,
            epoch: Arc<SessionEpoch>,
            counter: u64,
            src: SocketAddr,
            packet: Vec<u8>,
            plain_len: usize,
            peer_global: usize,
        }
        let mut decrypted: Vec<Decrypted> = Vec::with_capacity(items.len());
        let mut events: HashMap<(usize, usize), RxEvent> = HashMap::new();
        for (src, mut packet) in items {
            let Some(msg) = TransportData::parse(&packet) else {
                dropped_bufs.push(packet);
                queue_drops.fetch_add(1, Ordering::Relaxed);
                continue;
            };
            let ridx = msg.receiver_index;
            let counter = msg.counter;
            let shard = (ridx >> 24) as usize;
            let Some(entry) = snap.sessions.get(&ridx) else {
                if let Some(f) = fallback.get_mut(shard % workers) {
                    f.push((src, packet));
                } else {
                    dropped_bufs.push(packet);
                }
                continue;
            };
            let epoch = &entry.epoch;
            if epoch.slot == EpochSlot::Next
                || !epoch.confirmed.load(Ordering::Relaxed)
                || now_ms.saturating_sub(epoch.created_ms) >= REJECT_AFTER_TIME_MS
            {
                if let Some(f) = fallback.get_mut(shard % workers) {
                    f.push((src, packet));
                } else {
                    dropped_bufs.push(packet);
                }
                continue;
            }
            if counter >= REJECT_AFTER_MESSAGES || packet.len() < 32 {
                dropped_bufs.push(packet);
                queue_drops.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            if aead_decrypt_in_place_combined(&epoch.recv_key, counter, &mut packet[16..], &[])
                .is_err()
            {
                dropped_bufs.push(packet);
                queue_drops.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            let tag_start = packet.len() - 16;
            let plain_len = strip_padding_len(&packet[16..tag_start]);
            packet.truncate(16 + plain_len);
            decrypted.push(Decrypted {
                ridx,
                epoch: entry.epoch.clone(),
                counter,
                src,
                packet,
                plain_len,
                peer_global: entry.peer_global,
            });
        }
        let mut replay_groups: HashMap<u32, Vec<usize>> = HashMap::new();
        for (idx, item) in decrypted.iter().enumerate() {
            replay_groups.entry(item.ridx).or_default().push(idx);
        }
        let mut valid = vec![false; decrypted.len()];
        for indices in replay_groups.into_values() {
            if let Some(first) = indices.first() {
                let epoch = &decrypted[*first].epoch;
                let shared = epoch.replay_shared.clone();
                let mut replay = match shared.lock() {
                    Ok(g) => g,
                    Err(p) => p.into_inner(),
                };
                for idx in indices {
                    let counter = decrypted[idx].counter;
                    if replay.would_accept(counter) {
                        replay.mark(counter);
                        valid[idx] = true;
                    }
                }
            }
        }
        let mut outgoing: Vec<TunPacket> = Vec::with_capacity(decrypted.len());
        for (idx, item) in decrypted.into_iter().enumerate() {
            if !valid[idx] {
                dropped_bufs.push(item.packet);
                queue_drops.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            let plain_len = item.plain_len;
            let peer = item.peer_global;
            let packet = item.packet;
            if plain_len > 0 {
                let slice = &packet[16..16 + plain_len];
                let source_ok = state_ref
                    .and_then(|st| {
                        crate::engine::ip_source(slice)
                            .map(|ip| st.route_table.lookup(ip) == Some(peer))
                    })
                    .unwrap_or(false);
                if !source_ok {
                    dropped_bufs.push(packet);
                    queue_drops.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
            }
            let tcp = if tcp_analytics && plain_len > 0 {
                crate::tcp::parse_tcp(&packet[16..16 + plain_len])
            } else {
                None
            };
            let shard_target = peer % workers;
            let ev = events
                .entry((peer, shard_target))
                .or_insert_with(|| (0, 0, Vec::new(), None));
            ev.0 += 1;
            ev.1 += plain_len as u64;
            if let Some(t) = tcp {
                ev.2.push(t);
            }
            ev.3 = Some(item.src);
            if plain_len > 0 {
                outgoing.push(TunPacket::new(packet, 16, plain_len));
            } else {
                dropped_bufs.push(packet);
            }
        }
        if !outgoing.is_empty() {
            match &mut sink {
                RxWriterSink::Direct { writers, batches } => {
                    for pkt in outgoing {
                        let idx = writers.writer_index(pkt.as_slice());
                        if let Some(bucket) = batches.get_mut(idx) {
                            bucket.push(pkt);
                        } else {
                            queue_drops.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    for (idx, bucket) in batches.iter_mut().enumerate() {
                        if !bucket.is_empty() {
                            let batch = std::mem::take(bucket);
                            writers.try_send_batch(idx, batch, &queue_drops);
                        }
                    }
                }
                RxWriterSink::Channel(writer_tx) => {
                    let dropped = outgoing.len() as u64;
                    match writer_tx.try_send(outgoing) {
                        Ok(()) => {}
                        Err(mpsc::TrySendError::Full(outgoing))
                        | Err(mpsc::TrySendError::Disconnected(outgoing)) => {
                            queue_drops.fetch_add(dropped, Ordering::Relaxed);
                            let bufs: Vec<Vec<u8>> = outgoing.into_iter().map(|p| p.buf).collect();
                            packet_pool.give_batch(bufs);
                        }
                    }
                }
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
        for ((peer, shard), (packets, bytes, tcp, endpoint)) in events {
            if let Some(tx) = shard_senders.get(shard) {
                let _ = tx.try_send(ShardTask::RxOffloaded {
                    global_id: peer,
                    packets,
                    bytes,
                    tcp,
                    endpoint,
                });
            }
        }
        if !dropped_bufs.is_empty() {
            packet_pool.give_batch(std::mem::take(&mut dropped_bufs));
        }
    }
}

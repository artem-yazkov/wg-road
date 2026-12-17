//! Flow-sharded TX lanes with a centralized UDP GSO batcher.

use super::super::io::SendBatchScratch;
use super::pool::PacketPool;
use super::spawn_guarded;
use super::ShardTask;
use crate::constants::{REJECT_AFTER_MESSAGES, REJECT_AFTER_TIME_MS};
use crate::crypto::aead_encrypt_in_place;
use crate::engine::SessionEpoch;
use crate::messages::MSG_TRANSPORT_DATA;
use crate::tcp::TcpPacket;
use std::collections::HashMap;
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

#[derive(Clone)]
pub(super) struct TxSession {
    pub(super) epoch: Arc<SessionEpoch>,
    pub(super) endpoint: SocketAddr,
}

pub(super) struct TxSnapshot {
    pub(super) sessions: HashMap<usize, TxSession>,
}

pub(super) struct TxItem {
    pub(super) peer_global: usize,
    pub(super) packet: Vec<u8>,
}

pub(super) struct TxBatch {
    pub(super) items: Vec<TxItem>,
    pub(super) recycle: Option<SyncSender<Vec<Vec<u8>>>>,
}

pub(super) struct TxLanes {
    senders: Vec<SyncSender<TxBatch>>,
}

impl TxLanes {
    pub(super) fn lane_count(&self) -> usize {
        self.senders.len()
    }

    pub(super) fn lane_for(&self, packet: &[u8]) -> usize {
        if self.senders.len() <= 1 || packet.is_empty() {
            return 0;
        }
        let mut hash = 0xcbf2_9ce4_8422_2325u64;
        match packet[0] >> 4 {
            4 if packet.len() >= 20 => {
                let ihl = ((packet[0] & 0x0f) as usize) * 4;
                let proto = packet[9];
                for &b in &packet[12..20] {
                    hash ^= b as u64;
                    hash = hash.wrapping_mul(0x100_0000_01b3);
                }
                hash ^= proto as u64;
                hash = hash.wrapping_mul(0x100_0000_01b3);
                if ihl >= 20 && packet.len() >= ihl + 4 && (proto == 6 || proto == 17) {
                    for &b in &packet[ihl..ihl + 4] {
                        hash ^= b as u64;
                        hash = hash.wrapping_mul(0x100_0000_01b3);
                    }
                }
            }
            6 if packet.len() >= 40 => {
                for &b in &packet[8..40] {
                    hash ^= b as u64;
                    hash = hash.wrapping_mul(0x100_0000_01b3);
                }
            }
            _ => {
                for &b in &packet[..packet.len().min(40)] {
                    hash ^= b as u64;
                    hash = hash.wrapping_mul(0x100_0000_01b3);
                }
            }
        }
        (hash as usize) % self.senders.len()
    }

    pub(super) fn send_batch(&self, lane: usize, batch: TxBatch, queue_drops: &AtomicU64) {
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

#[allow(clippy::too_many_arguments)]
pub(super) fn spawn(
    workers: usize,
    snapshot: Arc<RwLock<Arc<TxSnapshot>>>,
    packet_pool: Arc<PacketPool>,
    udp_socket: Arc<RwLock<Arc<UdpSocket>>>,
    shard_senders: Vec<SyncSender<ShardTask>>,
    queue_drops: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    panicked: Arc<AtomicBool>,
    ready: Option<Arc<AtomicBool>>,
    start: Instant,
) -> io::Result<(Arc<TxLanes>, Vec<JoinHandle<()>>)> {
    let (udp_tx, udp_rx) = mpsc::sync_channel::<Vec<(SocketAddr, Vec<u8>)>>(64);
    let batch_pool = packet_pool.clone();
    let batch_drops = queue_drops.clone();
    let batch_stop = stop.clone();
    let sender_handle = spawn_guarded(
        "wg-udp-tx",
        stop.clone(),
        panicked.clone(),
        ready.clone(),
        move || udp_tx_batcher(udp_rx, udp_socket, batch_pool, batch_drops, batch_stop),
    )?;
    let count = workers.max(1);
    let mut senders = Vec::with_capacity(count);
    let mut handles = Vec::with_capacity(count + 1);
    for i in 0..count {
        let (tx, rx) = mpsc::sync_channel::<TxBatch>(16);
        let snap = snapshot.clone();
        let shards = shard_senders.clone();
        let drops = queue_drops.clone();
        let stop_l = stop.clone();
        let pool = packet_pool.clone();
        let lanes_tx = udp_tx.clone();
        let workers_c = shard_senders.len().max(1);
        let handle = spawn_guarded(
            &format!("wg-tx-lane-{i}"),
            stop.clone(),
            panicked.clone(),
            ready.clone(),
            move || {
                tx_lane_loop(
                    rx, snap, pool, lanes_tx, shards, workers_c, drops, stop_l, start,
                )
            },
        )?;
        senders.push(tx);
        handles.push(handle);
    }
    handles.push(sender_handle);
    Ok((Arc::new(TxLanes { senders }), handles))
}

fn udp_tx_batcher(
    rx: Receiver<Vec<(SocketAddr, Vec<u8>)>>,
    udp_socket: Arc<RwLock<Arc<UdpSocket>>>,
    packet_pool: Arc<PacketPool>,
    queue_drops: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
) {
    let mut pending: Vec<(SocketAddr, Vec<u8>)> = Vec::with_capacity(256);
    let mut scratch = SendBatchScratch::default();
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
        while pending.len() < 256 {
            match rx.try_recv() {
                Ok(mut batch) => pending.append(&mut batch),
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => break,
            }
        }
        if pending.len() < 128 && !stop.load(Ordering::Relaxed) {
            let deadline = Instant::now() + Duration::from_micros(300);
            while pending.len() < 128 {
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
        if pending.is_empty() {
            continue;
        }
        let sock = match udp_socket.read() {
            Ok(g) => g.clone(),
            Err(p) => p.into_inner().clone(),
        };
        let sent = scratch.send_batch(sock.as_raw_fd(), &pending);
        if sent < pending.len() {
            queue_drops.fetch_add((pending.len() - sent) as u64, Ordering::Relaxed);
        }
        let bufs: Vec<Vec<u8>> = pending.drain(..).map(|(_, buf)| buf).collect();
        packet_pool.give_batch(bufs);
    }
    if !pending.is_empty() {
        let sock = match udp_socket.read() {
            Ok(g) => g.clone(),
            Err(p) => p.into_inner().clone(),
        };
        let sent = scratch.send_batch(sock.as_raw_fd(), &pending);
        if sent < pending.len() {
            queue_drops.fetch_add((pending.len() - sent) as u64, Ordering::Relaxed);
        }
        let bufs: Vec<Vec<u8>> = pending.drain(..).map(|(_, buf)| buf).collect();
        packet_pool.give_batch(bufs);
    }
}

#[allow(clippy::too_many_arguments)]
fn tx_lane_loop(
    rx: mpsc::Receiver<TxBatch>,
    snapshot: Arc<RwLock<Arc<TxSnapshot>>>,
    packet_pool: Arc<PacketPool>,
    udp_tx: SyncSender<Vec<(SocketAddr, Vec<u8>)>>,
    shard_senders: Vec<SyncSender<ShardTask>>,
    workers: usize,
    queue_drops: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    start: Instant,
) {
    let tcp_analytics = std::env::var("WG_DISABLE_TCP_ANALYTICS")
        .map(|v| v != "1")
        .unwrap_or(true);
    while !stop.load(Ordering::Relaxed) {
        let batch = match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(b) => b,
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        };
        let item_count = batch.items.len();
        let mut pool_bufs = packet_pool.take_batch(item_count);
        let snap = match snapshot.read() {
            Ok(g) => g.clone(),
            Err(p) => p.into_inner().clone(),
        };
        let now_ms = start.elapsed().as_millis() as u64;
        let mut outgoing: Vec<(SocketAddr, Vec<u8>)> = Vec::with_capacity(item_count);
        let mut recycle_bufs: Vec<Vec<u8>> = Vec::with_capacity(item_count);
        let mut fallback: Vec<Vec<Vec<u8>>> = (0..workers).map(|_| Vec::new()).collect();
        let mut events: HashMap<(usize, usize), (u64, u64, Vec<TcpPacket>)> = HashMap::new();
        for item in batch.items {
            let peer = item.peer_global;
            let Some(session) = snap.sessions.get(&peer) else {
                if let Some(f) = fallback.get_mut(peer % workers) {
                    f.push(item.packet);
                }
                continue;
            };
            let epoch = &session.epoch;
            if !epoch.confirmed.load(Ordering::Relaxed)
                || now_ms.saturating_sub(epoch.created_ms) >= REJECT_AFTER_TIME_MS
            {
                if let Some(f) = fallback.get_mut(peer % workers) {
                    f.push(item.packet);
                }
                continue;
            }
            let counter = epoch.send_counter.fetch_add(1, Ordering::Relaxed);
            if counter >= REJECT_AFTER_MESSAGES {
                drop(item.packet);
                continue;
            }
            let plaintext_len = item.packet.len();
            if plaintext_len > 65535 - 32 {
                drop(item.packet);
                continue;
            }
            let pad_len = (16 - (plaintext_len % 16)) % 16;
            let padded_len = plaintext_len + pad_len;
            if padded_len + 32 > 65535 {
                drop(item.packet);
                continue;
            }
            let tcp = if tcp_analytics && plaintext_len > 0 {
                crate::tcp::parse_tcp(&item.packet)
            } else {
                None
            };
            let mut buf = pool_bufs.pop().unwrap_or_default();
            buf.clear();
            buf.reserve(16 + padded_len + 16);
            buf.resize(16 + padded_len, 0);
            buf[16..16 + plaintext_len].copy_from_slice(&item.packet);
            buf[16 + plaintext_len..16 + padded_len].fill(0);
            buf[0] = MSG_TRANSPORT_DATA;
            buf[1..4].fill(0);
            buf[4..8].copy_from_slice(&epoch.remote_index.to_le_bytes());
            buf[8..16].copy_from_slice(&counter.to_le_bytes());
            match aead_encrypt_in_place(
                &epoch.send_key,
                counter,
                &mut buf[16..16 + padded_len],
                &[],
            ) {
                Ok(tag) => {
                    buf.extend_from_slice(&tag);
                    outgoing.push((session.endpoint, buf));
                    recycle_bufs.push(item.packet);
                    let entry = events.entry((peer, peer % workers)).or_default();
                    entry.0 += 1;
                    entry.1 += plaintext_len as u64;
                    if let Some(tcp) = tcp {
                        entry.2.push(tcp);
                    }
                }
                Err(_) => {
                    queue_drops.fetch_add(1, Ordering::Relaxed);
                    drop(buf);
                    drop(item.packet);
                }
            }
        }
        if !pool_bufs.is_empty() {
            packet_pool.give_batch(pool_bufs);
        }
        if !outgoing.is_empty() {
            let dropped = outgoing.len() as u64;
            match udp_tx.try_send(outgoing) {
                Ok(()) => {}
                Err(mpsc::TrySendError::Full(outgoing))
                | Err(mpsc::TrySendError::Disconnected(outgoing)) => {
                    queue_drops.fetch_add(dropped, Ordering::Relaxed);
                    let bufs: Vec<Vec<u8>> = outgoing.into_iter().map(|(_, b)| b).collect();
                    packet_pool.give_batch(bufs);
                }
            }
        }
        if let Some(ref recycle) = batch.recycle {
            if !recycle_bufs.is_empty() {
                let _ = recycle.try_send(recycle_bufs);
            }
        }
        for (shard, packets) in fallback.into_iter().enumerate() {
            if packets.is_empty() {
                continue;
            }
            let dropped = packets.len() as u64;
            if let Some(tx) = shard_senders.get(shard) {
                if tx
                    .try_send(ShardTask::TunBatch {
                        packets,
                        recycle: batch.recycle.clone(),
                    })
                    .is_err()
                {
                    queue_drops.fetch_add(dropped, Ordering::Relaxed);
                }
            } else {
                queue_drops.fetch_add(dropped, Ordering::Relaxed);
            }
        }
        for ((peer, shard), (packets, bytes, tcp)) in events {
            if let Some(tx) = shard_senders.get(shard) {
                let _ = tx.try_send(ShardTask::TxOffloaded {
                    global_id: peer,
                    packets,
                    bytes,
                    tcp,
                });
            }
        }
    }
}

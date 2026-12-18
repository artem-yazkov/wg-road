//! Shard worker loop, handshake preprocessing worker and shard task dispatch.

use super::super::handshake::HandshakeQueue;
use super::super::io::{SendBatchScratch, UdpPayload};
use super::super::uapi::{DynamicState, PeerMetricsStore, ShardTask, UapiPeerMetrics};
use super::super::SharedIdentity;
use super::crypto::{CryptoJob, CryptoPool, CryptoResult};
use super::rx_lanes::{RxSession, RxSnapshot};
use super::spawn_guarded;
use super::tuning;
use super::tx_lanes::{TxSession, TxSnapshot};
use super::writer::{TunPacket, TunWriterPool};
use crate::engine::{ip_source, Action, Engine, IncomingDelivery, PeerConfig, Stats};
use crate::handshake::process_initiation;
use crate::tcp::{AnalyticsShard, TcpPacket, TrafficStats};
use std::collections::HashMap;
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

const SHARD_DRAIN_BATCH: usize = 64;

pub(super) enum AnalyticsEvent {
    Parsed { peer: usize, tcp: TcpPacket },
    Reassemble { peer: usize, packet: Vec<u8> },
}

pub(super) enum AnalyticsInput {
    Events(Vec<AnalyticsEvent>),
    Parsed(Vec<(usize, TcpPacket)>),
    Raw(Vec<(usize, TunPacket)>),
}

type SendMeta = Option<(usize, usize, usize, Option<TcpPacket>)>;

const UDP_SEND_FLUSH_BATCH: usize = 128;

#[allow(clippy::too_many_arguments)]
fn flush_udp_batch(
    udp_batch: &mut Vec<(SocketAddr, UdpPayload)>,
    send_meta: &mut Vec<SendMeta>,
    send_scratch: &mut SendBatchScratch,
    shared: &WorkerShared,
    peer_traffic: &mut HashMap<usize, TrafficStats>,
    analytics_events: &mut Vec<AnalyticsEvent>,
    tx_pool: &mut Vec<Vec<u8>>,
) {
    if udp_batch.is_empty() {
        return;
    }
    let sent = {
        let sock = match shared.udp.read() {
            Ok(sock) => sock,
            Err(poisoned) => poisoned.into_inner(),
        };
        send_scratch.send_batch(sock.as_raw_fd(), udp_batch)
    };
    let dropped = udp_batch.len().saturating_sub(sent);
    if dropped > 0 {
        shared
            .queue_drops
            .fetch_add(dropped as u64, Ordering::Relaxed);
    }
    for (local_peer, global_peer, plaintext_len, tcp) in send_meta.drain(..).take(sent).flatten() {
        let traffic = peer_traffic.entry(local_peer).or_default();
        traffic.tx_packets += 1;
        traffic.tx_bytes += plaintext_len as u64;
        if let Some(tcp) = tcp {
            analytics_events.push(AnalyticsEvent::Parsed {
                peer: global_peer,
                tcp,
            });
        }
    }
    for (_, mut payload) in udp_batch.drain(..) {
        payload.data.clear();
        if tx_pool.len() < 256 {
            tx_pool.push(payload.data);
        }
    }
    send_meta.clear();
}

pub(super) struct WorkerShared {
    pub(super) shard_count: usize,
    pub(super) udp: Arc<RwLock<Arc<UdpSocket>>>,
    pub(super) tun_writers: Arc<TunWriterPool>,
    pub(super) crypto: Arc<CryptoPool>,
    pub(super) analytics: Arc<Mutex<AnalyticsShard>>,
    pub(super) stats_slots: Arc<Mutex<Vec<Stats>>>,
    pub(super) peer_metrics: Arc<PeerMetricsStore>,
    pub(super) queue_drops: Arc<AtomicU64>,
    pub(super) engine_drops: Arc<AtomicU64>,
    pub(super) state: Arc<RwLock<DynamicState>>,
    pub(super) analytics_tx: SyncSender<(u64, AnalyticsInput)>,
    pub(super) tx_snapshot: Arc<RwLock<Arc<TxSnapshot>>>,
    pub(super) rx_snapshot: Arc<RwLock<Arc<RxSnapshot>>>,
}

fn prepare_udp_jobs(
    engine: &mut Engine,
    items: Vec<(SocketAddr, Vec<u8>, u8)>,
    start: Instant,
    actions: &mut Vec<Action>,
) -> Vec<CryptoJob> {
    let now_ms = start.elapsed().as_millis() as u64;
    let all_transport = items.iter().all(|(_, data, _)| data.first() == Some(&4u8));
    if !all_transport {
        for (src, data, tos) in items {
            let now = start.elapsed().as_millis() as u64;
            let _ = engine.handle_datagram_owned_with_tos(now, src, data, Some(tos), actions);
        }
        return Vec::new();
    }
    let mut jobs = Vec::with_capacity(items.len());
    for (src, data, tos) in items {
        if let Ok(prep) = engine.prepare_incoming_with_tos(src, &data, Some(tos)) {
            jobs.push(CryptoJob::Decrypt {
                prep,
                packet: data,
                now_ms,
            });
        }
    }
    jobs
}

fn prepare_tun_jobs(
    engine: &mut Engine,
    packets: Vec<Vec<u8>>,
    recycle: Option<SyncSender<Vec<Vec<u8>>>>,
    start: Instant,
    actions: &mut Vec<Action>,
    tx_pool: &mut Vec<Vec<u8>>,
) -> Vec<CryptoJob> {
    let now_ms = start.elapsed().as_millis() as u64;
    let mut jobs = Vec::with_capacity(packets.len());
    for packet in &packets {
        let mut buf = tx_pool.pop().unwrap_or_default();
        match engine.prepare_outgoing(now_ms, packet, &mut buf, actions) {
            Ok(Some(prep)) => jobs.push(CryptoJob::Encrypt { prep, packet: buf }),
            Ok(None) | Err(_) => {
                buf.clear();
                if tx_pool.len() < 256 {
                    tx_pool.push(buf);
                }
            }
        }
    }
    if let Some(tx) = recycle {
        let _ = tx.try_send(packets);
    }
    jobs
}

#[allow(clippy::too_many_arguments)]
fn handle_incoming_delivery(
    delivery: IncomingDelivery,
    local_to_global: &[usize],
    shared: &WorkerShared,
    peer_traffic: &mut HashMap<usize, TrafficStats>,
    analytics_events: &mut Vec<AnalyticsEvent>,
    tun_out_batches: &mut [Vec<TunPacket>],
    tcp_analytics: bool,
    state: Option<&DynamicState>,
) {
    let global_peer = local_to_global
        .get(delivery.peer)
        .copied()
        .filter(|global| *global != usize::MAX);
    let slice = &delivery.packet[delivery.start..delivery.start + delivery.len];
    if let Some(global_peer) = global_peer {
        let source_ok = state
            .and_then(|st| {
                ip_source(slice).map(|src| st.route_table.lookup(src) == Some(global_peer))
            })
            .unwrap_or(false);
        if !source_ok {
            shared.queue_drops.fetch_add(1, Ordering::Relaxed);
            return;
        }
    }
    let parsed_tcp = if tcp_analytics && global_peer.is_some() {
        crate::tcp::parse_tcp(slice)
    } else {
        None
    };
    let fragmented = tcp_analytics
        && global_peer.is_some()
        && parsed_tcp.is_none()
        && crate::tcp::is_fragmented_ipv6(slice);
    let reassemble_packet = if fragmented {
        Some(slice.to_vec())
    } else {
        None
    };
    let packet_len = delivery.len as u64;
    let writer_idx = shared.tun_writers.writer_index(slice);
    if let Some(batch) = tun_out_batches.get_mut(writer_idx) {
        batch.push(TunPacket::new(
            delivery.packet,
            delivery.start,
            delivery.len,
        ));
    } else {
        shared.queue_drops.fetch_add(1, Ordering::Relaxed);
        return;
    }
    if let Some(global_peer) = global_peer {
        let traffic = peer_traffic.entry(delivery.peer).or_default();
        traffic.rx_packets += 1;
        traffic.rx_bytes += packet_len;
        if let Some(tcp) = parsed_tcp {
            analytics_events.push(AnalyticsEvent::Parsed {
                peer: global_peer,
                tcp,
            });
        } else if let Some(packet) = reassemble_packet {
            analytics_events.push(AnalyticsEvent::Reassemble {
                peer: global_peer,
                packet,
            });
        }
    }
}

fn prepare_pending_batches(
    engine: &mut Engine,
    pending_rx: &mut Vec<(SocketAddr, Vec<u8>, u8)>,
    pending_tx: &mut Vec<Vec<u8>>,
    pending_tx_recycle: &mut Option<SyncSender<Vec<Vec<u8>>>>,
    start: Instant,
    actions: &mut Vec<Action>,
    tx_pool: &mut Vec<Vec<u8>>,
) -> Vec<CryptoJob> {
    let mut jobs = Vec::with_capacity(pending_rx.len() + pending_tx.len());
    if !pending_rx.is_empty() {
        let items = std::mem::take(pending_rx);
        jobs.extend(prepare_udp_jobs(engine, items, start, actions));
    }
    if !pending_tx.is_empty() {
        let packets = std::mem::take(pending_tx);
        jobs.extend(prepare_tun_jobs(
            engine,
            packets,
            pending_tx_recycle.take(),
            start,
            actions,
            tx_pool,
        ));
    }
    jobs
}

fn finish_crypto_results(
    engine: &mut Engine,
    results: Vec<CryptoResult>,
    now_ms: u64,
    actions: &mut Vec<Action>,
    deliveries: &mut Vec<IncomingDelivery>,
) {
    for result in results {
        match result {
            CryptoResult::Decrypt {
                prep,
                mut packet,
                result,
            } => {
                if let Ok(Some(delivery)) =
                    engine.finish_incoming(prep, now_ms, result, &mut packet, actions)
                {
                    deliveries.push(delivery);
                }
            }
            CryptoResult::Encrypt {
                prep,
                packet,
                result,
            } => {
                let _ = engine.finish_outgoing(prep, now_ms, packet, result, actions);
            }
        }
    }
    engine.flush_pending_schedule(now_ms);
}

#[allow(clippy::too_many_arguments)]
fn flush_pending_batches(
    engine: &mut Engine,
    pending_rx: &mut Vec<(SocketAddr, Vec<u8>, u8)>,
    pending_tx: &mut Vec<Vec<u8>>,
    pending_tx_recycle: &mut Option<SyncSender<Vec<Vec<u8>>>>,
    start: Instant,
    crypto: &CryptoPool,
    actions: &mut Vec<Action>,
    tx_pool: &mut Vec<Vec<u8>>,
    deliveries: &mut Vec<IncomingDelivery>,
) {
    let jobs = prepare_pending_batches(
        engine,
        pending_rx,
        pending_tx,
        pending_tx_recycle,
        start,
        actions,
        tx_pool,
    );
    if let Some(batch) = crypto.submit(jobs) {
        let now_ms = start.elapsed().as_millis() as u64;
        let results = batch.finish();
        finish_crypto_results(engine, results, now_ms, actions, deliveries);
    }
}

/// Merge this shard's sessions into a snapshot map while preserving entries
/// owned by other shards (`owner_shard % shard_count != shard_id`). Stale
/// entries previously published by this shard are removed by the retain pass.
fn merge_shard_map<K, V>(
    old: &HashMap<K, V>,
    shard_id: usize,
    shard_count: usize,
    mut owner_shard: impl FnMut(&K, &V) -> usize,
    new_entries: HashMap<K, V>,
) -> HashMap<K, V>
where
    K: Eq + std::hash::Hash + Copy,
    V: Clone,
{
    let count = shard_count.max(1);
    let mut merged: HashMap<K, V> = old
        .iter()
        .filter(|(k, v)| owner_shard(k, v) % count != shard_id)
        .map(|(k, v)| (*k, v.clone()))
        .collect();
    merged.extend(new_entries);
    merged
}

fn publish_tx_snapshot(
    shard_id: usize,
    engine: &Engine,
    local_to_global: &[usize],
    shared: &WorkerShared,
    last_tx_version: &mut u64,
) {
    if engine.session_version() == *last_tx_version {
        return;
    }
    let version = engine.session_version();
    let table = engine.build_session_snapshot(version);
    let mut sessions = HashMap::new();
    for (local_idx, epoch) in table.by_peer {
        if let Some(&global) = local_to_global.get(local_idx) {
            if global != usize::MAX {
                if let Some(&endpoint) = table.endpoints.get(&local_idx) {
                    sessions.insert(global, TxSession { epoch, endpoint });
                }
            }
        }
    }
    {
        let mut guard = match shared.tx_snapshot.write() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let sessions = merge_shard_map(
            &guard.sessions,
            shard_id,
            shared.shard_count,
            |peer, _| *peer,
            sessions,
        );
        *guard = Arc::new(TxSnapshot { sessions });
    }
    let mut rx_sessions = HashMap::new();
    for (local_index, epoch) in table.by_index {
        if epoch.slot == crate::engine::EpochSlot::Next {
            continue;
        }
        if let Some(&global) = local_to_global.get(epoch.peer_idx) {
            if global != usize::MAX {
                rx_sessions.insert(
                    local_index,
                    RxSession {
                        epoch,
                        peer_global: global,
                    },
                );
            }
        }
    }
    {
        let mut guard = match shared.rx_snapshot.write() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let sessions = merge_shard_map(
            &guard.sessions,
            shard_id,
            shared.shard_count,
            |_, session| session.peer_global,
            rx_sessions,
        );
        *guard = Arc::new(RxSnapshot { sessions });
    }
    *last_tx_version = version;
}

pub(super) fn shard_worker(
    shard_id: usize,
    mut engine: Engine,
    mut local_to_global: Vec<usize>,
    rx: mpsc::Receiver<ShardTask>,
    shared: WorkerShared,
    start: Instant,
) {
    let mut global_to_local: HashMap<usize, usize> = local_to_global
        .iter()
        .enumerate()
        .map(|(local, &global)| (global, local))
        .collect();
    let start_wall_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let mut prev_handshakes = 0u64;
    let mut prev_dropped = 0u64;
    let mut published_dropped = 0u64;
    let mut actions: Vec<Action> = Vec::new();
    let mut udp_batch: Vec<(SocketAddr, UdpPayload)> = Vec::new();
    let mut send_meta: Vec<SendMeta> = Vec::new();
    let mut analytics_events: Vec<AnalyticsEvent> = Vec::new();
    let mut send_scratch = SendBatchScratch::default();
    let mut tx_pool: Vec<Vec<u8>> = Vec::new();
    let mut pending_rx: Vec<(SocketAddr, Vec<u8>, u8)> = Vec::new();
    let mut pending_tx: Vec<Vec<u8>> = Vec::new();
    let mut pending_tx_recycle: Option<SyncSender<Vec<Vec<u8>>>> = None;
    let mut deliveries: Vec<IncomingDelivery> = Vec::new();
    let mut inflight: Option<super::crypto::CryptoBatch> = None;
    let mut last_tx_version = u64::MAX;
    let mut tun_out_batches: Vec<Vec<TunPacket>> = (0..shared.tun_writers.writer_count())
        .map(|_| Vec::new())
        .collect();
    let tcp_analytics = tuning::tcp_analytics_enabled();
    engine.set_tcp_analytics(tcp_analytics);
    let mut peer_traffic: HashMap<usize, TrafficStats> = HashMap::new();
    let mut last_stats_pub = 0u64;
    let publish_stats = |engine: &Engine, slot: usize| {
        if let Ok(mut slots) = shared.stats_slots.lock() {
            if let Some(s) = slots.get_mut(slot) {
                *s = engine.stats();
            }
        }
    };
    loop {
        deliveries.clear();
        let now_for_timeout = start.elapsed().as_millis() as u64;
        let timeout = if inflight.is_some() {
            0
        } else {
            match engine.next_deadline_ms() {
                Some(due) if due > now_for_timeout => (due - now_for_timeout).min(100),
                Some(_) => 1,
                None => 100,
            }
        };
        let mut shutdown = false;
        let mut next = match rx.recv_timeout(Duration::from_millis(timeout)) {
            Ok(task) => Some(task),
            Err(RecvTimeoutError::Timeout) => None,
            Err(RecvTimeoutError::Disconnected) => {
                shutdown = true;
                None
            }
        };
        let mut drained = 0usize;
        while let Some(task) = next {
            let now_ms = start.elapsed().as_millis() as u64;
            if matches!(
                task,
                ShardTask::PreparedInit { .. }
                    | ShardTask::Barrier { .. }
                    | ShardTask::SetPrivateKey { .. }
                    | ShardTask::AddPeer { .. }
                    | ShardTask::UpdatePeer { .. }
                    | ShardTask::RemovePeer { .. }
                    | ShardTask::Shutdown
            ) && (!pending_rx.is_empty() || !pending_tx.is_empty())
            {
                if let Some(batch) = inflight.take() {
                    let now = start.elapsed().as_millis() as u64;
                    let results = batch.finish();
                    finish_crypto_results(&mut engine, results, now, &mut actions, &mut deliveries);
                }
                flush_pending_batches(
                    &mut engine,
                    &mut pending_rx,
                    &mut pending_tx,
                    &mut pending_tx_recycle,
                    start,
                    &shared.crypto,
                    &mut actions,
                    &mut tx_pool,
                    &mut deliveries,
                );
                publish_tx_snapshot(
                    shard_id,
                    &engine,
                    &local_to_global,
                    &shared,
                    &mut last_tx_version,
                );
            }
            match task {
                ShardTask::Shutdown => {
                    shutdown = true;
                }
                ShardTask::UdpBatch { items } => {
                    pending_rx.extend(items);
                }
                ShardTask::PreparedInit { src, data, rstate } => {
                    let _ =
                        engine.handle_prepared_initiation(now_ms, src, &data, rstate, &mut actions);
                }
                ShardTask::Barrier { reply } => {
                    let _ = reply.send(());
                }
                ShardTask::SetPrivateKey { key } => {
                    engine.set_private_key(key, now_ms);
                }
                ShardTask::Tun { packet } => {
                    pending_tx.push(packet);
                }
                ShardTask::TunBatch { packets, recycle } => {
                    pending_tx.extend(packets);
                    if recycle.is_some() {
                        pending_tx_recycle = recycle;
                    }
                }
                ShardTask::AddPeer { global_id, peer } => {
                    let res = engine.add_peer(PeerConfig {
                        public_key: peer.public_key,
                        preshared_key: peer.preshared_key,
                        endpoint: peer.endpoint,
                        allowed_ips: peer.allowed_ips.clone(),
                        persistent_keepalive_secs: peer.persistent_keepalive_secs,
                    });
                    if let Ok(local_idx) = res {
                        peer_traffic.remove(&local_idx);
                        match local_idx.cmp(&local_to_global.len()) {
                            std::cmp::Ordering::Equal => local_to_global.push(global_id),
                            std::cmp::Ordering::Less => local_to_global[local_idx] = global_id,
                            std::cmp::Ordering::Greater => {}
                        }
                        global_to_local.insert(global_id, local_idx);
                    }
                }
                ShardTask::UpdatePeer { global_id, peer } => {
                    if let Some(&local_idx) = global_to_local.get(&global_id) {
                        let _ = engine.update_peer(
                            now_ms,
                            local_idx,
                            PeerConfig {
                                public_key: peer.public_key,
                                preshared_key: peer.preshared_key,
                                endpoint: peer.endpoint,
                                allowed_ips: peer.allowed_ips.clone(),
                                persistent_keepalive_secs: peer.persistent_keepalive_secs,
                            },
                            &mut actions,
                        );
                    }
                }
                ShardTask::TxOffloaded {
                    global_id,
                    packets,
                    bytes,
                } => {
                    if let Some(&local_idx) = global_to_local.get(&global_id) {
                        let now = start.elapsed().as_millis() as u64;
                        let traffic = peer_traffic.entry(local_idx).or_default();
                        traffic.tx_packets += packets;
                        traffic.tx_bytes += bytes;
                        let _ = engine.record_offloaded_tx(
                            local_idx,
                            now,
                            packets,
                            bytes,
                            &mut actions,
                        );
                    }
                }
                ShardTask::RxOffloaded {
                    global_id,
                    packets,
                    bytes,
                    endpoint,
                } => {
                    if let Some(&local_idx) = global_to_local.get(&global_id) {
                        let now = start.elapsed().as_millis() as u64;
                        let traffic = peer_traffic.entry(local_idx).or_default();
                        traffic.rx_packets += packets;
                        traffic.rx_bytes += bytes;
                        let _ =
                            engine.record_offloaded_rx(local_idx, now, packets, bytes, endpoint);
                    }
                }
                ShardTask::RemovePeer { global_id } => {
                    if let Some(local_idx) = global_to_local.remove(&global_id) {
                        let _ = engine.remove_peer(local_idx);
                        peer_traffic.remove(&local_idx);
                        if local_idx < local_to_global.len() {
                            local_to_global[local_idx] = usize::MAX;
                        }
                    }
                }
            }
            drained += 1;
            if shutdown || drained >= SHARD_DRAIN_BATCH {
                break;
            }
            next = match rx.try_recv() {
                Ok(task) => Some(task),
                Err(mpsc::TryRecvError::Empty) => {
                    // Accumulate a larger crypto batch when traffic is light:
                    // short coalescing window, bounded by pending packet count.
                    if pending_rx.len() + pending_tx.len() < 128
                        && drained < SHARD_DRAIN_BATCH
                        && !shutdown
                    {
                        match rx.recv_timeout(Duration::from_micros(400)) {
                            Ok(task) => Some(task),
                            Err(mpsc::RecvTimeoutError::Timeout) => None,
                            Err(mpsc::RecvTimeoutError::Disconnected) => {
                                shutdown = true;
                                None
                            }
                        }
                    } else {
                        None
                    }
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    shutdown = true;
                    None
                }
            };
        }

        if let Some(batch) = inflight.take() {
            let now = start.elapsed().as_millis() as u64;
            let results = batch.finish();
            finish_crypto_results(&mut engine, results, now, &mut actions, &mut deliveries);
        }
        let now_ms = start.elapsed().as_millis() as u64;
        if !shutdown {
            engine.tick(now_ms, &mut actions);
        }
        if !pending_rx.is_empty() || !pending_tx.is_empty() {
            let jobs = prepare_pending_batches(
                &mut engine,
                &mut pending_rx,
                &mut pending_tx,
                &mut pending_tx_recycle,
                start,
                &mut actions,
                &mut tx_pool,
            );
            inflight = shared.crypto.submit(jobs);
        }
        publish_tx_snapshot(
            shard_id,
            &engine,
            &local_to_global,
            &shared,
            &mut last_tx_version,
        );
        udp_batch.clear();
        send_meta.clear();
        for action in actions.drain(..) {
            match action {
                Action::SendDatagram {
                    peer,
                    dest,
                    data,
                    plaintext_len,
                    tcp,
                    tos,
                } => {
                    let meta = match peer {
                        Some(local_peer) if plaintext_len > 0 => local_to_global
                            .get(local_peer)
                            .copied()
                            .filter(|global| *global != usize::MAX)
                            .map(|global| (local_peer, global, plaintext_len, tcp)),
                        _ => None,
                    };
                    udp_batch.push((dest, UdpPayload { data, tos }));
                    send_meta.push(meta);
                    if udp_batch.len() >= UDP_SEND_FLUSH_BATCH {
                        flush_udp_batch(
                            &mut udp_batch,
                            &mut send_meta,
                            &mut send_scratch,
                            &shared,
                            &mut peer_traffic,
                            &mut analytics_events,
                            &mut tx_pool,
                        );
                    }
                }
                Action::DeliverPacket { peer, packet } => {
                    let len = packet.len();
                    deliveries.push(IncomingDelivery {
                        peer,
                        packet,
                        start: 0,
                        len,
                    });
                }
            }
        }
        {
            let state_guard = shared.state.read().ok();
            let state_ref = state_guard.as_deref();
            for delivery in deliveries.drain(..) {
                handle_incoming_delivery(
                    delivery,
                    &local_to_global,
                    &shared,
                    &mut peer_traffic,
                    &mut analytics_events,
                    &mut tun_out_batches,
                    tcp_analytics,
                    state_ref,
                );
            }
        }
        for (idx, batch) in tun_out_batches.iter_mut().enumerate() {
            if !batch.is_empty() {
                let packets = std::mem::take(batch);
                shared
                    .tun_writers
                    .try_send_batch(idx, packets, &shared.queue_drops);
            }
        }
        flush_udp_batch(
            &mut udp_batch,
            &mut send_meta,
            &mut send_scratch,
            &shared,
            &mut peer_traffic,
            &mut analytics_events,
            &mut tx_pool,
        );
        if !analytics_events.is_empty() {
            let batch = std::mem::take(&mut analytics_events);
            match shared
                .analytics_tx
                .try_send((now_ms, AnalyticsInput::Events(batch)))
            {
                Ok(()) => {}
                Err(mpsc::TrySendError::Full((_now, AnalyticsInput::Events(batch))))
                | Err(mpsc::TrySendError::Disconnected((_now, AnalyticsInput::Events(batch)))) => {
                    if let Ok(mut a) = shared.analytics.lock() {
                        for event in &batch {
                            match event {
                                AnalyticsEvent::Parsed { peer, tcp } => {
                                    a.observe_parsed(*peer, tcp, now_ms);
                                }
                                AnalyticsEvent::Reassemble { peer, packet } => {
                                    a.observe(*peer, packet, now_ms);
                                }
                            }
                        }
                    }
                }
                Err(_) => {}
            }
        }
        {
            let st = engine.stats();
            if st.handshakes != prev_handshakes {
                super::super::log::event(
                    "info",
                    "handshake_completed",
                    &format!("\"shard\":{shard_id},\"handshakes\":{}", st.handshakes),
                );
                prev_handshakes = st.handshakes;
            }
            if st.dropped != prev_dropped {
                super::super::log::event(
                    "warn",
                    "packets_dropped",
                    &format!("\"shard\":{shard_id},\"dropped\":{}", st.dropped),
                );
                prev_dropped = st.dropped;
            }
        }
        if now_ms.saturating_sub(last_stats_pub) >= 100 || shutdown {
            last_stats_pub = now_ms;
            publish_stats(&engine, shard_id);
            let current_dropped = engine.stats().dropped;
            if current_dropped > published_dropped {
                shared
                    .engine_drops
                    .fetch_add(current_dropped - published_dropped, Ordering::Relaxed);
                published_dropped = current_dropped;
            }
            let peer_metrics = engine.peer_metrics();
            if let Ok(mut a) = shared.analytics.lock() {
                for (local_idx, &global_id) in local_to_global.iter().enumerate() {
                    if global_id == usize::MAX {
                        continue;
                    }
                    if let Some(metrics) = peer_metrics.get(local_idx) {
                        let traffic = peer_traffic.get(&local_idx).copied().unwrap_or_default();
                        a.set_peer_traffic(
                            global_id,
                            TrafficStats {
                                tx_packets: traffic.tx_packets,
                                tx_bytes: traffic.tx_bytes,
                                rx_packets: traffic.rx_packets,
                                rx_bytes: traffic.rx_bytes,
                                handshakes: metrics.handshakes,
                            },
                        );
                    }
                }
            }
            for (local_idx, &global_id) in local_to_global.iter().enumerate() {
                if global_id == usize::MAX {
                    continue;
                }
                if let Some(metrics) = peer_metrics.get(local_idx) {
                    let traffic = peer_traffic.get(&local_idx).copied().unwrap_or_default();
                    shared.peer_metrics.insert(
                        global_id,
                        UapiPeerMetrics {
                            last_handshake_unix_ms: metrics
                                .last_handshake_ms
                                .map(|ms| start_wall_ms.saturating_add(ms)),
                            tx_bytes: traffic.tx_bytes,
                            rx_bytes: traffic.rx_bytes,
                        },
                    );
                }
            }
        }
        if shutdown {
            break;
        }
    }
    publish_stats(&engine, shard_id);
}

#[allow(clippy::too_many_arguments)]
pub(super) fn spawn_handshake_worker(
    identity: Arc<SharedIdentity>,
    dynamic_state: Arc<RwLock<DynamicState>>,
    senders: Vec<SyncSender<ShardTask>>,
    workers: usize,
    queue: Arc<HandshakeQueue>,
    queue_drops: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    panicked: Arc<AtomicBool>,
    ready: Option<Arc<AtomicBool>>,
) -> io::Result<JoinHandle<()>> {
    spawn_guarded("wg-handshake", stop, panicked, ready, move || {
        while let Some((src, data)) = queue.pop() {
            let local_private = Zeroizing::new(identity.private_key());
            let local_public = identity.public_key();
            if let Ok(rstate) = process_initiation(&local_private, &local_public, &data) {
                let shard = dynamic_state
                    .read()
                    .ok()
                    .and_then(|st| st.peer_owner.get(&rstate.initiator_static).copied())
                    .map(|gid| gid % workers);
                if let Some(shard) = shard {
                    if let Some(tx) = senders.get(shard) {
                        if tx
                            .try_send(ShardTask::PreparedInit { src, data, rstate })
                            .is_err()
                        {
                            queue_drops.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            }
        }
    })
}

#[cfg(test)]
mod snapshot_merge_tests {
    use super::*;

    #[test]
    fn shard_snapshot_merge_preserves_other_shards_and_replaces_own() {
        let mut old = HashMap::new();
        old.insert(0usize, "shard0-old");
        old.insert(1usize, "shard1-old");
        old.insert(8usize, "shard0-stale");
        old.insert(9usize, "shard1-keep");
        let mut new = HashMap::new();
        new.insert(0usize, "shard0-new");
        let merged = merge_shard_map(&old, 0, 2, |peer, _| *peer, new);
        assert_eq!(merged.get(&0), Some(&"shard0-new"));
        assert_eq!(merged.get(&1), Some(&"shard1-old"));
        assert_eq!(merged.get(&9), Some(&"shard1-keep"));
        assert!(!merged.contains_key(&8));
        assert_eq!(merged.len(), 3);
    }

    #[test]
    fn shard_snapshot_merge_uses_value_owner_for_rx_indexes() {
        let mut old = HashMap::new();
        old.insert(0x0000_0001u32, 0usize);
        old.insert(0x0100_0002u32, 1usize);
        old.insert(0x0000_0003u32, 0usize);
        let mut new = HashMap::new();
        new.insert(0x0000_0004u32, 0usize);
        let merged = merge_shard_map(&old, 0, 2, |_, owner| *owner, new);
        assert_eq!(merged.get(&0x0100_0002), Some(&1usize));
        assert_eq!(merged.get(&0x0000_0004), Some(&0usize));
        assert!(!merged.contains_key(&0x0000_0001));
        assert_eq!(merged.len(), 2);
    }
}

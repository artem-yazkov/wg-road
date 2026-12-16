//! Shard worker loop, handshake preprocessing worker and shard task dispatch.

use super::super::handshake::HandshakeQueue;
use super::super::io::{write_tun, SendBatchScratch};
use super::super::uapi::{DynamicState, PeerMetricsStore, ShardTask, UapiPeerMetrics};
use super::super::SharedIdentity;
use super::spawn_guarded;
use crate::engine::{ip_source, Action, Engine, PeerConfig, Stats};
use crate::handshake::process_initiation;
use crate::tcp::{AnalyticsShard, TcpPacket, TrafficStats};
use std::collections::HashMap;
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::os::fd::{AsRawFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

const SHARD_DRAIN_BATCH: usize = 64;

enum AnalyticsEvent {
    Parsed { peer: usize, tcp: TcpPacket },
    Reassemble { peer: usize, packet: Vec<u8> },
}

pub(super) struct WorkerShared {
    pub(super) udp: Arc<RwLock<Arc<UdpSocket>>>,
    pub(super) tun_fd: RawFd,
    pub(super) analytics: Arc<Mutex<AnalyticsShard>>,
    pub(super) stats_slots: Arc<Mutex<Vec<Stats>>>,
    pub(super) peer_metrics: Arc<PeerMetricsStore>,
    pub(super) queue_drops: Arc<AtomicU64>,
    pub(super) engine_drops: Arc<AtomicU64>,
    pub(super) state: Arc<RwLock<DynamicState>>,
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
    type SendMeta = Option<(usize, usize, usize, Option<TcpPacket>)>;
    let mut udp_batch: Vec<(SocketAddr, Vec<u8>)> = Vec::new();
    let mut send_meta: Vec<SendMeta> = Vec::new();
    let mut analytics_events: Vec<AnalyticsEvent> = Vec::new();
    let mut send_scratch = SendBatchScratch::default();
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
        let now_for_timeout = start.elapsed().as_millis() as u64;
        let timeout = match engine.next_deadline_ms() {
            Some(due) if due > now_for_timeout => (due - now_for_timeout).min(100),
            Some(_) => 1,
            None => 100,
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
            match task {
                ShardTask::Shutdown => {
                    shutdown = true;
                }
                ShardTask::Udp { src, data } => {
                    let _ = engine.handle_datagram_owned(now_ms, src, data, &mut actions);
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
                    let _ = engine.send_ip_packet(now_ms, &packet, &mut actions);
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
                Err(mpsc::TryRecvError::Empty) => None,
                Err(mpsc::TryRecvError::Disconnected) => {
                    shutdown = true;
                    None
                }
            };
        }

        let now_ms = start.elapsed().as_millis() as u64;
        if !shutdown {
            engine.tick(now_ms, &mut actions);
        }
        udp_batch.clear();
        send_meta.clear();
        analytics_events.clear();
        for action in actions.drain(..) {
            match action {
                Action::SendDatagram {
                    peer,
                    dest,
                    data,
                    plaintext_len,
                    tcp,
                } => {
                    let meta = match peer {
                        Some(local_peer) if plaintext_len > 0 => local_to_global
                            .get(local_peer)
                            .copied()
                            .filter(|global| *global != usize::MAX)
                            .map(|global| (local_peer, global, plaintext_len, tcp)),
                        _ => None,
                    };
                    udp_batch.push((dest, data));
                    send_meta.push(meta);
                }
                Action::DeliverPacket { peer, packet } => {
                    let global_peer = local_to_global
                        .get(peer)
                        .copied()
                        .filter(|global| *global != usize::MAX);
                    if let Some(global_peer) = global_peer {
                        // Enforce the global AllowedIPs LPM owner across shards;
                        // each shard engine only knows its own peers.
                        let source_ok = shared
                            .state
                            .read()
                            .ok()
                            .and_then(|st| {
                                ip_source(&packet)
                                    .map(|src| st.route_table.lookup(src) == Some(global_peer))
                            })
                            .unwrap_or(false);
                        if !source_ok {
                            shared.queue_drops.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                    }
                    match write_tun(shared.tun_fd, &packet) {
                        Ok(true) => {
                            if let Some(global_peer) = global_peer {
                                let traffic = peer_traffic.entry(peer).or_default();
                                traffic.rx_packets += 1;
                                traffic.rx_bytes += packet.len() as u64;
                                if let Some(tcp) = crate::tcp::parse_tcp(&packet) {
                                    analytics_events.push(AnalyticsEvent::Parsed {
                                        peer: global_peer,
                                        tcp,
                                    });
                                } else if crate::tcp::is_fragmented_ipv6(&packet) {
                                    analytics_events.push(AnalyticsEvent::Reassemble {
                                        peer: global_peer,
                                        packet,
                                    });
                                }
                            }
                        }
                        Ok(false) | Err(_) => {
                            shared.queue_drops.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            }
        }
        if !udp_batch.is_empty() {
            let sent = {
                let sock = match shared.udp.read() {
                    Ok(sock) => sock,
                    Err(poisoned) => poisoned.into_inner(),
                };
                send_scratch.send_batch(sock.as_raw_fd(), &udp_batch)
            };
            let dropped = udp_batch.len().saturating_sub(sent);
            if dropped > 0 {
                shared
                    .queue_drops
                    .fetch_add(dropped as u64, Ordering::Relaxed);
            }
            for (local_peer, global_peer, plaintext_len, tcp) in
                send_meta.drain(..).take(sent).flatten()
            {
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
        }
        if !analytics_events.is_empty() {
            if let Ok(mut a) = shared.analytics.lock() {
                for event in &analytics_events {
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

//! Runtime workers: shards, handshake pool, gate, reader threads and event loop.

mod control;
mod crypto;
mod fast_crypto;
mod pool;
mod readers;
mod rx_lanes;
mod shard;
#[cfg(test)]
mod tests;
mod tuning;
mod tx_lanes;
mod writer;

use control::{
    apply_fwmark_to_sockets, bind_udp_set, send_task_with_deadline, sync_shard_barriers,
};
use crypto::CryptoPool;
use pool::PacketPool;
use readers::{
    run_secondary_loop, secondary_setup, spawn_helper_server, spawn_udp_reader, tun_reader_loop,
};
use rx_lanes::{spawn_crypto_pool as spawn_rx_crypto_pool, RxSnapshot};
use shard::{shard_worker, spawn_handshake_worker, AnalyticsEvent, AnalyticsInput, WorkerShared};
use tx_lanes::{spawn_crypto_pool as spawn_tx_crypto_pool, TxSnapshot};
use writer::TunWriterPool;

use super::handshake::{HandshakeGate, HandshakeQueue};
use super::io::{bind_udp_reuseport, open_tun_extra_queue, open_tun_multi, TunDevice};
use super::network::{acquire_tun_role, helper_socket_path, NetworkGuard, TunRole};
use super::uapi::{
    merge_config_with_persisted, peer_entry_from_runtime, persistent_state_path,
    runtime_peer_from_entry, spawn_uapi, DynamicState, PeerEntry, PeerMetricsStore,
    PersistentPeers, ShardTask, UapiContext,
};
use super::{
    AnalyticsHandle, RuntimeConfig, RuntimeControl, RuntimePeer, RuntimeShared, SharedIdentity,
};
use crate::constants::*;
use crate::crypto::Key32;
use crate::engine::{CookieState, Engine, PeerConfig, Stats};
use crate::ipnet::RouteTable;
use crate::tcp::AnalyticsSnapshot;
use std::collections::HashMap;
use std::fs::File;
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// Spawn a worker thread and turn a panic into a logged, supervised runtime
/// failure instead of silently blackholing a shard.
pub(super) fn spawn_guarded<F>(
    name: &str,
    stop: Arc<AtomicBool>,
    panicked: Arc<AtomicBool>,
    ready: Option<Arc<AtomicBool>>,
    f: F,
) -> io::Result<JoinHandle<()>>
where
    F: FnOnce() + Send + 'static,
{
    let log_name = name.replace('"', "");
    thread::Builder::new()
        .name(name.to_string())
        .spawn(move || {
            if catch_unwind(AssertUnwindSafe(f)).is_err() {
                super::log::event(
                    "error",
                    "worker_panicked",
                    &format!("\"worker\":\"{}\"", log_name),
                );
                panicked.store(true, Ordering::SeqCst);
                stop.store(true, Ordering::SeqCst);
                if let Some(ready) = ready {
                    ready.store(false, Ordering::SeqCst);
                }
            }
        })
}

struct RuntimeThreads {
    stop: Arc<AtomicBool>,
    uapi_stop: Arc<AtomicBool>,
    prep_tx: Option<Arc<HandshakeQueue>>,
    shard_senders: Vec<SyncSender<ShardTask>>,
    shard_handles: Vec<JoinHandle<()>>,
    prep_handles: Vec<JoinHandle<()>>,
    udp_reader_handles: Vec<JoinHandle<()>>,
    udp_reader_stops: Vec<Arc<AtomicBool>>,
    tun_reader_handles: Vec<JoinHandle<()>>,
    tun_writer_handles: Vec<JoinHandle<()>>,
    crypto_handles: Vec<JoinHandle<()>>,
    tx_crypto_handles: Vec<JoinHandle<()>>,
    rx_crypto_handles: Vec<JoinHandle<()>>,
    analytics_handles: Vec<JoinHandle<()>>,
    tx_lane_handles: Vec<JoinHandle<()>>,
    rx_lane_handles: Vec<JoinHandle<()>>,
    uapi_handle: Option<JoinHandle<()>>,
    helper_handle: Option<JoinHandle<()>>,
    joined: bool,
}

impl RuntimeThreads {
    fn new(stop: Arc<AtomicBool>, uapi_stop: Arc<AtomicBool>) -> Self {
        Self {
            stop,
            uapi_stop,
            prep_tx: None,
            shard_senders: Vec::new(),
            shard_handles: Vec::new(),
            prep_handles: Vec::new(),
            udp_reader_handles: Vec::new(),
            udp_reader_stops: Vec::new(),
            tun_reader_handles: Vec::new(),
            tun_writer_handles: Vec::new(),
            crypto_handles: Vec::new(),
            tx_crypto_handles: Vec::new(),
            rx_crypto_handles: Vec::new(),
            analytics_handles: Vec::new(),
            tx_lane_handles: Vec::new(),
            rx_lane_handles: Vec::new(),
            uapi_handle: None,
            helper_handle: None,
            joined: false,
        }
    }

    fn shutdown(&mut self) {
        if self.joined {
            return;
        }
        self.joined = true;
        self.stop.store(true, Ordering::SeqCst);
        for stop in &self.udp_reader_stops {
            stop.store(true, Ordering::SeqCst);
        }
        for h in self.udp_reader_handles.drain(..) {
            let _ = h.join();
        }
        for h in self.tun_reader_handles.drain(..) {
            let _ = h.join();
        }
        self.uapi_stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.uapi_handle.take() {
            let _ = h.join();
        }
        if let Some(h) = self.helper_handle.take() {
            let _ = h.join();
        }
        if let Some(queue) = self.prep_tx.take() {
            queue.close();
        }
        for h in self.prep_handles.drain(..) {
            let _ = h.join();
        }
        for tx in &self.shard_senders {
            let _ = tx.send(ShardTask::Shutdown);
        }
        self.shard_senders.clear();
        for h in self.shard_handles.drain(..) {
            let _ = h.join();
        }
        for h in self.tun_writer_handles.drain(..) {
            let _ = h.join();
        }
        for h in self.crypto_handles.drain(..) {
            let _ = h.join();
        }
        for h in self.tx_crypto_handles.drain(..) {
            let _ = h.join();
        }
        for h in self.rx_crypto_handles.drain(..) {
            let _ = h.join();
        }
        for h in self.analytics_handles.drain(..) {
            let _ = h.join();
        }
        for h in self.tx_lane_handles.drain(..) {
            let _ = h.join();
        }
        for h in self.rx_lane_handles.drain(..) {
            let _ = h.join();
        }
    }
}

impl Drop for RuntimeThreads {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[allow(clippy::too_many_arguments)]
fn event_loop(
    config: RuntimeConfig,
    stop: Arc<AtomicBool>,
    stats_shared: Arc<Mutex<Vec<Stats>>>,
    analytics: AnalyticsHandle,
    queue_drops: Arc<AtomicU64>,
    gate_cookies_sent: Arc<AtomicU64>,
    engine_drops: Arc<AtomicU64>,
    panicked: Arc<AtomicBool>,
    ready: mpsc::Sender<Result<(SocketAddr, bool), String>>,
) -> Result<Stats, String> {
    let analytics_shards = analytics.shard_handles();
    let ready_flag = analytics.ready_flag();
    let workers = config.workers.clamp(1, MAX_WORKERS);
    let start = Instant::now();
    let local_private = Zeroizing::new(config.private_key);
    let identity = Arc::new(SharedIdentity::new(*local_private));

    // Bind UDP first so a busy port fails before touching /run locks or TUN.
    let first_udp = match bind_udp_reuseport(config.listen) {
        Ok(s) => s,
        Err(e) => {
            let msg = format!("bind UDP {}: {e}", config.listen);
            let _ = ready.send(Err(msg.clone()));
            return Err(msg);
        }
    };
    let tun_role = match acquire_tun_role(&config.tun_name) {
        Ok(r) => r,
        Err(e) => {
            let _ = ready.send(Err(e.clone()));
            return Err(e);
        }
    };
    if matches!(tun_role, TunRole::Secondary) {
        drop(first_udp);
        let (tun, stream) = match secondary_setup(&config.tun_name, &stop) {
            Ok(v) => v,
            Err(e) => {
                let _ = ready.send(Err(e.clone()));
                return Err(e);
            }
        };
        super::log::event(
            "info",
            "secondary_queue_attached",
            &format!("\"tun\":\"{}\"", super::log::json_escape(&config.tun_name)),
        );
        let _ = ready.send(Ok((config.listen, true)));
        let res = run_secondary_loop(tun, stream, stop.clone());
        super::log::event("info", "runtime_stop", "\"role\":\"secondary\"");
        return res;
    }
    let tun_lock = match tun_role {
        TunRole::Primary(f) => f,
        TunRole::Secondary => unreachable!(),
    };

    // Persisted UAPI peer deltas are merged over the configured peer table.
    // Interface (wg-quick) mode lets the config file be the source of truth.
    let persist_path = if config.persist_peers {
        Some(persistent_state_path(&config.tun_name))
    } else {
        None
    };
    let base_entries: Vec<PeerEntry> = config.peers.iter().map(peer_entry_from_runtime).collect();
    let base_peers: Arc<HashMap<Key32, PeerEntry>> = Arc::new(
        base_entries
            .iter()
            .cloned()
            .map(|e| (e.public_key, e))
            .collect(),
    );
    let persisted = match &persist_path {
        Some(path) => match PersistentPeers::load(path) {
            Ok(p) => p,
            Err(e) => {
                super::log::event(
                    "error",
                    "peer_state_load_failed",
                    &format!("\"error\":\"{}\"", super::log::json_escape(&e)),
                );
                PersistentPeers::default()
            }
        },
        None => PersistentPeers::default(),
    };
    let initial_entries = merge_config_with_persisted(base_entries, &persisted);
    // Keep the analytics registry aligned with the final startup peer list
    // (persisted removals/overrides/additions can change global peer IDs).
    analytics.initialize_peer_keys(
        initial_entries
            .iter()
            .map(|p| crate::encode_key_base64(&p.public_key))
            .collect(),
    );

    // Global routing and peer ownership tables for sharding (mutable via UAPI).
    let mut dyn_state = DynamicState {
        route_table: RouteTable::new(),
        peer_owner: HashMap::with_capacity(initial_entries.len()),
        peers: Vec::with_capacity(initial_entries.len()),
        free_gids: Vec::new(),
    };
    let mut shard_peers: Vec<Vec<RuntimePeer>> = (0..workers).map(|_| Vec::new()).collect();
    let mut shard_global_ids: Vec<Vec<usize>> = (0..workers).map(|_| Vec::new()).collect();
    for (global_idx, entry) in initial_entries.into_iter().enumerate() {
        dyn_state.peer_owner.insert(entry.public_key, global_idx);
        dyn_state.peers.push(Some(entry));
    }
    for global_idx in 0..dyn_state.peers.len() {
        let nets = dyn_state.peers[global_idx]
            .as_ref()
            .map(|p| p.allowed_ips.clone())
            .unwrap_or_default();
        for net in &nets {
            dyn_state.claim_route(net, global_idx);
        }
    }
    for (global_idx, entry) in dyn_state.peers.iter().enumerate() {
        let Some(entry) = entry else {
            continue;
        };
        let shard = global_idx % workers;
        shard_peers[shard].push(runtime_peer_from_entry(entry));
        shard_global_ids[shard].push(global_idx);
    }
    let dynamic_state = Arc::new(RwLock::new(dyn_state));

    type SetupResult = Result<
        (
            Vec<Arc<UdpSocket>>,
            Vec<TunDevice>,
            Option<NetworkGuard>,
            Option<File>,
        ),
        String,
    >;
    let mut tun_lock = Some(tun_lock);
    let setup = (|| -> SetupResult {
        let lock = tun_lock
            .take()
            .ok_or_else(|| "TUN lock already consumed".to_string())?;
        let local_port = first_udp
            .local_addr()
            .map_err(|e| format!("UDP local_addr: {e}"))?
            .port();
        let mut udps = vec![Arc::new(first_udp)];
        for _ in 1..workers {
            let mut addr = config.listen;
            addr.set_port(local_port);
            if let Ok(sock) = bind_udp_reuseport(addr) {
                udps.push(Arc::new(sock));
            } else {
                break;
            }
        }
        let tun_queues = tuning::tun_queues(workers);
        let mut tuns = vec![open_tun_multi(&config.tun_name)?];
        for _ in 1..tun_queues {
            match open_tun_extra_queue(&config.tun_name, tuns[0].vnet_hdr, tuns[0].udp_gso) {
                Ok(t) => tuns.push(t),
                Err(_) => break,
            }
        }
        let (net_guard, lock_hold) = if config.manage_network {
            (
                Some(NetworkGuard::apply(&config, &config.tun_name, lock)?),
                None,
            )
        } else {
            (None, Some(lock))
        };
        Ok((udps, tuns, net_guard, lock_hold))
    })();
    let (mut current_udps, tuns, mut net_guard, _tun_lock_hold) = match setup {
        Ok(v) => v,
        Err(e) => {
            let _ = ready.send(Err(e.clone()));
            return Err(e);
        }
    };
    let local_listen = current_udps
        .first()
        .and_then(|s| s.local_addr().ok())
        .unwrap_or(config.listen);
    super::log::event(
        "info",
        "tun_offload",
        &format!(
            "\"vnet_hdr\":{},\"queues\":{}",
            tuns.first().map(|t| t.vnet_hdr).unwrap_or(false),
            tuns.len()
        ),
    );
    let tun_fds: Vec<std::os::fd::RawFd> = tuns.iter().map(|t| t.fd).collect();
    let send_udp_socket = Arc::new(RwLock::new(current_udps[0].clone()));

    let peer_metrics = Arc::new(PeerMetricsStore::new(workers));
    let tx_snapshot: Arc<RwLock<Arc<TxSnapshot>>> = Arc::new(RwLock::new(Arc::new(TxSnapshot {
        sessions: HashMap::new(),
    })));
    let rx_snapshot: Arc<RwLock<Arc<RxSnapshot>>> = Arc::new(RwLock::new(Arc::new(RxSnapshot {
        sessions: HashMap::new(),
    })));
    let uapi_stop = Arc::new(AtomicBool::new(false));
    let mut threads = RuntimeThreads::new(stop.clone(), uapi_stop.clone());
    let packet_pool = Arc::new(PacketPool::new());
    let mut analytics_txs = Vec::with_capacity(workers);
    for (shard, analytics_shard) in analytics_shards.iter().take(workers).enumerate() {
        let (analytics_tx, analytics_rx) = mpsc::sync_channel::<(u64, AnalyticsInput)>(1024);
        let analytics_shard = analytics_shard.clone();
        let analytics_stop = stop.clone();
        let analytics_stop_loop = analytics_stop.clone();
        let analytics_panicked = panicked.clone();
        let analytics_ready = ready_flag.clone();
        let analytics_pool = packet_pool.clone();
        let analytics_handle = spawn_guarded(
            &format!("wg-analytics-{shard}"),
            analytics_stop,
            analytics_panicked,
            Some(analytics_ready),
            move || {
                while !analytics_stop_loop.load(Ordering::Relaxed) {
                    let Ok((now_ms, input)) = analytics_rx.recv_timeout(Duration::from_millis(100))
                    else {
                        continue;
                    };
                    match input {
                        AnalyticsInput::Events(batch) => {
                            if !batch.is_empty() {
                                if let Ok(mut a) = analytics_shard.lock() {
                                    for event in batch {
                                        match event {
                                            AnalyticsEvent::Parsed { peer, tcp } => {
                                                a.observe_parsed(peer, &tcp, now_ms);
                                            }
                                            AnalyticsEvent::Reassemble { peer, packet } => {
                                                a.observe(peer, &packet, now_ms);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        AnalyticsInput::Parsed(batch) => {
                            if !batch.is_empty() {
                                if let Ok(mut a) = analytics_shard.lock() {
                                    for (peer, tcp) in batch {
                                        a.observe_parsed(peer, &tcp, now_ms);
                                    }
                                }
                            }
                        }
                        AnalyticsInput::Raw(mut packets) => {
                            if let Ok(mut a) = analytics_shard.lock() {
                                for (peer, packet) in packets.drain(..) {
                                    let slice = packet.as_slice();
                                    if !slice.is_empty() {
                                        a.observe(peer, slice, now_ms);
                                    }
                                    let mut recycle = Vec::new();
                                    packet.recycle_into(&mut recycle);
                                    analytics_pool.give_batch(recycle);
                                }
                            } else {
                                for (_, packet) in packets.drain(..) {
                                    let mut recycle = Vec::new();
                                    packet.recycle_into(&mut recycle);
                                    analytics_pool.give_batch(recycle);
                                }
                            }
                        }
                    }
                }
            },
        )
        .map_err(|e| format!("spawn analytics worker: {e}"))?;
        threads.analytics_handles.push(analytics_handle);
        analytics_txs.push(analytics_tx);
    }
    let (writer_pool, writer_handles) = TunWriterPool::spawn(
        &tun_fds,
        packet_pool.clone(),
        tuns[0].vnet_hdr,
        tuns[0].udp_gso,
        workers,
        stop.clone(),
        panicked.clone(),
        Some(ready_flag.clone()),
        queue_drops.clone(),
        analytics_txs.clone(),
        analytics_shards.clone(),
        start,
    )
    .map_err(|e| format!("spawn TUN writer pool: {e}"))?;
    threads.tun_writer_handles = writer_handles;
    let writer_pool = Arc::new(writer_pool);
    let (crypto_pool, crypto_handles) = CryptoPool::spawn(
        workers,
        stop.clone(),
        panicked.clone(),
        Some(ready_flag.clone()),
    )
    .map_err(|e| format!("spawn crypto pool: {e}"))?;
    threads.crypto_handles = crypto_handles;
    let crypto_pool = Arc::new(crypto_pool);

    let (tx_crypto_pool, tx_crypto_handles) = spawn_tx_crypto_pool(
        workers,
        stop.clone(),
        panicked.clone(),
        Some(ready_flag.clone()),
    )
    .map_err(|e| format!("spawn TX crypto pool: {e}"))?;
    threads.tx_crypto_handles = tx_crypto_handles;

    let (rx_crypto_pool, rx_crypto_handles) = spawn_rx_crypto_pool(
        workers,
        stop.clone(),
        panicked.clone(),
        Some(ready_flag.clone()),
    )
    .map_err(|e| format!("spawn RX crypto pool: {e}"))?;
    threads.rx_crypto_handles = rx_crypto_handles;

    let shared_cookie = match CookieState::new(start.elapsed().as_millis() as u64) {
        Ok(cookie) => Arc::new(Mutex::new(cookie)),
        Err(e) => {
            let msg = format!("init cookie state: {e:?}");
            let _ = ready.send(Err(msg.clone()));
            return Err(msg);
        }
    };

    // Spawn shard workers.
    for shard in 0..workers {
        let mut engine = match Engine::new_sharded_with_cookie(
            *local_private,
            config.under_load,
            shard as u8,
            shared_cookie.clone(),
        ) {
            Ok(engine) => engine,
            Err(e) => {
                let _ = ready.send(Err(format!("create engine: {e:?}")));
                return Err(format!("create engine: {e:?}"));
            }
        };
        engine.set_auto_under_load(config.auto_under_load);
        for peer in &shard_peers[shard] {
            if let Err(e) = engine.add_peer(PeerConfig {
                public_key: peer.public_key,
                preshared_key: peer.preshared_key,
                endpoint: peer.endpoint,
                allowed_ips: peer.allowed_ips.clone(),
                persistent_keepalive_secs: peer.persistent_keepalive_secs,
            }) {
                let _ = ready.send(Err(format!("add peer: {e:?}")));
                return Err(format!("add peer: {e:?}"));
            }
        }
        let (tx, rx) = mpsc::sync_channel(SHARD_TASK_QUEUE_CAPACITY);
        let analytics_tx = analytics_txs[shard].clone();
        let shared = WorkerShared {
            shard_count: workers,
            udp: send_udp_socket.clone(),
            tun_writers: writer_pool.clone(),
            crypto: crypto_pool.clone(),
            analytics: analytics_shards[shard].clone(),
            analytics_tx,
            tx_snapshot: tx_snapshot.clone(),
            rx_snapshot: rx_snapshot.clone(),
            stats_slots: stats_shared.clone(),
            peer_metrics: peer_metrics.clone(),
            queue_drops: queue_drops.clone(),
            engine_drops: engine_drops.clone(),
            state: dynamic_state.clone(),
        };
        let mapping = shard_global_ids[shard].clone();
        let handle = match spawn_guarded(
            &format!("wg-shard-{shard}"),
            stop.clone(),
            panicked.clone(),
            Some(ready_flag.clone()),
            move || shard_worker(shard, engine, mapping, rx, shared, start),
        ) {
            Ok(h) => h,
            Err(e) => {
                let _ = ready.send(Err(format!("spawn shard worker: {e}")));
                return Err(format!("spawn shard worker: {e}"));
            }
        };
        threads.shard_senders.push(tx);
        threads.shard_handles.push(handle);
    }

    let (tx_context, tx_lane_handles) = tx_lanes::spawn(
        workers,
        tx_snapshot.clone(),
        packet_pool.clone(),
        send_udp_socket.clone(),
        threads.shard_senders.clone(),
        analytics_txs.clone(),
        analytics_shards.clone(),
        queue_drops.clone(),
        tx_crypto_pool.clone(),
        start,
    )
    .map_err(|e| format!("spawn TX lanes: {e}"))?;
    threads.tx_lane_handles = tx_lane_handles;

    let (rx_lanes, rx_lane_handles) = rx_lanes::spawn(
        workers,
        rx_snapshot.clone(),
        dynamic_state.clone(),
        threads.shard_senders.clone(),
        writer_pool.clone(),
        packet_pool.clone(),
        queue_drops.clone(),
        rx_crypto_pool.clone(),
        stop.clone(),
        panicked.clone(),
        Some(ready_flag.clone()),
        start,
    )
    .map_err(|e| format!("spawn RX lanes: {e}"))?;
    threads.rx_lane_handles = rx_lane_handles;

    // Spawn handshake preprocessing workers.
    let gate = match HandshakeGate::new_with_cookie(
        identity.clone(),
        config.under_load,
        config.auto_under_load,
        shared_cookie.clone(),
    ) {
        Ok(gate) => Arc::new(gate),
        Err(e) => {
            let msg = format!("init handshake gate: {e:?}");
            let _ = ready.send(Err(msg.clone()));
            return Err(msg);
        }
    };
    let prep_queue = Arc::new(HandshakeQueue::new());
    threads.prep_tx = Some(prep_queue.clone());
    let handshake_workers = tuning::handshake_workers(workers);
    for _ in 0..handshake_workers {
        let senders: Vec<SyncSender<ShardTask>> = threads.shard_senders.clone();
        let handle = spawn_handshake_worker(
            identity.clone(),
            dynamic_state.clone(),
            senders,
            workers,
            prep_queue.clone(),
            queue_drops.clone(),
            stop.clone(),
            panicked.clone(),
            Some(ready_flag.clone()),
        )
        .map_err(|e| format!("spawn handshake worker: {e}"))?;
        threads.prep_handles.push(handle);
    }

    // Spawn UDP (SO_REUSEPORT) and TUN (multiqueue) reader threads.
    for udp_socket in &current_udps {
        let (handle, stop_reader) = spawn_udp_reader(
            udp_socket.clone(),
            packet_pool.clone(),
            rx_lanes.clone(),
            gate.clone(),
            prep_queue.clone(),
            threads.shard_senders.clone(),
            workers,
            stop.clone(),
            panicked.clone(),
            Some(ready_flag.clone()),
            queue_drops.clone(),
            gate_cookies_sent.clone(),
            start,
        )
        .map_err(|e| format!("spawn UDP reader: {e}"))?;
        threads.udp_reader_handles.push(handle);
        threads.udp_reader_stops.push(stop_reader);
    }
    for tun_dev in &tuns {
        let state = dynamic_state.clone();
        let stop_reader = stop.clone();
        let fd = tun_dev.fd;
        let vnet_hdr = tun_dev.vnet_hdr;
        let tx_reader = tx_context.clone();
        let pool_reader = packet_pool.clone();
        let handle = spawn_guarded(
            "wg-tun-reader",
            stop_reader.clone(),
            panicked.clone(),
            Some(ready_flag.clone()),
            move || tun_reader_loop(fd, vnet_hdr, tx_reader, state, pool_reader, stop_reader),
        )
        .map_err(|e| format!("spawn TUN reader: {e}"))?;
        threads.tun_reader_handles.push(handle);
    }

    match spawn_helper_server(
        helper_socket_path(&config.tun_name),
        dynamic_state.clone(),
        threads.shard_senders.clone(),
        workers,
        stop.clone(),
        panicked.clone(),
        Some(ready_flag.clone()),
        queue_drops.clone(),
    ) {
        Ok(h) => threads.helper_handle = Some(h),
        Err(e) => {
            let _ = ready.send(Err(e.clone()));
            return Err(e);
        }
    }

    super::log::event(
        "info",
        "runtime_start",
        &format!(
            "\"tun\":\"{}\",\"listen\":\"{}\",\"workers\":{},\"peers\":{}",
            super::log::json_escape(&config.tun_name),
            local_listen,
            workers,
            config.peers.len()
        ),
    );
    let (control_tx, control_rx) = mpsc::channel::<RuntimeControl>();
    let shared = Arc::new(RuntimeShared::new(
        identity.clone(),
        local_listen.port(),
        Some(control_tx),
    ));
    if let Some(path) = config.uapi_path.clone() {
        let uapi_ctx = UapiContext {
            state: dynamic_state.clone(),
            shard_senders: threads.shard_senders.clone(),
            analytics: analytics.clone(),
            metrics: peer_metrics.clone(),
            workers,
            shared: shared.clone(),
            op_lock: Arc::new(Mutex::new(())),
            persist_path: persist_path.clone(),
            base_peers: base_peers.clone(),
        };
        match spawn_uapi(
            path,
            uapi_ctx,
            uapi_stop.clone(),
            stop.clone(),
            panicked.clone(),
        ) {
            Ok(h) => threads.uapi_handle = Some(h),
            Err(e) => {
                let _ = ready.send(Err(e.clone()));
                return Err(e);
            }
        }
    }
    let _ = ready.send(Ok((local_listen, false)));

    let mut last_analytics_tick = 0u64;
    while !stop.load(Ordering::Relaxed) {
        match control_rx.recv_timeout(Duration::from_millis(50)) {
            Ok(RuntimeControl::PrivateKey { key, reply }) => {
                let res = (|| -> Result<(), String> {
                    let deadline = Instant::now() + Duration::from_secs(2);
                    for tx in &threads.shard_senders {
                        send_task_with_deadline(tx, ShardTask::SetPrivateKey { key }, deadline)?;
                    }
                    sync_shard_barriers(&threads.shard_senders, Duration::from_secs(2))?;
                    shared.identity.set_private_key(key);
                    Ok(())
                })();
                if res.is_ok() {
                    // Handshakes/sessions were flushed; stale metrics must not
                    // masquerade as handshakes with the new key.
                    peer_metrics.clear();
                }
                let _ = reply.send(res);
            }
            Ok(RuntimeControl::ListenPort { port, reply }) => {
                let res = (|| -> Result<u16, String> {
                    let (new_udps, actual_port) = bind_udp_set(config.listen, port, workers)?;
                    let current_mark = shared.fwmark.load(Ordering::Relaxed);
                    if current_mark != 0 {
                        apply_fwmark_to_sockets(&new_udps, current_mark)?;
                    }
                    // Start new readers before stopping old ones so a failure
                    // leaves the existing socket set fully operational.
                    let mut new_handles = Vec::new();
                    let mut new_stops = Vec::new();
                    for sock in &new_udps {
                        match spawn_udp_reader(
                            sock.clone(),
                            packet_pool.clone(),
                            rx_lanes.clone(),
                            gate.clone(),
                            prep_queue.clone(),
                            threads.shard_senders.clone(),
                            workers,
                            stop.clone(),
                            panicked.clone(),
                            Some(ready_flag.clone()),
                            queue_drops.clone(),
                            gate_cookies_sent.clone(),
                            start,
                        ) {
                            Ok((h, s)) => {
                                new_handles.push(h);
                                new_stops.push(s);
                            }
                            Err(e) => {
                                for s in &new_stops {
                                    s.store(true, Ordering::SeqCst);
                                }
                                for h in new_handles {
                                    let _ = h.join();
                                }
                                return Err(format!("spawn UDP reader: {e}"));
                            }
                        }
                    }
                    for s in &threads.udp_reader_stops {
                        s.store(true, Ordering::SeqCst);
                    }
                    for h in threads.udp_reader_handles.drain(..) {
                        let _ = h.join();
                    }
                    threads.udp_reader_stops.clear();
                    let mut guard = match send_udp_socket.write() {
                        Ok(guard) => guard,
                        Err(poisoned) => poisoned.into_inner(),
                    };
                    *guard = new_udps[0].clone();
                    current_udps = new_udps;
                    threads.udp_reader_handles = new_handles;
                    threads.udp_reader_stops = new_stops;
                    shared.listen_port.store(actual_port, Ordering::SeqCst);
                    Ok(actual_port)
                })();
                let _ = reply.send(res);
            }
            Ok(RuntimeControl::Fwmark { mark, reply }) => {
                let res = apply_fwmark_to_sockets(&current_udps, mark).map(|()| {
                    shared.fwmark.store(mark, Ordering::SeqCst);
                });
                let _ = reply.send(res);
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                thread::sleep(Duration::from_millis(50));
            }
        }
        let now_ms = start.elapsed().as_millis() as u64;
        if now_ms.saturating_sub(last_analytics_tick) >= 1000 {
            last_analytics_tick = now_ms;
            analytics.tick(now_ms);
        }
    }
    // Stop I/O readers, UAPI, handshake workers and shards before cleaning up.
    threads.shutdown();
    if let Some(guard) = net_guard.as_mut() {
        guard.cleanup();
    }
    analytics.set_ready(false);
    let mut final_stats = stats_shared
        .lock()
        .map(|slots| {
            let mut total = Stats::default();
            for s in slots.iter() {
                total.tx_packets += s.tx_packets;
                total.rx_packets += s.rx_packets;
                total.tx_bytes += s.tx_bytes;
                total.rx_bytes += s.rx_bytes;
                total.handshakes += s.handshakes;
                total.rekeys += s.rekeys;
                total.cookies_sent += s.cookies_sent;
                total.dropped += s.dropped;
                total.queued += s.queued;
            }
            total
        })
        .unwrap_or_default();
    final_stats.dropped += queue_drops.load(Ordering::Relaxed);
    final_stats.cookies_sent += gate_cookies_sent.load(Ordering::Relaxed);
    super::log::event(
        "info",
        "runtime_stop",
        &format!(
            "\"workers\":{},\"handshakes\":{},\"tx_packets\":{},\"rx_packets\":{},\"dropped\":{},\"panicked\":{}",
            workers,
            final_stats.handshakes,
            final_stats.tx_packets,
            final_stats.rx_packets,
            final_stats.dropped,
            panicked.load(Ordering::Relaxed)
        ),
    );
    if panicked.load(Ordering::SeqCst) {
        return Err("runtime worker thread panicked; see logs".to_string());
    }
    Ok(final_stats)
}

/// Handle to a running userspace tunnel.
pub struct Runtime {
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<Result<Stats, String>>>,
    stats: Arc<Mutex<Vec<Stats>>>,
    analytics: AnalyticsHandle,
    queue_drops: Arc<AtomicU64>,
    gate_cookies_sent: Arc<AtomicU64>,
    local_addr: SocketAddr,
    secondary: bool,
}

impl Runtime {
    /// Start the tunnel. Returns only after TUN and UDP socket are ready (or with an error).
    pub fn start(config: RuntimeConfig) -> Result<Self, String> {
        let stop = Arc::new(AtomicBool::new(false));
        Self::start_with_stop(config, stop)
    }

    /// Start a tunnel using an externally owned stop flag.
    pub fn start_with_stop(config: RuntimeConfig, stop: Arc<AtomicBool>) -> Result<Self, String> {
        let workers = config.workers.clamp(1, MAX_WORKERS);
        let stats = Arc::new(Mutex::new(vec![Stats::default(); workers]));
        let peer_keys: Vec<String> = config
            .peers
            .iter()
            .map(|p| crate::encode_key_base64(&p.public_key))
            .collect();
        let analytics = AnalyticsHandle::new(workers, peer_keys);
        let queue_drops = Arc::new(AtomicU64::new(0));
        let queue_drops_thread = queue_drops.clone();
        let gate_cookies_sent = Arc::new(AtomicU64::new(0));
        let gate_cookies_thread = gate_cookies_sent.clone();
        let engine_drops = Arc::new(AtomicU64::new(0));
        let engine_drops_thread = engine_drops.clone();
        let panicked = Arc::new(AtomicBool::new(false));
        let panicked_thread = panicked.clone();
        analytics.bind_runtime_counters(
            queue_drops.clone(),
            gate_cookies_sent.clone(),
            engine_drops.clone(),
        );
        let (ready_tx, ready_rx) = mpsc::channel::<Result<(SocketAddr, bool), String>>();
        let stop_thread = stop.clone();
        let stats_thread = stats.clone();
        let analytics_join = analytics.clone();
        let join = thread::spawn(move || {
            event_loop(
                config,
                stop_thread,
                stats_thread,
                analytics_join,
                queue_drops_thread,
                gate_cookies_thread,
                engine_drops_thread,
                panicked_thread,
                ready_tx,
            )
        });
        match ready_rx.recv() {
            Ok(Ok((local_addr, secondary))) => Ok(Self {
                stop,
                join: Some(join),
                stats,
                analytics,
                queue_drops,
                gate_cookies_sent,
                local_addr,
                secondary,
            }),
            Ok(Err(e)) => {
                analytics.set_ready(false);
                let _ = join.join();
                Err(e)
            }
            Err(_) => {
                analytics.set_ready(false);
                match join.join() {
                    Ok(Err(e)) => Err(e),
                    Ok(Ok(_)) => Err("runtime thread exited during startup".to_string()),
                    Err(_) => Err("runtime thread panicked during startup".to_string()),
                }
            }
        }
    }

    /// Request asynchronous runtime shutdown.
    pub fn request_stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
    }

    /// Actual bound UDP address (resolves an ephemeral `:0` listen port).
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// True when this runtime attached as an additional TUN-queue helper to a
    /// live primary instance on the same TUN (no UDP/UAPI/network setup).
    pub fn is_secondary(&self) -> bool {
        self.secondary
    }

    /// Return whether the runtime thread has exited.
    pub fn is_finished(&self) -> bool {
        self.join.as_ref().map(|j| j.is_finished()).unwrap_or(true)
    }

    /// Runtime readiness: false while stopping or after a supervised worker panic.
    pub fn is_ready(&self) -> bool {
        self.analytics.is_ready()
    }

    /// Return current aggregated runtime statistics.
    pub fn stats(&self) -> Stats {
        let mut total = self
            .stats
            .lock()
            .map(|slots| {
                let mut total = Stats::default();
                for s in slots.iter() {
                    total.tx_packets += s.tx_packets;
                    total.rx_packets += s.rx_packets;
                    total.tx_bytes += s.tx_bytes;
                    total.rx_bytes += s.rx_bytes;
                    total.handshakes += s.handshakes;
                    total.rekeys += s.rekeys;
                    total.cookies_sent += s.cookies_sent;
                    total.dropped += s.dropped;
                    total.queued += s.queued;
                }
                total
            })
            .unwrap_or_default();
        total.dropped += self.queue_drops.load(Ordering::Relaxed);
        total.cookies_sent += self.gate_cookies_sent.load(Ordering::Relaxed);
        total
    }

    /// Capture an analytics snapshot from the running runtime.
    pub fn analytics(&self) -> AnalyticsSnapshot {
        self.analytics.snapshot()
    }

    /// Return a clone of the runtime analytics handle.
    pub fn analytics_handle(&self) -> AnalyticsHandle {
        self.analytics.clone()
    }

    /// Request stop and join the runtime thread, returning final statistics.
    pub fn join(mut self) -> Result<Stats, String> {
        self.stop.store(true, Ordering::SeqCst);
        let result = if let Some(j) = self.join.take() {
            match j.join() {
                Ok(r) => r,
                Err(_) => Err("runtime thread panicked".to_string()),
            }
        } else {
            Ok(Stats::default())
        };
        self.analytics.set_ready(false);
        result
    }

    /// Request stop and join the runtime thread, returning final statistics.
    pub fn stop(&mut self) -> Result<Stats, String> {
        self.stop.store(true, Ordering::SeqCst);
        let result = if let Some(j) = self.join.take() {
            match j.join() {
                Ok(r) => r,
                Err(_) => Err("runtime thread panicked".to_string()),
            }
        } else {
            Ok(Stats::default())
        };
        self.analytics.set_ready(false);
        result
    }
}

#[cfg(test)]
pub(crate) fn test_runtime(
    stats: Vec<Stats>,
    analytics: AnalyticsHandle,
    secondary: bool,
    running: bool,
    stop_result: Result<Stats, String>,
) -> Runtime {
    let stop = Arc::new(AtomicBool::new(false));
    let join = if running {
        let stop_thread = stop.clone();
        Some(thread::spawn(move || {
            while !stop_thread.load(Ordering::Relaxed) {
                thread::sleep(Duration::from_millis(1));
            }
            stop_result
        }))
    } else {
        None
    };
    Runtime {
        stop,
        join,
        stats: Arc::new(Mutex::new(stats)),
        analytics,
        queue_drops: Arc::new(AtomicU64::new(0)),
        gate_cookies_sent: Arc::new(AtomicU64::new(0)),
        local_addr: "127.0.0.1:0".parse().unwrap(),
        secondary,
    }
}

impl Drop for Runtime {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
        self.analytics.set_ready(false);
    }
}

/// Wait for a signal flag and stop the runtime cleanly.
pub fn wait_until_stopped(runtime: &mut Runtime, external_stop: &AtomicBool) {
    while !external_stop.load(Ordering::Relaxed) && !runtime.is_finished() {
        thread::sleep(std::time::Duration::from_millis(20));
    }
    let _ = runtime.stop();
}

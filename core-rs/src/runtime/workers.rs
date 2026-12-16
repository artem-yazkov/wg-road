//! Runtime workers: shards, handshake pool, gate, reader threads and event loop.

use super::io::{
    bind_udp_reuseport, open_tun_extra_queue, open_tun_multi, recv_batch, send_batch, write_tun,
    TunDevice,
};
use super::network::NetworkGuard;
use super::uapi::{spawn_uapi, DynamicState, PeerEntry, ShardTask, UapiContext, UapiPeerMetrics};
use super::{AnalyticsHandle, RuntimeConfig, RuntimePeer};
use crate::constants::*;
use crate::crypto::{random_key, Key32};
use crate::engine::{cookie_for_secret, ip_destination, Action, Engine, PeerConfig, Stats};
use crate::handshake::{process_initiation, try_create_cookie_reply, verify_mac1, verify_mac2};
use crate::ipnet::RouteTable;
use crate::messages::{HandshakeInit, MAC1_OFFSET_INIT, MAC2_OFFSET_INIT};
use crate::tcp::{AnalyticsShard, AnalyticsSnapshot};
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::os::fd::{AsRawFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn udp_reader_loop(
    udp: Arc<UdpSocket>,
    shard_senders: Vec<SyncSender<ShardTask>>,
    prep_tx: SyncSender<(SocketAddr, Vec<u8>)>,
    workers: usize,
    stop: Arc<AtomicBool>,
    queue_drops: Arc<AtomicU64>,
) {
    let fd = udp.as_raw_fd();
    while !stop.load(Ordering::Relaxed) {
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let r = unsafe { libc::poll(&mut pfd, 1, 100) };
        if r <= 0 {
            continue;
        }
        loop {
            let batch = recv_batch(&udp, 64);
            if batch.is_empty() {
                break;
            }
            let got = batch.len();
            for (src, data) in batch {
                dispatch_udp_to_shard(&data, src, workers, &shard_senders, &prep_tx, &queue_drops);
            }
            if got < 64 {
                break;
            }
        }
    }
}

fn tun_reader_loop(
    tun_fd: RawFd,
    shard_senders: Vec<SyncSender<ShardTask>>,
    dynamic_state: Arc<RwLock<DynamicState>>,
    workers: usize,
    stop: Arc<AtomicBool>,
    queue_drops: Arc<AtomicU64>,
) {
    let mut buf = vec![0u8; 65536];
    while !stop.load(Ordering::Relaxed) {
        let mut pfd = libc::pollfd {
            fd: tun_fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let r = unsafe { libc::poll(&mut pfd, 1, 100) };
        if r <= 0 {
            continue;
        }
        loop {
            let n = unsafe { libc::read(tun_fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
            match n {
                1.. => {
                    let pkt = &buf[..n as usize];
                    if let Some(dst) = ip_destination(pkt) {
                        let global_peer = dynamic_state
                            .read()
                            .ok()
                            .and_then(|st| st.route_table.lookup(dst));
                        if let Some(global_peer) = global_peer {
                            let shard = global_peer % workers;
                            if shard_senders[shard]
                                .try_send(ShardTask::Tun {
                                    packet: pkt.to_vec(),
                                })
                                .is_err()
                            {
                                queue_drops.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                }
                0 => break,
                _ => {
                    let err = io::Error::last_os_error();
                    match err.kind() {
                        io::ErrorKind::WouldBlock => break,
                        io::ErrorKind::Interrupted => continue,
                        _ => break,
                    }
                }
            }
        }
    }
}

struct CookieGateState {
    secret: Key32,
    prev_secret: Key32,
    rotated_ms: u64,
    handshake_rates: HashMap<IpAddr, (u64, u32)>,
}

/// Lightweight interface-wide gate that checks MAC1 and, when under load,
/// MAC2/cookies before any expensive Noise DH/AEAD work is scheduled. This
/// keeps DoS mitigation effective across all shards in the runtime.
struct HandshakeGate {
    local_public: Key32,
    under_load: bool,
    auto_under_load: bool,
    state: Mutex<CookieGateState>,
}

enum GateDecision {
    Pass,
    CookieReply {
        sender_index: u32,
        mac1: [u8; 16],
        cookie: [u8; 16],
    },
    Drop,
}

impl HandshakeGate {
    fn new(local_public: Key32, under_load: bool, auto_under_load: bool, now_ms: u64) -> Self {
        Self {
            local_public,
            under_load,
            auto_under_load,
            state: Mutex::new(CookieGateState {
                secret: random_key(),
                prev_secret: random_key(),
                rotated_ms: now_ms,
                handshake_rates: HashMap::new(),
            }),
        }
    }

    fn precheck(&self, now_ms: u64, src: SocketAddr, data: &[u8]) -> GateDecision {
        let Some(msg) = HandshakeInit::parse(data) else {
            return GateDecision::Drop;
        };
        if !verify_mac1(&self.local_public, data, MAC1_OFFSET_INIT) {
            return GateDecision::Drop;
        }
        let secrets = {
            let mut st = match self.state.lock() {
                Ok(st) => st,
                Err(_) => return GateDecision::Drop,
            };
            if now_ms.saturating_sub(st.rotated_ms) >= COOKIE_EXPIRATION_MS {
                st.prev_secret = st.secret;
                st.secret = random_key();
                st.rotated_ms = now_ms;
            }
            let mut under_load = self.under_load;
            if self.auto_under_load {
                if st.handshake_rates.len() > 4096 {
                    st.handshake_rates
                        .retain(|_, (window, _)| now_ms.saturating_sub(*window) < 1000);
                }
                let entry = st.handshake_rates.entry(src.ip()).or_insert((now_ms, 0));
                if now_ms.saturating_sub(entry.0) >= 1000 {
                    *entry = (now_ms, 0);
                }
                entry.1 = entry.1.saturating_add(1);
                under_load |= entry.1 > 100;
            }
            if !under_load {
                None
            } else {
                Some((
                    cookie_for_secret(&st.secret, src.ip()),
                    cookie_for_secret(&st.prev_secret, src.ip()),
                ))
            }
        };
        let Some((cur, prev)) = secrets else {
            return GateDecision::Pass;
        };
        if verify_mac2(&cur, data, MAC2_OFFSET_INIT) || verify_mac2(&prev, data, MAC2_OFFSET_INIT) {
            return GateDecision::Pass;
        }
        let mut mac1 = [0u8; 16];
        mac1.copy_from_slice(&data[MAC1_OFFSET_INIT..MAC1_OFFSET_INIT + 16]);
        GateDecision::CookieReply {
            sender_index: msg.sender_index,
            mac1,
            cookie: cur,
        }
    }
}

struct WorkerShared {
    udp: Arc<UdpSocket>,
    tun_fd: RawFd,
    analytics: Arc<Mutex<AnalyticsShard>>,
    stats_slots: Arc<Mutex<Vec<Stats>>>,
    peer_metrics: Arc<Mutex<HashMap<usize, UapiPeerMetrics>>>,
    queue_drops: Arc<AtomicU64>,
}

fn shard_worker(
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
    let log_json = std::env::var("WG_LOG_JSON")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let mut prev_handshakes = 0u64;
    let mut prev_dropped = 0u64;
    let mut actions: Vec<Action> = Vec::new();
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
        let task = rx.recv_timeout(Duration::from_millis(timeout));
        let mut shutdown = false;
        let now_ms = start.elapsed().as_millis() as u64;
        match task {
            Ok(ShardTask::Shutdown) => {
                shutdown = true;
            }
            Ok(ShardTask::Udp { src, data }) => {
                let _ = engine.handle_datagram(now_ms, src, &data, &mut actions);
            }
            Ok(ShardTask::PreparedInit { src, data, rstate }) => {
                let _ = engine.handle_prepared_initiation(now_ms, src, &data, rstate, &mut actions);
            }
            Ok(ShardTask::Tun { packet }) => {
                if let Ok(local_peer) = engine.send_ip_packet(now_ms, &packet, &mut actions) {
                    if let Some(&global_peer) = local_to_global.get(local_peer) {
                        if let Ok(mut a) = shared.analytics.lock() {
                            a.observe(global_peer, &packet, now_ms);
                            a.record_tx(global_peer, packet.len());
                        }
                    }
                }
            }
            Ok(ShardTask::AddPeer { global_id, peer }) => {
                let res = engine.add_peer(PeerConfig {
                    public_key: peer.public_key,
                    preshared_key: peer.preshared_key,
                    endpoint: peer.endpoint,
                    allowed_ips: peer.allowed_ips,
                    persistent_keepalive_secs: peer.persistent_keepalive_secs,
                });
                if let Ok(local_idx) = res {
                    match local_idx.cmp(&local_to_global.len()) {
                        std::cmp::Ordering::Equal => local_to_global.push(global_id),
                        std::cmp::Ordering::Less => local_to_global[local_idx] = global_id,
                        std::cmp::Ordering::Greater => {}
                    }
                    global_to_local.insert(global_id, local_idx);
                }
            }
            Ok(ShardTask::UpdatePeer { global_id, peer }) => {
                if let Some(&local_idx) = global_to_local.get(&global_id) {
                    let _ = engine.update_peer(
                        now_ms,
                        local_idx,
                        PeerConfig {
                            public_key: peer.public_key,
                            preshared_key: peer.preshared_key,
                            endpoint: peer.endpoint,
                            allowed_ips: peer.allowed_ips,
                            persistent_keepalive_secs: peer.persistent_keepalive_secs,
                        },
                    );
                }
            }
            Ok(ShardTask::RemovePeer { global_id }) => {
                if let Some(local_idx) = global_to_local.remove(&global_id) {
                    let _ = engine.remove_peer(local_idx);
                    if local_idx < local_to_global.len() {
                        local_to_global[local_idx] = usize::MAX;
                    }
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => shutdown = true,
        }

        let now_ms = start.elapsed().as_millis() as u64;
        if !shutdown {
            engine.tick(now_ms, &mut actions);
        }
        let mut udp_batch: Vec<(SocketAddr, Vec<u8>)> = Vec::new();
        for action in actions.drain(..) {
            match action {
                Action::SendDatagram { dest, data, .. } => {
                    udp_batch.push((dest, data));
                }
                Action::DeliverPacket { peer, packet } => {
                    if let Some(&global_peer) = local_to_global.get(peer) {
                        if global_peer != usize::MAX {
                            if let Ok(mut a) = shared.analytics.lock() {
                                a.observe(global_peer, &packet, now_ms);
                                a.record_rx(global_peer, packet.len());
                            }
                        }
                    }
                    match write_tun(shared.tun_fd, &packet) {
                        Ok(true) => {}
                        Ok(false) | Err(_) => {
                            shared.queue_drops.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            }
        }
        if !udp_batch.is_empty() {
            let dropped = send_batch(shared.udp.as_raw_fd(), &udp_batch);
            if dropped > 0 {
                shared
                    .queue_drops
                    .fetch_add(dropped as u64, Ordering::Relaxed);
            }
        }
        if log_json {
            let st = engine.stats();
            if st.handshakes != prev_handshakes {
                eprintln!(
                    "{{\"ts_ms\":{},\"level\":\"info\",\"event\":\"handshake_completed\",\"shard\":{},\"handshakes\":{}}}",
                    now_ms, shard_id, st.handshakes
                );
                prev_handshakes = st.handshakes;
            }
            if st.dropped != prev_dropped {
                eprintln!(
                    "{{\"ts_ms\":{},\"level\":\"warn\",\"event\":\"packets_dropped\",\"shard\":{},\"dropped\":{}}}",
                    now_ms, shard_id, st.dropped
                );
                prev_dropped = st.dropped;
            }
        }
        if now_ms.saturating_sub(last_stats_pub) >= 100 || shutdown {
            last_stats_pub = now_ms;
            publish_stats(&engine, shard_id);
            let peer_metrics = engine.peer_metrics();
            if let Ok(mut a) = shared.analytics.lock() {
                for (local_idx, &global_id) in local_to_global.iter().enumerate() {
                    if global_id == usize::MAX {
                        continue;
                    }
                    if let Some(metrics) = peer_metrics.get(local_idx) {
                        a.set_peer_handshakes(global_id, metrics.handshakes);
                    }
                }
            }
            if let Ok(mut metrics_map) = shared.peer_metrics.lock() {
                for (local_idx, &global_id) in local_to_global.iter().enumerate() {
                    if global_id == usize::MAX {
                        continue;
                    }
                    if let Some(metrics) = peer_metrics.get(local_idx) {
                        metrics_map.insert(
                            global_id,
                            UapiPeerMetrics {
                                last_handshake_unix_ms: metrics
                                    .last_handshake_ms
                                    .map(|ms| start_wall_ms.saturating_add(ms)),
                                tx_bytes: metrics.tx_bytes,
                                rx_bytes: metrics.rx_bytes,
                            },
                        );
                    }
                }
            }
        }
        if shutdown {
            break;
        }
    }
    publish_stats(&engine, shard_id);
}

type HandshakeQueueRx = Arc<Mutex<mpsc::Receiver<(SocketAddr, Vec<u8>)>>>;

#[allow(clippy::too_many_arguments)]
fn spawn_handshake_worker(
    local_private: Key32,
    local_public: Key32,
    dynamic_state: Arc<RwLock<DynamicState>>,
    senders: Vec<SyncSender<ShardTask>>,
    workers: usize,
    queue_rx: HandshakeQueueRx,
    queue_drops: Arc<AtomicU64>,
    gate: Arc<HandshakeGate>,
    udp: Arc<UdpSocket>,
    gate_cookies_sent: Arc<AtomicU64>,
    start: Instant,
) -> JoinHandle<()> {
    thread::spawn(move || loop {
        let task = {
            let guard = match queue_rx.lock() {
                Ok(g) => g,
                Err(_) => break,
            };
            guard.recv()
        };
        let Ok((src, data)) = task else {
            break;
        };
        let now_ms = start.elapsed().as_millis() as u64;
        match gate.precheck(now_ms, src, &data) {
            GateDecision::Drop => {}
            GateDecision::CookieReply {
                sender_index,
                mac1,
                cookie,
            } => match try_create_cookie_reply(&local_public, sender_index, &mac1, &cookie) {
                Ok(reply) => match udp.send_to(&reply.encode(), src) {
                    Ok(_) => {
                        gate_cookies_sent.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(_) => {
                        queue_drops.fetch_add(1, Ordering::Relaxed);
                    }
                },
                Err(_) => {
                    queue_drops.fetch_add(1, Ordering::Relaxed);
                }
            },
            GateDecision::Pass => {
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
        }
    })
}

fn dispatch_udp_to_shard(
    data: &[u8],
    src: SocketAddr,
    workers: usize,
    shard_senders: &[SyncSender<ShardTask>],
    prep_tx: &SyncSender<(SocketAddr, Vec<u8>)>,
    queue_drops: &AtomicU64,
) {
    let Some(&msg_type) = data.first() else {
        return;
    };
    match msg_type {
        1 => {
            if prep_tx.try_send((src, data.to_vec())).is_err() {
                queue_drops.fetch_add(1, Ordering::Relaxed);
            }
        }
        2 if data.len() >= 12 => {
            let idx = u32::from_le_bytes(data[8..12].try_into().unwrap());
            let shard = (idx >> 24) as usize;
            if shard < workers
                && shard_senders[shard]
                    .try_send(ShardTask::Udp {
                        src,
                        data: data.to_vec(),
                    })
                    .is_err()
            {
                queue_drops.fetch_add(1, Ordering::Relaxed);
            }
        }
        3 | 4 if data.len() >= 8 => {
            let idx = u32::from_le_bytes(data[4..8].try_into().unwrap());
            let shard = (idx >> 24) as usize;
            if shard < workers
                && shard_senders[shard]
                    .try_send(ShardTask::Udp {
                        src,
                        data: data.to_vec(),
                    })
                    .is_err()
            {
                queue_drops.fetch_add(1, Ordering::Relaxed);
            }
        }
        _ => {}
    }
}

struct RuntimeThreads {
    stop: Arc<AtomicBool>,
    uapi_stop: Arc<AtomicBool>,
    prep_tx: Option<SyncSender<(SocketAddr, Vec<u8>)>>,
    shard_senders: Vec<SyncSender<ShardTask>>,
    shard_handles: Vec<JoinHandle<()>>,
    prep_handles: Vec<JoinHandle<()>>,
    udp_reader_handles: Vec<JoinHandle<()>>,
    tun_reader_handles: Vec<JoinHandle<()>>,
    uapi_handle: Option<JoinHandle<()>>,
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
            tun_reader_handles: Vec::new(),
            uapi_handle: None,
            joined: false,
        }
    }

    fn shutdown(&mut self) {
        if self.joined {
            return;
        }
        self.joined = true;
        self.stop.store(true, Ordering::SeqCst);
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
        self.prep_tx.take();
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
    }
}

impl Drop for RuntimeThreads {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn event_loop(
    config: RuntimeConfig,
    stop: Arc<AtomicBool>,
    stats_shared: Arc<Mutex<Vec<Stats>>>,
    analytics: AnalyticsHandle,
    queue_drops: Arc<AtomicU64>,
    gate_cookies_sent: Arc<AtomicU64>,
    ready: mpsc::Sender<Result<SocketAddr, String>>,
) -> Result<Stats, String> {
    let analytics_shards = analytics.shard_handles();
    let workers = config.workers.clamp(1, 256);
    let start = Instant::now();
    let local_private = config.private_key;
    let local_public = crate::crypto::public_key(&local_private);

    // Global routing and peer ownership tables for sharding (mutable via UAPI).
    let mut dyn_state = DynamicState {
        route_table: RouteTable::new(),
        peer_owner: HashMap::with_capacity(config.peers.len()),
        peers: Vec::with_capacity(config.peers.len()),
        free_gids: Vec::new(),
    };
    let mut shard_peers: Vec<Vec<RuntimePeer>> = (0..workers).map(|_| Vec::new()).collect();
    let mut shard_global_ids: Vec<Vec<usize>> = (0..workers).map(|_| Vec::new()).collect();
    for (global_idx, peer) in config.peers.iter().cloned().enumerate() {
        let shard = global_idx % workers;
        dyn_state.peer_owner.insert(peer.public_key, global_idx);
        for net in &peer.allowed_ips {
            dyn_state.route_table.insert(net, global_idx);
        }
        dyn_state.peers.push(Some(PeerEntry {
            public_key: peer.public_key,
            preshared_key: peer.preshared_key,
            endpoint: peer.endpoint,
            allowed_ips: peer.allowed_ips.clone(),
            persistent_keepalive_secs: peer.persistent_keepalive_secs,
        }));
        shard_peers[shard].push(peer);
        shard_global_ids[shard].push(global_idx);
    }
    let dynamic_state = Arc::new(RwLock::new(dyn_state));

    type SetupResult = Result<(Vec<Arc<UdpSocket>>, Vec<TunDevice>, NetworkGuard), String>;
    let setup = (|| -> SetupResult {
        let first_udp = bind_udp_reuseport(config.listen)
            .map_err(|e| format!("bind UDP {}: {e}", config.listen))?;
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
        let mut tuns = vec![open_tun_multi(&config.tun_name)?];
        for _ in 1..workers {
            match open_tun_extra_queue(&config.tun_name) {
                Ok(t) => tuns.push(t),
                Err(_) => break,
            }
        }
        let net_guard = NetworkGuard::apply(&config, &config.tun_name)?;
        Ok((udps, tuns, net_guard))
    })();
    let (udps, tuns, mut net_guard) = match setup {
        Ok(v) => v,
        Err(e) => {
            let _ = ready.send(Err(e.clone()));
            return Err(e);
        }
    };
    let local_listen = udps
        .first()
        .and_then(|s| s.local_addr().ok())
        .unwrap_or(config.listen);
    let tun_fd = tuns[0].fd;
    let send_udp_socket = udps[0].clone();

    let peer_metrics: Arc<Mutex<HashMap<usize, UapiPeerMetrics>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let uapi_stop = Arc::new(AtomicBool::new(false));
    let mut threads = RuntimeThreads::new(stop.clone(), uapi_stop.clone());

    // Spawn shard workers.
    for shard in 0..workers {
        let mut engine = Engine::new_sharded(local_private, config.under_load, shard as u8);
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
        let shared = WorkerShared {
            udp: send_udp_socket.clone(),
            tun_fd,
            analytics: analytics_shards[shard].clone(),
            stats_slots: stats_shared.clone(),
            peer_metrics: peer_metrics.clone(),
            queue_drops: queue_drops.clone(),
        };
        let mapping = shard_global_ids[shard].clone();
        let handle = match thread::Builder::new()
            .name(format!("wg-shard-{shard}"))
            .spawn(move || shard_worker(shard, engine, mapping, rx, shared, start))
        {
            Ok(h) => h,
            Err(e) => {
                let _ = ready.send(Err(format!("spawn shard worker: {e}")));
                return Err(format!("spawn shard worker: {e}"));
            }
        };
        threads.shard_senders.push(tx);
        threads.shard_handles.push(handle);
    }

    // Spawn handshake preprocessing workers.
    let gate = Arc::new(HandshakeGate::new(
        local_public,
        config.under_load,
        config.auto_under_load,
        start.elapsed().as_millis() as u64,
    ));
    let (prep_tx, prep_rx) = mpsc::sync_channel::<(SocketAddr, Vec<u8>)>(HANDSHAKE_QUEUE_CAPACITY);
    threads.prep_tx = Some(prep_tx);
    let prep_rx = Arc::new(Mutex::new(prep_rx));
    for _ in 0..workers {
        let senders: Vec<SyncSender<ShardTask>> = threads.shard_senders.clone();
        let handle = spawn_handshake_worker(
            local_private,
            local_public,
            dynamic_state.clone(),
            senders,
            workers,
            prep_rx.clone(),
            queue_drops.clone(),
            gate.clone(),
            send_udp_socket.clone(),
            gate_cookies_sent.clone(),
            start,
        );
        threads.prep_handles.push(handle);
    }

    // Spawn UDP (SO_REUSEPORT) and TUN (multiqueue) reader threads.
    for udp_socket in &udps {
        let senders: Vec<SyncSender<ShardTask>> = threads.shard_senders.clone();
        let prep = threads.prep_tx.as_ref().unwrap().clone();
        let stop_reader = stop.clone();
        let sock = udp_socket.clone();
        let queue_drops_reader = queue_drops.clone();
        let handle = thread::Builder::new()
            .name("wg-udp-reader".to_string())
            .spawn(move || {
                udp_reader_loop(
                    sock,
                    senders,
                    prep,
                    workers,
                    stop_reader,
                    queue_drops_reader,
                )
            })
            .map_err(|e| format!("spawn UDP reader: {e}"))?;
        threads.udp_reader_handles.push(handle);
    }
    for tun_dev in &tuns {
        let senders: Vec<SyncSender<ShardTask>> = threads.shard_senders.clone();
        let state = dynamic_state.clone();
        let stop_reader = stop.clone();
        let fd = tun_dev.fd;
        let queue_drops_reader = queue_drops.clone();
        let handle = thread::Builder::new()
            .name("wg-tun-reader".to_string())
            .spawn(move || {
                tun_reader_loop(fd, senders, state, workers, stop_reader, queue_drops_reader)
            })
            .map_err(|e| format!("spawn TUN reader: {e}"))?;
        threads.tun_reader_handles.push(handle);
    }

    let log_json = std::env::var("WG_LOG_JSON")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    if log_json {
        eprintln!(
            "{{\"ts_ms\":{},\"level\":\"info\",\"event\":\"runtime_start\",\"tun\":\"{}\",\"listen\":\"{}\",\"workers\":{},\"peers\":{}}}",
            start.elapsed().as_millis(),
            config.tun_name.replace('"', ""),
            local_listen,
            workers,
            config.peers.len()
        );
    }
    if let Some(path) = config.uapi_path.clone() {
        let uapi_ctx = UapiContext {
            state: dynamic_state.clone(),
            shard_senders: threads.shard_senders.clone(),
            analytics: analytics.clone(),
            metrics: peer_metrics.clone(),
            workers,
            local_private,
            listen_port: local_listen.port(),
        };
        match spawn_uapi(path, uapi_ctx, uapi_stop.clone()) {
            Ok(h) => threads.uapi_handle = Some(h),
            Err(e) => {
                let _ = ready.send(Err(e.clone()));
                return Err(e);
            }
        }
    }
    let _ = ready.send(Ok(local_listen));

    let mut last_analytics_tick = 0u64;
    while !stop.load(Ordering::Relaxed) {
        thread::sleep(Duration::from_millis(50));
        let now_ms = start.elapsed().as_millis() as u64;
        if now_ms.saturating_sub(last_analytics_tick) >= 1000 {
            last_analytics_tick = now_ms;
            analytics.tick(now_ms);
        }
    }
    // Stop I/O readers, UAPI, handshake workers and shards before cleaning up.
    threads.shutdown();
    net_guard.cleanup();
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
    if log_json {
        eprintln!(
            "{{\"ts_ms\":{},\"level\":\"info\",\"event\":\"runtime_stop\",\"workers\":{},\"handshakes\":{},\"tx_packets\":{},\"rx_packets\":{},\"dropped\":{}}}",
            start.elapsed().as_millis(),
            workers,
            final_stats.handshakes,
            final_stats.tx_packets,
            final_stats.rx_packets,
            final_stats.dropped
        );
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
}

impl Runtime {
    /// Start the tunnel. Returns only after TUN and UDP socket are ready (or with an error).
    pub fn start(config: RuntimeConfig) -> Result<Self, String> {
        let stop = Arc::new(AtomicBool::new(false));
        Self::start_with_stop(config, stop)
    }

    pub fn start_with_stop(config: RuntimeConfig, stop: Arc<AtomicBool>) -> Result<Self, String> {
        let workers = config.workers.clamp(1, 256);
        let stats = Arc::new(Mutex::new(vec![Stats::default(); workers]));
        let peer_keys: Vec<String> = config
            .peers
            .iter()
            .map(|p| crate::encode_key_base64(&p.public_key))
            .collect();
        let analytics = AnalyticsHandle::new(workers, peer_keys);
        let analytics_thread = analytics.clone();
        let queue_drops = Arc::new(AtomicU64::new(0));
        let queue_drops_thread = queue_drops.clone();
        let gate_cookies_sent = Arc::new(AtomicU64::new(0));
        let gate_cookies_thread = gate_cookies_sent.clone();
        let (ready_tx, ready_rx) = mpsc::channel::<Result<SocketAddr, String>>();
        let stop_thread = stop.clone();
        let stats_thread = stats.clone();
        let join = thread::spawn(move || {
            event_loop(
                config,
                stop_thread,
                stats_thread,
                analytics_thread,
                queue_drops_thread,
                gate_cookies_thread,
                ready_tx,
            )
        });
        match ready_rx.recv() {
            Ok(Ok(local_addr)) => Ok(Self {
                stop,
                join: Some(join),
                stats,
                analytics,
                queue_drops,
                gate_cookies_sent,
                local_addr,
            }),
            Ok(Err(e)) => {
                let _ = join.join();
                Err(e)
            }
            Err(_) => match join.join() {
                Ok(Err(e)) => Err(e),
                Ok(Ok(_)) => Err("runtime thread exited during startup".to_string()),
                Err(_) => Err("runtime thread panicked during startup".to_string()),
            },
        }
    }

    pub fn request_stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
    }

    /// Actual bound UDP address (resolves an ephemeral `:0` listen port).
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn is_finished(&self) -> bool {
        self.join.as_ref().map(|j| j.is_finished()).unwrap_or(true)
    }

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

    pub fn analytics(&self) -> AnalyticsSnapshot {
        self.analytics.snapshot()
    }

    pub fn analytics_handle(&self) -> AnalyticsHandle {
        self.analytics.clone()
    }

    pub fn join(mut self) -> Result<Stats, String> {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(j) = self.join.take() {
            match j.join() {
                Ok(r) => r,
                Err(_) => Err("runtime thread panicked".to_string()),
            }
        } else {
            Ok(Stats::default())
        }
    }

    pub fn stop(&mut self) -> Result<Stats, String> {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(j) = self.join.take() {
            match j.join() {
                Ok(r) => r,
                Err(_) => Err("runtime thread panicked".to_string()),
            }
        } else {
            Ok(Stats::default())
        }
    }
}

impl Drop for Runtime {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

/// Wait for a signal flag and stop the runtime cleanly.
pub fn wait_until_stopped(runtime: &mut Runtime, external_stop: &AtomicBool) {
    while !external_stop.load(Ordering::Relaxed) && !runtime.is_finished() {
        thread::sleep(std::time::Duration::from_millis(20));
    }
    let _ = runtime.stop();
}

#[cfg(test)]
mod gate_tests {
    use super::*;
    use crate::crypto::public_key;
    use crate::handshake::{
        compute_mac1, create_cookie_reply, create_initiation, decrypt_cookie_reply,
    };

    fn keys() -> (Key32, Key32, Key32) {
        let c_priv = random_key();
        let c_pub = public_key(&c_priv);
        let s_priv = random_key();
        let s_pub = public_key(&s_priv);
        (c_priv, c_pub, s_pub)
    }

    #[test]
    fn gate_cookie_check_precedes_noise_preprocessing() {
        let (c_priv, c_pub, s_pub) = keys();
        let src: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        let gate = HandshakeGate::new(s_pub, true, false, 0);
        let (_state, init) =
            create_initiation(&c_priv, &c_pub, &s_pub, 123, [1u8; 12], None).unwrap();

        let cookie = match gate.precheck(1000, src, &init) {
            GateDecision::CookieReply {
                sender_index,
                mac1,
                cookie,
            } => {
                assert_eq!(sender_index, 123);
                let reply = create_cookie_reply(&s_pub, sender_index, &mac1, &cookie);
                assert_eq!(decrypt_cookie_reply(&s_pub, &mac1, &reply).unwrap(), cookie);
                cookie
            }
            _ => panic!("expected cookie reply"),
        };

        // Even a corrupt Noise body with a valid MAC1 gets a cookie reply
        // before any expensive process_initiation call.
        let mut bad = init.clone();
        bad[40] ^= 0xff;
        let m1 = compute_mac1(&s_pub, &bad[..MAC1_OFFSET_INIT]);
        bad[MAC1_OFFSET_INIT..MAC1_OFFSET_INIT + 16].copy_from_slice(&m1);
        bad[MAC2_OFFSET_INIT..MAC2_OFFSET_INIT + 16].copy_from_slice(&[0u8; 16]);
        assert!(matches!(
            gate.precheck(1001, src, &bad),
            GateDecision::CookieReply { .. }
        ));

        let (_state2, init2) =
            create_initiation(&c_priv, &c_pub, &s_pub, 124, [2u8; 12], Some(&cookie)).unwrap();
        assert!(matches!(
            gate.precheck(1002, src, &init2),
            GateDecision::Pass
        ));

        let mut bad_mac1 = init.clone();
        bad_mac1[10] ^= 1;
        assert!(matches!(
            gate.precheck(1003, src, &bad_mac1),
            GateDecision::Drop
        ));
    }

    #[test]
    fn gate_auto_under_load_switches_to_cookies() {
        let (c_priv, c_pub, s_pub) = keys();
        let src: SocketAddr = "127.0.0.1:41000".parse().unwrap();
        let gate = HandshakeGate::new(s_pub, false, true, 0);
        for i in 0..100u32 {
            let ts = [i as u8; 12];
            let (_state, init) =
                create_initiation(&c_priv, &c_pub, &s_pub, i + 1, ts, None).unwrap();
            assert!(
                matches!(gate.precheck(200, src, &init), GateDecision::Pass),
                "attempt {i} unexpectedly got cookie reply"
            );
        }
        let (_state, init) =
            create_initiation(&c_priv, &c_pub, &s_pub, 999, [9u8; 12], None).unwrap();
        assert!(matches!(
            gate.precheck(200, src, &init),
            GateDecision::CookieReply { .. }
        ));
    }
}

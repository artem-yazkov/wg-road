//! Runtime workers: shards, handshake pool, gate, reader threads and event loop.

use super::handshake::{HandshakeFrontend, HandshakeGate, HandshakeQueue};
use super::io::{
    bind_udp_reuseport, open_tun_extra_queue, open_tun_multi, recv_batch_with, send_batch,
    write_tun, TunDevice,
};
use super::network::{acquire_tun_role, helper_socket_path, NetworkGuard, TunRole};
use super::uapi::{
    merge_config_with_persisted, peer_entry_from_runtime, persistent_state_path,
    runtime_peer_from_entry, spawn_uapi, DynamicState, PeerEntry, PeerMetricsStore,
    PersistentPeers, ShardTask, UapiContext, UapiPeerMetrics,
};
use super::{AnalyticsHandle, RuntimeConfig, RuntimePeer};
use crate::constants::*;
use crate::crypto::Key32;
use crate::engine::{ip_destination, ip_source, Action, Engine, PeerConfig, Stats};
use crate::handshake::process_initiation;
use crate::ipnet::RouteTable;
use crate::tcp::{AnalyticsShard, AnalyticsSnapshot, TcpPacket, TrafficStats};
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, UdpSocket};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

#[allow(clippy::too_many_arguments)]
const UDP_RECV_BATCH_SIZE: usize = 8;

/// Spawn a worker thread and turn a panic into a logged, supervised runtime
/// failure instead of silently blackholing a shard.
fn spawn_guarded<F>(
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

fn udp_reader_loop(
    udp: Arc<UdpSocket>,
    shard_senders: Vec<SyncSender<ShardTask>>,
    workers: usize,
    stop: Arc<AtomicBool>,
    queue_drops: Arc<AtomicU64>,
    frontend: Arc<HandshakeFrontend>,
    start: Instant,
) {
    let fd = udp.as_raw_fd();
    // Reuse large packet buffers across recvmmsg calls instead of allocating
    // and zeroing ~4 MiB on every receive iteration.
    let mut recv_bufs: Vec<Vec<u8>> = (0..UDP_RECV_BATCH_SIZE).map(|_| vec![0u8; 65535]).collect();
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
            if stop.load(Ordering::Relaxed) {
                break;
            }
            let batch = recv_batch_with(&udp, &mut recv_bufs);
            if batch.is_empty() {
                break;
            }
            let got = batch.len();
            for (src, data) in batch {
                dispatch_udp_to_shard(
                    &data,
                    src,
                    workers,
                    &shard_senders,
                    &queue_drops,
                    &frontend,
                    start,
                );
            }
            if got < UDP_RECV_BATCH_SIZE {
                break;
            }
        }
    }
}

fn dispatch_tun_packet(
    pkt: &[u8],
    shard_senders: &[SyncSender<ShardTask>],
    dynamic_state: &RwLock<DynamicState>,
    workers: usize,
    queue_drops: &AtomicU64,
) {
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
            if stop.load(Ordering::Relaxed) {
                break;
            }
            let n = unsafe { libc::read(tun_fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
            match n {
                1.. => {
                    dispatch_tun_packet(
                        &buf[..n as usize],
                        &shard_senders,
                        &dynamic_state,
                        workers,
                        &queue_drops,
                    );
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

const HELPER_MAX_FRAME: usize = 65535;

fn helper_connection_loop(
    mut stream: UnixStream,
    dynamic_state: Arc<RwLock<DynamicState>>,
    shard_senders: Vec<SyncSender<ShardTask>>,
    workers: usize,
    stop: Arc<AtomicBool>,
    queue_drops: Arc<AtomicU64>,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_millis(100)));
    let mut buf = Vec::new();
    loop {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        let mut hdr = [0u8; 2];
        let mut got = 0usize;
        let mut closed = false;
        while got < 2 {
            if stop.load(Ordering::Relaxed) {
                return;
            }
            match stream.read(&mut hdr[got..]) {
                Ok(0) => {
                    closed = true;
                    break;
                }
                Ok(n) => got += n,
                Err(e)
                    if e.kind() == io::ErrorKind::Interrupted
                        || e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut =>
                {
                    continue;
                }
                Err(_) => {
                    closed = true;
                    break;
                }
            }
        }
        if closed {
            break;
        }
        let len = u16::from_be_bytes(hdr) as usize;
        if len == 0 || len > HELPER_MAX_FRAME {
            break;
        }
        buf.resize(len, 0);
        let mut have = 0usize;
        while have < len {
            if stop.load(Ordering::Relaxed) {
                return;
            }
            match stream.read(&mut buf[have..]) {
                Ok(0) => {
                    closed = true;
                    break;
                }
                Ok(n) => have += n,
                Err(e)
                    if e.kind() == io::ErrorKind::Interrupted
                        || e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut =>
                {
                    continue;
                }
                Err(_) => {
                    closed = true;
                    break;
                }
            }
        }
        if closed || have != len {
            break;
        }
        dispatch_tun_packet(&buf, &shard_senders, &dynamic_state, workers, &queue_drops);
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_helper_server(
    path: String,
    dynamic_state: Arc<RwLock<DynamicState>>,
    shard_senders: Vec<SyncSender<ShardTask>>,
    workers: usize,
    stop: Arc<AtomicBool>,
    panicked: Arc<AtomicBool>,
    ready: Option<Arc<AtomicBool>>,
    queue_drops: Arc<AtomicU64>,
) -> Result<JoinHandle<()>, String> {
    super::paths::ensure_runtime_dir()
        .map_err(|e| format!("prepare TUN helper runtime dir: {e}"))?;
    if Path::new(&path).exists() {
        let _ = std::fs::remove_file(&path);
    }
    let listener = UnixListener::bind(&path).map_err(|e| format!("bind TUN helper {path}: {e}"))?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("chmod TUN helper {path}: {e}"))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("TUN helper nonblocking: {e}"))?;
    let guard_stop = stop.clone();
    let handle = spawn_guarded("wg-tun-helper", guard_stop, panicked, ready, move || {
        let mut handlers: Vec<JoinHandle<()>> = Vec::new();
        let listener_fd = listener.as_raw_fd();
        while !stop.load(Ordering::Relaxed) {
            let mut pfd = libc::pollfd {
                fd: listener_fd,
                events: libc::POLLIN,
                revents: 0,
            };
            let ready = unsafe { libc::poll(&mut pfd, 1, 100) };
            let mut i = 0;
            while i < handlers.len() {
                if handlers[i].is_finished() {
                    let h = handlers.swap_remove(i);
                    let _ = h.join();
                } else {
                    i += 1;
                }
            }
            if ready <= 0 {
                continue;
            }
            loop {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let st = dynamic_state.clone();
                        let senders = shard_senders.clone();
                        let stop_h = stop.clone();
                        let drops = queue_drops.clone();
                        if let Ok(h) = thread::Builder::new()
                            .name("wg-tun-helper-conn".to_string())
                            .spawn(move || {
                                helper_connection_loop(stream, st, senders, workers, stop_h, drops);
                            })
                        {
                            handlers.push(h);
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        }
        for h in handlers {
            let _ = h.join();
        }
        let _ = std::fs::remove_file(&path);
    })
    .map_err(|e| format!("spawn TUN helper server: {e}"))?;
    Ok(handle)
}

fn secondary_setup(tun_name: &str, stop: &AtomicBool) -> Result<(TunDevice, UnixStream), String> {
    let tun = open_tun_multi(tun_name)?;
    let path = helper_socket_path(tun_name);
    let deadline = Instant::now() + Duration::from_secs(10);
    let stream = loop {
        match UnixStream::connect(&path) {
            Ok(s) => break s,
            Err(e) => {
                if stop.load(Ordering::Relaxed) {
                    return Err("secondary helper stopped while connecting".to_string());
                }
                if Instant::now() >= deadline {
                    return Err(format!(
                        "connect primary TUN helper {path}: {e} (is the primary still running?)"
                    ));
                }
                thread::sleep(Duration::from_millis(50));
            }
        }
    };
    Ok((tun, stream))
}

fn run_secondary_loop(
    tun: TunDevice,
    mut stream: UnixStream,
    stop: Arc<AtomicBool>,
) -> Result<Stats, String> {
    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
    let mut buf = vec![0u8; 65536];
    while !stop.load(Ordering::Relaxed) {
        let mut pfds = [
            libc::pollfd {
                fd: tun.fd,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: stream.as_raw_fd(),
                events: libc::POLLIN | libc::POLLHUP | libc::POLLERR,
                revents: 0,
            },
        ];
        let r = unsafe { libc::poll(pfds.as_mut_ptr(), 2, 100) };
        if r < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if r == 0 {
            continue;
        }
        if pfds[1].revents & (libc::POLLHUP | libc::POLLERR | libc::POLLIN) != 0 {
            let mut probe = [0u8; 1];
            match stream.read(&mut probe) {
                Ok(0) => {
                    super::log::event("warn", "primary_disconnected", "\"role\":\"secondary\"");
                    return Ok(Stats::default());
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(_) => return Ok(Stats::default()),
                Ok(_) => {}
            }
        }
        if pfds[0].revents & libc::POLLIN == 0 {
            continue;
        }
        loop {
            if stop.load(Ordering::Relaxed) {
                return Ok(Stats::default());
            }
            let n = unsafe { libc::read(tun.fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
            match n {
                1.. => {
                    let len = (n as u16).to_be_bytes();
                    if stream.write_all(&len).is_err()
                        || stream.write_all(&buf[..n as usize]).is_err()
                    {
                        super::log::event("warn", "primary_disconnected", "\"role\":\"secondary\"");
                        return Ok(Stats::default());
                    }
                }
                0 => return Ok(Stats::default()),
                _ => match io::Error::last_os_error().kind() {
                    io::ErrorKind::WouldBlock => break,
                    io::ErrorKind::Interrupted => continue,
                    _ => return Ok(Stats::default()),
                },
            }
        }
    }
    Ok(Stats::default())
}

struct WorkerShared {
    udp: Arc<UdpSocket>,
    tun_fd: RawFd,
    analytics: Arc<Mutex<AnalyticsShard>>,
    stats_slots: Arc<Mutex<Vec<Stats>>>,
    peer_metrics: Arc<PeerMetricsStore>,
    queue_drops: Arc<AtomicU64>,
    engine_drops: Arc<AtomicU64>,
    state: Arc<RwLock<DynamicState>>,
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
    let mut prev_handshakes = 0u64;
    let mut prev_dropped = 0u64;
    let mut published_dropped = 0u64;
    let mut actions: Vec<Action> = Vec::new();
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
            Ok(ShardTask::Barrier { reply }) => {
                let _ = reply.send(());
            }
            Ok(ShardTask::Tun { packet }) => {
                let _ = engine.send_ip_packet(now_ms, &packet, &mut actions);
            }
            Ok(ShardTask::AddPeer { global_id, peer }) => {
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
            Ok(ShardTask::UpdatePeer { global_id, peer }) => {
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
            Ok(ShardTask::RemovePeer { global_id }) => {
                if let Some(local_idx) = global_to_local.remove(&global_id) {
                    let _ = engine.remove_peer(local_idx);
                    peer_traffic.remove(&local_idx);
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
        type SendMeta = Option<(usize, usize, usize, Option<TcpPacket>)>;
        let mut send_meta: Vec<SendMeta> = Vec::new();
        let mut analytics_events: Vec<(usize, TcpPacket)> = Vec::new();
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
                                    analytics_events.push((global_peer, tcp));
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
            let sent = send_batch(shared.udp.as_raw_fd(), &udp_batch);
            let dropped = udp_batch.len().saturating_sub(sent);
            if dropped > 0 {
                shared
                    .queue_drops
                    .fetch_add(dropped as u64, Ordering::Relaxed);
            }
            for (local_peer, global_peer, plaintext_len, tcp) in
                send_meta.into_iter().take(sent).flatten()
            {
                let traffic = peer_traffic.entry(local_peer).or_default();
                traffic.tx_packets += 1;
                traffic.tx_bytes += plaintext_len as u64;
                if let Some(tcp) = tcp {
                    analytics_events.push((global_peer, tcp));
                }
            }
        }
        if !analytics_events.is_empty() {
            if let Ok(mut a) = shared.analytics.lock() {
                for (global_peer, packet) in &analytics_events {
                    a.observe_parsed(*global_peer, packet, now_ms);
                }
            }
        }
        {
            let st = engine.stats();
            if st.handshakes != prev_handshakes {
                super::log::event(
                    "info",
                    "handshake_completed",
                    &format!("\"shard\":{shard_id},\"handshakes\":{}", st.handshakes),
                );
                prev_handshakes = st.handshakes;
            }
            if st.dropped != prev_dropped {
                super::log::event(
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
fn spawn_handshake_worker(
    local_private: Zeroizing<Key32>,
    local_public: Key32,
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

fn dispatch_udp_to_shard(
    data: &[u8],
    src: SocketAddr,
    workers: usize,
    shard_senders: &[SyncSender<ShardTask>],
    queue_drops: &AtomicU64,
    frontend: &HandshakeFrontend,
    start: Instant,
) {
    let Some(&msg_type) = data.first() else {
        return;
    };
    match msg_type {
        1 => {
            let now_ms = start.elapsed().as_millis() as u64;
            frontend.handle_initiation(src, data, now_ms, queue_drops);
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
    prep_tx: Option<Arc<HandshakeQueue>>,
    shard_senders: Vec<SyncSender<ShardTask>>,
    shard_handles: Vec<JoinHandle<()>>,
    prep_handles: Vec<JoinHandle<()>>,
    udp_reader_handles: Vec<JoinHandle<()>>,
    tun_reader_handles: Vec<JoinHandle<()>>,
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
            tun_reader_handles: Vec::new(),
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
    let local_public = crate::crypto::public_key(&local_private);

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
    let persist_path = persistent_state_path(&config.tun_name);
    let base_entries: Vec<PeerEntry> = config.peers.iter().map(peer_entry_from_runtime).collect();
    let base_peers: Arc<HashMap<Key32, PeerEntry>> = Arc::new(
        base_entries
            .iter()
            .cloned()
            .map(|e| (e.public_key, e))
            .collect(),
    );
    let persisted = match PersistentPeers::load(&persist_path) {
        Ok(p) => p,
        Err(e) => {
            super::log::event(
                "error",
                "peer_state_load_failed",
                &format!("\"error\":\"{}\"", super::log::json_escape(&e)),
            );
            PersistentPeers::default()
        }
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

    type SetupResult = Result<(Vec<Arc<UdpSocket>>, Vec<TunDevice>, NetworkGuard), String>;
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
        let mut tuns = vec![open_tun_multi(&config.tun_name)?];
        for _ in 1..workers {
            match open_tun_extra_queue(&config.tun_name) {
                Ok(t) => tuns.push(t),
                Err(_) => break,
            }
        }
        let net_guard = NetworkGuard::apply(&config, &config.tun_name, lock)?;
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

    let peer_metrics = Arc::new(PeerMetricsStore::new(workers));
    let uapi_stop = Arc::new(AtomicBool::new(false));
    let mut threads = RuntimeThreads::new(stop.clone(), uapi_stop.clone());

    // Spawn shard workers.
    for shard in 0..workers {
        let mut engine = match Engine::new_sharded(*local_private, false, shard as u8) {
            Ok(engine) => engine,
            Err(e) => {
                let _ = ready.send(Err(format!("create engine: {e:?}")));
                return Err(format!("create engine: {e:?}"));
            }
        };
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

    // Spawn handshake preprocessing workers.
    let gate = match HandshakeGate::new(
        local_public,
        config.under_load,
        config.auto_under_load,
        start.elapsed().as_millis() as u64,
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
    for _ in 0..workers {
        let senders: Vec<SyncSender<ShardTask>> = threads.shard_senders.clone();
        let handle = spawn_handshake_worker(
            Zeroizing::new(*local_private),
            local_public,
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
    for udp_socket in &udps {
        let senders: Vec<SyncSender<ShardTask>> = threads.shard_senders.clone();
        let stop_reader = stop.clone();
        let sock = udp_socket.clone();
        let queue_drops_reader = queue_drops.clone();
        let frontend = Arc::new(HandshakeFrontend::new(
            gate.clone(),
            prep_queue.clone(),
            udp_socket.clone(),
            gate_cookies_sent.clone(),
        ));
        let handle = spawn_guarded(
            "wg-udp-reader",
            stop_reader.clone(),
            panicked.clone(),
            Some(ready_flag.clone()),
            move || {
                udp_reader_loop(
                    sock,
                    senders,
                    workers,
                    stop_reader,
                    queue_drops_reader,
                    frontend,
                    start,
                )
            },
        )
        .map_err(|e| format!("spawn UDP reader: {e}"))?;
        threads.udp_reader_handles.push(handle);
    }
    for tun_dev in &tuns {
        let senders: Vec<SyncSender<ShardTask>> = threads.shard_senders.clone();
        let state = dynamic_state.clone();
        let stop_reader = stop.clone();
        let fd = tun_dev.fd;
        let queue_drops_reader = queue_drops.clone();
        let handle = spawn_guarded(
            "wg-tun-reader",
            stop_reader.clone(),
            panicked.clone(),
            Some(ready_flag.clone()),
            move || tun_reader_loop(fd, senders, state, workers, stop_reader, queue_drops_reader),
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
    if let Some(path) = config.uapi_path.clone() {
        let uapi_ctx = UapiContext {
            state: dynamic_state.clone(),
            shard_senders: threads.shard_senders.clone(),
            analytics: analytics.clone(),
            metrics: peer_metrics.clone(),
            workers,
            local_private: *local_private,
            listen_port: local_listen.port(),
            op_lock: Arc::new(Mutex::new(())),
            persist_path: Some(persist_path),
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

    pub fn is_finished(&self) -> bool {
        self.join.as_ref().map(|j| j.is_finished()).unwrap_or(true)
    }

    /// Runtime readiness: false while stopping or after a supervised worker panic.
    pub fn is_ready(&self) -> bool {
        self.analytics.is_ready()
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

#[cfg(test)]
mod guard_tests {
    use super::*;

    #[test]
    fn spawn_guarded_turns_panic_into_supervised_failure() {
        let stop = Arc::new(AtomicBool::new(false));
        let panicked = Arc::new(AtomicBool::new(false));
        let ready = Arc::new(AtomicBool::new(true));
        let handle = spawn_guarded(
            "wg-test-panic",
            stop.clone(),
            panicked.clone(),
            Some(ready.clone()),
            || {
                panic!("intentional test panic");
            },
        )
        .unwrap();
        handle.join().unwrap();
        assert!(panicked.load(Ordering::SeqCst));
        assert!(stop.load(Ordering::SeqCst));
        assert!(!ready.load(Ordering::SeqCst));
    }

    #[test]
    fn spawn_guarded_normal_exit_does_not_mark_panic() {
        let stop = Arc::new(AtomicBool::new(false));
        let panicked = Arc::new(AtomicBool::new(false));
        let handle = spawn_guarded("wg-test-ok", stop.clone(), panicked.clone(), None, || {
            let _ = 1 + 1;
        })
        .unwrap();
        handle.join().unwrap();
        assert!(!panicked.load(Ordering::SeqCst));
        assert!(!stop.load(Ordering::SeqCst));
    }
}

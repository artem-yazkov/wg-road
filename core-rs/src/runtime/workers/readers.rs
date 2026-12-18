//! UDP/TUN reader threads, helper socket server and secondary TUN-queue loop.

use super::super::handshake::{HandshakeFrontend, HandshakeGate, HandshakeQueue};
use super::super::io::{
    open_tun_multi, read_tun_direct, recv_batch_msgs, RecvBatchScratch, TunDevice,
};
use super::super::network::helper_socket_path;
use super::super::uapi::{DynamicState, ShardTask};
use super::pool::PacketPool;
use super::rx_lanes::{RxBatch, RxDatagram, RxLanes};
use super::spawn_guarded;
use super::tuning;
use super::tx_lanes::{TxContext, TxCryptoBatch, TxItem};
use crate::engine::{ip_destination, Stats};
use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, UdpSocket};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::SyncSender;
use std::sync::{Arc, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const UDP_RECV_BATCH_SIZE: usize = 64;
const TUN_READ_BATCH_SIZE: usize = 64;

fn udp_shard_for(data: &[u8], workers: usize) -> Option<usize> {
    let &msg_type = data.first()?;
    match msg_type {
        2 if data.len() >= 12 => {
            let idx = u32::from_le_bytes(data[8..12].try_into().unwrap());
            let shard = (idx >> 24) as usize;
            (shard < workers).then_some(shard)
        }
        3 | 4 if data.len() >= 8 => {
            let idx = u32::from_le_bytes(data[4..8].try_into().unwrap());
            let shard = (idx >> 24) as usize;
            (shard < workers).then_some(shard)
        }
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn dispatch_udp_buf(
    data: &[u8],
    src: SocketAddr,
    outer_tos: u8,
    workers: usize,
    batches: &mut [Vec<(SocketAddr, Vec<u8>, u8)>],
    free_bufs: &mut Vec<Vec<u8>>,
    queue_drops: &AtomicU64,
    frontend: &HandshakeFrontend,
    start: Instant,
) {
    let Some(&msg_type) = data.first() else {
        return;
    };
    if msg_type == 1 {
        let now_ms = start.elapsed().as_millis() as u64;
        frontend.handle_initiation(src, data, now_ms, queue_drops);
        return;
    }
    if let Some(shard) = udp_shard_for(data, workers) {
        if shard < batches.len() {
            let mut buf = free_bufs.pop().unwrap_or_default();
            buf.clear();
            buf.extend_from_slice(data);
            batches[shard].push((src, buf, outer_tos));
        }
    }
}

pub(super) fn flush_udp_batches(
    batches: &mut [Vec<(SocketAddr, Vec<u8>, u8)>],
    shard_senders: &[SyncSender<ShardTask>],
    queue_drops: &AtomicU64,
) {
    for (shard, items) in batches.iter_mut().enumerate() {
        if items.is_empty() {
            continue;
        }
        let batch = std::mem::take(items);
        let dropped = batch.len() as u64;
        if let Some(tx) = shard_senders.get(shard) {
            if tx.try_send(ShardTask::UdpBatch { items: batch }).is_err() {
                queue_drops.fetch_add(dropped, Ordering::Relaxed);
            }
        } else {
            queue_drops.fetch_add(dropped, Ordering::Relaxed);
        }
        *items = Vec::with_capacity(UDP_RECV_BATCH_SIZE);
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn udp_reader_loop(
    udp: Arc<UdpSocket>,
    packet_pool: Arc<PacketPool>,
    rx_lanes: Arc<RxLanes>,
    shard_senders: Vec<SyncSender<ShardTask>>,
    workers: usize,
    stop: Arc<AtomicBool>,
    queue_drops: Arc<AtomicU64>,
    frontend: Arc<HandshakeFrontend>,
    start: Instant,
) {
    let fd = udp.as_raw_fd();
    const UDP_DATAGRAM_MAX: usize = 65535;
    // Buffers whose spare capacity is handed directly to recvmmsg; the
    // received Vec is then moved into the RX lane without copying.
    let mut recv_bufs: Vec<Vec<u8>> = (0..UDP_RECV_BATCH_SIZE)
        .map(|_| Vec::with_capacity(UDP_DATAGRAM_MAX))
        .collect();
    let mut recv_scratch = RecvBatchScratch::new(UDP_RECV_BATCH_SIZE);
    let mut recv_msgs = Vec::with_capacity(UDP_RECV_BATCH_SIZE);
    let mut shard_batches: Vec<Vec<(SocketAddr, Vec<u8>, u8)>> = (0..workers)
        .map(|_| Vec::with_capacity(UDP_RECV_BATCH_SIZE))
        .collect();
    let rx_lane_count = rx_lanes.lane_count();
    let mut rx_batches: Vec<Vec<RxDatagram>> = (0..rx_lane_count)
        .map(|_| Vec::with_capacity(UDP_RECV_BATCH_SIZE))
        .collect();
    let mut free_large: Vec<Vec<u8>> = Vec::with_capacity(256);
    let mut free_bufs: Vec<Vec<u8>> = Vec::with_capacity(64);
    while !stop.load(Ordering::Relaxed) {
        if free_large.len() < UDP_RECV_BATCH_SIZE * 2 {
            for mut buf in packet_pool.take_batch(64) {
                if buf.capacity() >= UDP_DATAGRAM_MAX {
                    buf.clear();
                    free_large.push(buf);
                }
            }
        }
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
            let got = recv_batch_msgs(&mut recv_scratch, &udp, &mut recv_bufs, &mut recv_msgs);
            if got == 0 {
                break;
            }
            for msg in recv_msgs.drain(..) {
                let buf = std::mem::take(&mut recv_bufs[msg.buf_idx]);
                recv_bufs[msg.buf_idx] = free_large
                    .pop()
                    .unwrap_or_else(|| Vec::with_capacity(UDP_DATAGRAM_MAX));
                if msg.len == 0 || msg.len > buf.len() {
                    free_large.push(buf);
                    continue;
                }
                if buf[0] == 4 && rx_lanes.lane_count() > 0 {
                    let lane = rx_lanes.lane_for_datagram(&buf[..msg.len]);
                    if let Some(items) = rx_batches.get_mut(lane) {
                        items.push(RxDatagram {
                            src: msg.src,
                            buf,
                            len: msg.len,
                            gso: msg.gso,
                            tos: msg.tos,
                        });
                    } else {
                        queue_drops.fetch_add(1, Ordering::Relaxed);
                        free_large.push(buf);
                    }
                } else {
                    let mut off = 0usize;
                    while off < msg.len {
                        let seg_len = if msg.gso > 0 {
                            msg.gso.min(msg.len - off)
                        } else {
                            msg.len - off
                        };
                        dispatch_udp_buf(
                            &buf[off..off + seg_len],
                            msg.src,
                            msg.tos,
                            workers,
                            &mut shard_batches,
                            &mut free_bufs,
                            &queue_drops,
                            &frontend,
                            start,
                        );
                        off += seg_len;
                        if msg.gso == 0 {
                            break;
                        }
                    }
                    free_large.push(buf);
                }
            }
            flush_udp_batches(&mut shard_batches, &shard_senders, &queue_drops);
            for (lane, items) in rx_batches.iter_mut().enumerate() {
                if !items.is_empty() {
                    let batch_items = std::mem::take(items);
                    rx_lanes.send_batch(lane, RxBatch { items: batch_items }, &queue_drops);
                    *items = Vec::with_capacity(UDP_RECV_BATCH_SIZE);
                }
            }
            if got < UDP_RECV_BATCH_SIZE {
                break;
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn spawn_udp_reader(
    sock: Arc<UdpSocket>,
    packet_pool: Arc<PacketPool>,
    rx_lanes: Arc<RxLanes>,
    gate: Arc<HandshakeGate>,
    prep_queue: Arc<HandshakeQueue>,
    senders: Vec<SyncSender<ShardTask>>,
    workers: usize,
    global_stop: Arc<AtomicBool>,
    panicked: Arc<AtomicBool>,
    ready: Option<Arc<AtomicBool>>,
    queue_drops: Arc<AtomicU64>,
    gate_cookies_sent: Arc<AtomicU64>,
    start: Instant,
) -> io::Result<(JoinHandle<()>, Arc<AtomicBool>)> {
    let stop_reader = Arc::new(AtomicBool::new(false));
    let stop_loop = stop_reader.clone();
    let sock_loop = sock.clone();
    let frontend = Arc::new(HandshakeFrontend::new(
        gate,
        prep_queue,
        sock,
        gate_cookies_sent,
    ));
    let handle = spawn_guarded("wg-udp-reader", global_stop, panicked, ready, move || {
        udp_reader_loop(
            sock_loop,
            packet_pool,
            rx_lanes,
            senders,
            workers,
            stop_loop,
            queue_drops,
            frontend,
            start,
        )
    })?;
    Ok((handle, stop_reader))
}

pub(super) fn dispatch_tun_packet(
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

pub(super) fn tun_reader_loop(
    tun_fd: RawFd,
    vnet_hdr: bool,
    tx: Arc<TxContext>,
    dynamic_state: Arc<RwLock<DynamicState>>,
    packet_pool: Arc<PacketPool>,
    stop: Arc<AtomicBool>,
) {
    let mut read_packets: Vec<(Vec<u8>, usize, usize)> = Vec::with_capacity(TUN_READ_BATCH_SIZE);
    let mut free_pkts: Vec<Vec<u8>> = Vec::with_capacity(TUN_READ_BATCH_SIZE * 2);
    let mut tx_items: Vec<TxItem> = Vec::with_capacity(256);
    let mut tx_scratch = tx.scratch();
    let pipeline_depth = tuning::tx_pipeline_depth();
    let mut in_flight: VecDeque<TxCryptoBatch> = VecDeque::new();
    while !stop.load(Ordering::Relaxed) {
        let mut pfd = libc::pollfd {
            fd: tun_fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let r = unsafe { libc::poll(&mut pfd, 1, 100) };
        if r < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            stop.store(true, Ordering::SeqCst);
            break;
        }
        if r == 0 {
            continue;
        }
        loop {
            if stop.load(Ordering::Relaxed) {
                break;
            }
            let mut read_any = false;
            let mut would_block = false;
            let mut fatal = false;
            for _ in 0..TUN_READ_BATCH_SIZE {
                read_packets.clear();
                if free_pkts.len() < TUN_READ_BATCH_SIZE * 2 {
                    free_pkts.extend(packet_pool.take_batch(128));
                }
                match read_tun_direct(tun_fd, vnet_hdr, &mut free_pkts, &mut read_packets) {
                    Ok(0) => {
                        stop.store(true, Ordering::SeqCst);
                        fatal = true;
                        break;
                    }
                    Ok(_) => {
                        read_any = true;
                        let state_guard = dynamic_state.read().ok();
                        let state_ref = state_guard.as_deref();
                        let mut cached_dst = None;
                        let mut cached_peer = None;
                        for (pkt_buf, start, len) in read_packets.drain(..) {
                            let slice = &pkt_buf[start..start + len];
                            let dst = ip_destination(slice);
                            let global_peer = if dst == cached_dst {
                                cached_peer
                            } else {
                                cached_dst = dst;
                                cached_peer = dst.and_then(|dst| {
                                    state_ref.and_then(|st| st.route_table.lookup(dst))
                                });
                                cached_peer
                            };
                            match global_peer {
                                Some(global_peer) => tx_items.push(TxItem {
                                    peer_global: global_peer,
                                    packet: pkt_buf,
                                    start,
                                    len,
                                }),
                                None => free_pkts.push(pkt_buf),
                            }
                        }
                    }
                    Err(err) => match err.kind() {
                        io::ErrorKind::WouldBlock => {
                            would_block = true;
                            break;
                        }
                        io::ErrorKind::Interrupted => {
                            read_any = true;
                            continue;
                        }
                        _ => {
                            stop.store(true, Ordering::SeqCst);
                            fatal = true;
                            break;
                        }
                    },
                }
                if tx_items.len() >= 256 {
                    let items = std::mem::take(&mut tx_items);
                    if let Some(batch) = tx.prepare_batch(items, &mut tx_scratch) {
                        in_flight.push_back(batch);
                        while in_flight.len() > pipeline_depth {
                            if let Some(oldest) = in_flight.pop_front() {
                                tx.complete_batch(oldest, &mut tx_scratch);
                            }
                        }
                    }
                    tx_items = Vec::with_capacity(256);
                }
            }
            if !tx_items.is_empty() && (would_block || fatal) {
                let items = std::mem::take(&mut tx_items);
                if let Some(batch) = tx.prepare_batch(items, &mut tx_scratch) {
                    in_flight.push_back(batch);
                    while in_flight.len() > pipeline_depth {
                        if let Some(oldest) = in_flight.pop_front() {
                            tx.complete_batch(oldest, &mut tx_scratch);
                        }
                    }
                }
                tx_items = Vec::with_capacity(256);
            }
            if fatal {
                break;
            }
            if would_block {
                while let Some(batch) = in_flight.pop_front() {
                    tx.complete_batch(batch, &mut tx_scratch);
                }
                break;
            }
            if !read_any {
                break;
            }
        }
    }
    while let Some(batch) = in_flight.pop_front() {
        tx.complete_batch(batch, &mut tx_scratch);
    }
}

const HELPER_MAX_FRAME: usize = 65535;

pub(super) fn helper_connection_loop(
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
pub(super) fn spawn_helper_server(
    path: String,
    dynamic_state: Arc<RwLock<DynamicState>>,
    shard_senders: Vec<SyncSender<ShardTask>>,
    workers: usize,
    stop: Arc<AtomicBool>,
    panicked: Arc<AtomicBool>,
    ready: Option<Arc<AtomicBool>>,
    queue_drops: Arc<AtomicU64>,
) -> Result<JoinHandle<()>, String> {
    super::super::paths::ensure_runtime_dir()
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

pub(super) fn secondary_setup(
    tun_name: &str,
    stop: &AtomicBool,
) -> Result<(TunDevice, UnixStream), String> {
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

pub(super) fn run_secondary_loop(
    tun: TunDevice,
    mut stream: UnixStream,
    stop: Arc<AtomicBool>,
) -> Result<Stats, String> {
    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
    let vnet_hdr = tun.vnet_hdr;
    let mut packets: Vec<(Vec<u8>, usize, usize)> = Vec::new();
    let mut free_pkts: Vec<Vec<u8>> = Vec::new();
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
                    super::super::log::event(
                        "warn",
                        "primary_disconnected",
                        "\"role\":\"secondary\"",
                    );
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
            packets.clear();
            match read_tun_direct(tun.fd, vnet_hdr, &mut free_pkts, &mut packets) {
                Ok(0) => return Ok(Stats::default()),
                Ok(_) => {
                    for (pkt_buf, pkt_start, pkt_len) in packets.drain(..) {
                        let pkt = &pkt_buf[pkt_start..pkt_start + pkt_len];
                        if pkt.len() > u16::MAX as usize {
                            free_pkts.push(pkt_buf);
                            continue;
                        }
                        let len = (pkt.len() as u16).to_be_bytes();
                        let ok = stream.write_all(&len).is_ok() && stream.write_all(pkt).is_ok();
                        free_pkts.push(pkt_buf);
                        if !ok {
                            super::super::log::event(
                                "warn",
                                "primary_disconnected",
                                "\"role\":\"secondary\"",
                            );
                            return Ok(Stats::default());
                        }
                    }
                }
                Err(err) => match err.kind() {
                    io::ErrorKind::WouldBlock => break,
                    io::ErrorKind::Interrupted => continue,
                    _ => return Ok(Stats::default()),
                },
            }
        }
    }
    Ok(Stats::default())
}

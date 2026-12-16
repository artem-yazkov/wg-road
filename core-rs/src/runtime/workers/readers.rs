//! UDP/TUN reader threads, helper socket server and secondary TUN-queue loop.

use super::super::handshake::{HandshakeFrontend, HandshakeGate, HandshakeQueue};
use super::super::io::{open_tun_multi, recv_batch_into, RecvBatchScratch, TunDevice};
use super::super::network::helper_socket_path;
use super::super::uapi::{DynamicState, ShardTask};
use super::spawn_guarded;
use crate::engine::{ip_destination, Stats};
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

const UDP_RECV_BATCH_SIZE: usize = 8;

pub(super) fn dispatch_udp_to_shard(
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

pub(super) fn udp_reader_loop(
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
    let mut recv_scratch = RecvBatchScratch::new(UDP_RECV_BATCH_SIZE);
    let mut recv_out: Vec<(SocketAddr, usize, usize)> = Vec::with_capacity(UDP_RECV_BATCH_SIZE);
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
            recv_batch_into(&mut recv_scratch, &udp, &mut recv_bufs, &mut recv_out);
            let got = recv_out.len();
            if got == 0 {
                break;
            }
            for (src, buf_idx, len) in recv_out.drain(..) {
                dispatch_udp_to_shard(
                    &recv_bufs[buf_idx][..len],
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

#[allow(clippy::too_many_arguments)]
pub(super) fn spawn_udp_reader(
    sock: Arc<UdpSocket>,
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
                0 => {
                    stop.store(true, Ordering::SeqCst);
                    break;
                }
                _ => {
                    let err = io::Error::last_os_error();
                    match err.kind() {
                        io::ErrorKind::WouldBlock => break,
                        io::ErrorKind::Interrupted => continue,
                        _ => {
                            stop.store(true, Ordering::SeqCst);
                            break;
                        }
                    }
                }
            }
        }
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
            let n = unsafe { libc::read(tun.fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
            match n {
                1.. => {
                    let len = (n as u16).to_be_bytes();
                    if stream.write_all(&len).is_err()
                        || stream.write_all(&buf[..n as usize]).is_err()
                    {
                        super::super::log::event(
                            "warn",
                            "primary_disconnected",
                            "\"role\":\"secondary\"",
                        );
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

//! Runtime control helpers (socket rebinding, fwmark, shard barriers).

use super::super::io::bind_udp_reuseport;
use super::super::uapi::ShardTask;
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::os::fd::AsRawFd;
use std::sync::mpsc::{self, SyncSender};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

pub(super) fn send_task_with_deadline(
    tx: &SyncSender<ShardTask>,
    mut task: ShardTask,
    deadline: Instant,
) -> Result<(), String> {
    loop {
        match tx.try_send(task) {
            Ok(()) => return Ok(()),
            Err(mpsc::TrySendError::Full(returned)) => {
                task = returned;
                if Instant::now() >= deadline {
                    return Err("shard task queue timeout".to_string());
                }
                thread::sleep(Duration::from_millis(1));
            }
            Err(mpsc::TrySendError::Disconnected(_)) => {
                return Err("shard task channel closed".to_string());
            }
        }
    }
}

pub(super) fn sync_shard_barriers(
    senders: &[SyncSender<ShardTask>],
    timeout: Duration,
) -> Result<(), String> {
    let deadline = Instant::now() + timeout;
    let mut acks = Vec::new();
    for tx in senders {
        let (ack_tx, ack_rx) = mpsc::sync_channel(1);
        send_task_with_deadline(tx, ShardTask::Barrier { reply: ack_tx }, deadline)?;
        acks.push(ack_rx);
    }
    for ack in acks {
        let remaining = deadline.saturating_duration_since(Instant::now());
        match ack.recv_timeout(remaining) {
            Ok(()) => {}
            Err(mpsc::RecvTimeoutError::Timeout) => {
                return Err("shard barrier timeout".to_string());
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Err("shard barrier disconnected".to_string());
            }
        }
    }
    Ok(())
}

pub(super) fn bind_udp_set(
    base: SocketAddr,
    port: u16,
    workers: usize,
) -> Result<(Vec<Arc<UdpSocket>>, u16), String> {
    let mut addr = base;
    addr.set_port(port);
    let first = bind_udp_reuseport(addr).map_err(|e| format!("bind UDP {addr}: {e}"))?;
    let actual_port = first
        .local_addr()
        .map_err(|e| format!("UDP local_addr: {e}"))?
        .port();
    let mut sockets = vec![Arc::new(first)];
    for _ in 1..workers {
        let mut a = base;
        a.set_port(actual_port);
        match bind_udp_reuseport(a) {
            Ok(sock) => sockets.push(Arc::new(sock)),
            Err(_) => break,
        }
    }
    Ok((sockets, actual_port))
}

pub(super) fn apply_fwmark_to_sockets(sockets: &[Arc<UdpSocket>], mark: u32) -> Result<(), String> {
    for sock in sockets {
        let rc = unsafe {
            libc::setsockopt(
                sock.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_MARK,
                &mark as *const u32 as *const libc::c_void,
                std::mem::size_of::<u32>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(format!(
                "set SO_MARK={mark}: {}",
                io::Error::last_os_error()
            ));
        }
    }
    Ok(())
}

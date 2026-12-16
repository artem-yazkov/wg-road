//! Low-level TUN and UDP socket I/O helpers for the Linux runtime.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::os::fd::{AsRawFd, RawFd};

const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
const IFF_TUN: libc::c_short = 0x0001;
const IFF_NO_PI: libc::c_short = 0x1000;
const IFF_MULTI_QUEUE: libc::c_short = 0x0100;

#[repr(C)]
struct IfReq {
    name: [libc::c_char; libc::IFNAMSIZ],
    flags: libc::c_short,
    _pad: [u8; 22],
}

pub(super) struct TunDevice {
    pub(super) fd: RawFd,
}

impl Drop for TunDevice {
    fn drop(&mut self) {
        if self.fd >= 0 {
            unsafe {
                libc::close(self.fd);
            }
        }
    }
}

pub(super) fn open_tun_multi(name: &str) -> Result<TunDevice, String> {
    // First queue / single queue creation with IFF_MULTI_QUEUE enabled.
    open_tun_with_flags(name, IFF_TUN | IFF_NO_PI | IFF_MULTI_QUEUE)
}

pub(super) fn open_tun_extra_queue(name: &str) -> Result<TunDevice, String> {
    open_tun_with_flags(name, IFF_TUN | IFF_NO_PI | IFF_MULTI_QUEUE)
}

fn open_tun_with_flags(name: &str, flags: libc::c_short) -> Result<TunDevice, String> {
    let cpath = std::ffi::CString::new("/dev/net/tun").unwrap();
    let fd = unsafe {
        libc::open(
            cpath.as_ptr(),
            libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(format!("/dev/net/tun: {}", io::Error::last_os_error()));
    }
    let mut req = IfReq {
        name: [0 as libc::c_char; libc::IFNAMSIZ],
        flags: 0,
        _pad: [0u8; 22],
    };
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() >= libc::IFNAMSIZ {
        unsafe { libc::close(fd) };
        return Err(format!("invalid tun name: {name:?}"));
    }
    for (i, b) in bytes.iter().enumerate() {
        req.name[i] = *b as libc::c_char;
    }
    req.flags = flags;
    let res = unsafe { libc::ioctl(fd, TUNSETIFF as _, &req as *const IfReq) };
    if res < 0 {
        let err = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(format!("TUNSETIFF({name}): {err}"));
    }
    Ok(TunDevice { fd })
}

pub(super) fn write_tun(fd: RawFd, data: &[u8]) -> io::Result<bool> {
    loop {
        let n = unsafe { libc::write(fd, data.as_ptr() as *const libc::c_void, data.len()) };
        if n < 0 {
            let err = io::Error::last_os_error();
            match err.kind() {
                io::ErrorKind::Interrupted => continue,
                io::ErrorKind::WouldBlock => return Ok(false),
                _ => return Err(err),
            }
        }
        return Ok(n as usize == data.len());
    }
}

pub(super) fn bind_udp_reuseport(addr: SocketAddr) -> io::Result<UdpSocket> {
    let (domain, storage_len) = match addr {
        SocketAddr::V4(_) => (libc::AF_INET, std::mem::size_of::<libc::sockaddr_in>()),
        SocketAddr::V6(_) => (libc::AF_INET6, std::mem::size_of::<libc::sockaddr_in6>()),
    };
    let fd = unsafe {
        libc::socket(
            domain,
            libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let one: libc::c_int = 1;
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            &one as *const _ as *const _,
            std::mem::size_of_val(&one) as _,
        );
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_REUSEPORT,
            &one as *const _ as *const _,
            std::mem::size_of_val(&one) as _,
        );
        // Optional socket-buffer tuning; kernel defaults apply if rejected.
        let bufsize: libc::c_int = 4 * 1024 * 1024;
        let _ = libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            &bufsize as *const _ as *const _,
            std::mem::size_of_val(&bufsize) as _,
        );
        let _ = libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_SNDBUF,
            &bufsize as *const _ as *const _,
            std::mem::size_of_val(&bufsize) as _,
        );
    }
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let len = sockaddr_to_libc(addr, &mut storage);
    let rc = unsafe { libc::bind(fd, &storage as *const _ as *const libc::sockaddr, len) };
    if rc < 0 {
        let err = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(err);
    }
    let _ = storage_len;
    use std::os::fd::FromRawFd;
    Ok(unsafe { UdpSocket::from_raw_fd(fd) })
}

fn sockaddr_to_libc(addr: SocketAddr, storage: &mut libc::sockaddr_storage) -> libc::socklen_t {
    unsafe {
        std::ptr::write_bytes(
            storage as *mut _ as *mut u8,
            0,
            std::mem::size_of::<libc::sockaddr_storage>(),
        );
    }
    match addr {
        SocketAddr::V4(v4) => {
            let sin = storage as *mut _ as *mut libc::sockaddr_in;
            unsafe {
                (*sin).sin_family = libc::AF_INET as libc::sa_family_t;
                (*sin).sin_port = v4.port().to_be();
                (*sin).sin_addr = libc::in_addr {
                    s_addr: u32::from_ne_bytes(v4.ip().octets()),
                };
            }
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t
        }
        SocketAddr::V6(v6) => {
            let sin6 = storage as *mut _ as *mut libc::sockaddr_in6;
            unsafe {
                (*sin6).sin6_family = libc::AF_INET6 as libc::sa_family_t;
                (*sin6).sin6_port = v6.port().to_be();
                (*sin6).sin6_addr = libc::in6_addr {
                    s6_addr: v6.ip().octets(),
                };
                (*sin6).sin6_flowinfo = v6.flowinfo();
                (*sin6).sin6_scope_id = v6.scope_id();
            }
            std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t
        }
    }
}

fn libc_to_sockaddr(storage: &libc::sockaddr_storage, len: libc::socklen_t) -> Option<SocketAddr> {
    match storage.ss_family as libc::c_int {
        libc::AF_INET if len as usize >= std::mem::size_of::<libc::sockaddr_in>() => {
            let sin = storage as *const _ as *const libc::sockaddr_in;
            let bytes = unsafe { (*sin).sin_addr.s_addr }.to_ne_bytes();
            Some(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::from(bytes)),
                u16::from_be(unsafe { (*sin).sin_port }),
            ))
        }
        libc::AF_INET6 if len as usize >= std::mem::size_of::<libc::sockaddr_in6>() => {
            let sin6 = storage as *const _ as *const libc::sockaddr_in6;
            let addr = unsafe { (*sin6).sin6_addr.s6_addr };
            Some(SocketAddr::new(
                IpAddr::V6(std::net::Ipv6Addr::from(addr)),
                u16::from_be(unsafe { (*sin6).sin6_port }),
            ))
        }
        _ => None,
    }
}

pub(super) struct RecvBatchScratch {
    addrs: Vec<libc::sockaddr_storage>,
    iovs: Vec<libc::iovec>,
    msgs: Vec<libc::mmsghdr>,
}

impl RecvBatchScratch {
    pub(super) fn new(batch: usize) -> Self {
        Self {
            addrs: Vec::with_capacity(batch),
            iovs: Vec::with_capacity(batch),
            msgs: Vec::with_capacity(batch),
        }
    }
}

/// Receive a batch of UDP datagrams into reusable `bufs` without allocating
/// per-datagram packet copies. `out` is filled with `(source, buffer_index,
/// length)` and reused by the caller across calls.
pub(super) fn recv_batch_into(
    scratch: &mut RecvBatchScratch,
    udp: &UdpSocket,
    bufs: &mut [Vec<u8>],
    out: &mut Vec<(SocketAddr, usize, usize)>,
) {
    out.clear();
    let batch = bufs.len().min(scratch.addrs.capacity());
    if batch == 0 {
        return;
    }
    scratch.addrs.clear();
    scratch.iovs.clear();
    scratch.msgs.clear();
    for (i, buf) in bufs.iter_mut().enumerate().take(batch) {
        scratch.addrs.push(unsafe { std::mem::zeroed() });
        scratch.iovs.push(libc::iovec {
            iov_base: buf.as_mut_ptr() as *mut libc::c_void,
            iov_len: buf.len(),
        });
        let mut m: libc::mmsghdr = unsafe { std::mem::zeroed() };
        m.msg_hdr.msg_name = &mut scratch.addrs[i] as *mut _ as *mut libc::c_void;
        m.msg_hdr.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        m.msg_hdr.msg_iov = &mut scratch.iovs[i] as *mut libc::iovec;
        m.msg_hdr.msg_iovlen = 1;
        scratch.msgs.push(m);
    }
    let n = unsafe {
        libc::recvmmsg(
            udp.as_raw_fd(),
            scratch.msgs.as_mut_ptr(),
            batch as u32,
            libc::MSG_DONTWAIT as _,
            std::ptr::null_mut(),
        )
    };
    if n <= 0 {
        return;
    }
    for i in 0..n as usize {
        let len = scratch.msgs[i].msg_len as usize;
        if let Some(src) = libc_to_sockaddr(&scratch.addrs[i], scratch.msgs[i].msg_hdr.msg_namelen)
        {
            out.push((src, i, len));
        }
    }
}

#[derive(Default)]
pub(super) struct SendBatchScratch {
    addrs: Vec<libc::sockaddr_storage>,
    lens: Vec<libc::socklen_t>,
    iovs: Vec<libc::iovec>,
    msgs: Vec<libc::mmsghdr>,
}

impl SendBatchScratch {
    pub(super) fn send_batch(&mut self, fd: RawFd, batch: &[(SocketAddr, Vec<u8>)]) -> usize {
        let n = batch.len();
        if n == 0 {
            return 0;
        }
        self.addrs.clear();
        self.addrs.resize_with(n, || unsafe { std::mem::zeroed() });
        self.lens.clear();
        self.lens.resize(n, 0);
        self.iovs.clear();
        self.iovs.resize(
            n,
            libc::iovec {
                iov_base: std::ptr::null_mut(),
                iov_len: 0,
            },
        );
        self.msgs.clear();
        self.msgs.resize_with(n, || unsafe { std::mem::zeroed() });
        for (i, (dest, data)) in batch.iter().enumerate() {
            self.lens[i] = sockaddr_to_libc(*dest, &mut self.addrs[i]);
            self.iovs[i] = libc::iovec {
                iov_base: data.as_ptr() as *mut libc::c_void,
                iov_len: data.len(),
            };
            let m = &mut self.msgs[i];
            m.msg_hdr.msg_name = &mut self.addrs[i] as *mut _ as *mut libc::c_void;
            m.msg_hdr.msg_namelen = self.lens[i];
            m.msg_hdr.msg_iov = &mut self.iovs[i] as *mut libc::iovec;
            m.msg_hdr.msg_iovlen = 1;
        }
        let sent = loop {
            let r = unsafe { libc::sendmmsg(fd, self.msgs.as_mut_ptr(), n as u32, 0) };
            if r < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
            }
            break r;
        };
        if sent < 0 {
            0
        } else {
            (sent as usize).min(n)
        }
    }
}

#[cfg(test)]
pub(super) fn recv_batch(udp: &UdpSocket, batch: usize) -> Vec<(SocketAddr, Vec<u8>)> {
    let mut bufs: Vec<Vec<u8>> = (0..batch).map(|_| vec![0u8; 65535]).collect();
    let mut scratch = RecvBatchScratch::new(batch);
    let mut out = Vec::new();
    recv_batch_into(&mut scratch, udp, &mut bufs, &mut out);
    out.into_iter()
        .map(|(src, idx, len)| (src, bufs[idx][..len].to_vec()))
        .collect()
}

#[cfg(test)]
mod batch_io_tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn reuseport_sockets_and_batch_udp_roundtrip() {
        let recv_sock = bind_udp_reuseport("127.0.0.1:0".parse().unwrap()).unwrap();
        let port = recv_sock.local_addr().unwrap().port();
        let second = bind_udp_reuseport(format!("127.0.0.1:{port}").parse().unwrap()).unwrap();
        assert_eq!(second.local_addr().unwrap().port(), port);

        let sender = bind_udp_reuseport("127.0.0.1:0".parse().unwrap()).unwrap();
        let dest: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let batch = vec![
            (dest, b"one".to_vec()),
            (dest, b"two".to_vec()),
            (dest, b"three".to_vec()),
        ];
        let mut send_scratch = SendBatchScratch::default();
        let _ = send_scratch.send_batch(sender.as_raw_fd(), &batch);
        std::thread::sleep(Duration::from_millis(20));

        // The packet is hashed by SO_REUSEPORT to either socket bound to the port.
        let mut got: Vec<Vec<u8>> = Vec::new();
        for _ in 0..5 {
            let a = recv_batch(&recv_sock, 8);
            let b = recv_batch(&second, 8);
            for (_, data) in a.into_iter().chain(b.into_iter()) {
                got.push(data);
            }
            if got.len() >= 3 {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        got.sort();
        assert_eq!(
            got,
            vec![b"one".to_vec(), b"three".to_vec(), b"two".to_vec()]
        );
    }
}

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

pub(super) fn recv_batch_with(udp: &UdpSocket, bufs: &mut [Vec<u8>]) -> Vec<(SocketAddr, Vec<u8>)> {
    let mut out = Vec::new();
    let batch = bufs.len();
    if batch == 0 {
        return out;
    }
    let mut addrs: Vec<libc::sockaddr_storage> =
        (0..batch).map(|_| unsafe { std::mem::zeroed() }).collect();
    let mut iovs: Vec<libc::iovec> = bufs
        .iter_mut()
        .map(|b| libc::iovec {
            iov_base: b.as_mut_ptr() as *mut libc::c_void,
            iov_len: b.len(),
        })
        .collect();
    let mut msgs: Vec<libc::mmsghdr> = (0..batch)
        .map(|i| {
            let mut m: libc::mmsghdr = unsafe { std::mem::zeroed() };
            m.msg_hdr.msg_name = &mut addrs[i] as *mut _ as *mut libc::c_void;
            m.msg_hdr.msg_namelen =
                std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            m.msg_hdr.msg_iov = &mut iovs[i] as *mut libc::iovec;
            m.msg_hdr.msg_iovlen = 1;
            m
        })
        .collect();
    let n = unsafe {
        libc::recvmmsg(
            udp.as_raw_fd(),
            msgs.as_mut_ptr(),
            batch as u32,
            libc::MSG_DONTWAIT as _,
            std::ptr::null_mut(),
        )
    };
    if n <= 0 {
        return out;
    }
    for i in 0..n as usize {
        let len = msgs[i].msg_len as usize;
        if let Some(src) = libc_to_sockaddr(&addrs[i], msgs[i].msg_hdr.msg_namelen) {
            out.push((src, bufs[i][..len].to_vec()));
        }
    }
    out
}

#[cfg(test)]
pub(super) fn recv_batch(udp: &UdpSocket, batch: usize) -> Vec<(SocketAddr, Vec<u8>)> {
    let mut bufs: Vec<Vec<u8>> = (0..batch).map(|_| vec![0u8; 65535]).collect();
    recv_batch_with(udp, &mut bufs)
}

pub(super) fn send_batch(fd: RawFd, batch: &[(SocketAddr, Vec<u8>)]) -> usize {
    if batch.is_empty() {
        return 0;
    }
    let mut addrs: Vec<libc::sockaddr_storage> = (0..batch.len())
        .map(|_| unsafe { std::mem::zeroed() })
        .collect();
    let mut lens: Vec<libc::socklen_t> = Vec::with_capacity(batch.len());
    for (i, (dest, _)) in batch.iter().enumerate() {
        lens.push(sockaddr_to_libc(*dest, &mut addrs[i]));
    }
    let mut iovs: Vec<libc::iovec> = batch
        .iter()
        .map(|(_, d)| libc::iovec {
            iov_base: d.as_ptr() as *mut libc::c_void,
            iov_len: d.len(),
        })
        .collect();
    let mut msgs: Vec<libc::mmsghdr> = (0..batch.len())
        .map(|i| {
            let mut m: libc::mmsghdr = unsafe { std::mem::zeroed() };
            m.msg_hdr.msg_name = &mut addrs[i] as *mut _ as *mut libc::c_void;
            m.msg_hdr.msg_namelen = lens[i];
            m.msg_hdr.msg_iov = &mut iovs[i] as *mut libc::iovec;
            m.msg_hdr.msg_iovlen = 1;
            m
        })
        .collect();
    let sent = loop {
        let r = unsafe { libc::sendmmsg(fd, msgs.as_mut_ptr(), batch.len() as u32, 0) };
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
        (sent as usize).min(batch.len())
    }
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
        let _ = send_batch(sender.as_raw_fd(), &batch);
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

//! Low-level TUN and UDP socket I/O helpers for the Linux runtime.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::os::fd::{AsRawFd, RawFd};

const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
const IFF_TUN: libc::c_short = 0x0001;
const IFF_NO_PI: libc::c_short = 0x1000;
const IFF_MULTI_QUEUE: libc::c_short = 0x0100;

const SOL_UDP: libc::c_int = 17;
const UDP_SEGMENT: libc::c_int = 103;
const UDP_GRO: libc::c_int = 104;
const GRO_CONTROL_LEN: usize = 64;

#[repr(C, align(8))]
#[derive(Clone, Copy)]
struct CmsgControl([u8; GRO_CONTROL_LEN]);

impl Default for CmsgControl {
    fn default() -> Self {
        Self([0u8; GRO_CONTROL_LEN])
    }
}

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
        // Best-effort UDP GRO receive coalescing; older kernels reject it and
        // then every datagram simply arrives separately.
        let _ = libc::setsockopt(
            fd,
            SOL_UDP,
            UDP_GRO,
            &one as *const _ as *const _,
            std::mem::size_of_val(&one) as _,
        );
        // Optional socket-buffer tuning; kernel defaults apply if rejected.
        let bufsize: libc::c_int = 8 * 1024 * 1024;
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
    controls: Vec<CmsgControl>,
    capacity: usize,
}

impl RecvBatchScratch {
    pub(super) fn new(batch: usize) -> Self {
        Self {
            addrs: Vec::with_capacity(batch),
            iovs: Vec::with_capacity(batch),
            msgs: Vec::with_capacity(batch),
            controls: Vec::with_capacity(batch),
            capacity: batch,
        }
    }
}

#[allow(clippy::useless_conversion)]
fn cmsg_gro_size(control: &CmsgControl, controllen: usize) -> Option<usize> {
    let controllen = controllen.min(control.0.len());
    let mut offset = 0usize;
    let hdr_len = std::mem::size_of::<libc::cmsghdr>();
    while offset + hdr_len <= controllen {
        let mut hdr: libc::cmsghdr = unsafe { std::mem::zeroed() };
        unsafe {
            std::ptr::copy_nonoverlapping(
                control.0.as_ptr().add(offset),
                &mut hdr as *mut _ as *mut u8,
                hdr_len,
            );
        }
        let len = usize::try_from(hdr.cmsg_len).unwrap_or(usize::MAX);
        if len < hdr_len || offset + len > controllen {
            break;
        }
        if hdr.cmsg_level == SOL_UDP && hdr.cmsg_type == UDP_GRO {
            let data_off = unsafe { usize::try_from(libc::CMSG_LEN(0)).unwrap_or(usize::MAX) };
            if len >= data_off + 2 {
                let mut b = [0u8; 2];
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        control.0.as_ptr().add(offset + data_off),
                        b.as_mut_ptr(),
                        2,
                    );
                }
                let gso = u16::from_ne_bytes(b) as usize;
                if gso > 0 {
                    return Some(gso);
                }
            }
        }
        let step = unsafe { usize::try_from(libc::CMSG_SPACE(0)).unwrap_or(0) };
        if step == 0 {
            break;
        }
        offset += (len + step - 1) & !(step - 1);
    }
    None
}

/// Receive a batch of UDP datagrams into reusable `bufs` without allocating
/// per-datagram packet copies. `out` is filled with `(source, buffer_index,
/// offset, length)` (UDP GRO coalesced datagrams are split into their
/// individual WireGuard datagrams) and reused by the caller across calls.
/// Returns the number of received messages (not split segments).
#[allow(clippy::useless_conversion)]
pub(super) fn recv_batch_into(
    scratch: &mut RecvBatchScratch,
    udp: &UdpSocket,
    bufs: &mut [Vec<u8>],
    out: &mut Vec<(SocketAddr, usize, usize, usize)>,
) -> usize {
    out.clear();
    let batch = bufs.len().min(scratch.capacity);
    if batch == 0 {
        return 0;
    }
    scratch.addrs.clear();
    scratch.iovs.clear();
    scratch.msgs.clear();
    scratch.controls.clear();
    for buf in bufs.iter_mut().take(batch) {
        scratch.addrs.push(unsafe { std::mem::zeroed() });
        scratch.iovs.push(libc::iovec {
            iov_base: buf.as_mut_ptr() as *mut libc::c_void,
            iov_len: buf.len(),
        });
        scratch.controls.push(CmsgControl::default());
        scratch.msgs.push(unsafe { std::mem::zeroed() });
    }
    for i in 0..batch {
        let m = &mut scratch.msgs[i];
        m.msg_hdr.msg_name = &mut scratch.addrs[i] as *mut _ as *mut libc::c_void;
        m.msg_hdr.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        m.msg_hdr.msg_iov = &mut scratch.iovs[i] as *mut libc::iovec;
        m.msg_hdr.msg_iovlen = 1;
        m.msg_hdr.msg_control = scratch.controls[i].0.as_mut_ptr() as *mut libc::c_void;
        m.msg_hdr.msg_controllen = GRO_CONTROL_LEN as _;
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
        return 0;
    }
    for i in 0..n as usize {
        let len = scratch.msgs[i].msg_len as usize;
        let src = libc_to_sockaddr(&scratch.addrs[i], scratch.msgs[i].msg_hdr.msg_namelen);
        let Some(src) = src else { continue };
        let gso = cmsg_gro_size(
            &scratch.controls[i],
            usize::try_from(scratch.msgs[i].msg_hdr.msg_controllen).unwrap_or(usize::MAX),
        );
        match gso {
            Some(gso) if gso < len => {
                let mut off = 0usize;
                while off < len {
                    let seg = gso.min(len - off);
                    out.push((src, i, off, seg));
                    off += seg;
                }
            }
            _ => out.push((src, i, 0, len)),
        }
    }
    n as usize
}

const MAX_GSO_SEGMENTS: usize = 64;
const MAX_GSO_BYTES: usize = 60_000;

#[derive(Default)]
pub(super) struct SendBatchScratch {
    addrs: Vec<libc::sockaddr_storage>,
    lens: Vec<libc::socklen_t>,
    iovs: Vec<libc::iovec>,
    msgs: Vec<libc::mmsghdr>,
    controls: Vec<CmsgControl>,
    payload: Vec<u8>,
    group_counts: Vec<usize>,
    group_offsets: Vec<usize>,
    group_starts: Vec<usize>,
    group_lens: Vec<usize>,
}

unsafe fn write_gso_cmsg(buf: &mut CmsgControl, gso_size: u16) -> usize {
    let mut hdr: libc::cmsghdr = std::mem::zeroed();
    hdr.cmsg_len = libc::CMSG_LEN(2) as _;
    hdr.cmsg_level = SOL_UDP;
    hdr.cmsg_type = UDP_SEGMENT;
    std::ptr::write(buf.0.as_mut_ptr() as *mut libc::cmsghdr, hdr);
    let data_off = libc::CMSG_LEN(0) as usize;
    let bytes = gso_size.to_ne_bytes();
    std::ptr::copy_nonoverlapping(bytes.as_ptr(), buf.0.as_mut_ptr().add(data_off), 2);
    libc::CMSG_SPACE(2) as usize
}

impl SendBatchScratch {
    fn send_plain(&mut self, fd: RawFd, batch: &[(SocketAddr, Vec<u8>)]) -> usize {
        let n = batch.len();
        if n == 0 {
            return 0;
        }
        self.addrs.clear();
        self.lens.clear();
        self.iovs.clear();
        self.msgs.clear();
        self.controls.clear();
        self.addrs.resize_with(n, || unsafe { std::mem::zeroed() });
        self.lens.resize(n, 0);
        self.iovs.resize(
            n,
            libc::iovec {
                iov_base: std::ptr::null_mut(),
                iov_len: 0,
            },
        );
        self.msgs.resize_with(n, || unsafe { std::mem::zeroed() });
        for (i, (dest, data)) in batch.iter().enumerate() {
            self.lens[i] = sockaddr_to_libc(*dest, &mut self.addrs[i]);
            self.iovs[i] = libc::iovec {
                iov_base: data.as_ptr() as *mut libc::c_void,
                iov_len: data.len(),
            };
        }
        for i in 0..n {
            let m = &mut self.msgs[i];
            m.msg_hdr.msg_name = &mut self.addrs[i] as *mut _ as *mut libc::c_void;
            m.msg_hdr.msg_namelen = self.lens[i];
            m.msg_hdr.msg_iov = &mut self.iovs[i] as *mut libc::iovec;
            m.msg_hdr.msg_iovlen = 1;
            m.msg_hdr.msg_control = std::ptr::null_mut();
            m.msg_hdr.msg_controllen = 0;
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

    pub(super) fn send_batch(&mut self, fd: RawFd, batch: &[(SocketAddr, Vec<u8>)]) -> usize {
        let total = batch.len();
        if total == 0 {
            return 0;
        }
        self.payload.clear();
        self.group_counts.clear();
        self.group_offsets.clear();
        self.group_starts.clear();
        self.group_lens.clear();
        let mut used_gso = false;
        let mut i = 0usize;
        while i < total {
            let (dest, data) = &batch[i];
            let len = data.len();
            let mut count = 1usize;
            if len > 0 && len <= u16::MAX as usize && len <= MAX_GSO_BYTES {
                while i + count < total && count < MAX_GSO_SEGMENTS {
                    let (next_dest, next_data) = &batch[i + count];
                    if next_dest != dest || next_data.len() != len {
                        break;
                    }
                    if (count + 1).saturating_mul(len) > MAX_GSO_BYTES {
                        break;
                    }
                    count += 1;
                }
            }
            let payload_off = self.payload.len();
            if count > 1 {
                used_gso = true;
                self.payload.reserve(count * len);
                for k in 0..count {
                    self.payload.extend_from_slice(&batch[i + k].1);
                }
            }
            self.group_counts.push(count);
            self.group_offsets.push(payload_off);
            self.group_starts.push(i);
            self.group_lens.push(len);
            i += count;
        }
        let groups = self.group_counts.len();
        self.addrs.clear();
        self.lens.clear();
        self.iovs.clear();
        self.msgs.clear();
        self.controls.clear();
        self.addrs
            .resize_with(groups, || unsafe { std::mem::zeroed() });
        self.lens.resize(groups, 0);
        self.iovs.resize(
            groups,
            libc::iovec {
                iov_base: std::ptr::null_mut(),
                iov_len: 0,
            },
        );
        self.msgs
            .resize_with(groups, || unsafe { std::mem::zeroed() });
        self.controls.resize_with(groups, CmsgControl::default);
        for g in 0..groups {
            let start = self.group_starts[g];
            let count = self.group_counts[g];
            let len = self.group_lens[g];
            self.lens[g] = sockaddr_to_libc(batch[start].0, &mut self.addrs[g]);
            let mut ctl_len = 0usize;
            if count > 1 {
                self.iovs[g] = libc::iovec {
                    iov_base: unsafe { self.payload.as_mut_ptr().add(self.group_offsets[g]) }
                        as *mut libc::c_void,
                    iov_len: count * len,
                };
                ctl_len = unsafe { write_gso_cmsg(&mut self.controls[g], len as u16) };
            } else {
                self.iovs[g] = libc::iovec {
                    iov_base: batch[start].1.as_ptr() as *mut libc::c_void,
                    iov_len: len,
                };
            }
            let m = &mut self.msgs[g];
            m.msg_hdr.msg_name = &mut self.addrs[g] as *mut _ as *mut libc::c_void;
            m.msg_hdr.msg_namelen = self.lens[g];
            m.msg_hdr.msg_iov = &mut self.iovs[g] as *mut libc::iovec;
            m.msg_hdr.msg_iovlen = 1;
            if ctl_len > 0 {
                m.msg_hdr.msg_control = self.controls[g].0.as_mut_ptr() as *mut libc::c_void;
                m.msg_hdr.msg_controllen = ctl_len as _;
            } else {
                m.msg_hdr.msg_control = std::ptr::null_mut();
                m.msg_hdr.msg_controllen = 0;
            }
        }
        let sent = loop {
            let r = unsafe { libc::sendmmsg(fd, self.msgs.as_mut_ptr(), groups as u32, 0) };
            if r < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
            }
            break r;
        };
        if sent < 0 {
            if used_gso {
                return self.send_plain(fd, batch);
            }
            return 0;
        }
        let msgs_sent = (sent as usize).min(groups);
        let mut packets = 0usize;
        for count in self.group_counts.iter().take(msgs_sent) {
            packets = packets.saturating_add(*count);
        }
        packets.min(total)
    }
}

#[cfg(test)]
pub(super) fn recv_batch(udp: &UdpSocket, batch: usize) -> Vec<(SocketAddr, Vec<u8>)> {
    let mut bufs: Vec<Vec<u8>> = (0..batch).map(|_| vec![0u8; 65535]).collect();
    let mut scratch = RecvBatchScratch::new(batch);
    let mut out = Vec::new();
    recv_batch_into(&mut scratch, udp, &mut bufs, &mut out);
    out.into_iter()
        .map(|(src, idx, off, len)| (src, bufs[idx][off..off + len].to_vec()))
        .collect()
}

#[cfg(test)]
mod batch_io_tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn batch_udp_gso_gro_preserves_all_datagrams() {
        let recv_sock = bind_udp_reuseport("127.0.0.1:0".parse().unwrap()).unwrap();
        let dest = recv_sock.local_addr().unwrap();
        let sender = bind_udp_reuseport("127.0.0.1:0".parse().unwrap()).unwrap();
        let expected: Vec<Vec<u8>> = (0..4u8).map(|n| vec![n.wrapping_add(1); 1200]).collect();
        let batch: Vec<(SocketAddr, Vec<u8>)> =
            expected.iter().cloned().map(|d| (dest, d)).collect();
        let mut send_scratch = SendBatchScratch::default();
        let sent = send_scratch.send_batch(sender.as_raw_fd(), &batch);
        assert_eq!(sent, expected.len());
        let mut got: Vec<Vec<u8>> = Vec::new();
        for _ in 0..20 {
            for (_, data) in recv_batch(&recv_sock, 32) {
                got.push(data);
            }
            if got.len() >= expected.len() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(got, expected);
    }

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

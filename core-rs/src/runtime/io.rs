//! Low-level TUN and UDP socket I/O helpers for the Linux runtime.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::os::fd::{AsRawFd, RawFd};

const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
const IFF_TUN: libc::c_short = 0x0001;
const IFF_NO_PI: libc::c_short = 0x1000;
const IFF_MULTI_QUEUE: libc::c_short = 0x0100;
const IFF_VNET_HDR: libc::c_short = 0x4000;
const TUNSETOFFLOAD: libc::c_ulong = 0x4004_54d0;
const TUN_F_CSUM: libc::c_int = 0x01;
const TUN_F_TSO4: libc::c_int = 0x02;
const TUN_F_TSO6: libc::c_int = 0x04;
const TUN_F_USO4: libc::c_int = 0x20;
const TUN_F_USO6: libc::c_int = 0x40;

pub(super) const VIRTIO_NET_HDR_LEN: usize = 10;
pub(super) const TX_HEADROOM: usize = 16;
pub(super) const TX_TAIL: usize = 32;
pub(super) const TUN_OFFLOAD_FLAGS: libc::c_int = TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6;
const TUN_OFFLOAD_FLAGS_UDP: libc::c_int = TUN_OFFLOAD_FLAGS | TUN_F_USO4 | TUN_F_USO6;
pub(super) const VIRTIO_NET_HDR_F_NEEDS_CSUM: u8 = 1;
pub(super) const VIRTIO_NET_HDR_GSO_NONE: u8 = 0;
pub(super) const VIRTIO_NET_HDR_GSO_TCPV4: u8 = 1;
pub(super) const VIRTIO_NET_HDR_GSO_TCPV6: u8 = 4;
pub(super) const VIRTIO_NET_HDR_GSO_UDP_L4: u8 = 5;
pub(super) const IPPROTO_TCP: u8 = 6;
pub(super) const IPPROTO_UDP: u8 = 17;

const SOL_UDP: libc::c_int = 17;
const UDP_SEGMENT: libc::c_int = 103;
const UDP_GRO: libc::c_int = 104;
const GRO_CONTROL_LEN: usize = 64;
const IPPROTO_IP_OPT: libc::c_int = 0;
const IP_TOS_OPT: libc::c_int = 1;
const IP_RECVTOS_OPT: libc::c_int = 13;
const IPPROTO_IPV6_OPT: libc::c_int = 41;
const IPV6_TCLASS_OPT: libc::c_int = 67;
const IPV6_RECVTCLASS_OPT: libc::c_int = 66;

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
    pub(super) vnet_hdr: bool,
    pub(super) udp_gso: bool,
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
    // First queue / single queue creation with IFF_MULTI_QUEUE enabled. Try
    // vnet_hdr + TCP offloads first; if the kernel rejects TUNSETOFFLOAD,
    // recreate the interface without vnet headers so callers can fall back to
    // plain packet reads/writes.
    match open_tun_vnet(name) {
        Ok(dev) => Ok(dev),
        Err(_) => open_tun_with_flags(name, IFF_TUN | IFF_NO_PI | IFF_MULTI_QUEUE, false, false),
    }
}

pub(super) fn open_tun_extra_queue(
    name: &str,
    vnet_hdr: bool,
    udp_gso: bool,
) -> Result<TunDevice, String> {
    let mut flags = IFF_TUN | IFF_NO_PI | IFF_MULTI_QUEUE;
    if vnet_hdr {
        flags |= IFF_VNET_HDR;
    }
    let dev = open_tun_with_flags(name, flags, vnet_hdr, udp_gso)?;
    if vnet_hdr {
        let offload = if udp_gso {
            TUN_OFFLOAD_FLAGS_UDP
        } else {
            TUN_OFFLOAD_FLAGS
        };
        let rc = unsafe { libc::ioctl(dev.fd, TUNSETOFFLOAD as _, offload as libc::c_ulong) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            drop(dev);
            return Err(format!("TUNSETOFFLOAD({name}): {err}"));
        }
    }
    Ok(dev)
}

fn open_tun_vnet(name: &str) -> Result<TunDevice, String> {
    let dev = open_tun_with_flags(
        name,
        IFF_TUN | IFF_NO_PI | IFF_MULTI_QUEUE | IFF_VNET_HDR,
        true,
        false,
    )?;
    let rc = unsafe {
        libc::ioctl(
            dev.fd,
            TUNSETOFFLOAD as _,
            TUN_OFFLOAD_FLAGS_UDP as libc::c_ulong,
        )
    };
    if rc >= 0 {
        // Keep the original TunDevice so its Drop does not close the fd we
        // are handing back (workers=1 has no extra queue to re-open it).
        let mut dev = dev;
        dev.udp_gso = true;
        return Ok(dev);
    }
    let tcp_rc = unsafe {
        libc::ioctl(
            dev.fd,
            TUNSETOFFLOAD as _,
            TUN_OFFLOAD_FLAGS as libc::c_ulong,
        )
    };
    if tcp_rc < 0 {
        let err = io::Error::last_os_error();
        drop(dev);
        return Err(format!("TUNSETOFFLOAD({name}): {err}"));
    }
    Ok(dev)
}

fn open_tun_with_flags(
    name: &str,
    flags: libc::c_short,
    vnet_hdr: bool,
    udp_gso: bool,
) -> Result<TunDevice, String> {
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
    Ok(TunDevice {
        fd,
        vnet_hdr,
        udp_gso,
    })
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

#[inline]
fn sum16(data: &[u8], mut sum: u32) -> u32 {
    let mut chunks = data.chunks_exact(8);
    for c in chunks.by_ref() {
        let v = u64::from_be_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]);
        sum = sum
            .wrapping_add((v >> 48) as u32)
            .wrapping_add(((v >> 32) & 0xffff) as u32)
            .wrapping_add(((v >> 16) & 0xffff) as u32)
            .wrapping_add((v & 0xffff) as u32);
    }
    let rem = chunks.remainder();
    let mut i = 0usize;
    while i + 1 < rem.len() {
        sum = sum.wrapping_add(u16::from_be_bytes([rem[i], rem[i + 1]]) as u32);
        i += 2;
    }
    if i < rem.len() {
        sum = sum.wrapping_add((rem[i] as u32) << 8);
    }
    sum
}

#[inline]
fn fold16(mut sum: u32) -> u16 {
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

/// Append `src` to `dst` while accumulating the ones-complement sum of its
/// big-endian 16-bit words (returned un-folded).
#[inline]
fn append_and_sum(src: &[u8], dst: &mut Vec<u8>) -> u32 {
    let len = src.len();
    let start = dst.len();
    if dst.capacity() < start + len {
        dst.reserve(start + len - dst.len());
    }
    let mut sum = 0u32;
    let mut i = 0usize;
    unsafe {
        let sp = src.as_ptr();
        let dp = dst.as_mut_ptr().add(start);
        while i + 8 <= len {
            let v = (sp.add(i) as *const u64).read_unaligned();
            (dp.add(i) as *mut u64).write_unaligned(v);
            let be = u64::from_be(v);
            sum = sum
                .wrapping_add((be >> 48) as u32)
                .wrapping_add(((be >> 32) & 0xffff) as u32)
                .wrapping_add(((be >> 16) & 0xffff) as u32)
                .wrapping_add((be & 0xffff) as u32);
            i += 8;
        }
        while i + 2 <= len {
            let w = (sp.add(i) as *const u16).read_unaligned();
            (dp.add(i) as *mut u16).write_unaligned(w);
            sum = sum.wrapping_add(u16::from_be(w) as u32);
            i += 2;
        }
        if i < len {
            let b = *sp.add(i);
            *dp.add(i) = b;
            sum = sum.wrapping_add((b as u32) << 8);
        }
        dst.set_len(start + len);
    }
    sum
}

pub(super) fn ipv4_header_checksum(header: &[u8]) -> u16 {
    checksum_invert(header, 0)
}

pub(super) fn transport_pseudo_folded_sum(
    packet: &[u8],
    iph_len: usize,
    is_v6: bool,
    proto: u8,
    transport_len: u16,
) -> Option<u16> {
    let (addr_offset, addr_len) = if is_v6 {
        (8usize, 16usize)
    } else {
        (12usize, 4usize)
    };
    if packet.len() < addr_offset + addr_len * 2 || iph_len > packet.len() {
        return None;
    }
    let src = &packet[addr_offset..addr_offset + addr_len];
    let dst = &packet[addr_offset + addr_len..addr_offset + addr_len * 2];
    Some(fold16(pseudo_sum(proto, src, dst, transport_len)))
}

fn checksum_invert(data: &[u8], initial: u32) -> u16 {
    !fold16(sum16(data, initial))
}

#[inline]
fn pseudo_sum(proto: u8, src: &[u8], dst: &[u8], len: u16) -> u32 {
    let mut sum = sum16(src, 0);
    sum = sum16(dst, sum);
    sum = sum.wrapping_add(proto as u32);
    sum = sum.wrapping_add(len as u32);
    sum
}

#[derive(Clone, Copy)]
pub(super) struct VirtioNetHdr {
    pub(super) flags: u8,
    pub(super) gso_type: u8,
    pub(super) hdr_len: u16,
    pub(super) gso_size: u16,
    pub(super) csum_start: u16,
    pub(super) csum_offset: u16,
}

impl VirtioNetHdr {
    fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < VIRTIO_NET_HDR_LEN {
            return None;
        }
        Some(Self {
            flags: bytes[0],
            gso_type: bytes[1],
            hdr_len: u16::from_le_bytes([bytes[2], bytes[3]]),
            gso_size: u16::from_le_bytes([bytes[4], bytes[5]]),
            csum_start: u16::from_le_bytes([bytes[6], bytes[7]]),
            csum_offset: u16::from_le_bytes([bytes[8], bytes[9]]),
        })
    }

    pub(super) fn encode(&self, out: &mut [u8]) {
        out[0] = self.flags;
        out[1] = self.gso_type;
        out[2..4].copy_from_slice(&self.hdr_len.to_le_bytes());
        out[4..6].copy_from_slice(&self.gso_size.to_le_bytes());
        out[6..8].copy_from_slice(&self.csum_start.to_le_bytes());
        out[8..10].copy_from_slice(&self.csum_offset.to_le_bytes());
    }
}

fn gso_none_checksum(packet: &mut [u8], csum_start: u16, csum_offset: u16) -> bool {
    let start = csum_start as usize;
    let at = start + csum_offset as usize;
    if at + 2 > packet.len() {
        return false;
    }
    let initial = u16::from_be_bytes([packet[at], packet[at + 1]]) as u32;
    packet[at] = 0;
    packet[at + 1] = 0;
    let csum = checksum_invert(&packet[start..], initial);
    packet[at..at + 2].copy_from_slice(&csum.to_be_bytes());
    true
}

fn split_gso_packet(
    packet: &[u8],
    hdr: VirtioNetHdr,
    out: &mut Vec<(Vec<u8>, usize, usize)>,
    free: &mut Vec<Vec<u8>>,
) -> bool {
    if packet.is_empty() {
        return false;
    }
    let is_v6 = match packet[0] >> 4 {
        4 => false,
        6 => true,
        _ => return false,
    };
    let iph_len = hdr.csum_start as usize;
    let hdr_len = hdr.hdr_len as usize;
    let gso_size = hdr.gso_size as usize;
    let csum_at = iph_len + hdr.csum_offset as usize;
    if gso_size == 0
        || iph_len < 20
        || hdr_len < iph_len
        || hdr_len > packet.len()
        || csum_at + 2 > packet.len()
    {
        return false;
    }
    let (proto, is_tcp) = match hdr.gso_type {
        VIRTIO_NET_HDR_GSO_TCPV4 if !is_v6 => (IPPROTO_TCP, true),
        VIRTIO_NET_HDR_GSO_TCPV6 if is_v6 => (IPPROTO_TCP, true),
        VIRTIO_NET_HDR_GSO_UDP_L4 => (IPPROTO_UDP, false),
        _ => return false,
    };
    let (addr_offset, addr_len) = if is_v6 {
        (8usize, 16usize)
    } else {
        (12usize, 4usize)
    };
    if packet.len() < addr_offset + addr_len * 2
        || (is_tcp && hdr_len < iph_len + 20)
        || (!is_tcp && hdr_len < iph_len + 8)
    {
        return false;
    }
    let first_seq = if is_tcp {
        u32::from_be_bytes([
            packet[iph_len + 4],
            packet[iph_len + 5],
            packet[iph_len + 6],
            packet[iph_len + 7],
        ])
    } else {
        0
    };
    let mut next_data = hdr_len;
    let mut index = 0usize;
    while next_data < packet.len() {
        let next_end = (next_data + gso_size).min(packet.len());
        let seg_data_len = next_end - next_data;
        let total_len = hdr_len + seg_data_len;
        let need = TX_HEADROOM + total_len + TX_TAIL;
        let mut seg = free.pop().unwrap_or_default();
        seg.clear();
        if seg.capacity() < need {
            seg.reserve(need);
        }
        seg.resize(TX_HEADROOM + hdr_len, 0);
        let base = TX_HEADROOM;
        seg[base..base + iph_len].copy_from_slice(&packet[..iph_len]);
        if !is_v6 {
            if index > 0 {
                let id =
                    u16::from_be_bytes([seg[base + 4], seg[base + 5]]).wrapping_add(index as u16);
                seg[base + 4..base + 6].copy_from_slice(&id.to_be_bytes());
            }
            seg[base + 2..base + 4].copy_from_slice(&(total_len as u16).to_be_bytes());
            seg[base + 10] = 0;
            seg[base + 11] = 0;
            let ip_csum = checksum_invert(&seg[base..base + iph_len], 0);
            seg[base + 10..base + 12].copy_from_slice(&ip_csum.to_be_bytes());
        } else {
            let payload_len = (total_len - iph_len) as u16;
            seg[base + 4..base + 6].copy_from_slice(&payload_len.to_be_bytes());
        }
        seg[base + iph_len..base + hdr_len].copy_from_slice(&packet[iph_len..hdr_len]);
        if is_tcp {
            let seq = first_seq.wrapping_add((gso_size as u32).wrapping_mul(index as u32));
            seg[base + iph_len + 4..base + iph_len + 8].copy_from_slice(&seq.to_be_bytes());
            if next_end != packet.len() {
                seg[base + iph_len + 13] &= !0x09; // FIN | PSH
            }
        } else {
            let udp_len = (seg_data_len + hdr_len - iph_len) as u16;
            seg[base + iph_len + 4..base + iph_len + 6].copy_from_slice(&udp_len.to_be_bytes());
        }
        let payload_sum = append_and_sum(&packet[next_data..next_end], &mut seg);
        seg.resize(need, 0);
        let tlen = (hdr_len - iph_len + seg_data_len) as u16;
        let psum = {
            let src = &seg[base + addr_offset..base + addr_offset + addr_len];
            let dst = &seg[base + addr_offset + addr_len..base + addr_offset + addr_len * 2];
            pseudo_sum(proto, src, dst, tlen)
        };
        seg[base + csum_at] = 0;
        seg[base + csum_at + 1] = 0;
        let hdr_sum = sum16(&seg[base + iph_len..base + hdr_len], psum);
        let sum = hdr_sum.wrapping_add(payload_sum);
        let csum = !fold16(sum);
        seg[base + csum_at..base + csum_at + 2].copy_from_slice(&csum.to_be_bytes());
        out.push((seg, TX_HEADROOM, total_len));
        next_data += gso_size;
        index += 1;
    }
    true
}

/// Perform one nonblocking TUN read directly into a pooled buffer with enough
/// headroom for the WireGuard header and trailing slack for padding/tag.
/// Returns plaintext packet descriptors as `(buffer, plaintext_start, len)`.
pub(super) fn read_tun_direct(
    fd: RawFd,
    vnet_hdr: bool,
    free: &mut Vec<Vec<u8>>,
    out: &mut Vec<(Vec<u8>, usize, usize)>,
) -> io::Result<usize> {
    let max_read = 65535 + VIRTIO_NET_HDR_LEN;
    let want_cap = TX_HEADROOM + max_read + TX_TAIL;
    let mut pkt = free.pop().unwrap_or_default();
    pkt.clear();
    if pkt.capacity() < want_cap {
        pkt.reserve(want_cap);
    }
    pkt.resize(TX_HEADROOM, 0);
    let max_len = pkt.capacity() - TX_HEADROOM - TX_TAIL;
    let ptr = unsafe { pkt.as_mut_ptr().add(TX_HEADROOM) };
    let n = unsafe { libc::read(fd, ptr as *mut libc::c_void, max_len) };
    if n < 0 {
        let err = io::Error::last_os_error();
        free.push(pkt);
        return Err(err);
    }
    if n == 0 {
        free.push(pkt);
        return Ok(0);
    }
    let n = n as usize;
    unsafe {
        pkt.set_len(TX_HEADROOM + n);
    }
    if !vnet_hdr {
        out.push((pkt, TX_HEADROOM, n));
        return Ok(n);
    }
    if n < VIRTIO_NET_HDR_LEN {
        free.push(pkt);
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "short virtio net header",
        ));
    }
    let plain_start = TX_HEADROOM + VIRTIO_NET_HDR_LEN;
    let plain_len = n - VIRTIO_NET_HDR_LEN;
    let hdr = match VirtioNetHdr::decode(&pkt[TX_HEADROOM..plain_start]) {
        Some(h) => h,
        None => {
            free.push(pkt);
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "bad virtio net header",
            ));
        }
    };
    if hdr.gso_type == VIRTIO_NET_HDR_GSO_NONE {
        if hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM != 0
            && !gso_none_checksum(
                &mut pkt[plain_start..plain_start + plain_len],
                hdr.csum_start,
                hdr.csum_offset,
            )
        {
            free.push(pkt);
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid virtio checksum metadata",
            ));
        }
        out.push((pkt, plain_start, plain_len));
    } else {
        let ok = split_gso_packet(&pkt[plain_start..plain_start + plain_len], hdr, out, free);
        if !ok {
            free.push(pkt);
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid virtio GSO packet",
            ));
        }
        free.push(pkt);
    }
    Ok(n)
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
        // Request per-datagram outer TOS/traffic-class ancillary data so the
        // runtime can implement RFC 6040 ECN copying.
        let (tos_level, tos_opt) = if domain == libc::AF_INET {
            (IPPROTO_IP_OPT, IP_RECVTOS_OPT)
        } else {
            (IPPROTO_IPV6_OPT, IPV6_RECVTCLASS_OPT)
        };
        let _ = libc::setsockopt(
            fd,
            tos_level,
            tos_opt,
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

#[allow(clippy::useless_conversion)]
fn cmsg_tos(control: &CmsgControl, controllen: usize) -> u8 {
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
        let is_tos = (hdr.cmsg_level == IPPROTO_IP_OPT && hdr.cmsg_type == IP_TOS_OPT)
            || (hdr.cmsg_level == IPPROTO_IPV6_OPT && hdr.cmsg_type == IPV6_TCLASS_OPT);
        if is_tos {
            let data_off = unsafe { usize::try_from(libc::CMSG_LEN(0)).unwrap_or(usize::MAX) };
            if len >= data_off + 4 {
                let mut b = [0u8; 4];
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        control.0.as_ptr().add(offset + data_off),
                        b.as_mut_ptr(),
                        4,
                    );
                }
                return libc::c_int::from_ne_bytes(b) as u8;
            }
            if len > data_off {
                return unsafe { *control.0.as_ptr().add(offset + data_off) };
            }
        }
        let step = unsafe { usize::try_from(libc::CMSG_SPACE(0)).unwrap_or(0) };
        if step == 0 {
            break;
        }
        offset += (len + step - 1) & !(step - 1);
    }
    0
}

/// Receive a batch of UDP datagrams into reusable `bufs` without allocating
/// per-datagram packet copies. `out` is filled with `(source, buffer_index,
/// offset, length)` (UDP GRO coalesced datagrams are split into their
/// individual WireGuard datagrams) and reused by the caller across calls.
/// Returns the number of received messages (not split segments).
#[cfg(test)]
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

pub(super) struct RecvMsg {
    pub(super) src: SocketAddr,
    pub(super) buf_idx: usize,
    pub(super) len: usize,
    pub(super) gso: usize,
    pub(super) tos: u8,
}

/// Receive a batch of UDP datagrams into caller-owned buffers (using their
/// spare capacity directly, so buffers can be moved out without an extra
/// copy). Returns one entry per received datagram with `gso` set to the
/// segment size when UDP GRO coalesced several WireGuard datagrams.
#[allow(clippy::useless_conversion, clippy::needless_range_loop)]
pub(super) fn recv_batch_msgs(
    scratch: &mut RecvBatchScratch,
    udp: &UdpSocket,
    bufs: &mut [Vec<u8>],
    out: &mut Vec<RecvMsg>,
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
            iov_len: buf.capacity(),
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
        if let Some(src) = src {
            let cap = bufs[i].capacity();
            if len > 0 && len <= cap {
                unsafe {
                    bufs[i].set_len(len);
                }
            } else {
                unsafe {
                    bufs[i].set_len(0);
                }
            }
            let gso = cmsg_gro_size(
                &scratch.controls[i],
                usize::try_from(scratch.msgs[i].msg_hdr.msg_controllen).unwrap_or(usize::MAX),
            );
            let gso = match gso {
                Some(g) if g > 0 && g < len => g,
                _ => 0,
            };
            let tos = cmsg_tos(
                &scratch.controls[i],
                usize::try_from(scratch.msgs[i].msg_hdr.msg_controllen).unwrap_or(usize::MAX),
            );
            out.push(RecvMsg {
                src,
                buf_idx: i,
                len,
                gso,
                tos,
            });
        } else {
            unsafe {
                bufs[i].set_len(0);
            }
        }
    }
    n as usize
}

const MAX_GSO_SEGMENTS: usize = 64;
const MAX_GSO_BYTES: usize = 60_000;

pub(super) trait UdpPacketData {
    fn data(&self) -> &[u8];
    fn tos(&self) -> u8 {
        0
    }
}

impl UdpPacketData for Vec<u8> {
    fn data(&self) -> &[u8] {
        self
    }
}

/// Owned UDP payload with an explicit outer TOS/traffic-class byte.
pub(super) struct UdpPayload {
    pub(super) data: Vec<u8>,
    pub(super) tos: u8,
}

impl UdpPacketData for UdpPayload {
    fn data(&self) -> &[u8] {
        &self.data
    }

    fn tos(&self) -> u8 {
        self.tos
    }
}

/// UDP packet stored as a slice of a pooled buffer (allows zero-copy TUN
/// reads where the WireGuard header is written before the plaintext).
pub(super) struct OutPacket {
    pub(super) buf: Vec<u8>,
    pub(super) start: usize,
    pub(super) len: usize,
    pub(super) tos: u8,
}

impl OutPacket {
    #[cfg(test)]
    pub(super) fn new(buf: Vec<u8>, start: usize, len: usize) -> Self {
        Self {
            buf,
            start,
            len,
            tos: 0,
        }
    }

    pub(super) fn new_with_tos(buf: Vec<u8>, start: usize, len: usize, tos: u8) -> Self {
        Self {
            buf,
            start,
            len,
            tos,
        }
    }
}

impl UdpPacketData for OutPacket {
    fn data(&self) -> &[u8] {
        &self.buf[self.start..self.start + self.len]
    }

    fn tos(&self) -> u8 {
        self.tos
    }
}

#[derive(Default)]
pub(super) struct SendBatchScratch {
    addrs: Vec<libc::sockaddr_storage>,
    lens: Vec<libc::socklen_t>,
    iovs: Vec<libc::iovec>,
    msgs: Vec<libc::mmsghdr>,
    controls: Vec<CmsgControl>,
    group_counts: Vec<usize>,
    group_starts: Vec<usize>,
    group_lens: Vec<usize>,
    group_tos: Vec<u8>,
}

unsafe fn append_cmsg(
    buf: &mut CmsgControl,
    offset: usize,
    level: libc::c_int,
    ty: libc::c_int,
    data: &[u8],
) -> usize {
    let space = libc::CMSG_SPACE(data.len() as u32) as usize;
    let len = libc::CMSG_LEN(data.len() as u32) as usize;
    if offset + space > buf.0.len() {
        return offset;
    }
    let base = buf.0.as_mut_ptr().add(offset);
    std::ptr::write_bytes(base, 0, space);
    let hdr = base as *mut libc::cmsghdr;
    (*hdr).cmsg_len = len as _;
    (*hdr).cmsg_level = level;
    (*hdr).cmsg_type = ty;
    let data_off = libc::CMSG_LEN(0) as usize;
    std::ptr::copy_nonoverlapping(data.as_ptr(), base.add(data_off), data.len());
    offset + space
}

unsafe fn write_gso_cmsg(buf: &mut CmsgControl, offset: usize, gso_size: u16) -> usize {
    append_cmsg(buf, offset, SOL_UDP, UDP_SEGMENT, &gso_size.to_ne_bytes())
}

unsafe fn write_tos_cmsg(buf: &mut CmsgControl, offset: usize, dest: SocketAddr, tos: u8) -> usize {
    if tos == 0 {
        return offset;
    }
    let value = tos as libc::c_int;
    match dest {
        SocketAddr::V4(_) => append_cmsg(
            buf,
            offset,
            IPPROTO_IP_OPT,
            IP_TOS_OPT,
            &value.to_ne_bytes(),
        ),
        SocketAddr::V6(_) => append_cmsg(
            buf,
            offset,
            IPPROTO_IPV6_OPT,
            IPV6_TCLASS_OPT,
            &value.to_ne_bytes(),
        ),
    }
}

impl SendBatchScratch {
    fn send_plain<T: UdpPacketData>(&mut self, fd: RawFd, batch: &[(SocketAddr, T)]) -> usize {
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
        self.controls.resize_with(n, CmsgControl::default);
        for (i, (dest, data)) in batch.iter().enumerate() {
            let bytes = data.data();
            self.lens[i] = sockaddr_to_libc(*dest, &mut self.addrs[i]);
            self.iovs[i] = libc::iovec {
                iov_base: bytes.as_ptr() as *mut libc::c_void,
                iov_len: bytes.len(),
            };
        }
        for (i, (dest, data)) in batch.iter().enumerate() {
            let tos = data.tos();
            let ctl_len = unsafe { write_tos_cmsg(&mut self.controls[i], 0, *dest, tos) };
            let m = &mut self.msgs[i];
            m.msg_hdr.msg_name = &mut self.addrs[i] as *mut _ as *mut libc::c_void;
            m.msg_hdr.msg_namelen = self.lens[i];
            m.msg_hdr.msg_iov = &mut self.iovs[i] as *mut libc::iovec;
            m.msg_hdr.msg_iovlen = 1;
            if ctl_len > 0 {
                m.msg_hdr.msg_control = self.controls[i].0.as_mut_ptr() as *mut libc::c_void;
                m.msg_hdr.msg_controllen = ctl_len as _;
            } else {
                m.msg_hdr.msg_control = std::ptr::null_mut();
                m.msg_hdr.msg_controllen = 0;
            }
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

    pub(super) fn send_batch<T: UdpPacketData>(
        &mut self,
        fd: RawFd,
        batch: &[(SocketAddr, T)],
    ) -> usize {
        let total = batch.len();
        if total == 0 {
            return 0;
        }
        self.group_counts.clear();
        self.group_starts.clear();
        self.group_lens.clear();
        self.group_tos.clear();
        let mut used_gso = false;
        let mut i = 0usize;
        while i < total {
            let (dest, data) = &batch[i];
            let len = data.data().len();
            let tos = data.tos();
            let mut count = 1usize;
            if len > 0 && len <= u16::MAX as usize && len <= MAX_GSO_BYTES {
                while i + count < total && count < MAX_GSO_SEGMENTS {
                    let (next_dest, next_data) = &batch[i + count];
                    if next_dest != dest || next_data.data().len() != len || next_data.tos() != tos
                    {
                        break;
                    }
                    if (count + 1).saturating_mul(len) > MAX_GSO_BYTES {
                        break;
                    }
                    count += 1;
                }
            }
            if count > 1 {
                used_gso = true;
            }
            self.group_counts.push(count);
            self.group_starts.push(i);
            self.group_lens.push(len);
            self.group_tos.push(tos);
            i += count;
        }
        let groups = self.group_counts.len();
        let total_iovs: usize = self.group_counts.iter().sum();
        self.addrs.clear();
        self.lens.clear();
        self.iovs.clear();
        self.msgs.clear();
        self.controls.clear();
        self.addrs
            .resize_with(groups, || unsafe { std::mem::zeroed() });
        self.lens.resize(groups, 0);
        self.iovs.resize(
            total_iovs,
            libc::iovec {
                iov_base: std::ptr::null_mut(),
                iov_len: 0,
            },
        );
        self.msgs
            .resize_with(groups, || unsafe { std::mem::zeroed() });
        self.controls.resize_with(groups, CmsgControl::default);
        let mut iov_cursor = 0usize;
        let mut ctl_ok = Vec::with_capacity(groups);
        for g in 0..groups {
            let start = self.group_starts[g];
            let count = self.group_counts[g];
            let len = self.group_lens[g];
            self.lens[g] = sockaddr_to_libc(batch[start].0, &mut self.addrs[g]);
            let iov_start = iov_cursor;
            // Build one iovec per original packet: UDP_SEGMENT concatenates
            // iovec payloads and segments by gso_size, so no contiguous copy
            // of the packet bytes is needed here.
            for k in 0..count {
                let bytes = batch[start + k].1.data();
                self.iovs[iov_cursor] = libc::iovec {
                    iov_base: bytes.as_ptr() as *mut libc::c_void,
                    iov_len: bytes.len(),
                };
                iov_cursor += 1;
            }
            let mut ctl_len = 0usize;
            if count > 1 {
                ctl_len = unsafe { write_gso_cmsg(&mut self.controls[g], ctl_len, len as u16) };
            }
            ctl_len = unsafe {
                write_tos_cmsg(
                    &mut self.controls[g],
                    ctl_len,
                    batch[start].0,
                    self.group_tos[g],
                )
            };
            ctl_ok.push(ctl_len);
            let m = &mut self.msgs[g];
            m.msg_hdr.msg_name = &mut self.addrs[g] as *mut _ as *mut libc::c_void;
            m.msg_hdr.msg_namelen = self.lens[g];
            m.msg_hdr.msg_iov = &mut self.iovs[iov_start] as *mut libc::iovec;
            m.msg_hdr.msg_iovlen = count as _;
            if ctl_len > 0 {
                m.msg_hdr.msg_control = self.controls[g].0.as_mut_ptr() as *mut libc::c_void;
                m.msg_hdr.msg_controllen = ctl_len as _;
            } else {
                m.msg_hdr.msg_control = std::ptr::null_mut();
                m.msg_hdr.msg_controllen = 0;
            }
        }
        let _ = ctl_ok;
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
        let mut total_msgs = 0usize;
        let mut bufs: Vec<Vec<u8>> = (0..32).map(|_| vec![0u8; 65535]).collect();
        let mut scratch = RecvBatchScratch::new(32);
        let mut out = Vec::new();
        for _ in 0..20 {
            let n = recv_batch_into(&mut scratch, &recv_sock, &mut bufs, &mut out);
            total_msgs += n;
            for &(src, idx, off, len) in &out {
                let _ = src;
                got.push(bufs[idx][off..off + len].to_vec());
            }
            if got.len() >= expected.len() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(total_msgs >= 1 && total_msgs <= expected.len());
        assert_eq!(got, expected);
    }

    #[test]
    fn recv_batch_msgs_moves_received_buffers_without_copy() {
        let recv_sock = bind_udp_reuseport("127.0.0.1:0".parse().unwrap()).unwrap();
        let dest = recv_sock.local_addr().unwrap();
        let sender = bind_udp_reuseport("127.0.0.1:0".parse().unwrap()).unwrap();
        let expected = vec![b"first".to_vec(), b"second-payload".to_vec()];
        let batch: Vec<(SocketAddr, Vec<u8>)> =
            expected.iter().cloned().map(|d| (dest, d)).collect();
        let mut send_scratch = SendBatchScratch::default();
        assert_eq!(send_scratch.send_batch(sender.as_raw_fd(), &batch), 2);

        let mut bufs: Vec<Vec<u8>> = (0..8).map(|_| Vec::with_capacity(65535)).collect();
        let mut scratch = RecvBatchScratch::new(8);
        let mut msgs = Vec::new();
        let mut got = Vec::new();
        for _ in 0..20 {
            let n = recv_batch_msgs(&mut scratch, &recv_sock, &mut bufs, &mut msgs);
            for (idx, msg) in msgs.drain(..).enumerate() {
                let _ = idx;
                assert_eq!(msg.gso, 0);
                let buf = std::mem::take(&mut bufs[msg.buf_idx]);
                assert_eq!(buf.len(), msg.len);
                got.push(buf[..msg.len].to_vec());
                bufs[msg.buf_idx] = Vec::with_capacity(65535);
            }
            if got.len() >= expected.len() || n == 0 {
                if got.len() >= expected.len() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        got.sort();
        let mut want = expected;
        want.sort();
        assert_eq!(got, want);
    }

    #[test]
    fn udp_send_receive_tos_ancillary_roundtrip() {
        let recv_sock = bind_udp_reuseport("127.0.0.1:0".parse().unwrap()).unwrap();
        let dest = recv_sock.local_addr().unwrap();
        let sender = bind_udp_reuseport("127.0.0.1:0".parse().unwrap()).unwrap();
        let batch = vec![
            (dest, OutPacket::new_with_tos(vec![0xAA; 32], 0, 32, 0x88)),
            (dest, OutPacket::new_with_tos(vec![0xBB; 32], 0, 32, 0x03)),
        ];
        let mut send_scratch = SendBatchScratch::default();
        assert_eq!(send_scratch.send_batch(sender.as_raw_fd(), &batch), 2);

        let mut bufs: Vec<Vec<u8>> = (0..8).map(|_| Vec::with_capacity(65535)).collect();
        let mut scratch = RecvBatchScratch::new(8);
        let mut msgs = Vec::new();
        let mut got: Vec<(u8, u8)> = Vec::new();
        for _ in 0..20 {
            let _ = recv_batch_msgs(&mut scratch, &recv_sock, &mut bufs, &mut msgs);
            for msg in msgs.drain(..) {
                if msg.len > 0 {
                    got.push((bufs[msg.buf_idx][0], msg.tos));
                }
            }
            if got.len() >= 2 {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        got.sort();
        assert_eq!(got, vec![(0xAA, 0x88), (0xBB, 0x03)]);
    }

    #[test]
    fn out_packet_send_batch_uses_offset_and_length() {
        let recv_sock = bind_udp_reuseport("127.0.0.1:0".parse().unwrap()).unwrap();
        let dest = recv_sock.local_addr().unwrap();
        let sender = bind_udp_reuseport("127.0.0.1:0".parse().unwrap()).unwrap();
        let mut buf = vec![0xAAu8; 10];
        buf.extend_from_slice(b"offset-payload");
        buf.extend_from_slice(&[0xBBu8; 7]);
        let batch = vec![(dest, OutPacket::new(buf, 10, 14))];
        let mut send_scratch = SendBatchScratch::default();
        assert_eq!(send_scratch.send_batch(sender.as_raw_fd(), &batch), 1);
        let mut got = Vec::new();
        for _ in 0..20 {
            let batch = recv_batch(&recv_sock, 4);
            got.extend(batch.into_iter().map(|(_, data)| data));
            if !got.is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(got, vec![b"offset-payload".to_vec()]);
    }

    fn ipv4_tcp_gso_packet(payload: &[u8], gso_size: usize) -> Vec<u8> {
        let total = 40 + payload.len();
        let mut pkt = vec![0u8; total];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        pkt[8] = 64;
        pkt[9] = IPPROTO_TCP;
        pkt[12..16].copy_from_slice(&[10, 0, 0, 1]);
        pkt[16..20].copy_from_slice(&[10, 0, 0, 2]);
        pkt[20..22].copy_from_slice(&12345u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&80u16.to_be_bytes());
        pkt[24..28].copy_from_slice(&1000u32.to_be_bytes());
        pkt[32] = 0x50;
        pkt[33] = 0x18;
        pkt[34..36].copy_from_slice(&65535u16.to_be_bytes());
        pkt[40..].copy_from_slice(payload);
        let _ = gso_size;
        pkt
    }

    #[test]
    fn split_gso_packet_offsets_segments_and_builds_valid_checksums() {
        let payload: Vec<u8> = (0..300u32).map(|i| (i % 251) as u8).collect();
        let packet = ipv4_tcp_gso_packet(&payload, 100);
        let hdr = VirtioNetHdr {
            flags: 0,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
            hdr_len: 40,
            gso_size: 100,
            csum_start: 20,
            csum_offset: 16,
        };
        let mut out = Vec::new();
        let mut free = Vec::new();
        assert!(split_gso_packet(&packet, hdr, &mut out, &mut free));
        assert_eq!(out.len(), 3);
        for (index, (seg, start, len)) in out.iter().enumerate() {
            assert_eq!(*start, TX_HEADROOM);
            assert_eq!(*len, 140);
            let pkt = &seg[*start..*start + *len];
            assert_eq!(u16::from_be_bytes([pkt[2], pkt[3]]), 140);
            assert_eq!(
                u32::from_be_bytes([pkt[24], pkt[25], pkt[26], pkt[27]]),
                1000 + 100 * index as u32
            );
            assert_eq!(&pkt[40..], &payload[index * 100..(index + 1) * 100]);
            assert_eq!(fold16(sum16(&pkt[..20], 0)), 0xffff);
            let psum = pseudo_sum(IPPROTO_TCP, &pkt[12..16], &pkt[16..20], 120);
            assert_eq!(fold16(sum16(&pkt[20..140], psum)), 0xffff);
        }
    }

    #[test]
    fn gso_none_checksum_fills_ipv4_tcp_checksum() {
        let mut pkt = ipv4_tcp_gso_packet(b"hello", 5);
        assert_eq!(pkt.len(), 45);
        let psum = pseudo_sum(IPPROTO_TCP, &pkt[12..16], &pkt[16..20], 25);
        // The kernel supplies the folded pseudo-header sum in the checksum
        // field when VIRTIO_NET_HDR_F_NEEDS_CSUM is set.
        pkt[36..38].copy_from_slice(&fold16(psum).to_be_bytes());
        assert!(gso_none_checksum(&mut pkt, 20, 16));
        assert_eq!(fold16(sum16(&pkt[20..], psum)), 0xffff);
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

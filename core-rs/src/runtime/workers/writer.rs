//! Parallel TUN writer workers (one per TUN multiqueue fd) with optional TCP
//! GRO coalescing when the TUN device supports virtio net headers.

use super::super::io::{
    ip_packet_checksum_valid, ipv4_header_checksum, transport_pseudo_folded_sum, write_tun,
    VirtioNetHdr, IPPROTO_TCP, IPPROTO_UDP, VIRTIO_NET_HDR_F_NEEDS_CSUM, VIRTIO_NET_HDR_GSO_TCPV4,
    VIRTIO_NET_HDR_GSO_TCPV6, VIRTIO_NET_HDR_GSO_UDP_L4,
};
use super::pool::PacketPool;
use super::spawn_guarded;
use std::collections::HashMap;
use std::io;
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

const TUN_WRITER_QUEUE_CAPACITY: usize = 4096;
const MAX_GRO_PACKET: usize = 65535;

pub(super) struct TunPacket {
    pub(super) buf: Vec<u8>,
    pub(super) start: usize,
    pub(super) len: usize,
}

impl TunPacket {
    pub(super) fn new(buf: Vec<u8>, start: usize, len: usize) -> Self {
        Self { buf, start, len }
    }

    pub(super) fn as_slice(&self) -> &[u8] {
        &self.buf[self.start..self.start + self.len]
    }
}

pub(super) struct TunWriterPool {
    pub(super) senders: Vec<SyncSender<Vec<TunPacket>>>,
}

impl TunWriterPool {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn spawn(
        tun_fds: &[RawFd],
        packet_pool: Arc<PacketPool>,
        vnet_hdr: bool,
        udp_gso: bool,
        workers: usize,
        stop: Arc<AtomicBool>,
        panicked: Arc<AtomicBool>,
        ready: Option<Arc<AtomicBool>>,
        queue_drops: Arc<AtomicU64>,
    ) -> io::Result<(Self, Vec<JoinHandle<()>>)> {
        let count = workers.max(1);
        if tun_fds.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "no TUN fd for writer pool",
            ));
        }
        let mut senders = Vec::with_capacity(count);
        let mut handles = Vec::with_capacity(count);
        for i in 0..count {
            let fd = tun_fds[i % tun_fds.len()];
            let (tx, rx) = mpsc::sync_channel::<Vec<TunPacket>>(TUN_WRITER_QUEUE_CAPACITY);
            let stop_w = stop.clone();
            let drops_w = queue_drops.clone();
            let pool_w = packet_pool.clone();
            let handle = spawn_guarded(
                &format!("wg-tun-writer-{i}"),
                stop.clone(),
                panicked.clone(),
                ready.clone(),
                move || tun_writer_loop(fd, vnet_hdr, udp_gso, rx, stop_w, drops_w, pool_w),
            )?;
            senders.push(tx);
            handles.push(handle);
        }
        Ok((Self { senders }, handles))
    }

    pub(super) fn writer_count(&self) -> usize {
        self.senders.len()
    }

    pub(super) fn writer_index(&self, packet: &[u8]) -> usize {
        if self.senders.is_empty() {
            0
        } else {
            flow_writer_index(packet, self.senders.len())
        }
    }

    pub(super) fn try_send_batch(
        &self,
        idx: usize,
        packets: Vec<TunPacket>,
        queue_drops: &AtomicU64,
    ) -> bool {
        if packets.is_empty() {
            return true;
        }
        let Some(tx) = self.senders.get(idx) else {
            queue_drops.fetch_add(packets.len() as u64, Ordering::Relaxed);
            return false;
        };
        let dropped = packets.len() as u64;
        match tx.try_send(packets) {
            Ok(()) => true,
            Err(_) => {
                queue_drops.fetch_add(dropped, Ordering::Relaxed);
                false
            }
        }
    }
}

fn tun_writer_loop(
    fd: RawFd,
    vnet_hdr: bool,
    udp_gso: bool,
    rx: Receiver<Vec<TunPacket>>,
    stop: Arc<AtomicBool>,
    queue_drops: Arc<AtomicU64>,
    packet_pool: Arc<PacketPool>,
) {
    let mut tcp_groups: HashMap<FlowKey, TcpGroup> = HashMap::new();
    let mut udp_groups: HashMap<UdpFlowKey, UdpGroup> = HashMap::new();
    let mut buf_pool: Vec<Vec<u8>> = Vec::new();
    loop {
        let packets = match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(p) => p,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                continue;
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        };
        if vnet_hdr {
            write_batch_gro(
                fd,
                &packets,
                udp_gso,
                &mut tcp_groups,
                &mut udp_groups,
                &mut buf_pool,
                &queue_drops,
            );
        } else {
            for packet in &packets {
                write_one(fd, packet.as_slice(), 1, &queue_drops);
            }
        }
        let recycle: Vec<Vec<u8>> = packets.into_iter().map(|p| p.buf).collect();
        packet_pool.give_batch(recycle);
    }
}

fn take_buf(pool: &mut Vec<Vec<u8>>, cap: usize) -> Vec<u8> {
    let mut buf = pool.pop().unwrap_or_default();
    buf.clear();
    if buf.capacity() < cap {
        buf.reserve(cap - buf.capacity());
    }
    buf
}

fn put_buf(pool: &mut Vec<Vec<u8>>, mut buf: Vec<u8>) {
    if pool.len() < 64 {
        buf.clear();
        pool.push(buf);
    }
}

fn write_one(fd: RawFd, packet: &[u8], packets: u64, queue_drops: &AtomicU64) {
    let mut attempts = 0usize;
    loop {
        match write_tun(fd, packet) {
            Ok(true) => break,
            Ok(false) => {
                attempts += 1;
                if attempts < 64 {
                    thread::yield_now();
                    continue;
                }
                queue_drops.fetch_add(packets, Ordering::Relaxed);
                break;
            }
            Err(_) => {
                queue_drops.fetch_add(packets, Ordering::Relaxed);
                break;
            }
        }
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct FlowKey {
    is_v6: bool,
    src: [u8; 16],
    dst: [u8; 16],
    sport: u16,
    dport: u16,
    ack: u32,
}

struct TcpMeta {
    key: FlowKey,
    is_v6: bool,
    iph_len: usize,
    hdr_len: usize,
    seq: u32,
    psh: bool,
    payload_len: usize,
    candidate: bool,
}

fn parse_tcp(packet: &[u8]) -> Option<TcpMeta> {
    if packet.is_empty() {
        return None;
    }
    let is_v6 = match packet[0] >> 4 {
        4 => false,
        6 => true,
        _ => return None,
    };
    let iph_len;
    let mut src = [0u8; 16];
    let mut dst = [0u8; 16];
    if !is_v6 {
        if packet.len() < 20 {
            return None;
        }
        iph_len = ((packet[0] & 0x0f) as usize) * 4;
        if iph_len < 20 || packet.len() < iph_len + 20 || packet[9] != IPPROTO_TCP {
            return None;
        }
        let frag = u16::from_be_bytes([packet[6], packet[7]]);
        if frag & 0x3fff != 0 {
            return None;
        }
        src[..4].copy_from_slice(&packet[12..16]);
        dst[..4].copy_from_slice(&packet[16..20]);
    } else {
        if packet.len() < 40 || packet[6] != IPPROTO_TCP {
            return None;
        }
        iph_len = 40;
        src.copy_from_slice(&packet[8..24]);
        dst.copy_from_slice(&packet[24..40]);
    }
    let tcp = &packet[iph_len..];
    if tcp.len() < 20 {
        return None;
    }
    let tcp_hlen = ((tcp[12] >> 4) as usize) * 4;
    if !(20..=60).contains(&tcp_hlen) || tcp.len() < tcp_hlen {
        return None;
    }
    let hdr_len = iph_len + tcp_hlen;
    let sport = u16::from_be_bytes([tcp[0], tcp[1]]);
    let dport = u16::from_be_bytes([tcp[2], tcp[3]]);
    let seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
    let ack = u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]);
    let flags = tcp[13];
    let payload_len = packet.len() - hdr_len;
    let psh = flags & 0x08 != 0;
    let candidate = payload_len > 0
        && payload_len <= u16::MAX as usize
        && (flags == 0x10 || flags == 0x18)
        && ip_packet_checksum_valid(packet, iph_len, IPPROTO_TCP, is_v6);
    Some(TcpMeta {
        key: FlowKey {
            is_v6,
            src,
            dst,
            sport,
            dport,
            ack,
        },
        is_v6,
        iph_len,
        hdr_len,
        seq,
        psh,
        payload_len,
        candidate,
    })
}

fn headers_can_coalesce(old: &[u8], new: &[u8], meta: &TcpMeta) -> bool {
    if old.len() < meta.hdr_len || new.len() < meta.hdr_len {
        return false;
    }
    if meta.is_v6 {
        if old[0] != new[0] || old[1] >> 4 != new[1] >> 4 || old[7] != new[7] {
            return false;
        }
    } else if old[1] != new[1] || old[6] >> 5 != new[6] >> 5 || old[8] != new[8] {
        return false;
    }
    // TCP options must match, and all fields except seq/flags/checksum.
    if old[meta.iph_len + 20..meta.hdr_len] != new[meta.iph_len + 20..meta.hdr_len] {
        return false;
    }
    let old_tcp = &old[meta.iph_len..meta.hdr_len];
    let new_tcp = &new[meta.iph_len..meta.hdr_len];
    for (i, (&a, &b)) in old_tcp.iter().zip(new_tcp.iter()).enumerate() {
        if i == 4 || i == 5 || i == 6 || i == 7 || i == 13 || i == 16 || i == 17 {
            continue;
        }
        if a != b {
            return false;
        }
    }
    true
}

struct TcpGroup {
    buf: Vec<u8>, // 10-byte virtio header + coalesced IP packet
    is_v6: bool,
    iph_len: usize,
    hdr_len: usize,
    first_seq: u32,
    total_payload: u32,
    gso_size: u16,
    num_merged: u32,
    psh: bool,
}

impl TcpGroup {
    fn finalize(&mut self) {
        if self.num_merged == 0 {
            self.buf[..10].fill(0);
            return;
        }
        let pkt_len = self.buf.len() - 10;
        let hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: if self.is_v6 {
                VIRTIO_NET_HDR_GSO_TCPV6
            } else {
                VIRTIO_NET_HDR_GSO_TCPV4
            },
            hdr_len: self.hdr_len as u16,
            gso_size: self.gso_size,
            csum_start: self.iph_len as u16,
            csum_offset: 16,
        };
        hdr.encode(&mut self.buf[..10]);
        if self.is_v6 {
            let payload_len = (pkt_len - self.iph_len) as u16;
            self.buf[10 + 4..10 + 6].copy_from_slice(&payload_len.to_be_bytes());
        } else {
            self.buf[10 + 2..10 + 4].copy_from_slice(&(pkt_len as u16).to_be_bytes());
            self.buf[10 + 10] = 0;
            self.buf[10 + 11] = 0;
            let csum = ipv4_header_checksum(&self.buf[10..10 + self.iph_len]);
            self.buf[10 + 10..10 + 12].copy_from_slice(&csum.to_be_bytes());
        }
        let transport_len = (pkt_len - self.iph_len) as u16;
        if let Some(psum) = transport_pseudo_folded_sum(
            &self.buf[10..],
            self.iph_len,
            self.is_v6,
            IPPROTO_TCP,
            transport_len,
        ) {
            let at = 10 + self.iph_len + 16;
            self.buf[at..at + 2].copy_from_slice(&psum.to_be_bytes());
        }
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct UdpFlowKey {
    is_v6: bool,
    src: [u8; 16],
    dst: [u8; 16],
    sport: u16,
    dport: u16,
}

struct UdpMeta {
    key: UdpFlowKey,
    is_v6: bool,
    iph_len: usize,
    hdr_len: usize,
    payload_len: usize,
    candidate: bool,
}

fn parse_udp(packet: &[u8]) -> Option<UdpMeta> {
    if packet.is_empty() {
        return None;
    }
    let is_v6 = match packet[0] >> 4 {
        4 => false,
        6 => true,
        _ => return None,
    };
    let iph_len;
    let mut src = [0u8; 16];
    let mut dst = [0u8; 16];
    if !is_v6 {
        if packet.len() < 28 {
            return None;
        }
        iph_len = ((packet[0] & 0x0f) as usize) * 4;
        if iph_len < 20 || packet.len() < iph_len + 8 || packet[9] != IPPROTO_UDP {
            return None;
        }
        let frag = u16::from_be_bytes([packet[6], packet[7]]);
        if frag & 0x3fff != 0 {
            return None;
        }
        src[..4].copy_from_slice(&packet[12..16]);
        dst[..4].copy_from_slice(&packet[16..20]);
    } else {
        if packet.len() < 48 || packet[6] != IPPROTO_UDP {
            return None;
        }
        iph_len = 40;
        src.copy_from_slice(&packet[8..24]);
        dst.copy_from_slice(&packet[24..40]);
    }
    let udp = &packet[iph_len..];
    if udp.len() < 8 {
        return None;
    }
    let sport = u16::from_be_bytes([udp[0], udp[1]]);
    let dport = u16::from_be_bytes([udp[2], udp[3]]);
    let payload_len = packet.len() - iph_len - 8;
    let udp_csum = u16::from_be_bytes([udp[6], udp[7]]);
    let checksum_ok =
        (!is_v6 && udp_csum == 0) || ip_packet_checksum_valid(packet, iph_len, IPPROTO_UDP, is_v6);
    let candidate = payload_len > 0 && payload_len <= u16::MAX as usize && checksum_ok;
    Some(UdpMeta {
        key: UdpFlowKey {
            is_v6,
            src,
            dst,
            sport,
            dport,
        },
        is_v6,
        iph_len,
        hdr_len: iph_len + 8,
        payload_len,
        candidate,
    })
}

struct UdpGroup {
    buf: Vec<u8>,
    is_v6: bool,
    iph_len: usize,
    hdr_len: usize,
    gso_size: u16,
    num_merged: u32,
    closed: bool,
}

impl UdpGroup {
    fn finalize(&mut self) {
        if self.num_merged == 0 {
            self.buf[..10].fill(0);
            return;
        }
        let pkt_len = self.buf.len() - 10;
        let hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_UDP_L4,
            hdr_len: self.hdr_len as u16,
            gso_size: self.gso_size,
            csum_start: self.iph_len as u16,
            csum_offset: 6,
        };
        hdr.encode(&mut self.buf[..10]);
        if self.is_v6 {
            let payload_len = (pkt_len - self.iph_len) as u16;
            self.buf[10 + 4..10 + 6].copy_from_slice(&payload_len.to_be_bytes());
        } else {
            self.buf[10 + 2..10 + 4].copy_from_slice(&(pkt_len as u16).to_be_bytes());
            self.buf[10 + 10] = 0;
            self.buf[10 + 11] = 0;
            let csum = ipv4_header_checksum(&self.buf[10..10 + self.iph_len]);
            self.buf[10 + 10..10 + 12].copy_from_slice(&csum.to_be_bytes());
        }
        let udp_len = (pkt_len - self.iph_len) as u16;
        self.buf[10 + self.iph_len + 4..10 + self.iph_len + 6]
            .copy_from_slice(&udp_len.to_be_bytes());
        if let Some(psum) = transport_pseudo_folded_sum(
            &self.buf[10..],
            self.iph_len,
            self.is_v6,
            IPPROTO_UDP,
            udp_len,
        ) {
            let at = 10 + self.iph_len + 6;
            self.buf[at..at + 2].copy_from_slice(&psum.to_be_bytes());
        }
    }
}

fn ip_headers_can_coalesce(old: &[u8], new: &[u8], iph_len: usize, is_v6: bool) -> bool {
    if old.len() < iph_len || new.len() < iph_len {
        return false;
    }
    if is_v6 {
        old[0] == new[0] && old[1] >> 4 == new[1] >> 4 && old[7] == new[7]
    } else {
        old[1] == new[1] && old[6] >> 5 == new[6] >> 5 && old[8] == new[8]
    }
}

fn write_batch_gro(
    fd: RawFd,
    packets: &[TunPacket],
    udp_gso: bool,
    groups: &mut HashMap<FlowKey, TcpGroup>,
    udp_groups: &mut HashMap<UdpFlowKey, UdpGroup>,
    buf_pool: &mut Vec<Vec<u8>>,
    queue_drops: &AtomicU64,
) {
    for packet in packets {
        let pkt = packet.as_slice();
        let Some(meta) = parse_tcp(pkt) else {
            if udp_gso {
                if let Some(umeta) = parse_udp(pkt) {
                    if !umeta.candidate {
                        if let Some(mut old) = udp_groups.remove(&umeta.key) {
                            old.finalize();
                            write_one(fd, &old.buf, (old.num_merged + 1) as u64, queue_drops);
                            put_buf(buf_pool, std::mem::take(&mut old.buf));
                        }
                        let mut out = take_buf(buf_pool, 10 + pkt.len());
                        out.resize(10, 0);
                        out.extend_from_slice(pkt);
                        write_one(fd, &out, 1, queue_drops);
                        put_buf(buf_pool, out);
                        continue;
                    }
                    if let Some(group) = udp_groups.get_mut(&umeta.key) {
                        let can_append = !group.closed
                            && ip_headers_can_coalesce(
                                &group.buf[10..],
                                pkt,
                                umeta.iph_len,
                                umeta.is_v6,
                            )
                            && umeta.payload_len <= group.gso_size as usize
                            && group.buf.len() + umeta.payload_len <= MAX_GRO_PACKET + 10;
                        if can_append {
                            group.buf.extend_from_slice(&pkt[umeta.hdr_len..]);
                            group.num_merged += 1;
                            if umeta.payload_len < group.gso_size as usize {
                                group.closed = true;
                            }
                            continue;
                        }
                    }
                    if let Some(mut old) = udp_groups.remove(&umeta.key) {
                        old.finalize();
                        write_one(fd, &old.buf, (old.num_merged + 1) as u64, queue_drops);
                        put_buf(buf_pool, std::mem::take(&mut old.buf));
                    }
                    let mut buf = take_buf(buf_pool, 10 + pkt.len());
                    buf.resize(10, 0);
                    buf.extend_from_slice(pkt);
                    udp_groups.insert(
                        umeta.key,
                        UdpGroup {
                            buf,
                            is_v6: umeta.is_v6,
                            iph_len: umeta.iph_len,
                            hdr_len: umeta.hdr_len,
                            gso_size: umeta.payload_len as u16,
                            num_merged: 0,
                            closed: false,
                        },
                    );
                    continue;
                }
            }
            let mut out = take_buf(buf_pool, 10 + pkt.len());
            out.resize(10, 0);
            out.extend_from_slice(pkt);
            write_one(fd, &out, 1, queue_drops);
            put_buf(buf_pool, out);
            continue;
        };
        if !meta.candidate {
            if let Some(mut old) = groups.remove(&meta.key) {
                old.finalize();
                write_one(fd, &old.buf, (old.num_merged + 1) as u64, queue_drops);
                put_buf(buf_pool, std::mem::take(&mut old.buf));
            }
            let mut out = take_buf(buf_pool, 10 + pkt.len());
            out.resize(10, 0);
            out.extend_from_slice(pkt);
            write_one(fd, &out, 1, queue_drops);
            put_buf(buf_pool, out);
            continue;
        }
        if let Some(group) = groups.get_mut(&meta.key) {
            let expected_seq = group.first_seq.wrapping_add(group.total_payload);
            let can_append = !group.psh
                && meta.hdr_len == group.hdr_len
                && meta.iph_len == group.iph_len
                && meta.seq == expected_seq
                && meta.payload_len <= group.gso_size as usize
                && group.buf.len() + meta.payload_len <= MAX_GRO_PACKET + 10
                && headers_can_coalesce(&group.buf[10..], pkt, &meta);
            if can_append {
                if meta.psh {
                    group.buf[10 + meta.iph_len + 13] |= 0x08;
                }
                group.buf.extend_from_slice(&pkt[meta.hdr_len..]);
                group.total_payload = group.total_payload.wrapping_add(meta.payload_len as u32);
                group.num_merged += 1;
                if meta.psh || meta.payload_len < group.gso_size as usize {
                    group.psh = true;
                }
                continue;
            }
        }
        if let Some(mut old) = groups.remove(&meta.key) {
            old.finalize();
            write_one(fd, &old.buf, (old.num_merged + 1) as u64, queue_drops);
            put_buf(buf_pool, std::mem::take(&mut old.buf));
        }
        let mut buf = take_buf(buf_pool, 10 + pkt.len());
        buf.resize(10, 0);
        buf.extend_from_slice(pkt);
        let group = TcpGroup {
            buf,
            is_v6: meta.is_v6,
            iph_len: meta.iph_len,
            hdr_len: meta.hdr_len,
            first_seq: meta.seq,
            total_payload: meta.payload_len as u32,
            gso_size: meta.payload_len as u16,
            num_merged: 0,
            psh: meta.psh,
        };
        groups.insert(meta.key, group);
    }
    for mut group in groups.drain().map(|(_, g)| g) {
        group.finalize();
        write_one(fd, &group.buf, (group.num_merged + 1) as u64, queue_drops);
        put_buf(buf_pool, std::mem::take(&mut group.buf));
    }
    for mut group in udp_groups.drain().map(|(_, g)| g) {
        group.finalize();
        write_one(fd, &group.buf, (group.num_merged + 1) as u64, queue_drops);
        put_buf(buf_pool, std::mem::take(&mut group.buf));
    }
}

#[inline]
fn fnv1a(bytes: &[u8], mut hash: u64) -> u64 {
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x100_0000_01b3);
    }
    hash
}

/// Hash the inner IP flow so packets belonging to the same flow always go
/// through the same writer (preserving per-flow ordering) while independent
/// TCP/UDP flows are written to different TUN queues in parallel.
fn flow_writer_index(packet: &[u8], writers: usize) -> usize {
    if writers <= 1 || packet.is_empty() {
        return 0;
    }
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    match packet[0] >> 4 {
        4 if packet.len() >= 20 => {
            let ihl = ((packet[0] & 0x0f) as usize) * 4;
            let proto = packet[9];
            hash = fnv1a(&packet[12..20], hash);
            hash = fnv1a(&[proto], hash);
            if ihl >= 20 && packet.len() >= ihl + 4 && (proto == 6 || proto == 17) {
                hash = fnv1a(&packet[ihl..ihl + 4], hash);
            }
        }
        6 if packet.len() >= 40 => {
            let proto = packet[6];
            hash = fnv1a(&packet[8..40], hash);
            hash = fnv1a(&[proto], hash);
            if packet.len() >= 44 && (proto == 6 || proto == 17) {
                hash = fnv1a(&packet[40..44], hash);
            }
        }
        _ => {
            hash = fnv1a(&packet[..packet.len().min(40)], hash);
        }
    }
    (hash as usize) % writers
}

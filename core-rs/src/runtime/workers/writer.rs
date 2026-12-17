//! Parallel TUN writer workers (one per TUN multiqueue fd) with optional TCP
//! GRO coalescing when the TUN device supports virtio net headers.

use super::super::io::{
    ipv4_header_checksum, transport_pseudo_folded_sum, write_tun, VirtioNetHdr, IPPROTO_TCP,
    IPPROTO_UDP, VIRTIO_NET_HDR_F_NEEDS_CSUM, VIRTIO_NET_HDR_GSO_TCPV4, VIRTIO_NET_HDR_GSO_TCPV6,
    VIRTIO_NET_HDR_GSO_UDP_L4,
};
use super::pool::{PacketPool, SharedPacket};
use super::shard::AnalyticsInput;
use super::spawn_guarded;
use super::tuning;
use crate::tcp::{AnalyticsShard, TcpPacket};
use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};
use std::io;
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const TUN_WRITER_QUEUE_CAPACITY: usize = 4096;
const MAX_GRO_PACKET: usize = 65535;

#[derive(Default)]
struct FastHasher(u64);

impl FastHasher {
    #[inline]
    fn add(&mut self, v: u64) {
        self.0 = (self.0 ^ v).wrapping_mul(0x517c_c1b7_2722_0a95);
    }
}

impl Hasher for FastHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let mut chunks = bytes.chunks_exact(8);
        for c in chunks.by_ref() {
            let v = u64::from_ne_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]);
            self.add(v);
        }
        let rem = chunks.remainder();
        let mut tail = bytes.len() as u64;
        for (i, &b) in rem.iter().enumerate() {
            tail ^= (b as u64) << (i * 8);
        }
        self.add(tail);
    }

    #[inline]
    fn write_u8(&mut self, i: u8) {
        self.add(i as u64);
    }

    #[inline]
    fn write_u16(&mut self, i: u16) {
        self.add(i as u64);
    }

    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.add(i as u64);
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.add(i);
    }

    #[inline]
    fn write_usize(&mut self, i: usize) {
        self.add(i as u64);
    }
}

type FastMap<K, V> = HashMap<K, V, BuildHasherDefault<FastHasher>>;

pub(super) enum TunBuf {
    Owned(Vec<u8>),
    Shared(Arc<SharedPacket>),
}

pub(super) struct TunPacket {
    pub(super) buf: TunBuf,
    pub(super) start: usize,
    pub(super) len: usize,
    pub(super) peer: Option<usize>,
}

impl TunPacket {
    pub(super) fn new(buf: Vec<u8>, start: usize, len: usize) -> Self {
        Self {
            buf: TunBuf::Owned(buf),
            start,
            len,
            peer: None,
        }
    }

    pub(super) fn new_with_peer(buf: Vec<u8>, start: usize, len: usize, peer: usize) -> Self {
        Self {
            buf: TunBuf::Owned(buf),
            start,
            len,
            peer: Some(peer),
        }
    }

    pub(super) fn shared(buf: Arc<SharedPacket>, start: usize, len: usize, peer: usize) -> Self {
        Self {
            buf: TunBuf::Shared(buf),
            start,
            len,
            peer: Some(peer),
        }
    }

    pub(super) fn as_slice(&self) -> &[u8] {
        match &self.buf {
            TunBuf::Owned(v) => &v[self.start..self.start + self.len],
            TunBuf::Shared(s) => &s.as_slice()[self.start..self.start + self.len],
        }
    }

    pub(super) fn recycle_into(self, recycle: &mut Vec<Vec<u8>>) {
        if let TunBuf::Owned(v) = self.buf {
            recycle.push(v);
        }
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
        analytics_txs: Vec<SyncSender<(u64, AnalyticsInput)>>,
        analytics_sinks: Vec<Arc<Mutex<AnalyticsShard>>>,
        start: Instant,
    ) -> io::Result<(Self, Vec<JoinHandle<()>>)> {
        let count = tuning::writer_threads(workers);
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
            let analytics = analytics_txs.clone();
            let analytics_shards = analytics_sinks.clone();
            let handle = spawn_guarded(
                &format!("wg-tun-writer-{i}"),
                stop.clone(),
                panicked.clone(),
                ready.clone(),
                move || {
                    tun_writer_loop(
                        fd,
                        vnet_hdr,
                        udp_gso,
                        rx,
                        stop_w,
                        drops_w,
                        pool_w,
                        analytics,
                        analytics_shards,
                        start,
                    )
                },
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

#[allow(clippy::too_many_arguments)]
fn tun_writer_loop(
    fd: RawFd,
    vnet_hdr: bool,
    udp_gso: bool,
    rx: Receiver<Vec<TunPacket>>,
    stop: Arc<AtomicBool>,
    queue_drops: Arc<AtomicU64>,
    packet_pool: Arc<PacketPool>,
    analytics_txs: Vec<SyncSender<(u64, AnalyticsInput)>>,
    analytics_sinks: Vec<Arc<Mutex<AnalyticsShard>>>,
    start: Instant,
) {
    let tcp_analytics = tuning::tcp_analytics_enabled();
    let shards = analytics_txs.len();
    let mut tcp_groups: FastMap<FlowKey, TcpGroup> = FastMap::default();
    let mut udp_groups: FastMap<UdpFlowKey, UdpGroup> = FastMap::default();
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
        let analytics_shards = if tcp_analytics { shards } else { 0 };
        let mut parsed_events: Vec<Vec<(usize, TcpPacket)>> =
            (0..shards).map(|_| Vec::new()).collect();
        let mut raw_indices: Vec<usize> = Vec::new();
        if vnet_hdr {
            write_batch_gro(
                fd,
                &packets,
                udp_gso,
                &mut tcp_groups,
                &mut udp_groups,
                &mut buf_pool,
                &queue_drops,
                analytics_shards,
                &mut parsed_events,
                &mut raw_indices,
            );
        } else {
            for packet in &packets {
                write_one(fd, packet.as_slice(), 1, &queue_drops);
            }
        }
        let mut recycle: Vec<Vec<u8>> = Vec::with_capacity(packets.len());
        let now_ms = start.elapsed().as_millis() as u64;
        if vnet_hdr {
            let mut raw: Vec<Vec<(usize, TunPacket)>> = (0..shards).map(|_| Vec::new()).collect();
            let mut raw_pos = 0usize;
            for (idx, packet) in packets.into_iter().enumerate() {
                if raw_pos < raw_indices.len() && raw_indices[raw_pos] == idx {
                    raw_pos += 1;
                    if let Some(peer) = packet.peer {
                        if let Some(bucket) = raw.get_mut(peer % shards) {
                            bucket.push((peer, packet));
                            continue;
                        }
                    }
                }
                packet.recycle_into(&mut recycle);
            }
            for (shard, batch) in raw.into_iter().enumerate() {
                if batch.is_empty() {
                    continue;
                }
                match analytics_txs[shard].try_send((now_ms, AnalyticsInput::Raw(batch))) {
                    Ok(()) => {}
                    Err(mpsc::TrySendError::Full((_, AnalyticsInput::Raw(batch))))
                    | Err(mpsc::TrySendError::Disconnected((_, AnalyticsInput::Raw(batch)))) => {
                        if let Some(analytics) = analytics_sinks.get(shard) {
                            let mut guard = match analytics.lock() {
                                Ok(g) => g,
                                Err(p) => p.into_inner(),
                            };
                            for (peer, packet) in batch {
                                guard.observe(peer, packet.as_slice(), now_ms);
                                packet.recycle_into(&mut recycle);
                            }
                        } else {
                            for (_, packet) in batch {
                                packet.recycle_into(&mut recycle);
                            }
                        }
                    }
                    Err(_) => {}
                }
            }
        } else {
            let mut raw: Vec<Vec<(usize, TunPacket)>> = (0..shards).map(|_| Vec::new()).collect();
            for packet in packets {
                if analytics_shards > 0 {
                    if let Some(peer) = packet.peer {
                        if let Some(bucket) = raw.get_mut(peer % shards) {
                            bucket.push((peer, packet));
                            continue;
                        }
                    }
                }
                packet.recycle_into(&mut recycle);
            }
            for (shard, batch) in raw.into_iter().enumerate() {
                if batch.is_empty() {
                    continue;
                }
                match analytics_txs[shard].try_send((now_ms, AnalyticsInput::Raw(batch))) {
                    Ok(()) => {}
                    Err(mpsc::TrySendError::Full((_, AnalyticsInput::Raw(batch))))
                    | Err(mpsc::TrySendError::Disconnected((_, AnalyticsInput::Raw(batch)))) => {
                        if let Some(analytics) = analytics_sinks.get(shard) {
                            let mut guard = match analytics.lock() {
                                Ok(g) => g,
                                Err(p) => p.into_inner(),
                            };
                            for (peer, packet) in batch {
                                guard.observe(peer, packet.as_slice(), now_ms);
                                packet.recycle_into(&mut recycle);
                            }
                        } else {
                            for (_, packet) in batch {
                                packet.recycle_into(&mut recycle);
                            }
                        }
                    }
                    Err(_) => {}
                }
            }
        }
        if analytics_shards > 0 {
            for (shard, batch) in parsed_events.into_iter().enumerate() {
                if batch.is_empty() {
                    continue;
                }
                match analytics_txs[shard].try_send((now_ms, AnalyticsInput::Parsed(batch))) {
                    Ok(()) => {}
                    Err(mpsc::TrySendError::Full((_, AnalyticsInput::Parsed(batch))))
                    | Err(mpsc::TrySendError::Disconnected((_, AnalyticsInput::Parsed(batch)))) => {
                        if let Some(analytics) = analytics_sinks.get(shard) {
                            let mut guard = match analytics.lock() {
                                Ok(g) => g,
                                Err(p) => p.into_inner(),
                            };
                            for (peer, tcp) in batch {
                                guard.observe_parsed(peer, &tcp, now_ms);
                            }
                        }
                    }
                    Err(_) => {}
                }
            }
        }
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
    flags: u8,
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
    let candidate =
        payload_len > 0 && payload_len <= u16::MAX as usize && (flags == 0x10 || flags == 0x18);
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
        flags,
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
    let candidate = payload_len > 0 && payload_len <= u16::MAX as usize;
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

#[allow(clippy::too_many_arguments)]
fn write_batch_gro(
    fd: RawFd,
    packets: &[TunPacket],
    udp_gso: bool,
    groups: &mut FastMap<FlowKey, TcpGroup>,
    udp_groups: &mut FastMap<UdpFlowKey, UdpGroup>,
    buf_pool: &mut Vec<Vec<u8>>,
    queue_drops: &AtomicU64,
    analytics_shards: usize,
    parsed_events: &mut [Vec<(usize, TcpPacket)>],
    raw_indices: &mut Vec<usize>,
) {
    for (pkt_index, packet) in packets.iter().enumerate() {
        let pkt = packet.as_slice();
        let Some(meta) = parse_tcp(pkt) else {
            if analytics_shards > 0 {
                if let Some(peer) = packet.peer {
                    if pkt.first().is_some_and(|b| b >> 4 == 6)
                        && pkt
                            .get(6)
                            .is_some_and(|n| !matches!(*n, IPPROTO_TCP | IPPROTO_UDP | 58))
                    {
                        raw_indices.push(pkt_index);
                    }
                    let _ = peer;
                }
            }
            if udp_gso {
                if let Some(umeta) = parse_udp(pkt) {
                    if !umeta.candidate {
                        if !udp_groups.is_empty() {
                            if let Some(mut old) = udp_groups.remove(&umeta.key) {
                                old.finalize();
                                write_one(fd, &old.buf, (old.num_merged + 1) as u64, queue_drops);
                                put_buf(buf_pool, std::mem::take(&mut old.buf));
                            }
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
        if analytics_shards > 0 {
            if let Some(peer) = packet.peer {
                let tcp = TcpPacket::from_parts(
                    meta.is_v6,
                    &meta.key.src,
                    &meta.key.dst,
                    meta.key.sport,
                    meta.key.dport,
                    meta.flags,
                );
                if let Some(bucket) = parsed_events.get_mut(peer % analytics_shards) {
                    bucket.push((peer, tcp));
                }
            }
        }
        if !meta.candidate {
            if !groups.is_empty() {
                if let Some(mut old) = groups.remove(&meta.key) {
                    old.finalize();
                    write_one(fd, &old.buf, (old.num_merged + 1) as u64, queue_drops);
                    put_buf(buf_pool, std::mem::take(&mut old.buf));
                }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tun_packet_respects_start_offset_and_peer() {
        let buf = vec![0u8; 32];
        let packet = TunPacket::new_with_peer(buf, 10, 5, 7);
        assert_eq!(packet.as_slice().len(), 5);
        assert_eq!(packet.start, 10);
        assert_eq!(packet.len, 5);
        assert_eq!(packet.peer, Some(7));
    }

    #[test]
    fn tun_packet_recycles_owned_buffer() {
        let mut recycle = Vec::new();
        let buf = vec![1u8; 16];
        let packet = TunPacket::new(buf, 0, 4);
        packet.recycle_into(&mut recycle);
        assert_eq!(recycle.len(), 1);
        assert_eq!(recycle[0].len(), 16);
    }

    #[test]
    fn flow_writer_index_is_stable_and_bounded() {
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x45;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&[10, 0, 0, 1]);
        pkt[16..20].copy_from_slice(&[10, 0, 0, 2]);
        pkt[20..22].copy_from_slice(&40000u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&80u16.to_be_bytes());
        let first = flow_writer_index(&pkt, 8);
        let mut pkt2 = pkt.clone();
        pkt2[24..28].copy_from_slice(&1234u32.to_be_bytes());
        assert_eq!(first, flow_writer_index(&pkt2, 8));
        assert!(first < 8);
        assert_eq!(flow_writer_index(&pkt, 1), 0);
    }
}

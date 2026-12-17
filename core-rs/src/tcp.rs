//! TCP connection tracking on inner (plaintext) tunnel packets.
//!
//! Counts *connections*, not packets: a connection is counted as opened when
//! the TCP 3-way handshake is observed (SYN -> SYN-ACK -> ACK) and as closed
//! when both FINs, an RST, or an idle timeout terminate it. Trackers are kept
//! per WireGuard peer.

use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};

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
    fn write_u128(&mut self, i: u128) {
        self.add(i as u64);
        self.add((i >> 64) as u64);
    }

    #[inline]
    fn write_usize(&mut self, i: usize) {
        self.add(i as u64);
    }
}

type FastHashMap<K, V> = HashMap<K, V, BuildHasherDefault<FastHasher>>;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Idle timeout before a tracked TCP connection is closed.
pub const TCP_IDLE_TIMEOUT_MS: u64 = 120_000;
/// Upper bound on tracked TCP flows per peer to keep SYN floods bounded.
pub const MAX_TRACKED_FLOWS_PER_PEER: usize = 262_144;
/// Upper bound on tracked TCP flows per analytics shard/worker.
pub const MAX_TRACKED_FLOWS_PER_SHARD: usize = 524_288;
/// Minimum interval between full-table idle sweeps triggered by new SYNs on a
/// full tracker (periodic tick cleanup still runs every second).
const MIN_FLOOD_CLEANUP_INTERVAL_MS: u64 = 1_000;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
/// Per-peer traffic/handshake counters.
pub struct TrafficStats {
    /// Transmitted packets.
    pub tx_packets: u64,
    /// Transmitted bytes.
    pub tx_bytes: u64,
    /// Received packets.
    pub rx_packets: u64,
    /// Received bytes.
    pub rx_bytes: u64,
    /// Completed handshakes.
    pub handshakes: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
/// Aggregate TCP connection statistics.
pub struct TcpStats {
    /// TCP connections opened.
    pub opened: u64,
    /// TCP connections closed.
    pub closed: u64,
    /// Currently active tracked TCP connections.
    pub active: u64,
    /// TCP handshakes that failed or were reset.
    pub failed: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct Endpoint {
    ip: IpAddr,
    port: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct FlowKey {
    a: Endpoint,
    b: Endpoint,
}

#[derive(Clone, Debug)]
enum FlowState {
    SynSent,
    SynAck,
    Established { fin_a: bool, fin_b: bool },
}

#[derive(Clone, Debug)]
struct Flow {
    initiator_is_a: bool,
    state: FlowState,
    ack_seen: bool,
    last_ms: u64,
}

#[derive(Clone, Debug)]
/// Parsed TCP packet metadata for analytics.
pub struct TcpPacket {
    src: Endpoint,
    dst: Endpoint,
    syn: bool,
    ack: bool,
    fin: bool,
    rst: bool,
}

impl TcpPacket {
    pub(crate) fn from_parts(
        is_v6: bool,
        src: &[u8; 16],
        dst: &[u8; 16],
        sport: u16,
        dport: u16,
        flags: u8,
    ) -> Self {
        let src_ip = if is_v6 {
            IpAddr::V6(Ipv6Addr::from(*src))
        } else {
            IpAddr::V4(Ipv4Addr::new(src[0], src[1], src[2], src[3]))
        };
        let dst_ip = if is_v6 {
            IpAddr::V6(Ipv6Addr::from(*dst))
        } else {
            IpAddr::V4(Ipv4Addr::new(dst[0], dst[1], dst[2], dst[3]))
        };
        Self {
            src: Endpoint {
                ip: src_ip,
                port: sport,
            },
            dst: Endpoint {
                ip: dst_ip,
                port: dport,
            },
            fin: flags & 0x01 != 0,
            syn: flags & 0x02 != 0,
            rst: flags & 0x04 != 0,
            ack: flags & 0x10 != 0,
        }
    }
}

/// Cheap pre-check used by the runtime to avoid locking analytics for non-TCP traffic.
pub fn is_tcp_packet(packet: &[u8]) -> bool {
    parse_tcp(packet).is_some()
}

pub(crate) fn parse_tcp(packet: &[u8]) -> Option<TcpPacket> {
    if packet.is_empty() {
        return None;
    }
    match packet[0] >> 4 {
        4 => parse_tcp_ipv4(packet),
        6 => match ipv6_walk(packet)? {
            Ipv6Walk::Upper {
                src,
                dst,
                next,
                payload,
            } => parse_tcp_payload(next, payload, src, dst),
            Ipv6Walk::Fragment {
                src,
                dst,
                next,
                offset_bytes,
                more,
                payload,
                ..
            } if offset_bytes == 0 && !more => parse_tcp_payload(next, payload, src, dst),
            // Non-atomic IPv6 fragments require stateful reassembly; the
            // stateless parser reports them as non-TCP and the analytics
            // reassembler feeds the completed datagram back here.
            Ipv6Walk::Fragment { .. } => None,
        },
        _ => None,
    }
}

fn parse_tcp_ipv4(packet: &[u8]) -> Option<TcpPacket> {
    if packet.len() < 20 {
        return None;
    }
    let ihl = ((packet[0] & 0x0f) as usize) * 4;
    if ihl < 20 || packet.len() < ihl + 20 || packet[9] != 6 {
        return None;
    }
    // Ignore fragmented IPv4 packets (including non-zero fragment offset / MF).
    let frag = u16::from_be_bytes([packet[6], packet[7]]);
    if frag & 0x3fff != 0 {
        return None;
    }
    let src = IpAddr::V4(Ipv4Addr::new(
        packet[12], packet[13], packet[14], packet[15],
    ));
    let dst = IpAddr::V4(Ipv4Addr::new(
        packet[16], packet[17], packet[18], packet[19],
    ));
    parse_tcp_header(&packet[ihl..], src, dst)
}

fn parse_tcp_header(tcp: &[u8], src: IpAddr, dst: IpAddr) -> Option<TcpPacket> {
    if tcp.len() < 20 {
        return None;
    }
    let sport = u16::from_be_bytes([tcp[0], tcp[1]]);
    let dport = u16::from_be_bytes([tcp[2], tcp[3]]);
    let data_off = ((tcp[12] >> 4) as usize) * 4;
    if data_off < 20 || tcp.len() < data_off {
        return None;
    }
    let flags = tcp[13];
    Some(TcpPacket {
        src: Endpoint {
            ip: src,
            port: sport,
        },
        dst: Endpoint {
            ip: dst,
            port: dport,
        },
        fin: flags & 0x01 != 0,
        syn: flags & 0x02 != 0,
        rst: flags & 0x04 != 0,
        ack: flags & 0x10 != 0,
    })
}

/// Parse an upper-layer payload (possibly preceded by IPv6 extension headers
/// carried inside a fragmented datagram) as TCP.
fn parse_tcp_payload(
    mut next: u8,
    payload: &[u8],
    src: Ipv6Addr,
    dst: Ipv6Addr,
) -> Option<TcpPacket> {
    let mut off = 0usize;
    let mut hops = 0usize;
    while next != 6 {
        hops += 1;
        if hops > 8 {
            return None;
        }
        match next {
            0 | 43 | 60 => {
                if payload.len() < off + 2 {
                    return None;
                }
                let len = (payload[off + 1] as usize + 1) * 8;
                if len < 8 || payload.len() < off + len {
                    return None;
                }
                next = payload[off];
                off += len;
            }
            51 => {
                if payload.len() < off + 2 {
                    return None;
                }
                let len = (payload[off + 1] as usize + 2) * 4;
                if len < 8 || payload.len() < off + len {
                    return None;
                }
                next = payload[off];
                off += len;
            }
            _ => return None,
        }
    }
    parse_tcp_header(&payload[off..], IpAddr::V6(src), IpAddr::V6(dst))
}

enum Ipv6Walk<'a> {
    Upper {
        src: Ipv6Addr,
        dst: Ipv6Addr,
        next: u8,
        payload: &'a [u8],
    },
    Fragment {
        src: Ipv6Addr,
        dst: Ipv6Addr,
        next: u8,
        offset_bytes: usize,
        more: bool,
        id: u32,
        payload: &'a [u8],
    },
}

fn ipv6_walk(packet: &[u8]) -> Option<Ipv6Walk<'_>> {
    if packet.len() < 40 || packet[0] >> 4 != 6 {
        return None;
    }
    let mut src_b = [0u8; 16];
    let mut dst_b = [0u8; 16];
    src_b.copy_from_slice(&packet[8..24]);
    dst_b.copy_from_slice(&packet[24..40]);
    let src = Ipv6Addr::from(src_b);
    let dst = Ipv6Addr::from(dst_b);
    let mut next = packet[6];
    let mut off = 40usize;
    let mut hops = 0usize;
    loop {
        match next {
            44 => {
                if packet.len() < off + 8 {
                    return None;
                }
                let frag = u16::from_be_bytes([packet[off + 2], packet[off + 3]]);
                let offset_bytes = (frag & 0xfff8) as usize;
                let more = frag & 0x0001 != 0;
                let id = u32::from_be_bytes([
                    packet[off + 4],
                    packet[off + 5],
                    packet[off + 6],
                    packet[off + 7],
                ]);
                return Some(Ipv6Walk::Fragment {
                    src,
                    dst,
                    next: packet[off],
                    offset_bytes,
                    more,
                    id,
                    payload: &packet[off + 8..],
                });
            }
            0 | 43 | 60 => {
                hops += 1;
                if hops > 8 || packet.len() < off + 2 {
                    return None;
                }
                let len = (packet[off + 1] as usize + 1) * 8;
                if len < 8 || packet.len() < off + len {
                    return None;
                }
                next = packet[off];
                off += len;
            }
            51 => {
                hops += 1;
                if hops > 8 || packet.len() < off + 2 {
                    return None;
                }
                let len = (packet[off + 1] as usize + 2) * 4;
                if len < 8 || packet.len() < off + len {
                    return None;
                }
                next = packet[off];
                off += len;
            }
            _ => {
                return Some(Ipv6Walk::Upper {
                    src,
                    dst,
                    next,
                    payload: &packet[off..],
                });
            }
        }
    }
}

/// True for non-atomic IPv6 fragments (MF set or non-zero offset).
pub(crate) fn is_fragmented_ipv6(packet: &[u8]) -> bool {
    matches!(
        ipv6_walk(packet),
        Some(Ipv6Walk::Fragment {
            offset_bytes,
            more,
            ..
        }) if offset_bytes != 0 || more
    )
}

fn is_reassemblable_next(next: u8) -> bool {
    matches!(next, 6 | 0 | 43 | 60 | 51)
}

const MAX_REASSEMBLED_PAYLOAD_BYTES: usize = 65_535;
const MAX_REASSEMBLY_ENTRIES: usize = 64;
const MAX_REASSEMBLY_BYTES: usize = 512 * 1024;
const MAX_FRAGMENTS_PER_DATAGRAM: usize = 256;
const FRAGMENT_REASSEMBLY_TIMEOUT_MS: u64 = 30_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct FragmentKey {
    peer: usize,
    src: Ipv6Addr,
    dst: Ipv6Addr,
    id: u32,
}

#[derive(Clone, Debug)]
struct FragmentPiece {
    offset: usize,
    data: Vec<u8>,
    more: bool,
}

struct FragmentEntry {
    fragments: Vec<FragmentPiece>,
    bytes: usize,
    total_len: Option<usize>,
    first_next: Option<u8>,
    last_ms: u64,
}

/// Bounded IPv6 fragment reassembler used only for TCP analytics.
///
/// Tracks fragments per peer/source/destination/identification with hard caps
/// on concurrent datagrams, total buffered bytes, fragment count per datagram,
/// reassembled size and incomplete-datagram lifetime. Overlapping fragments
/// invalidate the whole datagram; exact duplicate fragments are ignored and do
/// not extend the entry lifetime.
pub(crate) struct Ipv6FragmentReassembler {
    entries: FastHashMap<FragmentKey, FragmentEntry>,
    total_bytes: usize,
    max_entries: usize,
    max_bytes: usize,
}

impl Default for Ipv6FragmentReassembler {
    fn default() -> Self {
        Self {
            entries: FastHashMap::default(),
            total_bytes: 0,
            max_entries: MAX_REASSEMBLY_ENTRIES,
            max_bytes: MAX_REASSEMBLY_BYTES,
        }
    }
}

impl Ipv6FragmentReassembler {
    #[cfg(test)]
    fn with_limits(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            entries: FastHashMap::default(),
            total_bytes: 0,
            max_entries,
            max_bytes,
        }
    }

    #[cfg(test)]
    pub(crate) fn pending_entries(&self) -> usize {
        self.entries.len()
    }

    #[cfg(test)]
    pub(crate) fn pending_bytes(&self) -> usize {
        self.total_bytes
    }

    pub(crate) fn observe_packet(
        &mut self,
        peer: usize,
        packet: &[u8],
        now_ms: u64,
    ) -> Option<TcpPacket> {
        if let Some(pkt) = parse_tcp(packet) {
            return Some(pkt);
        }
        if is_fragmented_ipv6(packet) {
            return self.observe_fragment(peer, packet, now_ms);
        }
        None
    }

    fn remove_key(&mut self, key: &FragmentKey) -> bool {
        if let Some(entry) = self.entries.remove(key) {
            self.total_bytes = self.total_bytes.saturating_sub(entry.bytes);
            true
        } else {
            false
        }
    }

    fn evict_oldest_except(&mut self, keep: Option<FragmentKey>) -> bool {
        let oldest = self
            .entries
            .iter()
            .filter(|(key, _)| Some(**key) != keep)
            .min_by_key(|(_, entry)| entry.last_ms)
            .map(|(key, _)| *key);
        if let Some(key) = oldest {
            self.remove_key(&key)
        } else {
            false
        }
    }

    pub(crate) fn expire(&mut self, now_ms: u64) {
        let mut freed = 0usize;
        self.entries.retain(|_, entry| {
            if now_ms.saturating_sub(entry.last_ms) >= FRAGMENT_REASSEMBLY_TIMEOUT_MS {
                freed = freed.saturating_add(entry.bytes);
                false
            } else {
                true
            }
        });
        self.total_bytes = self.total_bytes.saturating_sub(freed);
    }

    pub(crate) fn remove_peer(&mut self, peer: usize) {
        let mut freed = 0usize;
        self.entries.retain(|key, entry| {
            if key.peer == peer {
                freed = freed.saturating_add(entry.bytes);
                false
            } else {
                true
            }
        });
        self.total_bytes = self.total_bytes.saturating_sub(freed);
    }

    pub(crate) fn clear(&mut self) {
        self.entries.clear();
        self.total_bytes = 0;
    }

    fn observe_fragment(&mut self, peer: usize, packet: &[u8], now_ms: u64) -> Option<TcpPacket> {
        let Ipv6Walk::Fragment {
            src,
            dst,
            next,
            offset_bytes,
            more,
            id,
            payload,
        } = ipv6_walk(packet)?
        else {
            return None;
        };
        self.expire(now_ms);
        let key = FragmentKey { peer, src, dst, id };
        if payload.is_empty() {
            return None;
        }
        if more && payload.len() % 8 != 0 {
            self.remove_key(&key);
            return None;
        }
        let end = offset_bytes.saturating_add(payload.len());
        if end > MAX_REASSEMBLED_PAYLOAD_BYTES {
            self.remove_key(&key);
            return None;
        }
        if offset_bytes == 0 && !is_reassemblable_next(next) {
            self.remove_key(&key);
            return None;
        }

        let mut invalid = false;
        let mut duplicate = false;
        let mut existing_bytes = 0usize;
        if let Some(entry) = self.entries.get(&key) {
            existing_bytes = entry.bytes;
            if offset_bytes == 0 {
                if let Some(prev_next) = entry.first_next {
                    if prev_next != next {
                        invalid = true;
                    }
                }
            }
            if let Some(total) = entry.total_len {
                if end > total {
                    invalid = true;
                }
                if more && end >= total {
                    invalid = true;
                }
                if !more && end != total {
                    invalid = true;
                }
            } else if !more
                && entry
                    .fragments
                    .iter()
                    .any(|f| f.offset.saturating_add(f.data.len()) > end)
            {
                invalid = true;
            }
            if !invalid {
                if let Some(piece) = entry.fragments.iter().find(|f| {
                    offset_bytes < f.offset.saturating_add(f.data.len()) && f.offset < end
                }) {
                    if piece.offset == offset_bytes
                        && piece.data.as_slice() == payload
                        && piece.more == more
                    {
                        duplicate = true;
                    } else {
                        invalid = true;
                    }
                }
            }
            if !invalid && !duplicate && entry.fragments.len() >= MAX_FRAGMENTS_PER_DATAGRAM {
                invalid = true;
            }
        }
        if invalid {
            self.remove_key(&key);
            return None;
        }
        if duplicate {
            return None;
        }
        if payload.len() > self.max_bytes
            || existing_bytes.saturating_add(payload.len()) > self.max_bytes
        {
            self.remove_key(&key);
            return None;
        }

        while self.total_bytes.saturating_add(payload.len()) > self.max_bytes {
            if !self.evict_oldest_except(Some(key)) {
                self.remove_key(&key);
                return None;
            }
        }
        if !self.entries.contains_key(&key) {
            while self.entries.len() >= self.max_entries {
                if !self.evict_oldest_except(Some(key)) {
                    return None;
                }
            }
        }

        let complete = {
            let entry = self.entries.entry(key).or_insert_with(|| FragmentEntry {
                fragments: Vec::new(),
                bytes: 0,
                total_len: None,
                first_next: None,
                last_ms: now_ms,
            });
            entry.last_ms = now_ms;
            if offset_bytes == 0 {
                entry.first_next = Some(next);
            }
            if !more {
                entry.total_len = Some(end);
            }
            let pos = entry
                .fragments
                .binary_search_by_key(&offset_bytes, |piece| piece.offset)
                .unwrap_or_else(|pos| pos);
            entry.fragments.insert(
                pos,
                FragmentPiece {
                    offset: offset_bytes,
                    data: payload.to_vec(),
                    more,
                },
            );
            entry.bytes = entry.bytes.saturating_add(payload.len());
            self.total_bytes = self.total_bytes.saturating_add(payload.len());
            entry.total_len.is_some_and(|total| {
                let mut cursor = 0usize;
                for piece in &entry.fragments {
                    if piece.offset != cursor {
                        return false;
                    }
                    cursor = cursor.saturating_add(piece.data.len());
                    if cursor > total {
                        return false;
                    }
                }
                cursor == total
            })
        };
        if !complete {
            return None;
        }
        let entry = self.entries.remove(&key)?;
        self.total_bytes = self.total_bytes.saturating_sub(entry.bytes);
        let total_len = entry.total_len?;
        let first_next = entry.first_next?;
        let mut assembled = Vec::with_capacity(total_len);
        for piece in &entry.fragments {
            if piece.offset != assembled.len() {
                return None;
            }
            assembled.extend_from_slice(&piece.data);
        }
        if assembled.len() != total_len {
            return None;
        }
        parse_tcp_payload(first_next, &assembled, src, dst)
    }
}

/// TCP connection tracker for one peer.
pub struct TcpTracker {
    flows: FastHashMap<FlowKey, Flow>,
    stats: TcpStats,
    max_flows: usize,
    last_cleanup_ms: Option<u64>,
    fragments: Ipv6FragmentReassembler,
}

impl Default for TcpTracker {
    fn default() -> Self {
        Self {
            flows: FastHashMap::default(),
            stats: TcpStats::default(),
            max_flows: MAX_TRACKED_FLOWS_PER_PEER,
            last_cleanup_ms: None,
            fragments: Ipv6FragmentReassembler::default(),
        }
    }
}

impl TcpTracker {
    /// Implements `new`.
    pub fn new() -> Self {
        Self::default()
    }

    #[cfg(test)]
    fn with_limit(limit: usize) -> Self {
        Self {
            flows: FastHashMap::default(),
            stats: TcpStats::default(),
            max_flows: limit,
            last_cleanup_ms: None,
            fragments: Ipv6FragmentReassembler::default(),
        }
    }

    /// Implements `stats`.
    pub fn stats(&self) -> TcpStats {
        self.stats
    }

    /// Implements `active_flows`.
    pub fn active_flows(&self) -> usize {
        self.flows.len()
    }

    /// Implements `cleanup`.
    pub fn cleanup(&mut self, now_ms: u64) {
        self.last_cleanup_ms = Some(now_ms);
        self.fragments.expire(now_ms);
        let expired: Vec<FlowKey> = self
            .flows
            .iter()
            .filter(|(_, f)| now_ms.saturating_sub(f.last_ms) >= TCP_IDLE_TIMEOUT_MS)
            .map(|(k, _)| *k)
            .collect();
        for key in expired {
            if let Some(flow) = self.flows.remove(&key) {
                match flow.state {
                    FlowState::Established { .. } => {
                        self.stats.active = self.stats.active.saturating_sub(1);
                        self.stats.closed += 1;
                    }
                    FlowState::SynSent | FlowState::SynAck => {
                        self.stats.failed += 1;
                    }
                }
            }
        }
    }

    /// Implements `observe`.
    pub fn observe(&mut self, packet: &[u8], now_ms: u64) {
        let Some(pkt) = self.fragments.observe_packet(0, packet, now_ms) else {
            return;
        };
        self.observe_parsed_with_limit(&pkt, now_ms, usize::MAX);
    }

    fn observe_parsed_with_limit(&mut self, pkt: &TcpPacket, now_ms: u64, global_remaining: usize) {
        let (a, b, src_is_a) = if pkt.src <= pkt.dst {
            (pkt.src, pkt.dst, true)
        } else {
            (pkt.dst, pkt.src, false)
        };
        let key = FlowKey { a, b };

        if pkt.syn && !self.flows.contains_key(&key) {
            let capacity = self
                .max_flows
                .min(self.flows.len().saturating_add(global_remaining));
            if self.flows.len() >= capacity {
                let cleanup_due = self.last_cleanup_ms.is_none_or(|last| {
                    now_ms.saturating_sub(last) >= MIN_FLOOD_CLEANUP_INTERVAL_MS
                });
                if cleanup_due {
                    self.cleanup(now_ms);
                }
                if self.flows.len() >= capacity {
                    self.stats.failed += 1;
                    return;
                }
            }
        }
        if let std::collections::hash_map::Entry::Vacant(e) = self.flows.entry(key) {
            if pkt.syn && !pkt.ack {
                e.insert(Flow {
                    initiator_is_a: src_is_a,
                    state: FlowState::SynSent,
                    ack_seen: false,
                    last_ms: now_ms,
                });
            } else if pkt.syn && pkt.ack {
                // Analytics offload can deliver the SYN-ACK before the SYN
                // (TX and RX are parsed on different threads). Remember the
                // handshake and reconcile it when SYN/ACK arrives later.
                e.insert(Flow {
                    initiator_is_a: !src_is_a,
                    state: FlowState::SynAck,
                    ack_seen: false,
                    last_ms: now_ms,
                });
            }
            return;
        }

        let mut remove = false;
        {
            let flow = self.flows.get_mut(&key).unwrap();
            flow.last_ms = now_ms;

            if pkt.syn && !pkt.ack {
                // Retransmissions in any state (including a stale SYN on an
                // established tuple) are ignored; closed tuples are removed and
                // a later SYN creates a fresh connection.
            } else if pkt.rst {
                match flow.state {
                    FlowState::Established { .. } => {
                        self.stats.active = self.stats.active.saturating_sub(1);
                        self.stats.closed += 1;
                    }
                    FlowState::SynSent | FlowState::SynAck => {
                        self.stats.failed += 1;
                    }
                }
                remove = true;
            } else if pkt.syn && pkt.ack {
                if matches!(flow.state, FlowState::SynSent) && src_is_a != flow.initiator_is_a {
                    flow.state = FlowState::SynAck;
                    if flow.ack_seen {
                        flow.state = FlowState::Established {
                            fin_a: false,
                            fin_b: false,
                        };
                        self.stats.opened += 1;
                        self.stats.active += 1;
                    }
                }
            } else if pkt.ack {
                if matches!(flow.state, FlowState::SynAck) && src_is_a == flow.initiator_is_a {
                    flow.state = FlowState::Established {
                        fin_a: false,
                        fin_b: false,
                    };
                    self.stats.opened += 1;
                    self.stats.active += 1;
                } else if matches!(flow.state, FlowState::SynSent)
                    && src_is_a == flow.initiator_is_a
                {
                    // The final ACK overtook the SYN-ACK in the analytics
                    // stream; remember it and complete once SYN-ACK lands.
                    flow.ack_seen = true;
                }
                if pkt.fin {
                    if let FlowState::Established { fin_a, fin_b } = &mut flow.state {
                        if src_is_a {
                            *fin_a = true;
                        } else {
                            *fin_b = true;
                        }
                        if *fin_a && *fin_b {
                            self.stats.active = self.stats.active.saturating_sub(1);
                            self.stats.closed += 1;
                            remove = true;
                        }
                    }
                }
            } else if pkt.fin {
                if let FlowState::Established { fin_a, fin_b } = &mut flow.state {
                    if src_is_a {
                        *fin_a = true;
                    } else {
                        *fin_b = true;
                    }
                    if *fin_a && *fin_b {
                        self.stats.active = self.stats.active.saturating_sub(1);
                        self.stats.closed += 1;
                        remove = true;
                    }
                }
            }
        }
        if remove {
            self.flows.remove(&key);
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
/// TCP and traffic statistics for a peer.
pub struct PeerTcpStats {
    /// Owning peer index, or None for packets not associated with a peer.
    pub peer: usize,
    /// Peer Curve25519 public key.
    pub public_key: String,
    /// Public API item `tcp`.
    pub tcp: TcpStats,
    /// Public API item `traffic`.
    pub traffic: TrafficStats,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
/// Serializable analytics snapshot.
pub struct AnalyticsSnapshot {
    /// Public API item `tcp`.
    pub tcp: TcpStats,
    /// Configured peers.
    pub peers: Vec<PeerTcpStats>,
}

/// Single-shard TCP/traffic analytics tracker.
pub struct Analytics {
    peer_keys: Vec<String>,
    stats: Vec<TcpStats>,
    traffic: Vec<TrafficStats>,
    trackers: FastHashMap<usize, TcpTracker>,
    fragments: Ipv6FragmentReassembler,
    total: TcpStats,
}

fn merge_delta(dst: &mut TcpStats, before: &TcpStats, after: &TcpStats) {
    dst.opened = dst
        .opened
        .wrapping_add(after.opened.wrapping_sub(before.opened));
    dst.closed = dst
        .closed
        .wrapping_add(after.closed.wrapping_sub(before.closed));
    dst.failed = dst
        .failed
        .wrapping_add(after.failed.wrapping_sub(before.failed));
    let active = dst.active as i128 + (after.active as i128 - before.active as i128);
    dst.active = if active < 0 { 0 } else { active as u64 };
}

impl Analytics {
    /// Implements `new`.
    pub fn new(peer_keys: Vec<String>) -> Self {
        let n = peer_keys.len();
        Self {
            peer_keys,
            stats: vec![TcpStats::default(); n],
            traffic: vec![TrafficStats::default(); n],
            trackers: FastHashMap::default(),
            fragments: Ipv6FragmentReassembler::default(),
            total: TcpStats::default(),
        }
    }

    /// Implements `peer_count`.
    pub fn peer_count(&self) -> usize {
        self.peer_keys.len()
    }

    /// Implements `push_peer_key`.
    pub fn push_peer_key(&mut self, key: String) {
        self.peer_keys.push(key);
        self.stats.push(TcpStats::default());
        self.traffic.push(TrafficStats::default());
    }

    /// Implements `record_tx`.
    pub fn record_tx(&mut self, peer: usize, bytes: usize) {
        if let Some(t) = self.traffic.get_mut(peer) {
            t.tx_packets += 1;
            t.tx_bytes += bytes as u64;
        }
    }

    /// Implements `record_rx`.
    pub fn record_rx(&mut self, peer: usize, bytes: usize) {
        if let Some(t) = self.traffic.get_mut(peer) {
            t.rx_packets += 1;
            t.rx_bytes += bytes as u64;
        }
    }

    /// Implements `set_peer_handshakes`.
    pub fn set_peer_handshakes(&mut self, peer: usize, handshakes: u64) {
        if let Some(t) = self.traffic.get_mut(peer) {
            t.handshakes = handshakes;
        }
    }

    /// Implements `totals`.
    pub fn totals(&self) -> TcpStats {
        self.total
    }

    /// Implements `observe`.
    pub fn observe(&mut self, peer: usize, packet: &[u8], now_ms: u64) {
        if peer >= self.stats.len() {
            return;
        }
        let Some(pkt) = self.fragments.observe_packet(peer, packet, now_ms) else {
            return;
        };
        self.observe_parsed(peer, &pkt, now_ms);
    }

    pub(crate) fn observe_parsed(&mut self, peer: usize, pkt: &TcpPacket, now_ms: u64) {
        if peer >= self.stats.len() {
            return;
        }
        let (before, after, empty) = if let Some(tracker) = self.trackers.get_mut(&peer) {
            let before = tracker.stats();
            tracker.observe_parsed_with_limit(pkt, now_ms, usize::MAX);
            let after = tracker.stats();
            (before, after, tracker.active_flows() == 0)
        } else {
            let mut tracker = TcpTracker::new();
            let before = tracker.stats();
            tracker.observe_parsed_with_limit(pkt, now_ms, usize::MAX);
            let after = tracker.stats();
            let empty = tracker.active_flows() == 0;
            if !empty {
                self.trackers.insert(peer, tracker);
            }
            (before, after, empty)
        };
        merge_delta(&mut self.stats[peer], &before, &after);
        merge_delta(&mut self.total, &before, &after);
        if empty {
            self.trackers.remove(&peer);
        }
    }

    /// Implements `tick`.
    pub fn tick(&mut self, now_ms: u64) {
        self.fragments.expire(now_ms);
        if self.trackers.is_empty() {
            return;
        }
        let peers: Vec<usize> = self.trackers.keys().copied().collect();
        for peer in peers {
            let (before, after, empty) = match self.trackers.get_mut(&peer) {
                Some(tracker) => {
                    let before = tracker.stats();
                    tracker.cleanup(now_ms);
                    let after = tracker.stats();
                    (before, after, tracker.active_flows() == 0)
                }
                None => continue,
            };
            merge_delta(&mut self.stats[peer], &before, &after);
            merge_delta(&mut self.total, &before, &after);
            if empty {
                self.trackers.remove(&peer);
            }
        }
    }

    /// Implements `peer_stats`.
    pub fn peer_stats(&self, peer: usize) -> Option<PeerTcpStats> {
        let tcp = *self.stats.get(peer)?;
        Some(PeerTcpStats {
            peer,
            public_key: self.peer_keys[peer].clone(),
            tcp,
            traffic: *self.traffic.get(peer).unwrap_or(&TrafficStats::default()),
        })
    }

    /// Implements `snapshot_range`.
    pub fn snapshot_range(&self, offset: usize, limit: usize) -> AnalyticsSnapshot {
        let n = self.stats.len();
        let start = offset.min(n);
        let end = start.saturating_add(limit).min(n);
        let mut peers = Vec::with_capacity(end.saturating_sub(start));
        for i in start..end {
            peers.push(PeerTcpStats {
                peer: i,
                public_key: self.peer_keys[i].clone(),
                tcp: self.stats[i],
                traffic: self.traffic[i],
            });
        }
        AnalyticsSnapshot {
            tcp: self.total,
            peers,
        }
    }

    /// Implements `snapshot`.
    pub fn snapshot(&self) -> AnalyticsSnapshot {
        self.snapshot_range(0, self.peer_count())
    }

    /// Implements `json_page`.
    pub fn json_page(&self, offset: usize, limit: usize, peer_filter: Option<usize>) -> String {
        let total_peers = self.peer_count();
        if let Some(peer) = peer_filter {
            let peers = if let Some(p) = self.peer_stats(peer) {
                if offset == 0 && limit > 0 {
                    vec![p]
                } else {
                    Vec::new()
                }
            } else {
                Vec::new()
            };
            let snap = AnalyticsSnapshot {
                tcp: self.total,
                peers,
            };
            return analytics_json_page(&snap, total_peers, offset, limit);
        }
        let snap = self.snapshot_range(offset, limit);
        analytics_json_page(&snap, total_peers, offset, limit)
    }
}

/// Sparse per-shard analytics state. Only peers with observations/traffic are
/// stored in the maps, so a shard does not allocate O(total_peers) arrays.
pub struct AnalyticsShard {
    stats: HashMap<usize, TcpStats>,
    traffic: HashMap<usize, TrafficStats>,
    trackers: FastHashMap<usize, TcpTracker>,
    fragments: Ipv6FragmentReassembler,
    total: TcpStats,
    total_flows: usize,
    max_flows: usize,
}

impl Default for AnalyticsShard {
    fn default() -> Self {
        Self {
            stats: HashMap::new(),
            traffic: HashMap::new(),
            trackers: FastHashMap::default(),
            fragments: Ipv6FragmentReassembler::default(),
            total: TcpStats::default(),
            total_flows: 0,
            max_flows: MAX_TRACKED_FLOWS_PER_SHARD,
        }
    }
}

impl AnalyticsShard {
    /// Implements `new`.
    pub fn new() -> Self {
        Self::default()
    }

    #[cfg(test)]
    fn with_flow_limit(max_flows: usize) -> Self {
        Self {
            max_flows,
            ..Self::default()
        }
    }

    /// Implements `totals`.
    pub fn totals(&self) -> TcpStats {
        self.total
    }

    /// Implements `observe`.
    pub fn observe(&mut self, peer: usize, packet: &[u8], now_ms: u64) {
        let Some(pkt) = self.fragments.observe_packet(peer, packet, now_ms) else {
            return;
        };
        self.observe_parsed(peer, &pkt, now_ms);
    }

    pub(crate) fn observe_parsed(&mut self, peer: usize, pkt: &TcpPacket, now_ms: u64) {
        let global_remaining = self.max_flows.saturating_sub(self.total_flows);
        let (before, after, empty, flow_delta) = if let Some(tracker) = self.trackers.get_mut(&peer)
        {
            let before_flows = tracker.active_flows();
            let before = tracker.stats();
            tracker.observe_parsed_with_limit(pkt, now_ms, global_remaining);
            let after = tracker.stats();
            let after_flows = tracker.active_flows();
            (
                before,
                after,
                tracker.active_flows() == 0,
                after_flows as isize - before_flows as isize,
            )
        } else {
            let mut tracker = TcpTracker::new();
            let before = tracker.stats();
            tracker.observe_parsed_with_limit(pkt, now_ms, global_remaining);
            let after = tracker.stats();
            let empty = tracker.active_flows() == 0;
            let flows = tracker.active_flows();
            if !empty {
                self.trackers.insert(peer, tracker);
            }
            (before, after, empty, flows as isize)
        };
        if flow_delta >= 0 {
            self.total_flows = self.total_flows.saturating_add(flow_delta as usize);
        } else {
            self.total_flows = self.total_flows.saturating_sub((-flow_delta) as usize);
        }
        merge_delta(self.stats.entry(peer).or_default(), &before, &after);
        merge_delta(&mut self.total, &before, &after);
        if empty {
            self.trackers.remove(&peer);
        }
    }

    /// Implements `tick`.
    pub fn tick(&mut self, now_ms: u64) {
        self.fragments.expire(now_ms);
        if self.trackers.is_empty() {
            return;
        }
        let peers: Vec<usize> = self.trackers.keys().copied().collect();
        for peer in peers {
            let (before, after, empty, flow_delta) = match self.trackers.get_mut(&peer) {
                Some(tracker) => {
                    let before_flows = tracker.active_flows();
                    let before = tracker.stats();
                    tracker.cleanup(now_ms);
                    let after = tracker.stats();
                    let after_flows = tracker.active_flows();
                    (
                        before,
                        after,
                        tracker.active_flows() == 0,
                        after_flows as isize - before_flows as isize,
                    )
                }
                None => continue,
            };
            if flow_delta >= 0 {
                self.total_flows = self.total_flows.saturating_add(flow_delta as usize);
            } else {
                self.total_flows = self.total_flows.saturating_sub((-flow_delta) as usize);
            }
            merge_delta(self.stats.entry(peer).or_default(), &before, &after);
            merge_delta(&mut self.total, &before, &after);
            if empty {
                self.trackers.remove(&peer);
            }
        }
    }

    /// Implements `record_tx`.
    pub fn record_tx(&mut self, peer: usize, bytes: usize) {
        let t = self.traffic.entry(peer).or_default();
        t.tx_packets += 1;
        t.tx_bytes += bytes as u64;
    }

    /// Implements `record_rx`.
    pub fn record_rx(&mut self, peer: usize, bytes: usize) {
        let t = self.traffic.entry(peer).or_default();
        t.rx_packets += 1;
        t.rx_bytes += bytes as u64;
    }

    /// Implements `set_peer_handshakes`.
    pub fn set_peer_handshakes(&mut self, peer: usize, handshakes: u64) {
        if handshakes == 0 {
            if let Some(t) = self.traffic.get_mut(&peer) {
                t.handshakes = 0;
                if *t == TrafficStats::default() {
                    self.traffic.remove(&peer);
                }
            }
        } else {
            self.traffic.entry(peer).or_default().handshakes = handshakes;
        }
    }

    /// Implements `peer_stats`.
    pub fn peer_stats(&self, peer: usize, public_key: String) -> PeerTcpStats {
        PeerTcpStats {
            peer,
            public_key,
            tcp: self.stats.get(&peer).copied().unwrap_or_default(),
            traffic: self.traffic.get(&peer).copied().unwrap_or_default(),
        }
    }

    /// Implements `remove_peer`.
    pub fn remove_peer(&mut self, peer: usize) {
        self.fragments.remove_peer(peer);
        if let Some(st) = self.stats.remove(&peer) {
            // Keep opened/closed/failed cumulative for Prometheus counters;
            // only the active gauge reflects removal of live flows.
            self.total.active = self.total.active.saturating_sub(st.active);
        }
        self.traffic.remove(&peer);
        if let Some(tracker) = self.trackers.remove(&peer) {
            self.total_flows = self.total_flows.saturating_sub(tracker.active_flows());
        }
    }

    /// Implements `set_peer_traffic`.
    pub fn set_peer_traffic(&mut self, peer: usize, traffic: TrafficStats) {
        if traffic == TrafficStats::default() {
            self.traffic.remove(&peer);
        } else {
            self.traffic.insert(peer, traffic);
        }
    }
}

impl Analytics {
    /// Convert a standalone Analytics into the shared registry + single-shard
    /// representation used by AnalyticsHandle.
    pub fn into_shard_parts(self) -> (Vec<String>, AnalyticsShard) {
        let mut stats = HashMap::new();
        for (i, s) in self.stats.into_iter().enumerate() {
            if s != TcpStats::default() {
                stats.insert(i, s);
            }
        }
        let mut traffic = HashMap::new();
        for (i, t) in self.traffic.into_iter().enumerate() {
            if t != TrafficStats::default() {
                traffic.insert(i, t);
            }
        }
        let total_flows = self.trackers.values().map(|t| t.active_flows()).sum();
        (
            self.peer_keys,
            AnalyticsShard {
                stats,
                traffic,
                trackers: self.trackers,
                fragments: self.fragments,
                total: self.total,
                total_flows,
                max_flows: MAX_TRACKED_FLOWS_PER_SHARD,
            },
        )
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn tcp_json(t: &TcpStats) -> String {
    format!(
        "{{\"opened\":{},\"closed\":{},\"active\":{},\"failed\":{}}}",
        t.opened, t.closed, t.active, t.failed
    )
}

/// Implements `analytics_json_page`.
pub fn analytics_json_page(
    snapshot: &AnalyticsSnapshot,
    total_peers: usize,
    offset: usize,
    limit: usize,
) -> String {
    let peers: Vec<String> = snapshot
        .peers
        .iter()
        .map(|p| {
            format!(
                "{{\"peer\":{},\"public_key\":\"{}\",\"tcp\":{},\"traffic\":{{\"tx_packets\":{},\"tx_bytes\":{},\"rx_packets\":{},\"rx_bytes\":{},\"handshakes\":{}}}}}",
                p.peer,
                json_escape(&p.public_key),
                tcp_json(&p.tcp),
                p.traffic.tx_packets,
                p.traffic.tx_bytes,
                p.traffic.rx_packets,
                p.traffic.rx_bytes,
                p.traffic.handshakes
            )
        })
        .collect();
    format!(
        "{{\"tcp\":{},\"total_peers\":{},\"offset\":{},\"limit\":{},\"peers\":[{}]}}",
        tcp_json(&snapshot.tcp),
        total_peers,
        offset,
        limit,
        peers.join(",")
    )
}

/// Implements `prometheus_metrics`.
pub fn prometheus_metrics(totals: &TcpStats, total_peers: usize, peers: &[PeerTcpStats]) -> String {
    let total_handshakes: u64 = peers.iter().map(|p| p.traffic.handshakes).sum();
    format!(
        "# HELP wg_tcp_connections_opened_total Total successfully opened TCP connections\n# TYPE wg_tcp_connections_opened_total counter\nwg_tcp_connections_opened_total {}\n# HELP wg_tcp_connections_closed_total Total closed TCP connections\n# TYPE wg_tcp_connections_closed_total counter\nwg_tcp_connections_closed_total {}\n# HELP wg_tcp_connections_active Current active TCP connections\n# TYPE wg_tcp_connections_active gauge\nwg_tcp_connections_active {}\n# HELP wg_tcp_connections_failed_total Failed TCP connection attempts\n# TYPE wg_tcp_connections_failed_total counter\nwg_tcp_connections_failed_total {}\n# HELP wg_peers_total Configured WireGuard peers\n# TYPE wg_peers_total gauge\nwg_peers_total {}\n# HELP wg_handshakes_total Completed handshakes across peers\n# TYPE wg_handshakes_total counter\nwg_handshakes_total {}\n",
        totals.opened, totals.closed, totals.active, totals.failed, total_peers, total_handshakes
    ) + &peers
        .iter()
        .map(|p| {
            let key = json_escape(&p.public_key);
            format!(
                "wg_peer_tx_packets_total{{peer=\"{}\",public_key=\"{}\"}} {}\n\
wg_peer_tx_bytes_total{{peer=\"{}\",public_key=\"{}\"}} {}\n\
wg_peer_rx_packets_total{{peer=\"{}\",public_key=\"{}\"}} {}\n\
wg_peer_rx_bytes_total{{peer=\"{}\",public_key=\"{}\"}} {}\n\
wg_peer_handshakes_total{{peer=\"{}\",public_key=\"{}\"}} {}\n\
wg_peer_tcp_opened_total{{peer=\"{}\",public_key=\"{}\"}} {}\n\
wg_peer_tcp_closed_total{{peer=\"{}\",public_key=\"{}\"}} {}\n\
wg_peer_tcp_active{{peer=\"{}\",public_key=\"{}\"}} {}\n",
                p.peer, key, p.traffic.tx_packets,
                p.peer, key, p.traffic.tx_bytes,
                p.peer, key, p.traffic.rx_packets,
                p.peer, key, p.traffic.rx_bytes,
                p.peer, key, p.traffic.handshakes,
                p.peer, key, p.tcp.opened,
                p.peer, key, p.tcp.closed,
                p.peer, key, p.tcp.active,
            )
        })
        .collect::<String>()
}

/// Implements `analytics_json`.
pub fn analytics_json(snapshot: &AnalyticsSnapshot) -> String {
    analytics_json_page(snapshot, snapshot.peers.len(), 0, snapshot.peers.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tcp_ipv4(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, flags: u8) -> Vec<u8> {
        let mut p = vec![0u8; 40];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&40u16.to_be_bytes());
        p[8] = 64;
        p[9] = 6;
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        p[20..22].copy_from_slice(&sport.to_be_bytes());
        p[22..24].copy_from_slice(&dport.to_be_bytes());
        p[32] = 0x50;
        p[33] = flags;
        p
    }

    fn tcp_ipv6(src: Ipv6Addr, dst: Ipv6Addr, sport: u16, dport: u16, flags: u8) -> Vec<u8> {
        let mut p = vec![0u8; 60];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&20u16.to_be_bytes());
        p[6] = 6;
        p[7] = 64;
        p[8..24].copy_from_slice(&src.octets());
        p[24..40].copy_from_slice(&dst.octets());
        p[40..42].copy_from_slice(&sport.to_be_bytes());
        p[42..44].copy_from_slice(&dport.to_be_bytes());
        p[52] = 0x50;
        p[53] = flags;
        p
    }

    fn ipv6_fragment(
        src: Ipv6Addr,
        dst: Ipv6Addr,
        id: u32,
        next_header: u8,
        offset_bytes: usize,
        more: bool,
        payload: &[u8],
    ) -> Vec<u8> {
        assert_eq!(offset_bytes % 8, 0);
        let mut p = vec![0u8; 40 + 8 + payload.len()];
        p[0] = 0x60;
        let plen = (8 + payload.len()) as u16;
        p[4..6].copy_from_slice(&plen.to_be_bytes());
        p[6] = 44; // Fragment header
        p[7] = 64;
        p[8..24].copy_from_slice(&src.octets());
        p[24..40].copy_from_slice(&dst.octets());
        p[40] = next_header;
        p[41] = 0;
        let frag = (((offset_bytes / 8) as u16) << 3) | u16::from(more);
        p[42..44].copy_from_slice(&frag.to_be_bytes());
        p[44..48].copy_from_slice(&id.to_be_bytes());
        p[48..].copy_from_slice(payload);
        p
    }

    fn split_tcp_ipv6_header(
        src: Ipv6Addr,
        dst: Ipv6Addr,
        sport: u16,
        dport: u16,
        flags: u8,
        id: u32,
    ) -> (Vec<u8>, Vec<u8>) {
        let base = tcp_ipv6(src, dst, sport, dport, flags);
        let tcp = &base[40..];
        let first = ipv6_fragment(src, dst, id, 6, 0, true, &tcp[..8]);
        let second = ipv6_fragment(src, dst, id, 6, 8, false, &tcp[8..]);
        (first, second)
    }

    const SYN: u8 = 0x02;
    const ACK: u8 = 0x10;
    const FIN: u8 = 0x11; // FIN|ACK
    const RST: u8 = 0x04;
    const SYN_ACK: u8 = 0x12;

    fn open_flow(t: &mut TcpTracker, now: u64) {
        t.observe(&tcp_ipv4([10, 0, 0, 1], [10, 0, 0, 2], 40000, 80, SYN), now);
        t.observe(
            &tcp_ipv4([10, 0, 0, 2], [10, 0, 0, 1], 80, 40000, SYN_ACK),
            now + 1,
        );
        t.observe(
            &tcp_ipv4([10, 0, 0, 1], [10, 0, 0, 2], 40000, 80, ACK),
            now + 2,
        );
    }

    #[test]
    fn handshake_open_close_fin_and_rst() {
        let mut t = TcpTracker::new();
        open_flow(&mut t, 0);
        assert_eq!(
            t.stats(),
            TcpStats {
                opened: 1,
                closed: 0,
                active: 1,
                failed: 0
            }
        );
        // Retransmitted SYN/ACK/SYN must not double-count.
        t.observe(&tcp_ipv4([10, 0, 0, 1], [10, 0, 0, 2], 40000, 80, SYN), 10);
        t.observe(
            &tcp_ipv4([10, 0, 0, 2], [10, 0, 0, 1], 80, 40000, SYN_ACK),
            11,
        );
        t.observe(&tcp_ipv4([10, 0, 0, 1], [10, 0, 0, 2], 40000, 80, ACK), 12);
        assert_eq!(
            t.stats(),
            TcpStats {
                opened: 1,
                closed: 0,
                active: 1,
                failed: 0
            }
        );
        // One FIN keeps it active, the second FIN closes it.
        t.observe(&tcp_ipv4([10, 0, 0, 1], [10, 0, 0, 2], 40000, 80, FIN), 20);
        assert_eq!(t.stats().active, 1);
        t.observe(&tcp_ipv4([10, 0, 0, 2], [10, 0, 0, 1], 80, 40000, FIN), 21);
        assert_eq!(
            t.stats(),
            TcpStats {
                opened: 1,
                closed: 1,
                active: 0,
                failed: 0
            }
        );

        // RST after establishment counts as closed.
        open_flow(&mut t, 100);
        t.observe(&tcp_ipv4([10, 0, 0, 1], [10, 0, 0, 2], 40000, 80, RST), 103);
        assert_eq!(
            t.stats(),
            TcpStats {
                opened: 2,
                closed: 2,
                active: 0,
                failed: 0
            }
        );
    }

    #[test]
    fn failed_handshake_and_reused_tuple() {
        let mut t = TcpTracker::new();
        t.observe(&tcp_ipv4([10, 0, 0, 1], [10, 0, 0, 2], 50000, 443, SYN), 0);
        t.observe(&tcp_ipv4([10, 0, 0, 2], [10, 0, 0, 1], 443, 50000, RST), 1);
        assert_eq!(
            t.stats(),
            TcpStats {
                opened: 0,
                closed: 0,
                active: 0,
                failed: 1
            }
        );

        open_flow(&mut t, 10);
        t.observe(&tcp_ipv4([10, 0, 0, 1], [10, 0, 0, 2], 40000, 80, FIN), 20);
        t.observe(&tcp_ipv4([10, 0, 0, 2], [10, 0, 0, 1], 80, 40000, FIN), 21);
        // Reuse the same 5-tuple for a new connection.
        open_flow(&mut t, 30);
        assert_eq!(
            t.stats(),
            TcpStats {
                opened: 2,
                closed: 1,
                active: 1,
                failed: 1
            }
        );
    }

    #[test]
    fn idle_timeout_closes_or_fails_flows() {
        let mut t = TcpTracker::new();
        open_flow(&mut t, 0);
        t.observe(&tcp_ipv4([10, 0, 0, 1], [10, 0, 0, 2], 51000, 80, SYN), 100);
        t.cleanup(1000);
        assert_eq!(
            t.stats(),
            TcpStats {
                opened: 1,
                closed: 0,
                active: 1,
                failed: 0
            }
        );
        t.cleanup(TCP_IDLE_TIMEOUT_MS + 200);
        assert_eq!(
            t.stats(),
            TcpStats {
                opened: 1,
                closed: 1,
                active: 0,
                failed: 1
            }
        );
    }

    #[test]
    fn ipv6_tcp_and_ignored_packets() {
        let mut t = TcpTracker::new();
        let src: Ipv6Addr = "fd00::1".parse().unwrap();
        let dst: Ipv6Addr = "fd00::2".parse().unwrap();
        t.observe(&tcp_ipv6(src, dst, 40001, 443, SYN), 0);
        t.observe(&tcp_ipv6(dst, src, 443, 40001, SYN_ACK), 1);
        t.observe(&tcp_ipv6(src, dst, 40001, 443, ACK), 2);
        assert_eq!(
            t.stats(),
            TcpStats {
                opened: 1,
                closed: 0,
                active: 1,
                failed: 0
            }
        );
        // Non-TCP / malformed / fragmented packets are ignored.
        let mut udp = tcp_ipv4([10, 0, 0, 1], [10, 0, 0, 2], 1, 2, SYN);
        udp[9] = 17;
        t.observe(&udp, 3);
        // IPv4 fragment with MF set.
        let mut frag = tcp_ipv4([10, 0, 0, 1], [10, 0, 0, 2], 2, 3, SYN);
        frag[6] = 0x20;
        t.observe(&frag, 4);
        t.observe(&[0u8; 5], 5);
        t.observe(&tcp_ipv4([10, 0, 0, 1], [10, 0, 0, 2], 3, 4, SYN)[..25], 6);
        assert_eq!(
            t.stats(),
            TcpStats {
                opened: 1,
                closed: 0,
                active: 1,
                failed: 0
            }
        );
    }

    #[test]
    fn flow_tracking_is_capped() {
        let mut t = TcpTracker::with_limit(2);
        for port in 41000..41003u16 {
            t.observe(
                &tcp_ipv4([10, 0, 0, 1], [10, 0, 0, 2], port, 80, SYN),
                port as u64,
            );
        }
        assert_eq!(t.active_flows(), 2);
        assert_eq!(t.stats().failed, 1);
    }

    #[test]
    fn full_tracker_throttles_flood_cleanup() {
        let mut t = TcpTracker::with_limit(1);
        t.observe(&tcp_ipv4([10, 0, 0, 1], [10, 0, 0, 2], 44000, 80, SYN), 0);
        // At the idle boundary the sweep is allowed and replaces the expired flow.
        t.observe(
            &tcp_ipv4([10, 0, 0, 1], [10, 0, 0, 2], 44001, 80, SYN),
            TCP_IDLE_TIMEOUT_MS,
        );
        assert_eq!(t.active_flows(), 1);
        assert_eq!(t.stats().failed, 1);
        // A flood of new SYNs within the throttle interval must not run full
        // table sweeps each time; they are rejected immediately instead.
        for port in 44002..44050u16 {
            t.observe(
                &tcp_ipv4([10, 0, 0, 1], [10, 0, 0, 2], port, 80, SYN),
                TCP_IDLE_TIMEOUT_MS + 10,
            );
        }
        assert_eq!(t.active_flows(), 1);
        assert_eq!(t.stats().failed, 1 + 48);
        // Once the throttle interval and idle timeout have elapsed, cleanup
        // runs again and accepts a new flow.
        let later = TCP_IDLE_TIMEOUT_MS + 10 + TCP_IDLE_TIMEOUT_MS;
        t.observe(
            &tcp_ipv4([10, 0, 0, 1], [10, 0, 0, 2], 44050, 80, SYN),
            later,
        );
        assert_eq!(t.active_flows(), 1);
        assert_eq!(t.stats().failed, 1 + 48 + 1);
    }

    #[test]
    fn ipv6_fragments_are_reassembled_for_tcp_analytics() {
        let mut shard = AnalyticsShard::new();
        let src: Ipv6Addr = "fd00::1".parse().unwrap();
        let dst: Ipv6Addr = "fd00::2".parse().unwrap();

        // Atomic fragment (offset=0, M=0) is still parsed statelessly.
        let atomic_tcp = tcp_ipv6(src, dst, 43000, 443, SYN);
        let atomic = ipv6_fragment(src, dst, 1, 6, 0, false, &atomic_tcp[40..]);
        shard.observe(1, &atomic, 0);
        assert!(shard.trackers.contains_key(&1));

        // TCP header split across two fragments: only observed once the
        // reassembled datagram is complete.
        let (f1, f2) = split_tcp_ipv6_header(src, dst, 43000, 443, SYN, 2);
        shard.observe(2, &f1, 0);
        assert!(!shard.trackers.contains_key(&2));
        assert_eq!(shard.fragments.pending_entries(), 1);
        assert_eq!(shard.fragments.pending_bytes(), 8);
        // Exact duplicate fragment is ignored without growing memory or
        // observing the packet early.
        shard.observe(2, &f1, 0);
        assert!(!shard.trackers.contains_key(&2));
        assert_eq!(shard.fragments.pending_entries(), 1);
        assert_eq!(shard.fragments.pending_bytes(), 8);
        shard.observe(2, &f2, 0);
        assert!(shard.trackers.contains_key(&2));
        assert_eq!(shard.fragments.pending_entries(), 0);
        assert_eq!(shard.fragments.pending_bytes(), 0);
        // Complete the handshake using parsed flags from the split header.
        shard.observe(2, &tcp_ipv6(dst, src, 443, 43000, SYN_ACK), 1);
        shard.observe(2, &tcp_ipv6(src, dst, 43000, 443, ACK), 2);
        assert_eq!(
            shard.stats.get(&2).copied().unwrap_or_default(),
            TcpStats {
                opened: 1,
                closed: 0,
                active: 1,
                failed: 0,
            }
        );

        // Out-of-order fragments complete correctly.
        let (o1, o2) = split_tcp_ipv6_header(src, dst, 43001, 443, SYN, 3);
        shard.observe(3, &o2, 0);
        assert!(!shard.trackers.contains_key(&3));
        assert_eq!(shard.fragments.pending_entries(), 1);
        shard.observe(3, &o1, 0);
        assert!(shard.trackers.contains_key(&3));
        assert_eq!(shard.fragments.pending_entries(), 0);

        // Extension header in first fragment, TCP header in second fragment.
        let tcp = tcp_ipv6(src, dst, 43002, 80, SYN);
        let ext = [6u8, 0, 0, 0, 0, 0, 0, 0]; // Hop-by-Hop -> TCP
        let e1 = ipv6_fragment(src, dst, 10, 0, 0, true, &ext);
        let e2 = ipv6_fragment(src, dst, 10, 6, 8, false, &tcp[40..]);
        shard.observe(4, &e2, 0);
        shard.observe(4, &e1, 0);
        assert!(shard.trackers.contains_key(&4));

        // Fragmented UDP (next header 17) is not buffered or tracked.
        let udp = [0u8; 16];
        let udp_first = ipv6_fragment(src, dst, 11, 17, 0, true, &udp[..8]);
        shard.observe(5, &udp_first, 0);
        assert!(!shard.trackers.contains_key(&5));
        assert_eq!(shard.fragments.pending_entries(), 0);

        // Truncated fragment headers and payloads are rejected safely.
        let mut truncated = f1.clone();
        truncated.truncate(40 + 8 + 4);
        shard.observe(6, &truncated, 0);
        assert!(!shard.trackers.contains_key(&6));

        // Parsed observation avoids re-parsing and preserves counters.
        shard.observe_parsed(1, &parse_tcp(&atomic).unwrap(), 1);
        assert_eq!(shard.total_flows, 4);
    }

    #[test]
    fn tracker_and_analytics_wrappers_reassemble_fragments() {
        let src: Ipv6Addr = "fd00::50".parse().unwrap();
        let dst: Ipv6Addr = "fd00::60".parse().unwrap();
        let (f1, f2) = split_tcp_ipv6_header(src, dst, 44000, 443, SYN, 55);

        let mut tracker = TcpTracker::new();
        tracker.observe(&f1, 0);
        assert_eq!(tracker.active_flows(), 0);
        tracker.observe(&f2, 0);
        assert_eq!(tracker.active_flows(), 1);
        tracker.cleanup(FRAGMENT_REASSEMBLY_TIMEOUT_MS);

        let mut analytics = Analytics::new(vec!["peer0".into()]);
        analytics.observe(0, &f1, 0);
        assert!(!analytics.trackers.contains_key(&0));
        analytics.observe(0, &f2, 0);
        assert_eq!(analytics.trackers.get(&0).unwrap().active_flows(), 1);
        analytics.tick(FRAGMENT_REASSEMBLY_TIMEOUT_MS);

        // Incomplete fragments are expired by Analytics::tick as well.
        analytics.observe(0, &f1, 0);
        assert_eq!(analytics.fragments.pending_entries(), 1);
        analytics.tick(FRAGMENT_REASSEMBLY_TIMEOUT_MS);
        assert_eq!(analytics.fragments.pending_entries(), 0);
    }

    #[test]
    fn ipv6_fragment_reassembler_enforces_limits_and_isolation() {
        let src: Ipv6Addr = "fd00::10".parse().unwrap();
        let dst: Ipv6Addr = "fd00::20".parse().unwrap();
        let mut r = Ipv6FragmentReassembler::with_limits(2, 16);
        let a0 = ipv6_fragment(src, dst, 1, 6, 0, true, &[1u8; 8]);
        let b0 = ipv6_fragment(src, dst, 2, 6, 0, true, &[3u8; 8]);
        assert!(r.observe_packet(1, &a0, 100).is_none());
        assert_eq!(r.pending_entries(), 1);
        assert_eq!(r.pending_bytes(), 8);
        // Exact duplicate does not refresh the entry lifetime.
        assert!(r.observe_packet(1, &a0, 30_099).is_none());
        assert_eq!(r.pending_bytes(), 8);
        r.expire(100 + FRAGMENT_REASSEMBLY_TIMEOUT_MS);
        assert_eq!(r.pending_entries(), 0);
        assert_eq!(r.pending_bytes(), 0);

        // Two entries fill both the entry and byte caps.
        assert!(r.observe_packet(1, &a0, 1_000).is_none());
        assert!(r.observe_packet(2, &b0, 1_001).is_none());
        assert_eq!(r.pending_entries(), 2);
        assert_eq!(r.pending_bytes(), 16);
        // A duplicate must not evict other entries when the caps are full.
        assert!(r.observe_packet(2, &b0, 1_001).is_none());
        assert_eq!(r.pending_entries(), 2);
        assert_eq!(r.pending_bytes(), 16);
        // A new entry evicts the oldest entry to stay within both caps.
        let c0 = ipv6_fragment(src, dst, 3, 6, 0, true, &[4u8; 8]);
        assert!(r.observe_packet(3, &c0, 1_002).is_none());
        assert_eq!(r.pending_entries(), 2);
        assert_eq!(r.pending_bytes(), 16);
        // A single fragment larger than max_bytes is rejected without evicting.
        let big = ipv6_fragment(src, dst, 4, 6, 0, true, &[5u8; 24]);
        assert!(r.observe_packet(4, &big, 1_003).is_none());
        assert_eq!(r.pending_entries(), 2);
        assert_eq!(r.pending_bytes(), 16);
        // Growing an existing entry past max_bytes drops only that datagram.
        let b1 = ipv6_fragment(src, dst, 2, 6, 8, true, &[6u8; 16]);
        assert!(r.observe_packet(2, &b1, 1_004).is_none());
        assert_eq!(r.pending_entries(), 1);
        assert_eq!(r.pending_bytes(), 8);

        // Overlapping fragments with different bytes invalidate the datagram.
        r = Ipv6FragmentReassembler::with_limits(4, 1024);
        let o0 = ipv6_fragment(src, dst, 10, 6, 0, true, &[7u8; 16]);
        let ov = ipv6_fragment(src, dst, 10, 6, 8, true, &[8u8; 8]);
        assert!(r.observe_packet(1, &o0, 10).is_none());
        assert!(r.observe_packet(1, &ov, 11).is_none());
        assert_eq!(r.pending_entries(), 0);
        assert!(r.observe_packet(1, &o0, 12).is_none());
        let conflict = ipv6_fragment(src, dst, 10, 6, 0, true, &[9u8; 16]);
        assert!(r.observe_packet(1, &conflict, 13).is_none());
        assert_eq!(r.pending_entries(), 0);

        // Conflicting final length invalidates the assembly.
        let t0 = ipv6_fragment(src, dst, 11, 6, 0, true, &[1u8; 16]);
        let t1 = ipv6_fragment(src, dst, 11, 6, 16, false, &[2u8; 8]);
        let t2 = ipv6_fragment(src, dst, 11, 6, 24, false, &[3u8; 8]);
        assert!(r.observe_packet(1, &t0, 20).is_none());
        assert!(r.observe_packet(1, &t2, 21).is_none());
        // A second fragment with M=0 at a different final length conflicts.
        assert!(r.observe_packet(1, &t1, 22).is_none());
        assert_eq!(r.pending_entries(), 0);

        // Non-last fragments must be multiples of 8 bytes and are dropped
        // together with the partial datagram.
        let m0 = ipv6_fragment(src, dst, 12, 6, 0, true, &[1u8; 8]);
        let m1 = ipv6_fragment(src, dst, 12, 6, 8, true, &[2u8; 9]);
        assert!(r.observe_packet(1, &m0, 30).is_none());
        assert!(r.observe_packet(1, &m1, 31).is_none());
        assert_eq!(r.pending_entries(), 0);

        // Per-peer isolation: identical fragment keys from different peers
        // never mix.
        let tcp = tcp_ipv6(src, dst, 43000, 443, SYN);
        let p1 = ipv6_fragment(src, dst, 20, 6, 0, true, &tcp[40..48]);
        let p2 = ipv6_fragment(src, dst, 20, 6, 8, false, &tcp[48..]);
        assert!(r.observe_packet(1, &p1, 40).is_none());
        assert!(r.observe_packet(2, &p2, 40).is_none());
        assert_eq!(r.pending_entries(), 2);
        assert!(r.observe_packet(1, &p2, 41).is_some());
        assert_eq!(r.pending_entries(), 1);
        assert!(r.observe_packet(2, &p1, 41).is_some());
        assert_eq!(r.pending_entries(), 0);
        assert_eq!(r.pending_bytes(), 0);

        // remove_peer frees only that peer's partial datagrams.
        assert!(r.observe_packet(3, &p1, 50).is_none());
        assert!(r.observe_packet(4, &p1, 50).is_none());
        assert_eq!(r.pending_entries(), 2);
        r.remove_peer(3);
        assert_eq!(r.pending_entries(), 1);
        assert_eq!(r.pending_bytes(), 8);
        r.remove_peer(4);
        assert_eq!(r.pending_entries(), 0);
        assert_eq!(r.pending_bytes(), 0);
    }

    #[test]
    fn ipv6_fragment_reassembler_caps_fragment_count_and_payload_size() {
        let src: Ipv6Addr = "fd00::30".parse().unwrap();
        let dst: Ipv6Addr = "fd00::40".parse().unwrap();
        let mut r = Ipv6FragmentReassembler::with_limits(4, 1 << 20);
        let payload = [1u8; 8];
        for i in 0..MAX_FRAGMENTS_PER_DATAGRAM {
            let p = ipv6_fragment(src, dst, 77, 6, i * 8, true, &payload);
            assert!(r.observe_packet(1, &p, i as u64).is_none());
        }
        assert_eq!(r.pending_entries(), 1);
        assert_eq!(r.pending_bytes(), MAX_FRAGMENTS_PER_DATAGRAM * 8);
        let extra = ipv6_fragment(
            src,
            dst,
            77,
            6,
            MAX_FRAGMENTS_PER_DATAGRAM * 8,
            true,
            &payload,
        );
        assert!(r.observe_packet(1, &extra, 300).is_none());
        assert_eq!(r.pending_entries(), 0);
        assert_eq!(r.pending_bytes(), 0);

        // A fragment whose reassembled end exceeds the IPv6 payload limit is
        // rejected and removes any existing partial datagram.
        let keep = ipv6_fragment(src, dst, 78, 6, 0, true, &payload);
        assert!(r.observe_packet(1, &keep, 301).is_none());
        let far = ipv6_fragment(src, dst, 78, 6, 65_528, true, &[0u8; 16]);
        assert!(r.observe_packet(1, &far, 302).is_none());
        assert_eq!(r.pending_entries(), 0);

        // Shard/table tick and peer removal also drop pending fragments.
        let mut shard = AnalyticsShard::new();
        let (f1, _f2) = split_tcp_ipv6_header(src, dst, 43010, 443, SYN, 79);
        shard.observe(1, &f1, 0);
        assert_eq!(shard.fragments.pending_entries(), 1);
        shard.tick(FRAGMENT_REASSEMBLY_TIMEOUT_MS);
        assert_eq!(shard.fragments.pending_entries(), 0);
        shard.observe(1, &f1, 0);
        shard.observe(2, &f1, 0);
        assert_eq!(shard.fragments.pending_entries(), 2);
        shard.remove_peer(1);
        assert_eq!(shard.fragments.pending_entries(), 1);
        shard.remove_peer(2);
        assert_eq!(shard.fragments.pending_entries(), 0);
    }

    #[test]
    fn shard_flow_limit_caps_total_across_peers() {
        let mut shard = AnalyticsShard::with_flow_limit(2);
        shard.observe(
            1,
            &tcp_ipv4([10, 0, 0, 1], [10, 0, 0, 2], 42000, 80, SYN),
            1,
        );
        shard.observe(
            2,
            &tcp_ipv4([10, 0, 0, 1], [10, 0, 0, 2], 42001, 80, SYN),
            1,
        );
        shard.observe(
            2,
            &tcp_ipv4([10, 0, 0, 1], [10, 0, 0, 2], 42002, 80, SYN),
            1,
        );
        assert_eq!(shard.total_flows, 2);
        assert_eq!(
            shard
                .trackers
                .values()
                .map(|t| t.active_flows())
                .sum::<usize>(),
            2
        );
    }

    #[test]
    fn peer_removal_keeps_cumulative_counters() {
        let mut shard = AnalyticsShard::new();
        for p in [
            tcp_ipv4([10, 0, 0, 1], [1, 1, 1, 1], 40000, 80, SYN),
            tcp_ipv4([1, 1, 1, 1], [10, 0, 0, 1], 80, 40000, SYN_ACK),
            tcp_ipv4([10, 0, 0, 1], [1, 1, 1, 1], 40000, 80, ACK),
        ] {
            shard.observe(7, &p, 0);
        }
        assert_eq!(shard.totals().opened, 1);
        assert_eq!(shard.totals().active, 1);
        shard.remove_peer(7);
        assert_eq!(shard.totals().opened, 1);
        assert_eq!(shard.totals().active, 0);
    }

    #[test]
    fn ipv6_extension_headers_are_traversed() {
        let mut t = TcpTracker::new();
        let src: Ipv6Addr = "fd00::1".parse().unwrap();
        let dst: Ipv6Addr = "fd00::2".parse().unwrap();
        let build = |sport: u16, dport: u16, flags: u8, reverse: bool, fragment: bool| -> Vec<u8> {
            let (s, d) = if reverse { (dst, src) } else { (src, dst) };
            let base = tcp_ipv6(s, d, sport, dport, flags);
            let tcp = &base[40..];
            let mut p = base[..40].to_vec();
            p[6] = 0; // Hop-by-Hop Options
            p.extend_from_slice(&[43, 0, 0, 0, 0, 0, 0, 0]);
            if fragment {
                // Routing header -> Fragment header (non-atomic: M flag set)
                p.extend_from_slice(&[44, 0, 0, 0, 0, 0, 0, 0]);
                p.extend_from_slice(&[6, 0, 0, 1, 0, 0, 0, 1]);
            } else {
                // Routing header -> TCP
                p.extend_from_slice(&[6, 0, 0, 0, 0, 0, 0, 0]);
            }
            p.extend_from_slice(tcp);
            let plen = (p.len() - 40) as u16;
            p[4..6].copy_from_slice(&plen.to_be_bytes());
            p
        };
        t.observe(&build(41000, 443, SYN, false, false), 0);
        t.observe(&build(443, 41000, SYN_ACK, true, false), 1);
        t.observe(&build(41000, 443, ACK, false, false), 2);
        assert_eq!(t.stats().opened, 1);
        assert_eq!(t.stats().active, 1);
        // A malformed non-atomic fragment (M=1 with a payload that is not a
        // multiple of 8 bytes) is rejected and not observed.
        t.observe(&build(41001, 443, SYN, false, true), 3);
        assert_eq!(t.stats().opened, 1);
        assert_eq!(t.stats().active, 1);
        assert_eq!(t.fragments.pending_entries(), 0);
    }

    #[test]
    fn parallel_connections_interleaved_and_closed_independently() {
        let mut t = TcpTracker::new();
        // Open three connections in an interleaved order.
        for (i, port) in [(1u64, 41000u16), (2, 41001), (3, 41002)] {
            t.observe(
                &tcp_ipv4([10, 0, 0, 1], [10, 0, 0, 2], port, 80, SYN),
                i * 10,
            );
        }
        for (i, port) in [(1u64, 41000u16), (2, 41001), (3, 41002)] {
            t.observe(
                &tcp_ipv4([10, 0, 0, 2], [10, 0, 0, 1], 80, port, SYN_ACK),
                i * 10 + 1,
            );
        }
        for (i, port) in [(1u64, 41000u16), (2, 41001), (3, 41002)] {
            t.observe(
                &tcp_ipv4([10, 0, 0, 1], [10, 0, 0, 2], port, 80, ACK),
                i * 10 + 2,
            );
        }
        assert_eq!(
            t.stats(),
            TcpStats {
                opened: 3,
                closed: 0,
                active: 3,
                failed: 0
            }
        );
        // Close only connection 2 with RST.
        t.observe(&tcp_ipv4([10, 0, 0, 2], [10, 0, 0, 1], 80, 41001, RST), 100);
        assert_eq!(
            t.stats(),
            TcpStats {
                opened: 3,
                closed: 1,
                active: 2,
                failed: 0
            }
        );
        // Half-close connection 1, then timeout closes it.
        t.observe(&tcp_ipv4([10, 0, 0, 1], [10, 0, 0, 2], 41000, 80, FIN), 101);
        assert_eq!(
            t.stats(),
            TcpStats {
                opened: 3,
                closed: 1,
                active: 2,
                failed: 0
            }
        );
        // Keep connection 3 alive while connection 1 expires.
        t.observe(&tcp_ipv4([10, 0, 0, 1], [10, 0, 0, 2], 41002, 80, ACK), 150);
        t.cleanup(101 + TCP_IDLE_TIMEOUT_MS);
        assert_eq!(
            t.stats(),
            TcpStats {
                opened: 3,
                closed: 2,
                active: 1,
                failed: 0
            }
        );
    }

    #[test]
    fn reset_after_synack_fails_and_duplicate_fin_ignored() {
        let mut t = TcpTracker::new();
        t.observe(&tcp_ipv4([10, 0, 0, 1], [10, 0, 0, 2], 42000, 443, SYN), 0);
        t.observe(
            &tcp_ipv4([10, 0, 0, 2], [10, 0, 0, 1], 443, 42000, SYN_ACK),
            1,
        );
        t.observe(&tcp_ipv4([10, 0, 0, 1], [10, 0, 0, 2], 42000, 443, RST), 2);
        assert_eq!(
            t.stats(),
            TcpStats {
                opened: 0,
                closed: 0,
                active: 0,
                failed: 1
            }
        );

        open_flow(&mut t, 10);
        t.observe(&tcp_ipv4([10, 0, 0, 1], [10, 0, 0, 2], 40000, 80, FIN), 20);
        t.observe(&tcp_ipv4([10, 0, 0, 2], [10, 0, 0, 1], 80, 40000, FIN), 21);
        // Retransmitted FIN after the flow was removed must not double count.
        t.observe(&tcp_ipv4([10, 0, 0, 1], [10, 0, 0, 2], 40000, 80, FIN), 22);
        t.observe(&tcp_ipv4([10, 0, 0, 2], [10, 0, 0, 1], 80, 40000, FIN), 23);
        assert_eq!(
            t.stats(),
            TcpStats {
                opened: 1,
                closed: 1,
                active: 0,
                failed: 1
            }
        );
        // Pure ACK without a flow is ignored.
        t.observe(&tcp_ipv4([10, 0, 0, 1], [10, 0, 0, 2], 43000, 80, ACK), 30);
        assert_eq!(
            t.stats(),
            TcpStats {
                opened: 1,
                closed: 1,
                active: 0,
                failed: 1
            }
        );
    }

    #[test]
    fn analytics_100k_peers_paginated_queries_are_fast() {
        let keys: Vec<String> = (0..100_000).map(|i| format!("peer-key-{i}")).collect();
        let mut a = Analytics::new(keys);
        assert_eq!(a.peer_count(), 100_000);
        assert_eq!(a.totals(), TcpStats::default());
        let start = std::time::Instant::now();
        let page = a.json_page(99_990, 5, None);
        assert!(page.contains("\"total_peers\":100000"));
        assert!(page.contains("\"offset\":99990,\"limit\":5"));
        assert!(page.contains("\"peer\":99990"));
        assert!(page.contains("\"peer\":99994"));
        assert!(!page.contains("\"peer\":99995"));
        let one = a.json_page(0, 10, Some(12_345));
        assert!(one.contains("\"peer\":12345"));
        assert!(one.contains("\"public_key\":\"peer-key-12345\""));
        assert!(start.elapsed().as_millis() < 1000);

        // Observe a single TCP connection for one peer and verify totals are maintained in O(1).
        for p in [
            tcp_ipv4([10, 0, 0, 1], [1, 1, 1, 1], 40000, 80, SYN),
            tcp_ipv4([1, 1, 1, 1], [10, 0, 0, 1], 80, 40000, SYN_ACK),
            tcp_ipv4([10, 0, 0, 1], [1, 1, 1, 1], 40000, 80, ACK),
        ] {
            a.observe(50_000, &p, 10);
        }
        assert_eq!(
            a.totals(),
            TcpStats {
                opened: 1,
                closed: 0,
                active: 1,
                failed: 0
            }
        );
        assert_eq!(
            a.peer_stats(50_000).unwrap().tcp,
            TcpStats {
                opened: 1,
                closed: 0,
                active: 1,
                failed: 0
            }
        );
        assert_eq!(a.peer_stats(49_999).unwrap().tcp, TcpStats::default());
        assert_eq!(
            a.totals(),
            TcpStats {
                opened: 1,
                closed: 0,
                active: 1,
                failed: 0
            }
        );
    }

    #[test]
    fn json_escapes_keys_and_includes_zero_peers() {
        let snap = AnalyticsSnapshot {
            tcp: TcpStats::default(),
            peers: vec![
                PeerTcpStats {
                    peer: 0,
                    public_key: "a\"b\\c".into(),
                    tcp: TcpStats::default(),
                    traffic: TrafficStats::default(),
                },
                PeerTcpStats {
                    peer: 1,
                    public_key: "peer1".into(),
                    tcp: TcpStats::default(),
                    traffic: TrafficStats::default(),
                },
            ],
        };
        let json = analytics_json(&snap);
        assert!(json.contains("\"public_key\":\"a\\\"b\\\\c\""));
        assert!(json.contains("\"peer\":1,\"public_key\":\"peer1\""));
        assert!(json.contains("\"opened\":0,\"closed\":0,\"active\":0,\"failed\":0"));
    }

    #[test]
    fn per_peer_grouping_and_json() {
        let mut a = Analytics::new(vec!["clientA".into(), "clientB".into()]);
        let now = 0;
        // peer 0 opens one connection.
        for p in [
            tcp_ipv4([10, 0, 0, 1], [1, 1, 1, 1], 40000, 80, SYN),
            tcp_ipv4([1, 1, 1, 1], [10, 0, 0, 1], 80, 40000, SYN_ACK),
            tcp_ipv4([10, 0, 0, 1], [1, 1, 1, 1], 40000, 80, ACK),
        ] {
            a.observe(0, &p, now);
        }
        // peer 1 opens one and closes it.
        for p in [
            tcp_ipv4([10, 0, 0, 2], [2, 2, 2, 2], 40001, 443, SYN),
            tcp_ipv4([2, 2, 2, 2], [10, 0, 0, 2], 443, 40001, SYN_ACK),
            tcp_ipv4([10, 0, 0, 2], [2, 2, 2, 2], 40001, 443, ACK),
            tcp_ipv4([10, 0, 0, 2], [2, 2, 2, 2], 40001, 443, FIN),
            tcp_ipv4([2, 2, 2, 2], [10, 0, 0, 2], 443, 40001, FIN),
        ] {
            a.observe(1, &p, now);
        }
        let snap = a.snapshot();
        assert_eq!(
            snap.peers[0].tcp,
            TcpStats {
                opened: 1,
                closed: 0,
                active: 1,
                failed: 0
            }
        );
        assert_eq!(
            snap.peers[1].tcp,
            TcpStats {
                opened: 1,
                closed: 1,
                active: 0,
                failed: 0
            }
        );
        assert_eq!(
            snap.tcp,
            TcpStats {
                opened: 2,
                closed: 1,
                active: 1,
                failed: 0
            }
        );
        let json = analytics_json(&snap);
        assert!(json.contains("\"peer\":0"));
        assert!(json.contains("\"public_key\":\"clientA\""));
        assert!(json.contains("\"peer\":1"));
        assert!(json.contains("\"opened\":2,\"closed\":1,\"active\":1,\"failed\":0"));
    }
    #[test]
    fn non_tcp_packets_do_not_allocate_sparse_stats_entries() {
        let mut shard = AnalyticsShard::new();
        let mut udp = tcp_ipv4([10, 0, 0, 1], [10, 0, 0, 2], 1, 2, SYN);
        udp[9] = 17;
        shard.observe(7, &udp, 1);
        assert!(shard.stats.is_empty());
        assert!(shard.trackers.is_empty());
        assert!(!is_tcp_packet(&udp));
    }
    #[test]
    fn reordered_handshake_packets_still_open_connection_once() {
        let orders: &[(u8, u8, u8)] = &[(0x12, 0x02, 0x10), (0x02, 0x10, 0x12), (0x12, 0x10, 0x02)];
        for &(f1, f2, f3) in orders {
            let mut t = TcpTracker::new();
            let pkts = [
                (f1, [10, 0, 0, 1], [10, 0, 0, 2], 40000u16, 80u16),
                (f2, [10, 0, 0, 1], [10, 0, 0, 2], 40000, 80),
                (f3, [10, 0, 0, 1], [10, 0, 0, 2], 40000, 80),
            ];
            for (flags, src, dst, sport, dport) in pkts {
                // SYN-ACK travels from server to client, so swap endpoints.
                if flags == 0x12 {
                    t.observe(&tcp_ipv4(dst, src, dport, sport, flags), 1);
                } else {
                    t.observe(&tcp_ipv4(src, dst, sport, dport, flags), 1);
                }
            }
            assert_eq!(t.stats().opened, 1, "flags {f1:x},{f2:x},{f3:x}");
            assert_eq!(t.stats().active, 1, "flags {f1:x},{f2:x},{f3:x}");
            assert_eq!(t.stats().failed, 0, "flags {f1:x},{f2:x},{f3:x}");
        }
    }

    #[test]
    fn unsolicited_synack_is_bounded_and_times_out_as_failed() {
        let mut t = TcpTracker::new();
        t.observe(
            &tcp_ipv4([10, 0, 0, 2], [10, 0, 0, 1], 80, 40000, SYN_ACK),
            1,
        );
        assert_eq!(t.stats().active, 0);
        assert_eq!(t.active_flows(), 1);
        t.cleanup(TCP_IDLE_TIMEOUT_MS + 2);
        assert_eq!(t.stats().failed, 1);
        assert_eq!(t.active_flows(), 0);
    }
}

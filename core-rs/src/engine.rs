//! Protocol engine: peers, handshakes, sessions, queues and timers without any OS I/O.

use crate::constants::*;
use crate::crypto::{mac, random_key, tai64n_now, try_random_bytes, CryptoError, Key32};
use crate::handshake::{
    create_initiation, create_response, decrypt_cookie_reply, process_initiation, process_response,
    try_create_cookie_reply, verify_mac1, verify_mac2, InitiatorState,
};
use crate::ipnet::{AllowedIp, RouteTable};
use crate::messages::{
    message_type, CookieReply, HandshakeInit, HandshakeResponse, TransportData, MAC1_OFFSET_INIT,
    MAC2_OFFSET_INIT,
};
use crate::session::{Session, TransportError};
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use zeroize::Zeroize;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineError {
    InvalidMessage,
    InvalidMac1,
    UnknownPeer,
    Replay,
    Handshake,
    Transport(TransportError),
    NoRoute,
    InvalidPacket,
    NoEndpoint,
    DuplicatePeer,
    Random,
}

#[derive(Debug, Clone)]
pub enum Action {
    SendDatagram {
        peer: Option<usize>,
        dest: SocketAddr,
        data: Vec<u8>,
        /// Length of the original inner IP packet (0 for keepalives/handshakes).
        plaintext_len: usize,
        /// Parsed TCP metadata when this datagram carries inner TCP data,
        /// used by the runtime for analytics without copying the full packet.
        tcp: Option<crate::tcp::TcpPacket>,
    },
    DeliverPacket {
        peer: usize,
        packet: Vec<u8>,
    },
}

#[derive(Clone)]
pub struct PeerConfig {
    pub public_key: Key32,
    pub preshared_key: Option<Key32>,
    pub endpoint: Option<SocketAddr>,
    pub allowed_ips: Vec<AllowedIp>,
    pub persistent_keepalive_secs: Option<u16>,
}

impl std::fmt::Debug for PeerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerConfig")
            .field("public_key", &"<public>")
            .field(
                "preshared_key",
                &self.preshared_key.as_ref().map(|_| "<redacted>"),
            )
            .field("endpoint", &self.endpoint)
            .field("allowed_ips", &self.allowed_ips)
            .field("persistent_keepalive_secs", &self.persistent_keepalive_secs)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct PeerRuntimeStats {
    pub handshakes: u64,
    pub last_handshake_ms: Option<u64>,
    pub tx_packets: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub rx_bytes: u64,
}

#[derive(Debug, Default, Clone)]
pub struct Stats {
    pub tx_packets: u64,
    pub rx_packets: u64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub handshakes: u64,
    pub rekeys: u64,
    pub cookies_sent: u64,
    pub dropped: u64,
    pub queued: u64,
}

struct PeerCookie {
    value: [u8; 16],
    expires_ms: u64,
}

impl Drop for PeerCookie {
    fn drop(&mut self) {
        self.value.zeroize();
    }
}

struct Peer {
    active: bool,
    generation: u64,
    handshakes: u64,
    tx_packets: u64,
    tx_bytes: u64,
    rx_packets: u64,
    rx_bytes: u64,
    public_key: Key32,
    psk: Key32,
    endpoint: Option<SocketAddr>,
    allowed_ips: Vec<AllowedIp>,
    persistent_keepalive_ms: Option<u64>,
    initiator: Option<InitiatorState>,
    last_init_sent_ms: Option<u64>,
    attempt_started_ms: Option<u64>,
    retry_at_ms: Option<u64>,
    give_up: bool,
    last_handshake_completed_ms: Option<u64>,
    last_timestamp_received: [u8; 12],
    cookie: Option<PeerCookie>,
    current: Option<Session>,
    previous: Option<Session>,
    next: Option<Session>,
    queue: VecDeque<Vec<u8>>,
    last_recv_ms: Option<u64>,
    last_sent_ms: Option<u64>,
}

impl Drop for Peer {
    fn drop(&mut self) {
        self.psk.zeroize();
        if let Some(mut cookie) = self.cookie.take() {
            cookie.value.zeroize();
        }
        for mut packet in self.queue.drain(..) {
            packet.fill(0);
        }
    }
}

/// Shared cookie/under-load state used by both the direct `Engine` API and
/// the runtime's `HandshakeGate` so the logic cannot diverge.
const HANDSHAKE_RATE_WINDOW_MS: u64 = 1000;
const HANDSHAKE_RATE_LIMIT: u32 = 100;
const MAX_HANDSHAKE_RATE_IPS: usize = 4096;
const COOKIE_REPLY_RATE_WINDOW_MS: u64 = 1000;
const COOKIE_REPLY_LIMIT_PER_IP: u32 = 10;
const COOKIE_REPLY_LIMIT_GLOBAL: u32 = 500;

pub(crate) struct CookieState {
    secret: Key32,
    prev_secret: Key32,
    rotated_ms: u64,
    handshake_rates: HashMap<IpAddr, (u64, u32)>,
    handshake_total: (u64, u32),
    cookie_reply_rates: HashMap<IpAddr, (u64, u32)>,
    cookie_reply_total: (u64, u32),
}

impl Drop for CookieState {
    fn drop(&mut self) {
        self.secret.zeroize();
        self.prev_secret.zeroize();
    }
}

impl CookieState {
    pub(crate) fn new(now_ms: u64) -> Result<Self, CryptoError> {
        Ok(Self {
            secret: random_key()?,
            prev_secret: random_key()?,
            rotated_ms: now_ms,
            handshake_rates: HashMap::new(),
            handshake_total: (now_ms, 0),
            cookie_reply_rates: HashMap::new(),
            cookie_reply_total: (now_ms, 0),
        })
    }

    pub(crate) fn allow_cookie_reply(&mut self, src: SocketAddr, now_ms: u64) -> bool {
        if now_ms.saturating_sub(self.cookie_reply_total.0) >= COOKIE_REPLY_RATE_WINDOW_MS {
            self.cookie_reply_total = (now_ms, 0);
        }
        if self.cookie_reply_total.1 >= COOKIE_REPLY_LIMIT_GLOBAL {
            return false;
        }
        let ip = src.ip();
        if !self.cookie_reply_rates.contains_key(&ip)
            && self.cookie_reply_rates.len() >= MAX_HANDSHAKE_RATE_IPS
        {
            self.cookie_reply_rates.retain(|_, (window, _)| {
                now_ms.saturating_sub(*window) < COOKIE_REPLY_RATE_WINDOW_MS
            });
        }
        if !self.cookie_reply_rates.contains_key(&ip)
            && self.cookie_reply_rates.len() >= MAX_HANDSHAKE_RATE_IPS
        {
            return false;
        }
        let entry = self.cookie_reply_rates.entry(ip).or_insert((now_ms, 0));
        if now_ms.saturating_sub(entry.0) >= COOKIE_REPLY_RATE_WINDOW_MS {
            *entry = (now_ms, 0);
        }
        if entry.1 >= COOKIE_REPLY_LIMIT_PER_IP {
            return false;
        }
        entry.1 = entry.1.saturating_add(1);
        self.cookie_reply_total.1 = self.cookie_reply_total.1.saturating_add(1);
        true
    }

    pub(crate) fn rotate(&mut self, now_ms: u64) {
        if now_ms.saturating_sub(self.rotated_ms) >= COOKIE_EXPIRATION_MS {
            if let Ok(new_secret) = random_key() {
                self.prev_secret = self.secret;
                self.secret = new_secret;
                self.rotated_ms = now_ms;
            }
        }
    }

    pub(crate) fn under_load(
        &mut self,
        configured: bool,
        auto: bool,
        src: SocketAddr,
        now_ms: u64,
    ) -> bool {
        if !auto {
            return configured;
        }
        if now_ms.saturating_sub(self.handshake_total.0) >= HANDSHAKE_RATE_WINDOW_MS {
            self.handshake_total = (now_ms, 0);
        }
        self.handshake_total.1 = self.handshake_total.1.saturating_add(1);
        // A global window detects distributed source-IP floods, not just a
        // single noisy IP, regardless of whether the per-IP map is full.
        let global_under_load = self.handshake_total.1 > HANDSHAKE_RATE_LIMIT;

        let ip = src.ip();
        if !self.handshake_rates.contains_key(&ip)
            && self.handshake_rates.len() >= MAX_HANDSHAKE_RATE_IPS
        {
            self.handshake_rates
                .retain(|_, (window, _)| now_ms.saturating_sub(*window) < HANDSHAKE_RATE_WINDOW_MS);
        }
        let ip_under_load = if self.handshake_rates.len() < MAX_HANDSHAKE_RATE_IPS
            || self.handshake_rates.contains_key(&ip)
        {
            let entry = self.handshake_rates.entry(ip).or_insert((now_ms, 0));
            if now_ms.saturating_sub(entry.0) >= HANDSHAKE_RATE_WINDOW_MS {
                *entry = (now_ms, 0);
            }
            entry.1 = entry.1.saturating_add(1);
            entry.1 > HANDSHAKE_RATE_LIMIT
        } else {
            false
        };
        configured || global_under_load || ip_under_load
    }

    pub(crate) fn values(&self, src: SocketAddr) -> ([u8; 16], [u8; 16]) {
        (
            cookie_for_secret(&self.secret, src.ip()),
            cookie_for_secret(&self.prev_secret, src.ip()),
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SessionSlot {
    Current,
    Previous,
    Next,
}

#[derive(Clone, Copy, Debug)]
struct SessionRef {
    peer: usize,
    slot: SessionSlot,
}

pub struct Engine {
    local_private: Key32,
    local_public: Key32,
    peers: Vec<Peer>,
    free_peers: Vec<usize>,
    next_generation: u64,
    peer_by_pub: HashMap<Key32, usize>,
    session_map: HashMap<u32, SessionRef>,
    initiator_map: HashMap<u32, usize>,
    routes: RouteTable,
    timer_heap: BinaryHeap<Reverse<(u64, usize, u64)>>,
    peer_deadlines: Vec<Option<u64>>,
    total_queued: usize,
    index_prefix: u32,
    index_mask: u32,
    under_load: bool,
    auto_under_load: bool,
    cookie: CookieState,
    last_ts: [u8; 12],
    stats: Stats,
}

fn next_timestamp(last: &mut [u8; 12]) -> [u8; 12] {
    let mut ts = tai64n_now();
    if ts <= *last {
        // Ensure strict monotonicity even if the clock steps back or resolution is low.
        for i in (0..12).rev() {
            let (v, carry) = last[i].overflowing_add(1);
            last[i] = v;
            if !carry {
                break;
            }
        }
        ts = *last;
    } else {
        *last = ts;
    }
    ts
}

fn random_jitter_ms() -> Option<u64> {
    let mut b = [0u8; 4];
    try_random_bytes(&mut b).ok()?;
    Some((u32::from_le_bytes(b) as u64) % (REKEY_TIMEOUT_JITTER_MAX_MS + 1))
}

fn random_u32() -> Option<u32> {
    let mut b = [0u8; 4];
    try_random_bytes(&mut b).ok()?;
    Some(u32::from_le_bytes(b))
}

pub(crate) fn cookie_for_secret(secret: &Key32, ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(v4) => mac(secret, &v4.octets()),
        IpAddr::V6(v6) => mac(secret, &v6.octets()),
    }
}

pub fn ip_source(packet: &[u8]) -> Option<IpAddr> {
    if packet.is_empty() {
        return None;
    }
    match packet[0] >> 4 {
        4 if packet.len() >= 20 => {
            let b: [u8; 4] = packet[12..16].try_into().ok()?;
            Some(IpAddr::V4(Ipv4Addr::from(b)))
        }
        6 if packet.len() >= 40 => {
            let b: [u8; 16] = packet[8..24].try_into().ok()?;
            Some(IpAddr::V6(Ipv6Addr::from(b)))
        }
        _ => None,
    }
}

pub fn ip_destination(packet: &[u8]) -> Option<IpAddr> {
    if packet.is_empty() {
        return None;
    }
    match packet[0] >> 4 {
        4 if packet.len() >= 20 => {
            let b: [u8; 4] = packet[16..20].try_into().ok()?;
            Some(IpAddr::V4(Ipv4Addr::from(b)))
        }
        6 if packet.len() >= 40 => {
            let b: [u8; 16] = packet[24..40].try_into().ok()?;
            Some(IpAddr::V6(Ipv6Addr::from(b)))
        }
        _ => None,
    }
}

fn send_transport_packet(
    peer: &mut Peer,
    peer_idx: usize,
    now_ms: u64,
    plaintext: &[u8],
    out: &mut Vec<Action>,
    stats: &mut Stats,
) -> Result<(), TransportError> {
    let dest = peer.endpoint.ok_or(TransportError::InvalidPacket)?;
    let Some(session) = peer.current.as_mut() else {
        return Err(TransportError::InvalidPacket);
    };
    if !session.confirmed {
        return Err(TransportError::InvalidPacket);
    }
    let data = session.encrypt(plaintext, now_ms)?;
    peer.last_sent_ms = Some(now_ms);
    if !plaintext.is_empty() {
        stats.tx_packets += 1;
        stats.tx_bytes += plaintext.len() as u64;
        peer.tx_packets += 1;
        peer.tx_bytes += plaintext.len() as u64;
    }
    let tcp = if plaintext.is_empty() {
        None
    } else {
        crate::tcp::parse_tcp(plaintext)
    };
    out.push(Action::SendDatagram {
        peer: Some(peer_idx),
        dest,
        data,
        plaintext_len: plaintext.len(),
        tcp,
    });
    Ok(())
}

fn flush_peer_queue(
    peer: &mut Peer,
    peer_idx: usize,
    now_ms: u64,
    out: &mut Vec<Action>,
    stats: &mut Stats,
    total_queued: &mut usize,
) {
    let mut sent_any = false;
    while let Some(mut pkt) = peer.queue.pop_front() {
        *total_queued = total_queued.saturating_sub(1);
        if send_transport_packet(peer, peer_idx, now_ms, &pkt, out, stats).is_ok() {
            sent_any = true;
        } else {
            pkt.fill(0);
            stats.dropped += 1;
            break;
        }
    }
    if !sent_any {
        // Key confirmation: initiator sends an empty transport packet if nothing else is queued.
        let _ = send_transport_packet(peer, peer_idx, now_ms, &[], out, stats);
    }
}

impl Engine {
    pub fn new(private_key: Key32, under_load: bool) -> Result<Self, EngineError> {
        let local_public = crate::crypto::public_key(&private_key);
        let cookie = CookieState::new(0).map_err(|_| EngineError::Random)?;
        Ok(Self {
            local_private: private_key,
            local_public,
            peers: Vec::new(),
            free_peers: Vec::new(),
            next_generation: 0,
            peer_by_pub: HashMap::new(),
            session_map: HashMap::new(),
            initiator_map: HashMap::new(),
            routes: RouteTable::new(),
            timer_heap: BinaryHeap::new(),
            peer_deadlines: Vec::new(),
            total_queued: 0,
            index_prefix: 0,
            index_mask: u32::MAX,
            under_load,
            auto_under_load: false,
            cookie,
            last_ts: [0u8; 12],
            stats: Stats::default(),
        })
    }

    /// Create an engine whose local session indices embed `shard_id` in the
    /// high 8 bits, allowing a multi-threaded runtime to route datagrams to the
    /// owning shard in O(1) without a shared lock.
    pub fn new_sharded(
        private_key: Key32,
        under_load: bool,
        shard_id: u8,
    ) -> Result<Self, EngineError> {
        let mut e = Self::new(private_key, under_load)?;
        e.index_prefix = (shard_id as u32) << 24;
        e.index_mask = 0x00ff_ffff;
        Ok(e)
    }

    pub fn local_public_key(&self) -> Key32 {
        self.local_public
    }

    pub fn set_under_load(&mut self, under_load: bool) {
        self.under_load = under_load;
    }

    pub fn set_auto_under_load(&mut self, auto: bool) {
        self.auto_under_load = auto;
    }

    fn effective_under_load(&mut self, src: SocketAddr, now_ms: u64) -> bool {
        self.cookie
            .under_load(self.under_load, self.auto_under_load, src, now_ms)
    }

    pub fn add_peer(&mut self, cfg: PeerConfig) -> Result<usize, EngineError> {
        if self.peer_by_pub.contains_key(&cfg.public_key) {
            return Err(EngineError::DuplicatePeer);
        }
        let keepalive = cfg
            .persistent_keepalive_secs
            .filter(|s| *s > 0)
            .map(|s| s as u64 * 1000);
        let generation = self.next_generation.wrapping_add(1);
        self.next_generation = generation;
        let idx = if let Some(idx) = self.free_peers.pop() {
            self.peer_deadlines[idx] = None;
            idx
        } else {
            let idx = self.peers.len();
            self.peer_deadlines.push(None);
            idx
        };
        for net in &cfg.allowed_ips {
            if let Some(owner) = self.routes.prefix_owner(net) {
                if owner != idx {
                    if let Some(old) = self.peers.get_mut(owner) {
                        old.allowed_ips.retain(|n| n != net);
                    }
                }
            }
            self.routes.insert(net, idx);
        }
        self.peer_by_pub.insert(cfg.public_key, idx);
        let peer = Peer {
            active: true,
            generation,
            handshakes: 0,
            tx_packets: 0,
            tx_bytes: 0,
            rx_packets: 0,
            rx_bytes: 0,
            public_key: cfg.public_key,
            psk: cfg.preshared_key.unwrap_or([0u8; 32]),
            endpoint: cfg.endpoint,
            allowed_ips: cfg.allowed_ips,
            persistent_keepalive_ms: keepalive,
            initiator: None,
            last_init_sent_ms: None,
            attempt_started_ms: None,
            retry_at_ms: None,
            give_up: false,
            last_handshake_completed_ms: None,
            last_timestamp_received: [0u8; 12],
            cookie: None,
            current: None,
            previous: None,
            next: None,
            queue: VecDeque::new(),
            last_recv_ms: None,
            last_sent_ms: None,
        };
        if idx == self.peers.len() {
            self.peers.push(peer);
        } else {
            self.peers[idx] = peer;
        }
        // Schedule initial timers; peers with persistent keepalive and an
        // endpoint become due immediately and start their first handshake.
        self.schedule_peer(idx, 0);
        Ok(idx)
    }

    pub fn remove_peer(&mut self, peer_idx: usize) -> Result<(), EngineError> {
        let Some(peer) = self.peers.get_mut(peer_idx) else {
            return Err(EngineError::UnknownPeer);
        };
        if !peer.active {
            return Err(EngineError::UnknownPeer);
        }
        peer.active = false;
        peer.psk.zeroize();
        peer.cookie = None;
        peer.endpoint = None;
        let public_key = peer.public_key;
        if let Some(init) = peer.initiator.take() {
            self.initiator_map.remove(&init.sender_index);
        }
        for slot in [&mut peer.current, &mut peer.previous, &mut peer.next] {
            if let Some(sess) = slot.take() {
                self.session_map.remove(&sess.local_index);
            }
        }
        self.total_queued = self.total_queued.saturating_sub(peer.queue.len());
        for mut packet in peer.queue.drain(..) {
            packet.fill(0);
        }
        let allowed = std::mem::take(&mut peer.allowed_ips);
        for net in &allowed {
            self.routes.remove(net, peer_idx);
        }
        self.peer_by_pub.remove(&public_key);
        if peer_idx < self.peer_deadlines.len() {
            self.peer_deadlines[peer_idx] = None;
        }
        self.free_peers.push(peer_idx);
        Ok(())
    }

    pub fn remove_peer_by_pub(&mut self, public_key: &Key32) -> Result<usize, EngineError> {
        let idx = *self
            .peer_by_pub
            .get(public_key)
            .ok_or(EngineError::UnknownPeer)?;
        self.remove_peer(idx)?;
        Ok(idx)
    }

    /// Update a peer's configuration in place, preserving its sessions and
    /// runtime state unless the pre-shared key changed (which invalidates the
    /// existing session keys).
    pub fn update_peer(
        &mut self,
        now_ms: u64,
        peer_idx: usize,
        cfg: PeerConfig,
        out: &mut Vec<Action>,
    ) -> Result<(), EngineError> {
        let Some(peer) = self.peers.get(peer_idx) else {
            return Err(EngineError::UnknownPeer);
        };
        if !peer.active || peer.public_key != cfg.public_key {
            return Err(EngineError::UnknownPeer);
        }
        let new_psk = cfg.preshared_key.unwrap_or([0u8; 32]);
        let psk_changed = peer.psk != new_psk;
        let endpoint_changed = peer.endpoint != cfg.endpoint;
        let had_session = peer.current.is_some();
        let queue_pending = !peer.queue.is_empty();
        let old_allowed = peer.allowed_ips.clone();
        for net in &old_allowed {
            self.routes.remove(net, peer_idx);
        }
        for net in &cfg.allowed_ips {
            if let Some(owner) = self.routes.prefix_owner(net) {
                if owner != peer_idx {
                    if let Some(old) = self.peers.get_mut(owner) {
                        old.allowed_ips.retain(|n| n != net);
                    }
                }
            }
            self.routes.insert(net, peer_idx);
        }
        let keepalive = cfg
            .persistent_keepalive_secs
            .filter(|s| *s > 0)
            .map(|s| s as u64 * 1000);
        let should_initiate = {
            let peer = &mut self.peers[peer_idx];
            if psk_changed {
                peer.psk.zeroize();
            }
            peer.psk = new_psk;
            peer.endpoint = cfg.endpoint;
            peer.allowed_ips = cfg.allowed_ips;
            peer.persistent_keepalive_ms = keepalive;
            if psk_changed {
                if let Some(init) = peer.initiator.take() {
                    self.initiator_map.remove(&init.sender_index);
                }
                for slot in [&mut peer.current, &mut peer.previous, &mut peer.next] {
                    if let Some(sess) = slot.take() {
                        self.session_map.remove(&sess.local_index);
                    }
                }
                peer.cookie = None;
                peer.retry_at_ms = None;
                peer.attempt_started_ms = None;
                peer.give_up = false;
                peer.last_init_sent_ms = None;
            }
            let endpoint_resume =
                endpoint_changed && (queue_pending || peer.persistent_keepalive_ms.is_some());
            if endpoint_resume && !psk_changed {
                peer.retry_at_ms = None;
                peer.last_init_sent_ms = None;
            }
            let persistent_keepalive_set = peer.persistent_keepalive_ms.is_some();
            (psk_changed && (had_session || queue_pending || persistent_keepalive_set))
                || endpoint_resume
        };
        self.schedule_peer(peer_idx, now_ms);
        if should_initiate {
            self.trigger_handshake(peer_idx, now_ms, out, true);
            self.schedule_peer(peer_idx, now_ms);
        }
        Ok(())
    }

    pub fn peer_metrics(&self) -> Vec<PeerRuntimeStats> {
        self.peers
            .iter()
            .map(|p| {
                if p.active {
                    PeerRuntimeStats {
                        handshakes: p.handshakes,
                        last_handshake_ms: p.last_handshake_completed_ms,
                        tx_packets: p.tx_packets,
                        tx_bytes: p.tx_bytes,
                        rx_packets: p.rx_packets,
                        rx_bytes: p.rx_bytes,
                    }
                } else {
                    PeerRuntimeStats::default()
                }
            })
            .collect()
    }

    fn allocate_index(&self) -> Option<u32> {
        loop {
            let idx = (random_u32()? & self.index_mask) | self.index_prefix;
            if idx != 0
                && !self.session_map.contains_key(&idx)
                && !self.initiator_map.contains_key(&idx)
            {
                return Some(idx);
            }
        }
    }

    fn clear_peer_initiator(&mut self, peer_idx: usize) {
        if let Some(init) = self.peers[peer_idx].initiator.take() {
            self.initiator_map.remove(&init.sender_index);
        }
    }

    fn next_peer_deadline(peer: &Peer, now_ms: u64) -> Option<u64> {
        let mut best: Option<u64> = None;
        let mut add = |t: u64| {
            let due = t.max(now_ms);
            best = Some(match best {
                Some(b) => b.min(due),
                None => due,
            });
        };
        if let Some(started) = peer.attempt_started_ms {
            if now_ms.saturating_sub(started) >= REKEY_ATTEMPT_TIME_MS {
                add(now_ms);
            } else {
                add(started.saturating_add(REKEY_ATTEMPT_TIME_MS));
                if let Some(t) = peer.retry_at_ms {
                    add(t);
                }
            }
        }
        for sess in [
            peer.current.as_ref(),
            peer.previous.as_ref(),
            peer.next.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            if sess.is_expired(now_ms) {
                add(now_ms);
            } else {
                add(sess.created_ms.saturating_add(REJECT_AFTER_TIME_MS));
            }
        }
        let persistent = peer.persistent_keepalive_ms.is_some();
        let usable = peer
            .current
            .as_ref()
            .map(|s| s.confirmed && !s.is_expired(now_ms))
            .unwrap_or(false);
        if usable {
            if let Some(recv) = peer.last_recv_ms {
                if peer.last_sent_ms.unwrap_or(0) < recv {
                    add(recv.saturating_add(KEEPALIVE_TIMEOUT_MS));
                }
            }
            if let Some(ka) = peer.persistent_keepalive_ms {
                let created = peer.current.as_ref().unwrap().created_ms;
                let base = peer.last_sent_ms.unwrap_or(created);
                add(base.saturating_add(ka));
            }
            if peer.attempt_started_ms.is_none() {
                if let Some(cur) = peer.current.as_ref() {
                    if !peer.give_up && (cur.is_initiator || persistent) {
                        add(cur.created_ms.saturating_add(REKEY_AFTER_TIME_MS));
                    }
                }
                if let (Some(sent), Some(recv)) = (peer.last_sent_ms, peer.last_recv_ms) {
                    if sent > recv {
                        add(sent.saturating_add(KEEPALIVE_MS + REKEY_TIMEOUT_MS));
                    }
                }
            }
        } else if persistent && peer.endpoint.is_some() && peer.attempt_started_ms.is_none() {
            // Idle peers with persistent keepalive must keep trying to bring
            // the tunnel up (including after a previous 90 s attempt cycle).
            add(now_ms);
        }
        best
    }

    fn schedule_peer(&mut self, peer_idx: usize, now_ms: u64) {
        let next = {
            let Some(peer) = self.peers.get(peer_idx) else {
                return;
            };
            Self::next_peer_deadline(peer, now_ms)
        };
        if let Some(due) = next {
            let cur = self.peer_deadlines.get(peer_idx).copied().flatten();
            if cur.is_none_or(|old| due < old) {
                let generation = self.peers[peer_idx].generation;
                self.peer_deadlines[peer_idx] = Some(due);
                self.timer_heap.push(Reverse((due, peer_idx, generation)));
            }
        }
    }

    pub fn peer_endpoint(&self, idx: usize) -> Option<SocketAddr> {
        self.peers.get(idx).and_then(|p| p.endpoint)
    }

    pub fn peer_is_established(&self, idx: usize) -> bool {
        self.peers
            .get(idx)
            .and_then(|p| p.current.as_ref())
            .map(|s| s.confirmed)
            .unwrap_or(false)
    }

    pub fn queued_packets(&self, idx: usize) -> usize {
        self.peers.get(idx).map(|p| p.queue.len()).unwrap_or(0)
    }

    pub fn stats(&self) -> Stats {
        self.stats.clone()
    }

    fn rotate_cookie_secret(&mut self, now_ms: u64) {
        self.cookie.rotate(now_ms);
    }

    fn cookie_values(&self, src: SocketAddr) -> ([u8; 16], [u8; 16]) {
        self.cookie.values(src)
    }

    fn trigger_handshake(
        &mut self,
        peer_idx: usize,
        now_ms: u64,
        out: &mut Vec<Action>,
        reset_attempt: bool,
    ) {
        let Some(endpoint) = self.peers[peer_idx].endpoint else {
            return;
        };
        let mut rate_limited = false;
        let mut gave_up = false;
        {
            let peer = &mut self.peers[peer_idx];
            if reset_attempt {
                peer.give_up = false;
                peer.attempt_started_ms = Some(now_ms);
            } else if peer.give_up {
                return;
            }
            if peer.attempt_started_ms.is_none() {
                peer.attempt_started_ms = Some(now_ms);
            }
            if let Some(last) = peer.last_init_sent_ms {
                if now_ms.saturating_sub(last) < REKEY_TIMEOUT_MS {
                    let target = last + REKEY_TIMEOUT_MS;
                    if peer.retry_at_ms.is_none_or(|t| target < t) {
                        peer.retry_at_ms = Some(target);
                    }
                    rate_limited = true;
                }
            }
            if !rate_limited {
                let started = peer.attempt_started_ms.unwrap_or(now_ms);
                if now_ms.saturating_sub(started) >= REKEY_ATTEMPT_TIME_MS {
                    peer.retry_at_ms = None;
                    peer.attempt_started_ms = None;
                    peer.give_up = true;
                    self.total_queued = self.total_queued.saturating_sub(peer.queue.len());
                    for mut packet in peer.queue.drain(..) {
                        packet.fill(0);
                    }
                    gave_up = true;
                }
            }
        }
        if rate_limited {
            self.schedule_peer(peer_idx, now_ms);
            return;
        }
        if gave_up {
            self.clear_peer_initiator(peer_idx);
            self.schedule_peer(peer_idx, now_ms);
            return;
        }

        if self.peers[peer_idx].initiator.is_none()
            && self.initiator_map.len() >= MAX_HANDSHAKE_STATES
        {
            self.stats.dropped += 1;
            return;
        }
        let ts = next_timestamp(&mut self.last_ts);
        let cookie = self.peers[peer_idx]
            .cookie
            .as_ref()
            .filter(|c| c.expires_ms > now_ms)
            .map(|c| c.value);
        let Some(sender_index) = self.allocate_index() else {
            self.stats.dropped += 1;
            return;
        };
        let local_private = self.local_private;
        let local_public = self.local_public;
        let peer_public = self.peers[peer_idx].public_key;
        match create_initiation(
            &local_private,
            &local_public,
            &peer_public,
            sender_index,
            ts,
            cookie.as_ref(),
        ) {
            Ok((state, msg)) => {
                let jitter = random_jitter_ms().unwrap_or(0);
                if let Some(old) = self.peers[peer_idx].initiator.take() {
                    self.initiator_map.remove(&old.sender_index);
                }
                self.initiator_map.insert(sender_index, peer_idx);
                let peer = &mut self.peers[peer_idx];
                peer.initiator = Some(state);
                peer.last_init_sent_ms = Some(now_ms);
                peer.retry_at_ms = Some(now_ms + REKEY_TIMEOUT_MS + jitter);
                peer.attempt_started_ms.get_or_insert(now_ms);
                self.schedule_peer(peer_idx, now_ms);
                out.push(Action::SendDatagram {
                    peer: Some(peer_idx),
                    dest: endpoint,
                    data: msg,
                    plaintext_len: 0,
                    tcp: None,
                });
            }
            Err(_) => {
                self.stats.dropped += 1;
            }
        }
    }

    fn send_keepalive(&mut self, peer_idx: usize, now_ms: u64, out: &mut Vec<Action>) {
        let peer = &mut self.peers[peer_idx];
        let usable = peer
            .current
            .as_ref()
            .map(|s| s.confirmed && !s.is_expired(now_ms))
            .unwrap_or(false);
        if !usable {
            return;
        }
        let _ = send_transport_packet(peer, peer_idx, now_ms, &[], out, &mut self.stats);
        self.schedule_peer(peer_idx, now_ms);
    }

    pub fn send_ip_packet(
        &mut self,
        now_ms: u64,
        packet: &[u8],
        out: &mut Vec<Action>,
    ) -> Result<usize, EngineError> {
        let dst = ip_destination(packet).ok_or(EngineError::InvalidPacket)?;
        let idx = self.routes.lookup(dst).ok_or(EngineError::NoRoute)?;
        let has_session = self.peers[idx]
            .current
            .as_ref()
            .map(|s| s.confirmed && !s.is_expired(now_ms))
            .unwrap_or(false);
        if has_session {
            let res = {
                let peer = &mut self.peers[idx];
                send_transport_packet(peer, idx, now_ms, packet, out, &mut self.stats)
            };
            match res {
                Ok(()) => {
                    let needs_rekey = self.peers[idx]
                        .current
                        .as_ref()
                        .map(|s| {
                            s.is_initiator
                                && (s.age_ms(now_ms) >= REKEY_AFTER_TIME_MS
                                    || s.send_counter > REKEY_AFTER_MESSAGES)
                        })
                        .unwrap_or(false);
                    if needs_rekey {
                        self.trigger_handshake(idx, now_ms, out, false);
                    }
                    self.schedule_peer(idx, now_ms);
                    Ok(idx)
                }
                Err(e) => Err(EngineError::Transport(e)),
            }
        } else {
            if self.total_queued >= MAX_TOTAL_QUEUED_PACKETS && self.peers[idx].queue.is_empty() {
                self.stats.dropped += 1;
                return Ok(idx);
            }
            let peer = &mut self.peers[idx];
            if (peer.queue.len() >= MAX_QUEUE_DEPTH
                || self.total_queued >= MAX_TOTAL_QUEUED_PACKETS)
                && peer.queue.pop_front().is_some()
            {
                self.total_queued = self.total_queued.saturating_sub(1);
                self.stats.dropped += 1;
            }
            peer.queue.push_back(packet.to_vec());
            self.total_queued += 1;
            self.stats.queued += 1;
            let restart_attempt = self.peers[idx].give_up;
            self.trigger_handshake(idx, now_ms, out, restart_attempt);
            self.schedule_peer(idx, now_ms);
            Ok(idx)
        }
    }

    pub fn handle_datagram(
        &mut self,
        now_ms: u64,
        src: SocketAddr,
        data: &[u8],
        out: &mut Vec<Action>,
    ) -> Result<(), EngineError> {
        match message_type(data).ok_or(EngineError::InvalidMessage)? {
            crate::messages::MSG_HANDSHAKE_INIT => self.handle_initiation(now_ms, src, data, out),
            crate::messages::MSG_HANDSHAKE_RESPONSE => self.handle_response(now_ms, src, data, out),
            crate::messages::MSG_COOKIE_REPLY => self.handle_cookie_reply(now_ms, data),
            crate::messages::MSG_TRANSPORT_DATA => self.handle_transport(now_ms, src, data, out),
            _ => Err(EngineError::InvalidMessage),
        }
    }

    fn handle_initiation(
        &mut self,
        now_ms: u64,
        src: SocketAddr,
        data: &[u8],
        out: &mut Vec<Action>,
    ) -> Result<(), EngineError> {
        let msg = HandshakeInit::parse(data).ok_or(EngineError::InvalidMessage)?;
        if !verify_mac1(&self.local_public, data, MAC1_OFFSET_INIT) {
            return Err(EngineError::InvalidMac1);
        }
        if self.effective_under_load(src, now_ms) {
            self.rotate_cookie_secret(now_ms);
            let (cur, prev) = self.cookie_values(src);
            let valid = verify_mac2(&cur, data, MAC2_OFFSET_INIT)
                || verify_mac2(&prev, data, MAC2_OFFSET_INIT);
            if !valid {
                if !self.cookie.allow_cookie_reply(src, now_ms) {
                    self.stats.dropped += 1;
                    return Ok(());
                }
                let mut last_mac1 = [0u8; 16];
                last_mac1.copy_from_slice(&data[MAC1_OFFSET_INIT..MAC1_OFFSET_INIT + 16]);
                let reply =
                    try_create_cookie_reply(&self.local_public, msg.sender_index, &last_mac1, &cur)
                        .map_err(|_| EngineError::Handshake)?;
                self.stats.cookies_sent += 1;
                out.push(Action::SendDatagram {
                    peer: None,
                    dest: src,
                    data: reply.encode(),
                    plaintext_len: 0,
                    tcp: None,
                });
                return Ok(());
            }
        }
        let local_private = self.local_private;
        let local_public = self.local_public;
        let rstate = process_initiation(&local_private, &local_public, data)
            .map_err(|_| EngineError::Handshake)?;
        self.complete_initiation(now_ms, src, rstate, out)
    }

    /// Handle a handshake initiation whose MAC1/cookie checks and expensive
    /// Noise preprocessing (`process_initiation`) were already performed by the
    /// caller (see the runtime's `HandshakeGate`). Only per-peer replay state
    /// and session creation remain here.
    pub(crate) fn handle_prepared_initiation(
        &mut self,
        now_ms: u64,
        src: SocketAddr,
        data: &[u8],
        rstate: crate::handshake::ResponderState,
        out: &mut Vec<Action>,
    ) -> Result<(), EngineError> {
        let msg = HandshakeInit::parse(data).ok_or(EngineError::InvalidMessage)?;
        if msg.sender_index != rstate.sender_index {
            return Err(EngineError::InvalidMessage);
        }
        self.complete_initiation(now_ms, src, rstate, out)
    }

    fn complete_initiation(
        &mut self,
        now_ms: u64,
        src: SocketAddr,
        rstate: crate::handshake::ResponderState,
        out: &mut Vec<Action>,
    ) -> Result<(), EngineError> {
        let peer_idx = *self
            .peer_by_pub
            .get(&rstate.initiator_static)
            .ok_or(EngineError::UnknownPeer)?;
        let local_private = self.local_private;
        let local_public = self.local_public;
        let ts = rstate.timestamp;
        let sender_index = self.allocate_index().ok_or(EngineError::Random)?;
        let psk = {
            let peer = &self.peers[peer_idx];
            if ts <= peer.last_timestamp_received {
                return Err(EngineError::Replay);
            }
            peer.psk
        };
        let (keys, resp) = create_response(
            &rstate,
            &local_private,
            &local_public,
            &psk,
            sender_index,
            None,
        )
        .map_err(|_| EngineError::Handshake)?;
        let session = Session::new(
            keys.local_index,
            keys.remote_index,
            keys.send_key,
            keys.recv_key,
            now_ms,
            false,
        );
        let new_next_idx = session.local_index;
        {
            let peer = &mut self.peers[peer_idx];
            peer.last_timestamp_received = ts;
            peer.endpoint = Some(src);
            // Store pending responder session; it activates on the first authenticated transport packet.
            if let Some(old) = peer.next.take() {
                self.session_map.remove(&old.local_index);
            }
            peer.next = Some(session);
        }
        self.session_map.insert(
            new_next_idx,
            SessionRef {
                peer: peer_idx,
                slot: SessionSlot::Next,
            },
        );
        self.schedule_peer(peer_idx, now_ms);
        out.push(Action::SendDatagram {
            peer: Some(peer_idx),
            dest: src,
            data: resp,
            plaintext_len: 0,
            tcp: None,
        });
        Ok(())
    }

    fn handle_response(
        &mut self,
        now_ms: u64,
        src: SocketAddr,
        data: &[u8],
        out: &mut Vec<Action>,
    ) -> Result<(), EngineError> {
        let msg = HandshakeResponse::parse(data).ok_or(EngineError::InvalidMessage)?;
        let peer_idx = *self
            .initiator_map
            .get(&msg.receiver_index)
            .ok_or(EngineError::UnknownPeer)?;
        let local_private = self.local_private;
        let local_public = self.local_public;
        let keys = {
            let peer = &self.peers[peer_idx];
            let init = peer.initiator.as_ref().ok_or(EngineError::Handshake)?;
            process_response(init, &local_private, &local_public, &peer.psk, data)
                .map_err(|_| EngineError::Handshake)?
        };
        let session = Session::new(
            keys.local_index,
            keys.remote_index,
            keys.send_key,
            keys.recv_key,
            now_ms,
            true,
        );
        self.stats.handshakes += 1;
        let new_idx = session.local_index;
        {
            let peer = &mut self.peers[peer_idx];
            let had_session = peer.current.is_some();
            if had_session {
                self.stats.rekeys += 1;
            }
            if let Some(init) = peer.initiator.take() {
                self.initiator_map.remove(&init.sender_index);
            }
            peer.retry_at_ms = None;
            peer.attempt_started_ms = None;
            peer.give_up = false;
            peer.endpoint = Some(src);
            if let Some(old_prev) = peer.previous.take() {
                self.session_map.remove(&old_prev.local_index);
            }
            if let Some(old_cur) = peer.current.take() {
                self.session_map.insert(
                    old_cur.local_index,
                    SessionRef {
                        peer: peer_idx,
                        slot: SessionSlot::Previous,
                    },
                );
                peer.previous = Some(old_cur);
            }
            peer.current = Some(session);
            // Keep a pending responder session (`next`): it may belong to a
            // simultaneous handshake initiated by the remote peer, and the
            // remote side can start using it before we promote it.
            peer.last_handshake_completed_ms = Some(now_ms);
            peer.last_recv_ms = Some(now_ms);
            peer.handshakes += 1;
        }
        self.session_map.insert(
            new_idx,
            SessionRef {
                peer: peer_idx,
                slot: SessionSlot::Current,
            },
        );
        {
            let peer = &mut self.peers[peer_idx];
            flush_peer_queue(
                peer,
                peer_idx,
                now_ms,
                out,
                &mut self.stats,
                &mut self.total_queued,
            );
        }
        self.schedule_peer(peer_idx, now_ms);
        Ok(())
    }

    fn handle_cookie_reply(&mut self, now_ms: u64, data: &[u8]) -> Result<(), EngineError> {
        let msg = CookieReply::parse(data).ok_or(EngineError::InvalidMessage)?;
        let peer_idx = *self
            .initiator_map
            .get(&msg.receiver_index)
            .ok_or(EngineError::UnknownPeer)?;
        let (remote_public, last_mac1) = {
            let peer = &self.peers[peer_idx];
            let init = peer.initiator.as_ref().ok_or(EngineError::Handshake)?;
            if init.message.len() < MAC1_OFFSET_INIT + 16 {
                return Err(EngineError::InvalidMessage);
            }
            let mut m = [0u8; 16];
            m.copy_from_slice(&init.message[MAC1_OFFSET_INIT..MAC1_OFFSET_INIT + 16]);
            (peer.public_key, m)
        };
        let cookie = decrypt_cookie_reply(&remote_public, &last_mac1, &msg)
            .map_err(|_| EngineError::Handshake)?;
        self.peers[peer_idx].cookie = Some(PeerCookie {
            value: cookie,
            expires_ms: now_ms + COOKIE_EXPIRATION_MS,
        });
        Ok(())
    }

    fn handle_transport(
        &mut self,
        now_ms: u64,
        src: SocketAddr,
        data: &[u8],
        out: &mut Vec<Action>,
    ) -> Result<(), EngineError> {
        let msg = TransportData::parse(data).ok_or(EngineError::InvalidMessage)?;
        let ridx = msg.receiver_index;
        let sref = *self
            .session_map
            .get(&ridx)
            .ok_or(EngineError::UnknownPeer)?;
        let (peer_idx, slot) = (sref.peer, sref.slot);
        let (plain, is_initiator, age, promoted) = {
            let peer = &mut self.peers[peer_idx];
            let session = match slot {
                SessionSlot::Current => peer.current.as_mut(),
                SessionSlot::Previous => peer.previous.as_mut(),
                SessionSlot::Next => peer.next.as_mut(),
            }
            .ok_or(EngineError::UnknownPeer)?;
            match session.decrypt(data, now_ms) {
                Ok(p) => {
                    if slot == SessionSlot::Next {
                        session.confirmed = true;
                    }
                    (
                        p,
                        session.is_initiator,
                        session.age_ms(now_ms),
                        slot == SessionSlot::Next,
                    )
                }
                Err(e) => {
                    self.stats.dropped += 1;
                    return Err(EngineError::Transport(e));
                }
            }
        };
        if promoted {
            let peer = &mut self.peers[peer_idx];
            let new_session = peer.next.take().ok_or(EngineError::UnknownPeer)?;
            if let Some(old_prev) = peer.previous.take() {
                self.session_map.remove(&old_prev.local_index);
            }
            if let Some(old_cur) = peer.current.take() {
                self.session_map.insert(
                    old_cur.local_index,
                    SessionRef {
                        peer: peer_idx,
                        slot: SessionSlot::Previous,
                    },
                );
                peer.previous = Some(old_cur);
            }
            peer.current = Some(new_session);
            self.session_map.insert(
                ridx,
                SessionRef {
                    peer: peer_idx,
                    slot: SessionSlot::Current,
                },
            );
            peer.last_handshake_completed_ms = Some(now_ms);
            peer.handshakes += 1;
            self.stats.handshakes += 1;
        }
        let source_allowed = if plain.is_empty() {
            true
        } else {
            ip_source(&plain)
                .map(|src_ip| self.routes.lookup(src_ip) == Some(peer_idx))
                .unwrap_or(false)
        };
        let deliver = {
            let peer = &mut self.peers[peer_idx];
            peer.endpoint = Some(src);
            peer.last_recv_ms = Some(now_ms);
            if plain.is_empty() {
                None
            } else if source_allowed {
                Some(plain)
            } else {
                self.stats.dropped += 1;
                None
            }
        };
        if let Some(packet) = deliver {
            self.stats.rx_packets += 1;
            self.stats.rx_bytes += packet.len() as u64;
            self.peers[peer_idx].rx_packets += 1;
            self.peers[peer_idx].rx_bytes += packet.len() as u64;
            out.push(Action::DeliverPacket {
                peer: peer_idx,
                packet,
            });
        }
        if promoted {
            let peer = &mut self.peers[peer_idx];
            flush_peer_queue(
                peer,
                peer_idx,
                now_ms,
                out,
                &mut self.stats,
                &mut self.total_queued,
            );
        }
        if is_initiator
            && age >= REKEY_AFTER_TIME_MS.saturating_sub(KEEPALIVE_TIMEOUT_MS + REKEY_TIMEOUT_MS)
        {
            self.trigger_handshake(peer_idx, now_ms, out, false);
        }
        self.schedule_peer(peer_idx, now_ms);
        Ok(())
    }

    fn process_peer_timer(&mut self, idx: usize, now_ms: u64, out: &mut Vec<Action>) {
        let mut do_retry = false;
        let mut do_keepalive = false;
        let mut do_norecv_handshake = false;
        let mut do_rekey = false;
        let mut do_reconnect = false;
        {
            let peer = &mut self.peers[idx];
            for slot in [
                SessionSlot::Current,
                SessionSlot::Previous,
                SessionSlot::Next,
            ] {
                let expired = match slot {
                    SessionSlot::Current => peer
                        .current
                        .as_ref()
                        .map(|s| s.is_expired(now_ms))
                        .unwrap_or(false),
                    SessionSlot::Previous => peer
                        .previous
                        .as_ref()
                        .map(|s| s.is_expired(now_ms))
                        .unwrap_or(false),
                    SessionSlot::Next => peer
                        .next
                        .as_ref()
                        .map(|s| s.is_expired(now_ms))
                        .unwrap_or(false),
                };
                if expired {
                    let removed = match slot {
                        SessionSlot::Current => peer.current.take(),
                        SessionSlot::Previous => peer.previous.take(),
                        SessionSlot::Next => peer.next.take(),
                    };
                    if let Some(s) = removed {
                        self.session_map.remove(&s.local_index);
                    }
                }
            }
            if let Some(c) = &peer.cookie {
                if c.expires_ms <= now_ms {
                    peer.cookie = None;
                }
            }
            if let Some(started) = peer.attempt_started_ms {
                if now_ms.saturating_sub(started) >= REKEY_ATTEMPT_TIME_MS {
                    peer.retry_at_ms = None;
                    peer.attempt_started_ms = None;
                    peer.give_up = true;
                    self.total_queued = self.total_queued.saturating_sub(peer.queue.len());
                    for mut packet in peer.queue.drain(..) {
                        packet.fill(0);
                    }
                    if let Some(init) = peer.initiator.take() {
                        self.initiator_map.remove(&init.sender_index);
                    }
                } else if let Some(t) = peer.retry_at_ms {
                    if now_ms >= t {
                        do_retry = true;
                    }
                }
            }
            let persistent = peer.persistent_keepalive_ms.is_some();
            let usable = peer
                .current
                .as_ref()
                .map(|s| s.confirmed && !s.is_expired(now_ms))
                .unwrap_or(false);
            if !usable && persistent && peer.endpoint.is_some() && peer.attempt_started_ms.is_none()
            {
                do_reconnect = true;
            }
            if usable {
                if persistent && peer.give_up && peer.attempt_started_ms.is_none() {
                    do_reconnect = true;
                }
                if let Some(recv) = peer.last_recv_ms {
                    let last_sent = peer.last_sent_ms.unwrap_or(0);
                    if last_sent < recv && now_ms.saturating_sub(recv) >= KEEPALIVE_TIMEOUT_MS {
                        do_keepalive = true;
                    }
                }
                if let Some(ka) = peer.persistent_keepalive_ms {
                    let created = peer.current.as_ref().unwrap().created_ms;
                    let last_sent = peer.last_sent_ms.unwrap_or(created);
                    if now_ms.saturating_sub(last_sent) >= ka {
                        do_keepalive = true;
                    }
                }
                if peer.attempt_started_ms.is_none() && !peer.give_up {
                    if let Some(cur) = peer.current.as_ref() {
                        if (cur.is_initiator || persistent)
                            && cur.age_ms(now_ms) >= REKEY_AFTER_TIME_MS
                        {
                            do_rekey = true;
                        }
                    }
                    if let (Some(sent), Some(recv)) = (peer.last_sent_ms, peer.last_recv_ms) {
                        if sent > recv
                            && now_ms.saturating_sub(sent) >= KEEPALIVE_MS + REKEY_TIMEOUT_MS
                        {
                            do_norecv_handshake = true;
                        }
                    }
                }
            }
        }
        if do_reconnect {
            self.trigger_handshake(idx, now_ms, out, true);
        } else {
            if do_retry {
                self.trigger_handshake(idx, now_ms, out, false);
            }
            if do_rekey {
                self.trigger_handshake(idx, now_ms, out, false);
            }
            if do_norecv_handshake {
                self.trigger_handshake(idx, now_ms, out, false);
            }
        }
        if do_keepalive {
            self.send_keepalive(idx, now_ms, out);
        }
    }

    pub fn next_deadline_ms(&self) -> Option<u64> {
        self.timer_heap.peek().map(|Reverse((due, _, _))| *due)
    }

    pub fn peer_count(&self) -> usize {
        self.peers.iter().filter(|p| p.active).count()
    }

    pub fn peer_handshake_counts(&self) -> Vec<u64> {
        self.peers
            .iter()
            .map(|p| if p.active { p.handshakes } else { 0 })
            .collect()
    }

    pub fn tick(&mut self, now_ms: u64, out: &mut Vec<Action>) {
        self.rotate_cookie_secret(now_ms);
        loop {
            let Some(&Reverse((due, idx, generation))) = self.timer_heap.peek() else {
                break;
            };
            if due > now_ms {
                break;
            }
            self.timer_heap.pop();
            let current = self
                .peers
                .get(idx)
                .filter(|p| p.active && p.generation == generation);
            if self.peer_deadlines.get(idx).copied().flatten() != Some(due) || current.is_none() {
                continue;
            }
            self.peer_deadlines[idx] = None;
            self.process_peer_timer(idx, now_ms, out);
            self.schedule_peer(idx, now_ms);
        }
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.local_private.zeroize();
    }
}

#[cfg(test)]
mod internal_tests {
    use super::*;
    use crate::crypto::public_key;
    use crate::ipnet::AllowedIp;
    use crate::messages::TransportData;
    use crate::session::Session;

    fn ipv4(src: [u8; 4], dst: [u8; 4], payload: &[u8]) -> Vec<u8> {
        let total = 20 + payload.len();
        let mut p = vec![0u8; total];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[8] = 64;
        p[9] = 17;
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        p[20..].copy_from_slice(payload);
        p
    }

    #[test]
    fn jitter_is_bounded_and_zero_key_dh_rejected() {
        for _ in 0..200 {
            assert!(random_jitter_ms().unwrap() <= REKEY_TIMEOUT_JITTER_MAX_MS);
        }
        let priv_key = random_key().unwrap();
        assert!(crate::crypto::dh(&priv_key, &[0u8; 32]).is_err());
        // Low-order point u=1 also yields the all-zero shared secret for X25519.
        let mut one = [0u8; 32];
        one[0] = 1;
        assert!(crate::crypto::dh(&priv_key, &one).is_err());
    }

    #[test]
    fn sharded_indices_carry_shard_id_in_high_byte() {
        for shard in [0u8, 1, 42, 255] {
            let e = Engine::new_sharded(random_key().unwrap(), false, shard).unwrap();
            for _ in 0..100 {
                let idx = e.allocate_index().unwrap();
                assert_ne!(idx, 0);
                assert_eq!((idx >> 24) as u8, shard);
            }
        }
    }

    #[test]
    fn auto_under_load_switches_to_cookies_under_flood() {
        let c_priv = random_key().unwrap();
        let c_pub = public_key(&c_priv);
        let s_priv = random_key().unwrap();
        let s_pub = public_key(&s_priv);
        let mut s = Engine::new(s_priv, false).unwrap();
        s.set_auto_under_load(true);
        s.add_peer(PeerConfig {
            public_key: c_pub,
            preshared_key: None,
            endpoint: None,
            allowed_ips: vec![AllowedIp::parse("10.0.0.0/24").unwrap()],
            persistent_keepalive_secs: None,
        })
        .unwrap();
        let src: SocketAddr = "127.0.0.1:44000".parse().unwrap();
        let mut saw_type2 = false;
        let mut saw_cookie = false;
        let mut out = Vec::new();
        for i in 0..120u64 {
            let mut ts = [0u8; 12];
            ts[4..].copy_from_slice(&(i + 1).to_be_bytes());
            let (_, msg) =
                create_initiation(&c_priv, &c_pub, &s_pub, 100 + i as u32, ts, None).unwrap();
            out.clear();
            let _ = s.handle_datagram(0, src, &msg, &mut out);
            if out
                .iter()
                .any(|a| matches!(a, Action::SendDatagram { data, .. } if data[0] == 2))
            {
                saw_type2 = true;
            }
            if out
                .iter()
                .any(|a| matches!(a, Action::SendDatagram { data, .. } if data[0] == 3))
            {
                saw_cookie = true;
                break;
            }
        }
        assert!(saw_type2);
        assert!(saw_cookie);
        assert!(s.stats().cookies_sent >= 1);
    }

    #[test]
    fn remove_peer_removes_routes_and_allows_readd() {
        use std::net::{IpAddr, Ipv4Addr};
        let pubkey = public_key(&random_key().unwrap());
        let mut e = Engine::new(random_key().unwrap(), false).unwrap();
        let cfg = || PeerConfig {
            public_key: pubkey,
            preshared_key: None,
            endpoint: Some("127.0.0.1:65000".parse().unwrap()),
            allowed_ips: vec![AllowedIp::parse("10.123.0.0/24").unwrap()],
            persistent_keepalive_secs: None,
        };
        let idx = e.add_peer(cfg()).unwrap();
        assert_eq!(e.peer_count(), 1);
        let dst = IpAddr::V4(Ipv4Addr::new(10, 123, 0, 9));
        assert_eq!(e.routes.lookup(dst), Some(idx));
        e.remove_peer_by_pub(&pubkey).unwrap();
        assert_eq!(e.peer_count(), 0);
        assert_eq!(e.routes.lookup(dst), None);
        let pkt = ipv4([10, 0, 0, 1], [10, 123, 0, 9], b"x");
        let mut out = Vec::new();
        assert_eq!(
            e.send_ip_packet(0, &pkt, &mut out),
            Err(EngineError::NoRoute)
        );
        assert_eq!(e.remove_peer_by_pub(&pubkey), Err(EngineError::UnknownPeer));
        // Same peer key can be added again after removal, reusing the freed slot.
        let old_generation = e.peers[idx].generation;
        let idx2 = e.add_peer(cfg()).unwrap();
        assert_eq!(idx2, idx);
        assert_eq!(e.peer_count(), 1);
        assert_eq!(e.peers.len(), 1);
        assert_eq!(e.peer_deadlines.len(), 1);
        assert!(e.peers[idx2].generation > old_generation);
        assert_eq!(e.routes.lookup(dst), Some(idx2));

        // Repeated add/remove must not grow the peer slot vector.
        for i in 0..100u8 {
            let key = public_key(&random_key().unwrap());
            let idx = e
                .add_peer(PeerConfig {
                    public_key: key,
                    preshared_key: Some([i; 32]),
                    endpoint: None,
                    allowed_ips: vec![
                        AllowedIp::new(IpAddr::V4(Ipv4Addr::new(10, 124, 0, i)), 32).unwrap()
                    ],
                    persistent_keepalive_secs: None,
                })
                .unwrap();
            assert!(idx < 2);
            e.remove_peer(idx).unwrap();
            assert_eq!(e.peers[idx].psk, [0u8; 32]);
        }
        assert!(e.peers.len() <= 2);
        assert_eq!(e.free_peers.len(), 1);
    }

    #[test]
    fn next_timestamp_is_strictly_monotonic_after_clock_rollback() {
        let mut last = [0x7Fu8; 12];
        let old = last;
        let ts = next_timestamp(&mut last);
        assert!(ts > old);
        assert_eq!(last, ts);
        let ts2 = next_timestamp(&mut last);
        assert!(ts2 > ts);
        assert_eq!(last, ts2);
    }

    #[test]
    fn rekey_after_messages_triggers_handshake() {
        let peer_pub = public_key(&random_key().unwrap());
        let ep: SocketAddr = "127.0.0.1:62001".parse().unwrap();
        let mut e = Engine::new(random_key().unwrap(), false).unwrap();
        e.add_peer(PeerConfig {
            public_key: peer_pub,
            preshared_key: None,
            endpoint: Some(ep),
            allowed_ips: vec![AllowedIp::parse("10.0.0.0/24").unwrap()],
            persistent_keepalive_secs: None,
        })
        .unwrap();
        let ka = random_key().unwrap();
        let kb = random_key().unwrap();
        let mut sess = Session::new(123, 456, ka, kb, 0, true);
        sess.send_counter = REKEY_AFTER_MESSAGES;
        e.peers[0].current = Some(sess);
        let mut out = Vec::new();
        e.send_ip_packet(
            1000,
            &ipv4([10, 0, 0, 1], [10, 0, 0, 2], b"trigger"),
            &mut out,
        )
        .unwrap();
        assert!(out
            .iter()
            .any(|a| matches!(a, Action::SendDatagram { data, .. } if data[0] == 4)));
        assert!(
            out.iter()
                .any(|a| matches!(a, Action::SendDatagram { data, .. } if data[0] == 1)),
            "REKEY_AFTER_MESSAGES must trigger a new handshake"
        );
    }

    #[test]
    fn receive_side_rekey_threshold_triggers_handshake() {
        let c_priv = random_key().unwrap();
        let c_pub = public_key(&c_priv);
        let s_priv = random_key().unwrap();
        let s_pub = public_key(&s_priv);
        let c_addr: SocketAddr = "127.0.0.1:62010".parse().unwrap();
        let s_addr: SocketAddr = "127.0.0.1:62011".parse().unwrap();
        let ka = random_key().unwrap();
        let kb = random_key().unwrap();

        let mut c = Engine::new(c_priv, false).unwrap();
        c.add_peer(PeerConfig {
            public_key: s_pub,
            preshared_key: None,
            endpoint: Some(s_addr),
            allowed_ips: vec![AllowedIp::parse("10.0.0.0/24").unwrap()],
            persistent_keepalive_secs: None,
        })
        .unwrap();
        c.peers[0].current = Some(Session::new(1, 2, ka, kb, 0, true));
        c.session_map.insert(
            1,
            SessionRef {
                peer: 0,
                slot: SessionSlot::Current,
            },
        );

        let mut s = Engine::new(s_priv, false).unwrap();
        s.add_peer(PeerConfig {
            public_key: c_pub,
            preshared_key: None,
            endpoint: Some(c_addr),
            allowed_ips: vec![AllowedIp::parse("10.0.0.0/24").unwrap()],
            persistent_keepalive_secs: None,
        })
        .unwrap();
        let mut server_sess = Session::new(2, 1, kb, ka, 0, false);
        server_sess.confirmed = true;
        s.peers[0].current = Some(server_sess);

        // Build a valid transport packet from server at exactly 120s - 10s - 5s.
        let now = REKEY_AFTER_TIME_MS - KEEPALIVE_TIMEOUT_MS - REKEY_TIMEOUT_MS;
        let data = {
            let sess = s.peers[0].current.as_mut().unwrap();
            sess.encrypt(&ipv4([10, 0, 0, 2], [10, 0, 0, 1], b"incoming"), now)
                .unwrap()
        };
        assert_eq!(TransportData::parse(&data).unwrap().receiver_index, 1);
        let mut out = Vec::new();
        c.handle_datagram(now, s_addr, &data, &mut out).unwrap();
        assert!(out
            .iter()
            .any(|a| matches!(a, Action::DeliverPacket { .. })));
        assert!(
            out.iter()
                .any(|a| matches!(a, Action::SendDatagram { data, .. } if data[0] == 1)),
            "initiator must start rekey after receive-side threshold"
        );
    }

    #[test]
    fn tick_drops_expired_previous_and_next_sessions() {
        let mut e = Engine::new(random_key().unwrap(), false).unwrap();
        let peer_pub = public_key(&random_key().unwrap());
        e.add_peer(PeerConfig {
            public_key: peer_pub,
            preshared_key: None,
            endpoint: Some("127.0.0.1:62020".parse().unwrap()),
            allowed_ips: vec![AllowedIp::parse("10.0.0.0/24").unwrap()],
            persistent_keepalive_secs: None,
        })
        .unwrap();
        let ka = random_key().unwrap();
        let kb = random_key().unwrap();
        e.peers[0].current = Some(Session::new(1, 2, ka, kb, 100, true));
        e.peers[0].previous = Some(Session::new(3, 4, ka, kb, 100, true));
        e.peers[0].next = Some(Session::new(5, 6, ka, kb, 100, false));
        e.session_map.insert(
            1,
            SessionRef {
                peer: 0,
                slot: SessionSlot::Current,
            },
        );
        e.session_map.insert(
            3,
            SessionRef {
                peer: 0,
                slot: SessionSlot::Previous,
            },
        );
        e.session_map.insert(
            5,
            SessionRef {
                peer: 0,
                slot: SessionSlot::Next,
            },
        );
        e.schedule_peer(0, 100);
        let mut out = Vec::new();
        e.tick(100 + REJECT_AFTER_TIME_MS - 1, &mut out);
        assert!(e.peers[0].current.is_some());
        assert!(e.peers[0].previous.is_some());
        assert!(e.peers[0].next.is_some());
        e.tick(100 + REJECT_AFTER_TIME_MS, &mut out);
        assert!(e.peers[0].current.is_none());
        assert!(e.peers[0].previous.is_none());
        assert!(e.peers[0].next.is_none());
    }

    #[test]
    fn auto_under_load_handles_distributed_ips_and_bounds_rate_map() {
        let mut c = CookieState::new(0).unwrap();
        // 100 unique source IPs within one window must trip the global limit
        // on the 101st handshake (previously only per-IP counters existed).
        for i in 0..100u16 {
            let ip = Ipv4Addr::new(10, 0, (i / 256) as u8, (i % 256) as u8);
            let src = SocketAddr::new(IpAddr::V4(ip), 40000);
            assert!(!c.under_load(false, true, src, 10));
        }
        let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 1, 0, 1)), 40000);
        assert!(c.under_load(false, true, src, 10));

        // A spoofed-IP flood must not grow the per-IP table without bound.
        for i in 0..20_000u32 {
            let ip = Ipv4Addr::from(0x0b00_0000u32 + i);
            let src = SocketAddr::new(IpAddr::V4(ip), 40000);
            let _ = c.under_load(false, true, src, 20);
        }
        assert!(c.handshake_rates.len() <= MAX_HANDSHAKE_RATE_IPS);
        // After the window expires the counters reset.
        let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 2, 0, 1)), 40000);
        assert!(!c.under_load(false, true, src, 1021));
    }

    #[test]
    fn update_peer_resumes_queued_packets_and_psk_rehandshake() {
        let local_priv = random_key().unwrap();
        let peer_priv = random_key().unwrap();
        let peer_pub = public_key(&peer_priv);
        let mut e = Engine::new(local_priv, false).unwrap();
        let cfg = |endpoint: Option<&str>, psk: Option<[u8; 32]>| PeerConfig {
            public_key: peer_pub,
            preshared_key: psk,
            endpoint: endpoint.map(|s| s.parse().unwrap()),
            allowed_ips: vec![AllowedIp::parse("10.0.0.0/24").unwrap()],
            persistent_keepalive_secs: None,
        };
        let idx = e.add_peer(cfg(None, None)).unwrap();
        let mut out = Vec::new();
        let pkt = ipv4([10, 0, 0, 1], [10, 0, 0, 2], b"queued");
        e.send_ip_packet(1000, &pkt, &mut out).unwrap();
        assert!(out.is_empty());
        assert_eq!(e.queued_packets(idx), 1);

        // Adding an endpoint via UAPI must immediately start a handshake for
        // the already queued packet instead of waiting for new traffic.
        e.update_peer(1001, idx, cfg(Some("127.0.0.1:51820"), None), &mut out)
            .unwrap();
        assert!(matches!(
            out.first(),
            Some(Action::SendDatagram { peer: Some(p), data, .. }) if *p == idx && data[0] == 1
        ));

        // Changing the PSK invalidates the keyed state and must initiate a
        // fresh handshake immediately, even within the normal retry interval.
        out.clear();
        e.update_peer(
            1002,
            idx,
            PeerConfig {
                public_key: peer_pub,
                preshared_key: Some([9u8; 32]),
                endpoint: Some("127.0.0.1:51820".parse().unwrap()),
                allowed_ips: vec![AllowedIp::parse("10.0.0.0/24").unwrap()],
                persistent_keepalive_secs: None,
            },
            &mut out,
        )
        .unwrap();
        assert!(matches!(
            out.first(),
            Some(Action::SendDatagram { peer: Some(p), data, .. }) if *p == idx && data[0] == 1
        ));
    }

    #[test]
    fn scales_to_100k_peers_with_o1_routing_and_session_lookup() {
        use std::net::{IpAddr, Ipv4Addr};
        use std::time::Instant;
        let mut e = Engine::new(random_key().unwrap(), false).unwrap();
        let count = 100_000usize;
        let c_priv = random_key().unwrap();
        let c_pub = public_key(&c_priv);
        let start = Instant::now();
        for i in 0..count {
            let key = if i == count - 1 {
                c_pub
            } else {
                let mut k = [0u8; 32];
                k[24..28].copy_from_slice(&(i as u32).to_be_bytes());
                k[0] = (i & 0xff) as u8;
                k
            };
            let ip = Ipv4Addr::from(0x0a00_0000u32 + i as u32);
            e.add_peer(PeerConfig {
                public_key: key,
                preshared_key: None,
                endpoint: None,
                allowed_ips: vec![AllowedIp::new(IpAddr::V4(ip), 32).unwrap()],
                persistent_keepalive_secs: None,
            })
            .unwrap();
        }
        assert_eq!(e.peer_count(), count);
        assert!(
            start.elapsed().as_secs() < 30,
            "adding 100k peers took {:?}",
            start.elapsed()
        );

        let target_ip = IpAddr::V4(Ipv4Addr::from(0x0a00_0000u32 + (count as u32 - 1)));
        assert_eq!(e.routes.lookup(target_ip), Some(count - 1));

        // Handshake for the last peer must be found via the public-key index.
        let server_pub = e.local_public_key();
        let (_, init) =
            create_initiation(&c_priv, &c_pub, &server_pub, 424242, [7u8; 12], None).unwrap();
        let src: SocketAddr = "127.0.0.1:43000".parse().unwrap();
        let mut out = Vec::new();
        let hs_start = Instant::now();
        e.handle_datagram(1000, src, &init, &mut out).unwrap();
        assert!(out
            .iter()
            .any(|a| matches!(a, Action::SendDatagram { data, .. } if data[0] == 2)));
        assert!(hs_start.elapsed().as_millis() < 5000);

        // Transport packet for the same peer must be found via session_map directly.
        let (client_send_key, client_recv_key, remote_index) = {
            let sess = e.peers[count - 1].next.as_ref().unwrap();
            (sess.recv_key, sess.send_key, sess.local_index)
        };
        let mut client_sess = Session::new(
            424242,
            remote_index,
            client_send_key,
            client_recv_key,
            1000,
            true,
        );
        let IpAddr::V4(target_v4) = target_ip else {
            panic!("ipv4")
        };
        let data = client_sess
            .encrypt(&ipv4(target_v4.octets(), [1, 2, 3, 4], b"hello"), 1001)
            .unwrap();
        let mut out = Vec::new();
        let data_start = Instant::now();
        e.handle_datagram(1001, src, &data, &mut out).unwrap();
        assert!(out
            .iter()
            .any(|a| matches!(a, Action::DeliverPacket { peer, .. } if *peer == count - 1)));
        assert!(data_start.elapsed().as_millis() < 5000);
    }
    #[test]
    fn overlapping_allowed_ips_steal_prefix_and_enforce_lpm_on_receive() {
        let mut e = Engine::new(random_key().unwrap(), false).unwrap();
        let pk_a = public_key(&random_key().unwrap());
        let pk_b = public_key(&random_key().unwrap());
        let pk_c = public_key(&random_key().unwrap());
        let add = |e: &mut Engine, pk: Key32, cidr: &str| {
            e.add_peer(PeerConfig {
                public_key: pk,
                preshared_key: None,
                endpoint: Some("127.0.0.1:63000".parse().unwrap()),
                allowed_ips: vec![AllowedIp::parse(cidr).unwrap()],
                persistent_keepalive_secs: None,
            })
            .unwrap()
        };
        let a = add(&mut e, pk_a, "10.0.0.0/8");
        let b = add(&mut e, pk_b, "10.1.0.0/16");
        assert_eq!(
            e.routes.lookup("10.1.2.3".parse().unwrap()),
            Some(b),
            "more specific prefix wins"
        );
        assert_eq!(e.routes.lookup("10.2.3.4".parse().unwrap()), Some(a));

        // Transport from peer A with source 10.1.2.3 is dropped because the
        // longest-prefix owner is peer B, even though A's /8 covers the address.
        let key_a = random_key().unwrap();
        let sess = Session::new(1, 1, key_a, key_a, 0, true);
        e.peers[a].current = Some(sess);
        e.session_map.insert(
            1,
            SessionRef {
                peer: a,
                slot: SessionSlot::Current,
            },
        );
        let src: SocketAddr = "127.0.0.1:63001".parse().unwrap();
        let rejected = {
            let sess = e.peers[a].current.as_mut().unwrap();
            sess.encrypt(&ipv4([10, 1, 2, 3], [10, 1, 2, 4], b"x"), 1000)
                .unwrap()
        };
        let mut out = Vec::new();
        e.handle_datagram(1000, src, &rejected, &mut out).unwrap();
        assert!(
            !out.iter()
                .any(|act| matches!(act, Action::DeliverPacket { .. })),
            "spoofed source via less-specific prefix must be rejected"
        );
        let accepted = {
            let sess = e.peers[a].current.as_mut().unwrap();
            sess.encrypt(&ipv4([10, 2, 3, 4], [10, 1, 2, 4], b"y"), 1001)
                .unwrap()
        };
        out.clear();
        e.handle_datagram(1001, src, &accepted, &mut out).unwrap();
        assert!(out
            .iter()
            .any(|act| matches!(act, Action::DeliverPacket { peer, .. } if *peer == a)));

        // Exact duplicate prefix transfers ownership and removes it from the old peer.
        let c = add(&mut e, pk_c, "10.0.0.0/8");
        assert_eq!(e.routes.lookup("10.2.3.4".parse().unwrap()), Some(c));
        assert!(e.peers[a]
            .allowed_ips
            .iter()
            .all(|n| n.to_string() != "10.0.0.0/8"));
    }

    #[test]
    fn handshake_attempt_timer_is_not_reset_by_outbound_traffic() {
        let peer_pub = public_key(&random_key().unwrap());
        let ep: SocketAddr = "127.0.0.1:63010".parse().unwrap();
        let mut e = Engine::new(random_key().unwrap(), false).unwrap();
        e.add_peer(PeerConfig {
            public_key: peer_pub,
            preshared_key: None,
            endpoint: Some(ep),
            allowed_ips: vec![AllowedIp::parse("10.0.0.0/24").unwrap()],
            persistent_keepalive_secs: None,
        })
        .unwrap();
        let pkt = ipv4([10, 0, 0, 1], [10, 0, 0, 2], b"queued");
        let mut out = Vec::new();
        e.send_ip_packet(0, &pkt, &mut out).unwrap();
        for now in [1_000u64, 5_000, 10_000, 40_000, 80_000] {
            e.send_ip_packet(now, &pkt, &mut out).unwrap();
        }
        assert!(e.peers[0].attempt_started_ms.is_some());
        e.tick(REKEY_ATTEMPT_TIME_MS, &mut out);
        assert!(e.peers[0].give_up);
        assert_eq!(e.queued_packets(0), 0);
        assert!(e.peers[0].attempt_started_ms.is_none());
        out.clear();
        e.send_ip_packet(REKEY_ATTEMPT_TIME_MS + 1, &pkt, &mut out)
            .unwrap();
        assert!(!e.peers[0].give_up);
        assert!(e.peers[0].attempt_started_ms.is_some());
        assert!(out
            .iter()
            .any(|act| matches!(act, Action::SendDatagram { data, .. } if data[0] == 1)));
    }
}

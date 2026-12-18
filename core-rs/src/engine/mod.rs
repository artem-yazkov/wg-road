//! Protocol engine: peers, handshakes, sessions, queues and timers without any OS I/O.
mod batch;
pub(crate) use batch::{IncomingDelivery, IncomingPrep, OutgoingPrep};
mod cookie;
mod peer;
mod protocol;
mod snapshot;
pub(crate) use snapshot::{EpochSlot, SessionEpoch};
#[cfg(test)]
mod tests;
mod types;

pub(crate) use cookie::CookieState;
use peer::{Peer, PeerCookie};
pub use types::{Action, EngineError, PeerConfig, PeerRuntimeStats, Stats};

use crate::constants::*;
use crate::crypto::{tai64n_now, try_random_bytes, Key32};
use crate::handshake::{
    create_initiation, create_response, decrypt_cookie_reply, process_initiation, process_response,
    try_create_cookie_reply, verify_mac1, verify_mac2,
};
use crate::ipnet::RouteTable;
use crate::messages::{
    message_type, CookieReply, HandshakeInit, HandshakeResponse, TransportData, MAC1_OFFSET_INIT,
    MAC1_OFFSET_RESPONSE, MAC2_OFFSET_INIT, MAC2_OFFSET_RESPONSE,
};
use crate::session::{Session, TransportError};
use crate::tcp::Ipv6FragmentReassembler;
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use zeroize::Zeroize;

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

/// WireGuard protocol state machine: peers, handshakes, sessions, queues and timers.
pub struct Engine {
    local_private: Key32,
    local_public: Key32,
    peers: Vec<Peer>,
    free_peers: Vec<usize>,
    next_generation: u64,
    peer_by_pub: HashMap<Key32, usize>,
    session_map: HashMap<u32, SessionRef>,
    session_cache: Vec<Option<(u32, SessionRef)>>,
    session_version: u64,
    initiator_map: HashMap<u32, usize>,
    routes: RouteTable,
    timer_heap: BinaryHeap<Reverse<(u64, usize, u64)>>,
    peer_deadlines: Vec<Option<u64>>,
    total_queued: usize,
    index_prefix: u32,
    index_mask: u32,
    under_load: bool,
    auto_under_load: bool,
    cookie: Arc<Mutex<CookieState>>,
    last_ts: [u8; 12],
    stats: Stats,
    tcp_fragments: Ipv6FragmentReassembler,
    tcp_analytics: bool,
    pending_schedule: Vec<usize>,
    pending_schedule_flag: Vec<bool>,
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

/// Extract the source IP address from an inner IPv4/IPv6 packet.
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

/// Extract the ECN bits (0..=3) from an inner IPv4/IPv6 packet.
pub fn ip_ecn(packet: &[u8]) -> u8 {
    if packet.is_empty() {
        return 0;
    }
    match packet[0] >> 4 {
        4 if packet.len() >= 20 => packet[1] & 0x03,
        6 if packet.len() >= 40 => (packet[1] >> 4) & 0x03,
        _ => 0,
    }
}

/// Copy outer ECN bits (0..=3) into the inner IPv4/IPv6 packet, preserving
/// the inner DSCP bits. Non-IP and truncated packets are left unchanged.
pub fn apply_ip_ecn(packet: &mut [u8], ecn: u8) {
    let ecn = ecn & 0x03;
    if packet.is_empty() {
        return;
    }
    match packet[0] >> 4 {
        4 if packet.len() >= 20 => {
            packet[1] = (packet[1] & !0x03) | ecn;
        }
        6 if packet.len() >= 40 => {
            packet[1] = (packet[1] & !0x30) | (ecn << 4);
        }
        _ => {}
    }
}

/// Extract the destination IP address from an inner IPv4/IPv6 packet.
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

#[allow(clippy::too_many_arguments)]
fn send_transport_packet(
    peer: &mut Peer,
    peer_idx: usize,
    now_ms: u64,
    plaintext: &[u8],
    out: &mut Vec<Action>,
    stats: &mut Stats,
    fragments: &mut Ipv6FragmentReassembler,
    tcp_analytics: bool,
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
    let tcp = if plaintext.is_empty() || !tcp_analytics {
        None
    } else {
        fragments.observe_packet(peer_idx, plaintext, now_ms)
    };
    out.push(Action::SendDatagram {
        peer: Some(peer_idx),
        dest,
        data,
        plaintext_len: plaintext.len(),
        tcp,
        tos: ip_ecn(plaintext),
    });
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn flush_peer_queue(
    peer: &mut Peer,
    peer_idx: usize,
    now_ms: u64,
    out: &mut Vec<Action>,
    stats: &mut Stats,
    total_queued: &mut usize,
    fragments: &mut Ipv6FragmentReassembler,
    tcp_analytics: bool,
) {
    let mut sent_any = false;
    while let Some(mut pkt) = peer.queue.pop_front() {
        *total_queued = total_queued.saturating_sub(1);
        if send_transport_packet(
            peer,
            peer_idx,
            now_ms,
            &pkt,
            out,
            stats,
            fragments,
            tcp_analytics,
        )
        .is_ok()
        {
            sent_any = true;
        } else {
            pkt.fill(0);
            stats.dropped += 1;
            break;
        }
    }
    if !sent_any {
        // Key confirmation: initiator sends an empty transport packet if nothing else is queued.
        let _ = send_transport_packet(
            peer,
            peer_idx,
            now_ms,
            &[],
            out,
            stats,
            fragments,
            tcp_analytics,
        );
    }
}

impl Engine {
    /// Create a new engine with a local private key and cookie/under-load mode.
    pub fn new(private_key: Key32, under_load: bool) -> Result<Self, EngineError> {
        let cookie = Arc::new(Mutex::new(
            CookieState::new(0).map_err(|_| EngineError::Random)?,
        ));
        Self::new_with_cookie(private_key, under_load, 0, cookie)
    }

    fn new_with_cookie(
        private_key: Key32,
        under_load: bool,
        _shard_id: u8,
        cookie: Arc<Mutex<CookieState>>,
    ) -> Result<Self, EngineError> {
        let local_public = if private_key == [0u8; 32] {
            [0u8; 32]
        } else {
            crate::crypto::public_key(&private_key)
        };
        Ok(Self {
            local_private: private_key,
            local_public,
            peers: Vec::new(),
            free_peers: Vec::new(),
            next_generation: 0,
            peer_by_pub: HashMap::new(),
            session_map: HashMap::new(),
            session_cache: vec![None; 64],
            session_version: 0,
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
            tcp_fragments: Ipv6FragmentReassembler::default(),
            tcp_analytics: true,
            pending_schedule: Vec::new(),
            pending_schedule_flag: Vec::new(),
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
        let cookie = Arc::new(Mutex::new(
            CookieState::new(0).map_err(|_| EngineError::Random)?,
        ));
        Self::new_sharded_with_cookie(private_key, under_load, shard_id, cookie)
    }

    /// Create a sharded engine sharing cookie/under-load state with the
    /// runtime handshake gate and all other shard engines.
    pub(crate) fn new_sharded_with_cookie(
        private_key: Key32,
        under_load: bool,
        shard_id: u8,
        cookie: Arc<Mutex<CookieState>>,
    ) -> Result<Self, EngineError> {
        let mut e = Self::new_with_cookie(private_key, under_load, shard_id, cookie)?;
        e.index_prefix = (shard_id as u32) << 24;
        e.index_mask = 0x00ff_ffff;
        Ok(e)
    }

    /// Return the local static public key.
    pub fn local_public_key(&self) -> Key32 {
        self.local_public
    }

    /// Enable or disable always-on cookie/under-load mode.
    pub fn set_under_load(&mut self, under_load: bool) {
        self.under_load = under_load;
    }

    /// Enable or disable automatic under-load detection.
    pub fn set_auto_under_load(&mut self, auto: bool) {
        self.auto_under_load = auto;
    }

    /// Enable or disable per-packet TCP analytics parsing on the data path.
    pub fn set_tcp_analytics(&mut self, enabled: bool) {
        self.tcp_analytics = enabled;
    }

    /// Replace the local static private key, flushing all sessions, handshakes,
    /// queued packets and cookies (matching WireGuard key-change semantics).
    pub fn set_private_key(&mut self, new_key: Key32, now_ms: u64) {
        let mut old = self.local_private;
        self.local_private = new_key;
        self.local_public = if new_key == [0u8; 32] {
            [0u8; 32]
        } else {
            crate::crypto::public_key(&new_key)
        };
        old.zeroize();
        self.initiator_map.clear();
        self.session_map.clear();
        self.session_cache.fill(None);
        self.session_version = self.session_version.wrapping_add(1);
        self.timer_heap.clear();
        self.tcp_fragments.clear();
        for deadline in &mut self.peer_deadlines {
            *deadline = None;
        }
        let mut active_indices: Vec<usize> = Vec::new();
        for (idx, peer) in self.peers.iter_mut().enumerate() {
            if !peer.active {
                continue;
            }
            active_indices.push(idx);
            peer.initiator = None;
            peer.current = None;
            peer.previous = None;
            peer.next = None;
            peer.cookie = None;
            peer.last_timestamp_received = [0u8; 12];
            peer.last_init_sent_ms = None;
            peer.attempt_started_ms = None;
            peer.retry_at_ms = None;
            peer.give_up = false;
            peer.last_handshake_completed_ms = None;
            peer.last_recv_ms = None;
            peer.last_sent_ms = None;
            self.total_queued = self.total_queued.saturating_sub(peer.queue.len());
            for mut packet in peer.queue.drain(..) {
                packet.fill(0);
            }
        }
        if self.local_private != [0u8; 32] {
            for idx in active_indices {
                self.schedule_peer(idx, now_ms);
            }
        }
    }

    fn effective_under_load(&self, src: SocketAddr, now_ms: u64) -> bool {
        self.cookie
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .under_load(self.under_load, self.auto_under_load, src, now_ms)
    }

    /// Add a peer and schedule its timers; returns the peer index.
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
            last_mac1: None,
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

    /// Remove a peer by index, zeroizing its state and removing routes.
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
        self.tcp_fragments.remove_peer(peer_idx);
        if let Some(init) = peer.initiator.take() {
            self.initiator_map.remove(&init.sender_index);
        }
        for slot in [&mut peer.current, &mut peer.previous, &mut peer.next] {
            if let Some(sess) = slot.take() {
                Self::cache_remove_session(
                    &mut self.session_map,
                    &mut self.session_cache,
                    &mut self.session_version,
                    sess.local_index,
                );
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

    /// Remove a peer by public key, returning its former index.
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
                        Self::cache_remove_session(
                            &mut self.session_map,
                            &mut self.session_cache,
                            &mut self.session_version,
                            sess.local_index,
                        );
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

    /// Snapshot per-peer runtime counters.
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
                    if !peer.give_up && cur.is_initiator {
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

    fn session_cache_slot(idx: u32) -> usize {
        (idx as usize) & 63
    }

    pub(crate) fn session_version(&self) -> u64 {
        self.session_version
    }

    fn cache_insert_session(
        map: &mut HashMap<u32, SessionRef>,
        cache: &mut [Option<(u32, SessionRef)>],
        version: &mut u64,
        idx: u32,
        sref: SessionRef,
    ) {
        map.insert(idx, sref);
        let slot = Self::session_cache_slot(idx);
        cache[slot] = Some((idx, sref));
        *version = version.wrapping_add(1);
    }

    fn cache_remove_session(
        map: &mut HashMap<u32, SessionRef>,
        cache: &mut [Option<(u32, SessionRef)>],
        version: &mut u64,
        idx: u32,
    ) {
        map.remove(&idx);
        let slot = Self::session_cache_slot(idx);
        if matches!(cache[slot], Some((k, _)) if k == idx) {
            cache[slot] = None;
        }
        *version = version.wrapping_add(1);
    }

    fn lookup_session(&self, idx: u32) -> Option<SessionRef> {
        let slot = Self::session_cache_slot(idx);
        if let Some((k, v)) = self.session_cache[slot] {
            if k == idx {
                return Some(v);
            }
        }
        self.session_map.get(&idx).copied()
    }

    fn mark_schedule_dirty(&mut self, peer_idx: usize) {
        if self.pending_schedule_flag.len() <= peer_idx {
            self.pending_schedule_flag.resize(peer_idx + 1, false);
        }
        if !self.pending_schedule_flag[peer_idx] {
            self.pending_schedule_flag[peer_idx] = true;
            self.pending_schedule.push(peer_idx);
        }
    }

    pub(crate) fn flush_pending_schedule(&mut self, now_ms: u64) {
        let pending = std::mem::take(&mut self.pending_schedule);
        for idx in pending {
            if idx < self.pending_schedule_flag.len() {
                self.pending_schedule_flag[idx] = false;
            }
            if idx < self.peers.len() {
                self.schedule_peer(idx, now_ms);
            }
        }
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

    /// Return a peer’s current endpoint.
    pub fn peer_endpoint(&self, idx: usize) -> Option<SocketAddr> {
        self.peers.get(idx).and_then(|p| p.endpoint)
    }

    /// Check whether a peer has a confirmed usable session.
    pub fn peer_is_established(&self, idx: usize) -> bool {
        self.peers
            .get(idx)
            .and_then(|p| p.current.as_ref())
            .map(|s| s.confirmed)
            .unwrap_or(false)
    }

    /// Return the number of packets queued for a peer.
    pub fn queued_packets(&self, idx: usize) -> usize {
        self.peers.get(idx).map(|p| p.queue.len()).unwrap_or(0)
    }

    /// Return aggregate engine statistics.
    pub fn stats(&self) -> Stats {
        self.stats.clone()
    }

    fn rotate_cookie_secret(&mut self, now_ms: u64) {
        self.cookie
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .rotate(now_ms);
    }

    fn cookie_value(&self, src: SocketAddr) -> [u8; 16] {
        self.cookie
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .value(src)
    }

    fn allow_cookie_reply(&self, src: SocketAddr, now_ms: u64) -> bool {
        self.cookie
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .allow_cookie_reply(src, now_ms)
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.local_private.zeroize();
    }
}

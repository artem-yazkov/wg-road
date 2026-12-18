//! Peer and per-peer cookie state.

use crate::crypto::Key32;
use crate::handshake::InitiatorState;
use crate::ipnet::AllowedIp;
use crate::session::Session;
use std::collections::VecDeque;
use std::net::SocketAddr;
use zeroize::Zeroize;

pub(super) struct PeerCookie {
    pub(super) value: [u8; 16],
    pub(super) expires_ms: u64,
}

impl Drop for PeerCookie {
    fn drop(&mut self) {
        self.value.zeroize();
    }
}

pub(super) struct Peer {
    pub(super) active: bool,
    pub(super) generation: u64,
    pub(super) handshakes: u64,
    pub(super) tx_packets: u64,
    pub(super) tx_bytes: u64,
    pub(super) rx_packets: u64,
    pub(super) rx_bytes: u64,
    pub(super) public_key: Key32,
    pub(super) psk: Key32,
    pub(super) endpoint: Option<SocketAddr>,
    pub(super) allowed_ips: Vec<AllowedIp>,
    pub(super) persistent_keepalive_ms: Option<u64>,
    pub(super) initiator: Option<InitiatorState>,
    pub(super) last_init_sent_ms: Option<u64>,
    pub(super) attempt_started_ms: Option<u64>,
    pub(super) retry_at_ms: Option<u64>,
    pub(super) give_up: bool,
    pub(super) last_handshake_completed_ms: Option<u64>,
    pub(super) last_timestamp_received: [u8; 12],
    pub(super) cookie: Option<PeerCookie>,
    pub(super) last_mac1: Option<[u8; 16]>,
    pub(super) current: Option<Session>,
    pub(super) previous: Option<Session>,
    pub(super) next: Option<Session>,
    pub(super) queue: VecDeque<Vec<u8>>,
    pub(super) last_recv_ms: Option<u64>,
    pub(super) last_sent_ms: Option<u64>,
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

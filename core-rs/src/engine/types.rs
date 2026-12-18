//! Public engine configuration, action and statistics types.

use crate::crypto::Key32;
use crate::ipnet::AllowedIp;
use crate::session::TransportError;
use std::net::SocketAddr;

#[derive(Debug, Clone, PartialEq, Eq)]
/// Public `EngineError` enum.
pub enum EngineError {
    /// Malformed or unexpected message.
    InvalidMessage,
    /// MAC1 authentication failed.
    InvalidMac1,
    /// No peer matches the key/index.
    UnknownPeer,
    /// Replayed or stale packet/counter.
    Replay,
    /// Handshake protocol failure.
    Handshake,
    /// `Transport` variant.
    Transport(TransportError),
    /// No route exists for the destination address.
    NoRoute,
    /// Malformed or invalid packet.
    InvalidPacket,
    /// Peer has no configured endpoint.
    NoEndpoint,
    /// Peer with this public key already exists.
    DuplicatePeer,
    /// OS randomness is unavailable.
    Random,
}

#[derive(Debug, Clone)]
/// Side effect emitted by the engine for the runtime to execute.
pub enum Action {
    /// `SendDatagram` variant.
    SendDatagram {
        /// Owning peer index, or None for packets not associated with a peer.
        peer: Option<usize>,
        /// Destination UDP socket address.
        dest: SocketAddr,
        /// Serialized wire message/datagram bytes.
        data: Vec<u8>,
        /// Length of the original inner IP packet (0 for keepalives/handshakes).
        plaintext_len: usize,
        /// Parsed TCP metadata when this datagram carries inner TCP data,
        /// used by the runtime for analytics without copying the full packet.
        tcp: Option<crate::tcp::TcpPacket>,
        /// Outer IPv4 TOS / IPv6 traffic-class byte (DSCP + ECN).
        tos: u8,
    },
    /// `DeliverPacket` variant.
    DeliverPacket {
        /// Owning peer index, or None for packets not associated with a peer.
        peer: usize,
        /// Plaintext inner IP packet bytes.
        packet: Vec<u8>,
    },
}

#[derive(Clone)]
/// Peer configuration passed when adding/updating an engine peer.
pub struct PeerConfig {
    /// Peer Curve25519 public key.
    pub public_key: Key32,
    /// Optional pre-shared symmetric key.
    pub preshared_key: Option<Key32>,
    /// Optional remote UDP endpoint.
    pub endpoint: Option<SocketAddr>,
    /// Allowed IP prefixes routed to this peer.
    pub allowed_ips: Vec<AllowedIp>,
    /// Persistent keepalive interval in seconds (0/None disables).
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
/// Per-peer runtime counters and latest handshake timestamp.
pub struct PeerRuntimeStats {
    /// Completed handshakes.
    pub handshakes: u64,
    /// Milliseconds since engine start at the latest completed handshake.
    pub last_handshake_ms: Option<u64>,
    /// Transmitted packets.
    pub tx_packets: u64,
    /// Transmitted bytes.
    pub tx_bytes: u64,
    /// Received packets.
    pub rx_packets: u64,
    /// Received bytes.
    pub rx_bytes: u64,
}

#[derive(Debug, Default, Clone)]
/// Aggregate engine counters.
pub struct Stats {
    /// Transmitted packets.
    pub tx_packets: u64,
    /// Received packets.
    pub rx_packets: u64,
    /// Transmitted bytes.
    pub tx_bytes: u64,
    /// Received bytes.
    pub rx_bytes: u64,
    /// Completed handshakes.
    pub handshakes: u64,
    /// Completed rekeys.
    pub rekeys: u64,
    /// Cookie replies sent.
    pub cookies_sent: u64,
    /// Dropped packets.
    pub dropped: u64,
    /// Packets currently queued waiting for a session.
    pub queued: u64,
}

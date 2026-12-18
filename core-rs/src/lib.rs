//! wg-road: a userspace WireGuard protocol implementation in Rust.
//!
//! The crate contains:
//! - cryptographic primitives and Noise_IKpsk2 handshake state machine
//! - transport sessions with replay protection and padding
//! - a platform-independent protocol engine with peers, queues and timers
//! - Linux TUN/UDP runtime
//! - a C ABI (`include/wg_road.h`) exported from the cdylib build

#![warn(missing_docs)]

pub mod config;
pub mod constants;
/// Cryptographic primitives and WireGuard KDF/AEAD wrappers.
pub mod crypto;
pub mod engine;
pub mod ffi;
pub mod handshake;
pub mod ipnet;
pub mod messages;
pub mod runtime;
pub mod session;
pub mod tcp;

pub use engine::{Action, Engine, EngineError, PeerConfig, Stats};
pub use ipnet::{AllowedIp, RouteTable};
pub use messages::{
    MSG_COOKIE_REPLY, MSG_HANDSHAKE_INIT, MSG_HANDSHAKE_RESPONSE, MSG_TRANSPORT_DATA,
};
pub use tcp::{analytics_json, Analytics, AnalyticsSnapshot, PeerTcpStats, TcpStats, TrafficStats};

/// Generate a fresh random Curve25519 private key using the OS RNG.
pub fn generate_private_key() -> Result<[u8; 32], String> {
    crypto::random_key().map_err(|_| "OS randomness unavailable".to_string())
}

/// Derive the Curve25519 public key for a private key.
pub fn public_key(private: &[u8; 32]) -> [u8; 32] {
    crypto::public_key(private)
}

use base64::Engine as _;
use std::net::{SocketAddr, ToSocketAddrs};
use zeroize::Zeroize;

/// Encode a 32-byte key as standard WireGuard base64.
pub fn encode_key_base64(key: &[u8; 32]) -> String {
    base64::engine::general_purpose::STANDARD.encode(key)
}

/// Parse an endpoint as a literal `IP:PORT`/`[IPv6]:PORT` socket address, or
/// resolve a `hostname:PORT` through the system resolver (IPv4 preferred when
/// both are returned). DNS resolution failures are reported as errors.
pub fn parse_or_resolve_endpoint(input: &str) -> Result<SocketAddr, String> {
    let input = input.trim();
    if input.is_empty() {
        return Err("empty endpoint".to_string());
    }
    if let Ok(addr) = input.parse::<SocketAddr>() {
        return Ok(addr);
    }
    if !input.contains(':') {
        return Err(format!(
            "invalid endpoint {input:?}: expected IP:PORT or HOST:PORT"
        ));
    }
    let mut resolved = input
        .to_socket_addrs()
        .map_err(|e| format!("resolve endpoint {input:?}: {e}"))?;
    let first = resolved
        .next()
        .ok_or_else(|| format!("resolve endpoint {input:?}: no addresses returned"))?;
    // Prefer IPv4 when the resolver returned both families in arbitrary order.
    let mut v4 = if first.is_ipv4() { Some(first) } else { None };
    for addr in resolved {
        if v4.is_none() && addr.is_ipv4() {
            v4 = Some(addr);
        }
    }
    Ok(v4.unwrap_or(first))
}

/// Parse a standard base64 32-byte WireGuard key.
pub fn parse_key_base64(s: &str) -> Result<[u8; 32], String> {
    let s = s.trim();
    let mut bytes = base64::engine::general_purpose::STANDARD
        .decode(s)
        .map_err(|e| format!("invalid base64 key: {e}"))?;
    if bytes.len() != 32 {
        let len = bytes.len();
        bytes.zeroize();
        return Err(format!("key must decode to 32 bytes, got {len}"));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    bytes.zeroize();
    Ok(out)
}

/// Unstable parser entry points used by the fuzz harness.
#[doc(hidden)]
pub mod fuzz {
    use std::str;

    /// Fuzz `NetworkState::parse` (including format/re-parse roundtrip).
    pub fn network_state(data: &[u8]) {
        let text = String::from_utf8_lossy(data);
        crate::runtime::fuzz_network_state_parse(&text);
    }

    /// Fuzz the UAPI `set=1` request line parser.
    pub fn uapi_set(data: &[u8]) {
        let text = String::from_utf8_lossy(data);
        let lines: Vec<String> = text.lines().take(1024).map(str::to_string).collect();
        crate::runtime::fuzz_uapi_set_lines(&lines);
    }

    /// Fuzz the multi-peer INI parser without DNS resolution.
    pub fn config(data: &[u8]) {
        let text = String::from_utf8_lossy(data);
        let _ = crate::config::parse_config_str_no_dns(&text);
    }
}

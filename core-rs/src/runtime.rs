//! Linux userspace runtime: TUN device + UDP socket + protocol engine event loop.

mod handshake;
mod io;
mod log;
mod network;
mod paths;
mod uapi;
mod workers;

#[cfg(test)]
pub(crate) use workers::test_runtime;
pub use workers::{wait_until_stopped, Runtime};

use crate::constants::KEEPALIVE_MS;
use crate::crypto::Key32;
use crate::ipnet::AllowedIp;
use crate::tcp::{Analytics, AnalyticsShard, AnalyticsSnapshot};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex, RwLock};
use zeroize::Zeroize;

#[derive(Clone)]
/// Runtime peer configuration (keys, endpoint, routes, keepalive).
pub struct RuntimePeer {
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

impl std::fmt::Debug for RuntimePeer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RuntimePeer")
            .field("public_key", &crate::encode_key_base64(&self.public_key))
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

impl Drop for RuntimePeer {
    fn drop(&mut self) {
        if let Some(psk) = self.preshared_key.as_mut() {
            psk.zeroize();
        }
    }
}

/// Selection for the link/address/route network backend.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum NetworkBackendKind {
    /// Prefer rtnetlink, falling back to the CLI backend if netlink is unavailable.
    #[default]
    Auto,
    /// Explicit rtnetlink backend for link/address/route (nft/resolvectl still CLI).
    Netlink,
    /// Explicit `ip` CLI fallback for link/address/route.
    Cli,
}

impl NetworkBackendKind {
    /// Parse a backend name (`auto`, `netlink` or `cli`).
    pub fn parse(value: &str) -> Result<Self, String> {
        match value.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "netlink" => Ok(Self::Netlink),
            "cli" | "ip" => Ok(Self::Cli),
            other => Err(format!(
                "invalid network backend {other:?} (expected auto, netlink or cli)"
            )),
        }
    }

    /// Return the canonical backend name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Netlink => "netlink",
            Self::Cli => "cli",
        }
    }

    /// Resolve `Auto` from `WG_NETWORK_BACKEND` when set; explicit choices win.
    pub fn resolve(self) -> Result<Self, String> {
        if self != Self::Auto {
            return Ok(self);
        }
        match std::env::var("WG_NETWORK_BACKEND") {
            Ok(value) if !value.trim().is_empty() => Self::parse(&value),
            _ => Ok(Self::Auto),
        }
    }
}

#[derive(Clone)]
/// Configuration for starting the Linux userspace runtime.
pub struct RuntimeConfig {
    /// Local Curve25519 private key (zeroized on drop).
    pub private_key: Key32,
    /// UDP listen address.
    pub listen: SocketAddr,
    /// TUN interface name.
    pub tun_name: String,
    /// Configured peers.
    pub peers: Vec<RuntimePeer>,
    /// Always require valid MAC2 cookie replies.
    pub under_load: bool,
    /// Optional CIDR address assigned to the TUN interface (e.g. "10.99.0.1/24").
    pub address: Option<String>,
    /// Optional IPv6 CIDR address assigned to the TUN interface.
    pub address6: Option<String>,
    /// Optional TUN MTU (default 1420 when an address is configured).
    pub mtu: Option<u16>,
    /// Optional DNS resolver written to /etc/resolv.conf while the client runs.
    pub dns: Option<IpAddr>,
    /// Client mode: redirect the IPv4 default route (and IPv6 when `address6`
    /// is set) through the tunnel.
    pub redirect_gateway: bool,
    /// Server mode: enable forwarding and NAT from the tunnel to the egress interface.
    pub gateway: bool,
    /// Number of protocol worker threads (shards). 0 or 1 means one worker.
    pub workers: usize,
    /// Automatically enter cookie/under-load mode under a handshake flood.
    pub auto_under_load: bool,
    /// Optional path for the WireGuard UAPI Unix socket.
    pub uapi_path: Option<String>,
    /// Apply TUN addresses/MTU, routes, DNS and gateway/NAT rules. Disable for
    /// wg-quick interface mode where userspace only creates the TUN + UAPI socket.
    pub manage_network: bool,
    /// Load and persist dynamic UAPI peer deltas under WG_STATE_DIR. Disable
    /// for wg-quick interface mode where the config file is the source of truth.
    pub persist_peers: bool,
    /// Network operation backend for link/address/route.
    pub network_backend: NetworkBackendKind,
}

impl std::fmt::Debug for RuntimeConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RuntimeConfig")
            .field("private_key", &"<redacted>")
            .field("listen", &self.listen)
            .field("tun_name", &self.tun_name)
            .field("peers", &self.peers)
            .field("under_load", &self.under_load)
            .field("address", &self.address)
            .field("address6", &self.address6)
            .field("mtu", &self.mtu)
            .field("dns", &self.dns)
            .field("redirect_gateway", &self.redirect_gateway)
            .field("gateway", &self.gateway)
            .field("workers", &self.workers)
            .field("auto_under_load", &self.auto_under_load)
            .field("uapi_path", &self.uapi_path)
            .field("manage_network", &self.manage_network)
            .field("persist_peers", &self.persist_peers)
            .field("network_backend", &self.network_backend)
            .finish()
    }
}

impl Drop for RuntimeConfig {
    fn drop(&mut self) {
        self.private_key.zeroize();
    }
}

pub(super) struct SharedIdentity {
    inner: RwLock<IdentityKeys>,
}

struct IdentityKeys {
    private: Key32,
    public: Key32,
}

fn derive_public_or_zero(private: &Key32) -> Key32 {
    if *private == [0u8; 32] {
        [0u8; 32]
    } else {
        crate::crypto::public_key(private)
    }
}

impl SharedIdentity {
    pub(super) fn new(private: Key32) -> Self {
        let public = derive_public_or_zero(&private);
        Self {
            inner: RwLock::new(IdentityKeys { private, public }),
        }
    }

    pub(super) fn private_key(&self) -> Key32 {
        self.inner.read().map(|g| g.private).unwrap_or([0u8; 32])
    }

    pub(super) fn public_key(&self) -> Key32 {
        self.inner.read().map(|g| g.public).unwrap_or([0u8; 32])
    }

    pub(super) fn is_configured(&self) -> bool {
        self.private_key() != [0u8; 32]
    }

    pub(super) fn set_private_key(&self, new_private: Key32) {
        if let Ok(mut g) = self.inner.write() {
            let mut old = g.private;
            g.private = new_private;
            g.public = derive_public_or_zero(&new_private);
            old.zeroize();
        }
    }
}

impl Drop for SharedIdentity {
    fn drop(&mut self) {
        if let Ok(g) = self.inner.get_mut() {
            g.private.zeroize();
        }
    }
}

pub(super) enum RuntimeControl {
    PrivateKey {
        key: Key32,
        reply: mpsc::SyncSender<Result<(), String>>,
    },
    ListenPort {
        port: u16,
        reply: mpsc::SyncSender<Result<u16, String>>,
    },
    Fwmark {
        mark: u32,
        reply: mpsc::SyncSender<Result<(), String>>,
    },
}

pub(super) struct RuntimeShared {
    pub(super) identity: Arc<SharedIdentity>,
    pub(super) listen_port: AtomicU16,
    pub(super) fwmark: AtomicU32,
    pub(super) control_tx: Option<mpsc::Sender<RuntimeControl>>,
}

impl RuntimeShared {
    pub(super) fn new(
        identity: Arc<SharedIdentity>,
        listen_port: u16,
        control_tx: Option<mpsc::Sender<RuntimeControl>>,
    ) -> Self {
        Self {
            identity,
            listen_port: AtomicU16::new(listen_port),
            fwmark: AtomicU32::new(0),
            control_tx,
        }
    }
}

/// Return a sensible default worker count clamped to 1..=8.
pub fn default_workers() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .clamp(1, 8)
}

#[derive(Clone)]
struct RuntimeCounters {
    queue_drops: Arc<AtomicU64>,
    cookies_sent: Arc<AtomicU64>,
    engine_drops: Arc<AtomicU64>,
}

type RuntimeCountersSlot = Arc<Mutex<Option<RuntimeCounters>>>;

#[derive(Clone)]
/// Thread-safe analytics facade used by the runtime and REST server.
pub struct AnalyticsHandle {
    registry: Arc<RwLock<Vec<Option<String>>>>,
    shards: Arc<Vec<Arc<Mutex<AnalyticsShard>>>>,
    runtime_counters: RuntimeCountersSlot,
    ready: Arc<AtomicBool>,
}

impl AnalyticsHandle {
    /// Create an analytics handle with a peer-key registry and sharded trackers.
    pub fn new(workers: usize, peer_keys: Vec<String>) -> Self {
        let worker_count = workers.max(1);
        let shards = (0..worker_count)
            .map(|_| Arc::new(Mutex::new(AnalyticsShard::new())))
            .collect();
        Self {
            registry: Arc::new(RwLock::new(peer_keys.into_iter().map(Some).collect())),
            shards: Arc::new(shards),
            runtime_counters: Arc::new(Mutex::new(None)),
            ready: Arc::new(AtomicBool::new(true)),
        }
    }

    /// Create an analytics handle from an existing single-shard Analytics instance.
    pub fn from_analytics(analytics: Analytics) -> Self {
        let (keys, shard) = analytics.into_shard_parts();
        Self {
            registry: Arc::new(RwLock::new(keys.into_iter().map(Some).collect())),
            shards: Arc::new(vec![Arc::new(Mutex::new(shard))]),
            runtime_counters: Arc::new(Mutex::new(None)),
            ready: Arc::new(AtomicBool::new(true)),
        }
    }

    /// Return cloned handles to the per-worker analytics shards.
    pub fn shard_handles(&self) -> Vec<Arc<Mutex<AnalyticsShard>>> {
        self.shards.as_ref().clone()
    }

    fn shard_count(&self) -> usize {
        self.shards.len()
    }

    fn shard_for(&self, peer: usize) -> &Arc<Mutex<AnalyticsShard>> {
        &self.shards[peer % self.shard_count()]
    }

    /// Bind shared runtime drop/cookie counters for Prometheus export.
    pub fn bind_runtime_counters(
        &self,
        queue_drops: Arc<AtomicU64>,
        cookies_sent: Arc<AtomicU64>,
        engine_drops: Arc<AtomicU64>,
    ) {
        if let Ok(mut c) = self.runtime_counters.lock() {
            *c = Some(RuntimeCounters {
                queue_drops,
                cookies_sent,
                engine_drops,
            });
        }
    }

    /// Set runtime readiness state.
    pub fn set_ready(&self, ready: bool) {
        self.ready.store(ready, Ordering::SeqCst);
    }

    /// Return whether the runtime is ready.
    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::SeqCst)
    }

    /// Return the shared readiness flag.
    pub fn ready_flag(&self) -> Arc<AtomicBool> {
        self.ready.clone()
    }

    /// Replace the peer registry after startup config + persisted peer state
    /// have been merged. Must be called before runtime workers start publishing
    /// analytics so global peer IDs stay aligned with the registry.
    pub fn initialize_peer_keys(&self, keys: Vec<String>) {
        if let Ok(mut registry) = self.registry.write() {
            *registry = keys.into_iter().map(Some).collect();
        }
        for shard in self.shards.iter() {
            if let Ok(mut shard) = shard.lock() {
                *shard = crate::tcp::AnalyticsShard::new();
            }
        }
    }

    /// Advance TTL/idle timers for all analytics shards.
    pub fn tick(&self, now_ms: u64) {
        for shard in self.shards.iter() {
            if let Ok(mut a) = shard.lock() {
                a.tick(now_ms);
            }
        }
    }

    /// Return aggregated TCP statistics across shards.
    pub fn totals(&self) -> crate::tcp::TcpStats {
        let mut total = crate::tcp::TcpStats::default();
        for s in self.shards.iter() {
            if let Ok(a) = s.lock() {
                let t = a.totals();
                total.opened += t.opened;
                total.closed += t.closed;
                total.active += t.active;
                total.failed += t.failed;
            }
        }
        total
    }

    /// Return the number of registered peers.
    pub fn peer_count(&self) -> usize {
        self.registry
            .read()
            .map(|reg| reg.iter().filter(|key| key.is_some()).count())
            .unwrap_or(0)
    }

    fn selected_peers(&self, offset: usize, limit: usize) -> (usize, Vec<(usize, String)>) {
        let Ok(reg) = self.registry.read() else {
            return (0, Vec::new());
        };
        let total = reg.iter().filter(|key| key.is_some()).count();
        let start = offset.min(total);
        let end = start.saturating_add(limit).min(total);
        let mut selected = Vec::with_capacity(end.saturating_sub(start));
        let mut active_idx = 0usize;
        for (id, key) in reg.iter().enumerate() {
            let Some(key) = key else {
                continue;
            };
            if active_idx >= start && active_idx < end {
                selected.push((id, key.clone()));
            }
            active_idx += 1;
            if active_idx >= end {
                break;
            }
        }
        (total, selected)
    }

    fn peer_snapshot(&self, id: usize, key: String) -> crate::tcp::PeerTcpStats {
        match self.shard_for(id).lock() {
            Ok(shard) => shard.peer_stats(id, key),
            Err(_) => crate::tcp::PeerTcpStats {
                peer: id,
                public_key: key,
                tcp: Default::default(),
                traffic: Default::default(),
            },
        }
    }

    /// Capture a full analytics snapshot (TCP totals and all peers).
    pub fn snapshot(&self) -> AnalyticsSnapshot {
        let (_, selected) = self.selected_peers(0, usize::MAX / 2);
        let peers = selected
            .into_iter()
            .map(|(id, key)| self.peer_snapshot(id, key))
            .collect();
        AnalyticsSnapshot {
            tcp: self.totals(),
            peers,
        }
    }

    fn snapshot_range(&self, offset: usize, limit: usize) -> (usize, AnalyticsSnapshot) {
        let (total_peers, selected) = self.selected_peers(offset, limit);
        let peers = selected
            .into_iter()
            .map(|(id, key)| self.peer_snapshot(id, key))
            .collect();
        (
            total_peers,
            AnalyticsSnapshot {
                tcp: self.totals(),
                peers,
            },
        )
    }

    /// Serialize a paginated analytics JSON response.
    pub fn json_page(&self, offset: usize, limit: usize, peer_filter: Option<usize>) -> String {
        let total_peers = self.peer_count();
        if let Some(peer) = peer_filter {
            let key = self
                .registry
                .read()
                .ok()
                .and_then(|reg| reg.get(peer).and_then(|k| k.clone()));
            let peers = if offset == 0 && limit > 0 {
                key.map(|k| self.peer_snapshot(peer, k))
                    .into_iter()
                    .collect()
            } else {
                Vec::new()
            };
            let snap = AnalyticsSnapshot {
                tcp: self.totals(),
                peers,
            };
            return crate::tcp::analytics_json_page(&snap, total_peers, offset, limit);
        }
        let (_, snap) = self.snapshot_range(offset, limit);
        crate::tcp::analytics_json_page(&snap, total_peers, offset, limit)
    }

    /// Render Prometheus exposition text for TCP/peer/runtime metrics.
    pub fn prometheus(&self) -> String {
        let snap = self.snapshot();
        let mut out = crate::tcp::prometheus_metrics(&snap.tcp, snap.peers.len(), &snap.peers);
        let counters = self.runtime_counters.lock().ok().and_then(|c| c.clone());
        if let Some(c) = counters {
            let drops = c
                .queue_drops
                .load(Ordering::Relaxed)
                .saturating_add(c.engine_drops.load(Ordering::Relaxed));
            out.push_str(&format!(
                "# HELP wg_packets_dropped_total Packets dropped due to queue overflow, send failures or engine errors\n# TYPE wg_packets_dropped_total counter\nwg_packets_dropped_total {}\n# HELP wg_cookies_sent_total Cookie replies sent\n# TYPE wg_cookies_sent_total counter\nwg_cookies_sent_total {}\n# HELP wg_ready Runtime readiness (1 = ready, 0 = stopping/panicked)\n# TYPE wg_ready gauge\nwg_ready {}\n",
                drops,
                c.cookies_sent.load(Ordering::Relaxed),
                u8::from(self.is_ready())
            ));
        }
        out
    }

    /// Append a peer key to the analytics registry.
    pub fn add_peer_key(&self, key: String) {
        if let Ok(mut reg) = self.registry.write() {
            reg.push(Some(key));
        }
    }

    /// Install or replace the key for a peer slot, reusing removed IDs.
    pub fn set_peer_key(&self, peer: usize, key: String) {
        if let Ok(mut reg) = self.registry.write() {
            if peer < reg.len() {
                reg[peer] = Some(key);
            } else {
                reg.resize(peer, None);
                reg.push(Some(key));
            }
        }
    }

    /// Remove a peer slot and its analytics state.
    pub fn remove_peer_key(&self, peer: usize) {
        let existed = self
            .registry
            .write()
            .ok()
            .and_then(|mut reg| reg.get_mut(peer).and_then(|slot| slot.take()))
            .is_some();
        if existed {
            if let Ok(mut shard) = self.shard_for(peer).lock() {
                shard.remove_peer(peer);
            }
        }
    }
}

// Helper used by tests / diagnostics to build a peer from strings.
/// Build a RuntimePeer from parsed key/endpoint/CIDR fields.
pub fn parse_runtime_peer(
    public_key: Key32,
    preshared_key: Option<Key32>,
    endpoint: Option<SocketAddr>,
    allowed_ips: &[String],
    persistent_keepalive_secs: Option<u16>,
) -> Result<RuntimePeer, String> {
    if allowed_ips.is_empty() {
        return Err("at least one allowed IP is required".to_string());
    }
    let mut nets = Vec::new();
    for s in allowed_ips {
        nets.push(AllowedIp::parse(s)?);
    }
    Ok(RuntimePeer {
        public_key,
        preshared_key,
        endpoint,
        allowed_ips: nets,
        persistent_keepalive_secs,
    })
}

/// Return the default persistent keepalive setting (disabled).
pub fn default_keepalive(_: Option<u16>) -> Option<u16> {
    None
}

/// Exported keepalive interval compatibility constant.
pub const _KEEPALIVE_MS: u64 = KEEPALIVE_MS;

/// Unstable fuzz/test entry point for the network state parser.
#[doc(hidden)]
pub fn fuzz_network_state_parse(text: &str) {
    network::fuzz_parse_state(text);
}

/// Unstable fuzz/test entry point for the UAPI `set=1` parser.
#[doc(hidden)]
pub fn fuzz_uapi_set_lines(lines: &[String]) {
    let _ = uapi::parse_set_lines(lines);
}

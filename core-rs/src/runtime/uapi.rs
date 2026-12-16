//! WireGuard-compatible UAPI Unix socket and dynamic peer state.

use super::network::sanitize_ifname;
use super::paths::netns_inode;
use super::{AnalyticsHandle, RuntimePeer};
use crate::crypto::Key32;
use crate::handshake::ResponderState;
use crate::ipnet::{AllowedIp, RouteTable};
use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::net::SocketAddr;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

#[derive(Clone, PartialEq, Eq)]
pub(super) struct PeerEntry {
    pub(super) public_key: Key32,
    pub(super) preshared_key: Option<Key32>,
    pub(super) endpoint: Option<SocketAddr>,
    pub(super) allowed_ips: Vec<AllowedIp>,
    pub(super) persistent_keepalive_secs: Option<u16>,
}

impl Drop for PeerEntry {
    fn drop(&mut self) {
        if let Some(psk) = self.preshared_key.as_mut() {
            psk.zeroize();
        }
    }
}

#[derive(Clone, Copy, Default)]
pub(super) struct UapiPeerMetrics {
    pub(super) last_handshake_unix_ms: Option<u64>,
    pub(super) tx_bytes: u64,
    pub(super) rx_bytes: u64,
}

/// Sharded peer metrics store: each shard updates its own mutex, avoiding a
/// single global lock across all workers every publish interval.
pub(super) struct PeerMetricsStore {
    shards: Vec<Mutex<HashMap<usize, UapiPeerMetrics>>>,
}

impl PeerMetricsStore {
    pub(super) fn new(workers: usize) -> Self {
        Self {
            shards: (0..workers.max(1))
                .map(|_| Mutex::new(HashMap::new()))
                .collect(),
        }
    }

    fn shard(&self, gid: usize) -> usize {
        gid % self.shards.len()
    }

    pub(super) fn insert(&self, gid: usize, metrics: UapiPeerMetrics) {
        if let Some(lock) = self.shards.get(self.shard(gid)) {
            if let Ok(mut map) = lock.lock() {
                map.insert(gid, metrics);
            }
        }
    }

    pub(super) fn remove(&self, gid: usize) {
        if let Some(lock) = self.shards.get(self.shard(gid)) {
            if let Ok(mut map) = lock.lock() {
                map.remove(&gid);
            }
        }
    }

    pub(super) fn get(&self, gid: usize) -> UapiPeerMetrics {
        self.shards
            .get(self.shard(gid))
            .and_then(|lock| lock.lock().ok())
            .and_then(|map| map.get(&gid).copied())
            .unwrap_or_default()
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.shards
            .iter()
            .filter_map(|lock| lock.lock().ok())
            .map(|map| map.len())
            .sum()
    }
}

#[derive(Clone)]
pub(super) struct DynamicState {
    pub(super) route_table: RouteTable,
    pub(super) peer_owner: HashMap<Key32, usize>,
    pub(super) peers: Vec<Option<PeerEntry>>,
    pub(super) free_gids: Vec<usize>,
}

impl DynamicState {
    /// Claim an exact AllowedIP prefix for `gid`. If another peer owned the
    /// same prefix, remove it from that peer's AllowedIPs so UAPI state,
    /// routing and inbound validation stay consistent. Returns the previous
    /// owner entry (before and after) when it was modified.
    pub(super) fn claim_route(
        &mut self,
        net: &AllowedIp,
        gid: usize,
    ) -> Option<(usize, PeerEntry, PeerEntry)> {
        let previous_owner = self.route_table.prefix_owner(net);
        self.route_table.insert(net, gid);
        let owner = previous_owner?;
        if owner == gid {
            return None;
        }
        let old_entry = self.peers.get(owner).and_then(|p| p.as_ref())?.clone();
        let mut new_entry = old_entry.clone();
        new_entry.allowed_ips.retain(|n| n != net);
        if new_entry.allowed_ips.len() == old_entry.allowed_ips.len() {
            return None;
        }
        self.peers[owner] = Some(new_entry.clone());
        Some((owner, old_entry, new_entry))
    }
}

#[derive(Clone, Default)]
pub(super) struct PersistentPeers {
    pub(super) removed: Vec<Key32>,
    pub(super) overrides: Vec<PeerEntry>,
}

pub(super) fn persistent_state_path(tun: &str) -> String {
    let dir = std::env::var("WG_STATE_DIR")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "/var/lib/wg-road".to_string());
    format!(
        "{}/{}.{}.peers",
        dir.trim_end_matches('/'),
        sanitize_ifname(tun),
        netns_inode()
    )
}

pub(super) fn peer_entry_from_runtime(peer: &RuntimePeer) -> PeerEntry {
    PeerEntry {
        public_key: peer.public_key,
        preshared_key: peer.preshared_key,
        endpoint: peer.endpoint,
        allowed_ips: peer.allowed_ips.clone(),
        persistent_keepalive_secs: peer.persistent_keepalive_secs,
    }
}

impl PersistentPeers {
    pub(super) fn load(path: &str) -> Result<Self, String> {
        if let Ok(meta) = std::fs::metadata(path) {
            if !meta.is_file() {
                return Err(format!("peer state {path} is not a regular file"));
            }
            if meta.permissions().mode() & 0o077 != 0 {
                return Err(format!(
                    "peer state {path} is accessible by group/other; chmod 600 it"
                ));
            }
            if let Some(parent) = Path::new(path).parent() {
                if let Ok(pm) = std::fs::metadata(parent) {
                    if !pm.is_dir() {
                        return Err(format!(
                            "peer state path {} is not a directory",
                            parent.display()
                        ));
                    }
                    let euid = unsafe { libc::geteuid() };
                    if pm.uid() != euid {
                        return Err(format!(
                            "peer state dir {} is owned by uid {} (expected {euid})",
                            parent.display(),
                            pm.uid()
                        ));
                    }
                    if pm.permissions().mode() & 0o077 != 0 {
                        return Err(format!(
                            "peer state dir {} is accessible by group/other; chmod 700 it",
                            parent.display()
                        ));
                    }
                }
            }
        }
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(format!("read peer state {path}: {e}")),
        };
        let result = (|| -> Result<Self, String> {
            let mut out = Self::default();
            let mut current: Option<UapiPeerBuilder> = None;
            let flush = |cur: &mut Option<UapiPeerBuilder>,
                         out: &mut PersistentPeers|
             -> Result<(), String> {
                if let Some(mut b) = cur.take() {
                    let pk = b
                        .public_key
                        .ok_or_else(|| format!("peer state {path}: peer missing public_key"))?;
                    out.overrides.push(PeerEntry {
                        public_key: pk,
                        preshared_key: b.preshared_key,
                        endpoint: b.endpoint,
                        allowed_ips: std::mem::take(&mut b.allowed_ips),
                        persistent_keepalive_secs: b.keepalive,
                    });
                }
                Ok(())
            };
            for (idx, raw) in text.lines().enumerate() {
                let line = raw.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                if line == "[Peer]" {
                    flush(&mut current, &mut out)?;
                    current = Some(UapiPeerBuilder {
                        public_key: None,
                        preshared_key: None,
                        preshared_key_set: false,
                        endpoint: None,
                        endpoint_set: false,
                        allowed_ips: Vec::new(),
                        replace_allowed_ips: false,
                        keepalive: None,
                        keepalive_set: false,
                        remove: false,
                    });
                    continue;
                }
                let Some((k, v)) = line.split_once('=') else {
                    return Err(format!("peer state {path}:{}: expected key=value", idx + 1));
                };
                let k = k.trim();
                let v = v.trim();
                if let Some(b) = current.as_mut() {
                    match k {
                        "public_key" => {
                            b.public_key = Some(
                                crate::parse_key_base64(v)
                                    .map_err(|e| format!("peer state {path}:{}: {e}", idx + 1))?,
                            );
                        }
                        "preshared_key" => {
                            b.preshared_key_set = true;
                            b.preshared_key =
                                if v.is_empty() {
                                    None
                                } else {
                                    Some(crate::parse_key_base64(v).map_err(|e| {
                                        format!("peer state {path}:{}: {e}", idx + 1)
                                    })?)
                                };
                        }
                        "endpoint" => {
                            b.endpoint_set = true;
                            b.endpoint = if v.is_empty() {
                                None
                            } else {
                                Some(v.parse::<SocketAddr>().map_err(|e| {
                                    format!("peer state {path}:{}: bad endpoint: {e}", idx + 1)
                                })?)
                            };
                        }
                        "persistent_keepalive" => {
                            b.keepalive_set = true;
                            if v.is_empty() {
                                b.keepalive = None;
                            } else {
                                let secs: u16 = v.parse().map_err(|_| {
                                    format!("peer state {path}:{}: bad keepalive", idx + 1)
                                })?;
                                b.keepalive = if secs == 0 { None } else { Some(secs) };
                            }
                        }
                        "allowed_ip" => {
                            b.allowed_ips.push(
                                AllowedIp::parse(v)
                                    .map_err(|e| format!("peer state {path}:{}: {e}", idx + 1))?,
                            );
                        }
                        _ => {}
                    }
                } else {
                    match k {
                        "version" => {
                            if v != "1" {
                                return Err(format!(
                                    "peer state {path}:{}: unsupported version {v:?}",
                                    idx + 1
                                ));
                            }
                        }
                        "removed" => out.removed.push(
                            crate::parse_key_base64(v)
                                .map_err(|e| format!("peer state {path}:{}: {e}", idx + 1))?,
                        ),
                        _ => {}
                    }
                }
            }
            flush(&mut current, &mut out)?;
            Ok(out)
        })();
        // `text` contains persisted PSKs; wipe it before returning.
        let mut text = text;
        text.zeroize();
        result
    }

    pub(super) fn format(&self) -> String {
        let mut out = String::from("version=1\n");
        for key in &self.removed {
            out.push_str(&format!("removed={}\n", crate::encode_key_base64(key)));
        }
        for peer in &self.overrides {
            out.push_str("[Peer]\n");
            out.push_str(&format!(
                "public_key={}\n",
                crate::encode_key_base64(&peer.public_key)
            ));
            out.push_str(&format!(
                "preshared_key={}\n",
                peer.preshared_key
                    .map(|k| crate::encode_key_base64(&k))
                    .unwrap_or_default()
            ));
            out.push_str(&format!(
                "endpoint={}\n",
                peer.endpoint.map(|e| e.to_string()).unwrap_or_default()
            ));
            out.push_str(&format!(
                "persistent_keepalive={}\n",
                peer.persistent_keepalive_secs
                    .map(|s| s.to_string())
                    .unwrap_or_default()
            ));
            for net in &peer.allowed_ips {
                out.push_str(&format!("allowed_ip={net}\n"));
            }
        }
        out
    }

    pub(super) fn write_atomic(&self, path: &str) -> Result<(), String> {
        let p = Path::new(path);
        if let Some(parent) = p.parent() {
            if !parent.as_os_str().is_empty() {
                if !parent.exists() {
                    let mut builder = std::fs::DirBuilder::new();
                    builder.recursive(true).mode(0o700);
                    builder
                        .create(parent)
                        .map_err(|e| format!("create peer state dir {}: {e}", parent.display()))?;
                    std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))
                        .map_err(|e| format!("chmod peer state dir {}: {e}", parent.display()))?;
                } else {
                    let meta = std::fs::metadata(parent)
                        .map_err(|e| format!("stat peer state dir {}: {e}", parent.display()))?;
                    if !meta.is_dir() {
                        return Err(format!(
                            "peer state path {} is not a directory",
                            parent.display()
                        ));
                    }
                    let euid = unsafe { libc::geteuid() };
                    if meta.uid() != euid {
                        return Err(format!(
                            "peer state dir {} is owned by uid {} (expected {euid})",
                            parent.display(),
                            meta.uid()
                        ));
                    }
                    if meta.permissions().mode() & 0o077 != 0 {
                        return Err(format!(
                            "peer state dir {} is accessible by group/other; chmod 700 it or set WG_STATE_DIR to a private directory",
                            parent.display()
                        ));
                    }
                }
            }
        }
        if let Ok(meta) = std::fs::symlink_metadata(path) {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(format!(
                    "peer state {path} must be a regular file (not a symlink)"
                ));
            }
        }
        use std::sync::atomic::{AtomicU64, Ordering};
        static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
        let tmp = format!(
            "{path}.tmp.{}.{}",
            std::process::id(),
            TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        );
        let data = Zeroizing::new(self.format());
        let res = (|| -> std::io::Result<()> {
            let mut f = OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&tmp)?;
            f.write_all(data.as_bytes())?;
            f.sync_all()?;
            std::fs::rename(&tmp, path)?;
            // Best-effort directory fsync so the rename is durable across a
            // power loss, not only across a process crash.
            if let Some(parent) = p.parent() {
                if let Ok(dir) = File::open(parent) {
                    let _ = dir.sync_all();
                }
            }
            Ok(())
        })();
        if res.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        res.map_err(|e| format!("write peer state {path}: {e}"))
    }
}

pub(super) fn compute_persistent_delta(
    base: &HashMap<Key32, PeerEntry>,
    staged: &DynamicState,
) -> PersistentPeers {
    let active: Vec<PeerEntry> = staged.peers.iter().flatten().cloned().collect();
    let active_keys: HashSet<Key32> = active.iter().map(|p| p.public_key).collect();
    let mut removed: Vec<Key32> = base
        .keys()
        .filter(|k| !active_keys.contains(*k))
        .copied()
        .collect();
    removed.sort();
    let mut overrides: Vec<PeerEntry> = active
        .into_iter()
        .filter(|p| base.get(&p.public_key) != Some(p))
        .collect();
    overrides.sort_by_key(|p| p.public_key);
    PersistentPeers { removed, overrides }
}

pub(super) fn merge_config_with_persisted(
    base_entries: Vec<PeerEntry>,
    persisted: &PersistentPeers,
) -> Vec<PeerEntry> {
    let removed: HashSet<Key32> = persisted.removed.iter().copied().collect();
    let mut entries: Vec<PeerEntry> = base_entries
        .into_iter()
        .filter(|p| !removed.contains(&p.public_key))
        .collect();
    for over in &persisted.overrides {
        if removed.contains(&over.public_key) {
            continue;
        }
        if let Some(existing) = entries.iter_mut().find(|p| p.public_key == over.public_key) {
            *existing = over.clone();
        } else {
            entries.push(over.clone());
        }
    }
    entries
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

fn hex_encode_secret(bytes: &[u8]) -> Zeroizing<String> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = Zeroizing::new(String::with_capacity(bytes.len() * 2));
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        return Err("odd hex length".to_string());
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    let val = |c: u8| -> Result<u8, String> {
        match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            b'A'..=b'F' => Ok(c - b'A' + 10),
            _ => Err("invalid hex".to_string()),
        }
    };
    let mut i = 0;
    while i < s.len() {
        out.push((val(bytes[i])? << 4) | val(bytes[i + 1])?);
        i += 2;
    }
    Ok(out)
}

fn decode_key_hex(s: &str) -> Result<Key32, String> {
    let mut v = hex_decode(s)?;
    if v.len() != 32 {
        v.zeroize();
        return Err("key must be 32 bytes".to_string());
    }
    let mut k = [0u8; 32];
    k.copy_from_slice(&v);
    v.zeroize();
    Ok(k)
}

fn parse_uapi_bool(v: &str) -> bool {
    v == "true" || v == "1"
}

pub(super) fn runtime_peer_from_entry(entry: &PeerEntry) -> RuntimePeer {
    RuntimePeer {
        public_key: entry.public_key,
        preshared_key: entry.preshared_key,
        endpoint: entry.endpoint,
        allowed_ips: entry.allowed_ips.clone(),
        persistent_keepalive_secs: entry.persistent_keepalive_secs,
    }
}

#[derive(Default)]
struct UapiPeerBuilder {
    public_key: Option<Key32>,
    preshared_key: Option<Key32>,
    preshared_key_set: bool,
    endpoint: Option<SocketAddr>,
    endpoint_set: bool,
    allowed_ips: Vec<AllowedIp>,
    replace_allowed_ips: bool,
    keepalive: Option<u16>,
    keepalive_set: bool,
    remove: bool,
}

impl Drop for UapiPeerBuilder {
    fn drop(&mut self) {
        if let Some(psk) = self.preshared_key.as_mut() {
            psk.zeroize();
        }
    }
}

#[derive(Clone)]
pub(super) struct UapiContext {
    pub(super) state: Arc<RwLock<DynamicState>>,
    pub(super) shard_senders: Vec<SyncSender<ShardTask>>,
    pub(super) analytics: AnalyticsHandle,
    pub(super) metrics: Arc<PeerMetricsStore>,
    pub(super) workers: usize,
    pub(super) local_private: Key32,
    pub(super) listen_port: u16,
    pub(super) op_lock: Arc<Mutex<()>>,
    pub(super) persist_path: Option<String>,
    pub(super) base_peers: Arc<HashMap<Key32, PeerEntry>>,
}

impl Drop for UapiContext {
    fn drop(&mut self) {
        self.local_private.zeroize();
    }
}

fn send_shard_task(
    tx: &SyncSender<ShardTask>,
    mut task: ShardTask,
    deadline: Instant,
) -> Result<(), String> {
    loop {
        match tx.try_send(task) {
            Ok(()) => return Ok(()),
            Err(TrySendError::Full(returned)) => {
                task = returned;
                if Instant::now() >= deadline {
                    return Err("shard task queue timeout".to_string());
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(TrySendError::Disconnected(_)) => {
                return Err("shard task channel closed".to_string());
            }
        }
    }
}

impl UapiContext {
    /// Flush all shard task queues and wait until prior peer operations have
    /// been applied by every shard engine.
    fn sync_shards(&self) -> Result<(), String> {
        self.sync_shards_with_timeout(Duration::from_secs(2))
    }

    fn sync_shards_with_timeout(&self, timeout: Duration) -> Result<(), String> {
        let deadline = Instant::now() + timeout;
        let mut acks = Vec::new();
        for tx in &self.shard_senders {
            let (ack_tx, ack_rx) = mpsc::sync_channel(1);
            send_shard_task(tx, ShardTask::Barrier { reply: ack_tx }, deadline)?;
            acks.push(ack_rx);
        }
        for ack in acks {
            let remaining = deadline.saturating_duration_since(Instant::now());
            match ack.recv_timeout(remaining) {
                Ok(()) => {}
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    return Err("shard barrier timeout".to_string());
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err("shard barrier disconnected".to_string());
                }
            }
        }
        Ok(())
    }

    fn send_task_to_shard(
        &self,
        shard: usize,
        task: ShardTask,
        timeout: Duration,
    ) -> Result<(), String> {
        let tx = self
            .shard_senders
            .get(shard)
            .ok_or_else(|| format!("shard {shard} sender missing"))?;
        send_shard_task(tx, task, Instant::now() + timeout)
    }

    /// Enqueue planned shard operations, wait for all shards to apply them and
    /// roll back already-enqueued operations if any step fails. The caller has
    /// not published the new DynamicState yet, so UAPI state remains unchanged
    /// on error.
    fn send_planned_and_sync(&self, planned: Vec<(ShardTask, ShardTask)>) -> Result<(), String> {
        let mut sent_inverses: Vec<(usize, ShardTask)> = Vec::new();
        let mut failure: Option<String> = None;
        for (task, inverse) in planned {
            let gid = shard_task_global_id(&task);
            let shard = gid % self.workers;
            match self.send_task_to_shard(shard, task, Duration::from_secs(2)) {
                Ok(()) => sent_inverses.push((shard, inverse)),
                Err(e) => {
                    failure = Some(e);
                    break;
                }
            }
        }
        if failure.is_none() {
            if let Err(e) = self.sync_shards() {
                failure = Some(e);
            }
        }
        if let Some(e) = failure {
            // Compensate for shards that may have applied a partially enqueued
            // transaction, then flush them with a barrier so inverse tasks are
            // applied before we return the error to the caller.
            let mut inverse_ok = true;
            for (shard, inverse) in sent_inverses.into_iter().rev() {
                if self
                    .send_task_to_shard(shard, inverse, Duration::from_secs(2))
                    .is_err()
                {
                    inverse_ok = false;
                }
            }
            if inverse_ok {
                let _ = self.sync_shards_with_timeout(Duration::from_secs(2));
            }
            return Err(e);
        }
        Ok(())
    }

    fn stage_remove(staged: &mut DynamicState, public_key: &Key32) -> Option<(usize, PeerEntry)> {
        let gid = staged.peer_owner.remove(public_key)?;
        let entry = staged.peers.get_mut(gid).and_then(|p| p.take())?;
        for net in &entry.allowed_ips {
            staged.route_table.remove(net, gid);
        }
        staged.free_gids.push(gid);
        Some((gid, entry))
    }

    fn push_stolen_owner_task(
        stolen: Option<(usize, PeerEntry, PeerEntry)>,
        planned: &mut Vec<(ShardTask, ShardTask)>,
    ) {
        if let Some((owner, old_owner, new_owner)) = stolen {
            planned.push((
                ShardTask::UpdatePeer {
                    global_id: owner,
                    peer: runtime_peer_from_entry(&new_owner),
                },
                ShardTask::UpdatePeer {
                    global_id: owner,
                    peer: runtime_peer_from_entry(&old_owner),
                },
            ));
        }
    }

    fn stage_add(
        staged: &mut DynamicState,
        entry: PeerEntry,
        planned: &mut Vec<(ShardTask, ShardTask)>,
    ) -> Result<usize, String> {
        let pubkey = entry.public_key;
        if staged.peer_owner.contains_key(&pubkey) {
            return Err("peer already exists".to_string());
        }
        let gid = if let Some(gid) = staged.free_gids.pop() {
            gid
        } else {
            let gid = staged.peers.len();
            staged.peers.push(None);
            gid
        };
        staged.peer_owner.insert(pubkey, gid);
        staged.peers[gid] = Some(entry.clone());
        for net in &entry.allowed_ips {
            let stolen = staged.claim_route(net, gid);
            Self::push_stolen_owner_task(stolen, planned);
        }
        let task = ShardTask::AddPeer {
            global_id: gid,
            peer: runtime_peer_from_entry(&entry),
        };
        let inverse = ShardTask::RemovePeer { global_id: gid };
        planned.push((task, inverse));
        Ok(gid)
    }

    fn stage_update(
        staged: &mut DynamicState,
        global_id: usize,
        old: &PeerEntry,
        entry: PeerEntry,
        planned: &mut Vec<(ShardTask, ShardTask)>,
    ) -> Result<(), String> {
        let current = staged
            .peers
            .get(global_id)
            .and_then(|p| p.as_ref())
            .ok_or_else(|| "peer disappeared".to_string())?;
        if current.public_key != entry.public_key || current.public_key != old.public_key {
            return Err("peer public key changed during update".to_string());
        }
        for net in &old.allowed_ips {
            staged.route_table.remove(net, global_id);
        }
        staged.peer_owner.insert(entry.public_key, global_id);
        staged.peers[global_id] = Some(entry.clone());
        for net in &entry.allowed_ips {
            let stolen = staged.claim_route(net, global_id);
            Self::push_stolen_owner_task(stolen, planned);
        }
        let task = ShardTask::UpdatePeer {
            global_id,
            peer: runtime_peer_from_entry(&entry),
        };
        let inverse = ShardTask::UpdatePeer {
            global_id,
            peer: runtime_peer_from_entry(old),
        };
        planned.push((task, inverse));
        Ok(())
    }

    fn commit_peer_changes(
        &self,
        staged: DynamicState,
        removed_gids: &[usize],
        added_gids: &[(usize, Key32)],
    ) -> Result<(), String> {
        let persist_err = if let Some(path) = &self.persist_path {
            let delta = compute_persistent_delta(&self.base_peers, &staged);
            delta.write_atomic(path).err()
        } else {
            None
        };
        {
            let mut st = self
                .state
                .write()
                .map_err(|_| "state lock poisoned".to_string())?;
            *st = staged;
        }
        if let Some(err) = persist_err {
            super::log::event("error", "peer_state_persist_failed", "\"errno\":-1");
            super::log::event(
                "warn",
                "peer_state_persist_detail",
                &format!("\"error\":\"{}\"", super::log::json_escape(&err)),
            );
        }
        for gid in removed_gids {
            self.metrics.remove(*gid);
        }
        for (gid, _) in added_gids {
            self.metrics.insert(*gid, UapiPeerMetrics::default());
        }
        for gid in removed_gids {
            self.analytics.remove_peer_key(*gid);
        }
        for (gid, pk) in added_gids {
            self.analytics
                .set_peer_key(*gid, crate::encode_key_base64(pk));
        }
        Ok(())
    }

    fn handle_get(&self) -> Result<String, String> {
        let st = self
            .state
            .read()
            .map_err(|_| "state lock poisoned".to_string())?;
        let mut out = String::new();
        out.push_str(&format!(
            "private_key={}\n",
            &*hex_encode_secret(&self.local_private)
        ));
        out.push_str(&format!("listen_port={}\n", self.listen_port));
        out.push_str("fwmark=0\n");
        for (gid, peer) in st.peers.iter().enumerate() {
            let Some(peer) = peer else {
                continue;
            };
            let m = self.metrics.get(gid);
            out.push_str(&format!("public_key={}\n", hex_encode(&peer.public_key)));
            let mut psk = peer.preshared_key.unwrap_or([0u8; 32]);
            out.push_str(&format!("preshared_key={}\n", &*hex_encode_secret(&psk)));
            psk.zeroize();
            if let Some(ep) = peer.endpoint {
                out.push_str(&format!("endpoint={ep}\n"));
            }
            for net in &peer.allowed_ips {
                out.push_str(&format!("allowed_ip={net}\n"));
            }
            out.push_str(&format!(
                "persistent_keepalive_interval={}\n",
                peer.persistent_keepalive_secs.unwrap_or(0)
            ));
            let (sec, nsec) = match m.last_handshake_unix_ms {
                Some(ms) => (ms / 1000, (ms % 1000) * 1_000_000),
                None => (0, 0),
            };
            out.push_str(&format!(
                "last_handshake_time_sec={sec}\nlast_handshake_time_nsec={nsec}\n"
            ));
            out.push_str(&format!(
                "rx_bytes={}\ntx_bytes={}\n",
                m.rx_bytes, m.tx_bytes
            ));
        }
        out.push_str("errno=0\n\n");
        Ok(out)
    }

    fn handle_set(&self, lines: &[String]) -> Result<(), String> {
        let _op_guard = self
            .op_lock
            .lock()
            .map_err(|_| "UAPI operation lock poisoned".to_string())?;
        let mut replace_peers = false;
        let mut current: Option<UapiPeerBuilder> = None;
        let mut ops: Vec<UapiPeerBuilder> = Vec::new();
        let flush = |cur: &mut Option<UapiPeerBuilder>,
                     ops: &mut Vec<UapiPeerBuilder>|
         -> Result<(), String> {
            if let Some(b) = cur.take() {
                if b.public_key.is_none() {
                    return Err("public_key missing in peer block".to_string());
                }
                ops.push(b);
            }
            Ok(())
        };
        for line in lines {
            let Some((key, value)) = line.split_once('=') else {
                return Err(format!("malformed UAPI line: {line}"));
            };
            let value = value.trim();
            match key.trim() {
                "private_key" => {
                    let k = Zeroizing::new(decode_key_hex(value)?);
                    if *k != self.local_private {
                        return Err("private_key cannot be changed at runtime".to_string());
                    }
                }
                "listen_port" => {
                    let port: u16 = value.parse().map_err(|_| "bad listen_port".to_string())?;
                    if port != self.listen_port {
                        return Err("listen_port cannot be changed at runtime".to_string());
                    }
                }
                "fwmark" => {
                    let mark: u32 = value.parse().map_err(|_| "bad fwmark".to_string())?;
                    if mark != 0 {
                        return Err("fwmark is not supported at runtime".to_string());
                    }
                }
                "protocol_version" => {
                    if value != "1" {
                        return Err(format!("unsupported protocol_version: {value}"));
                    }
                }
                "update_only" => {
                    // Standard wg tooling may send update_only=false; true is
                    // not implemented and must not be silently ignored.
                    if parse_uapi_bool(value) {
                        return Err("update_only is not supported at runtime".to_string());
                    }
                }
                "replace_peers" => {
                    replace_peers = parse_uapi_bool(value);
                }
                "public_key" => {
                    flush(&mut current, &mut ops)?;
                    let k = decode_key_hex(value)?;
                    current = Some(UapiPeerBuilder {
                        public_key: Some(k),
                        preshared_key: None,
                        preshared_key_set: false,
                        endpoint: None,
                        endpoint_set: false,
                        allowed_ips: Vec::new(),
                        replace_allowed_ips: false,
                        keepalive: None,
                        keepalive_set: false,
                        remove: false,
                    });
                }
                "preshared_key" => {
                    let b = current.as_mut().ok_or("preshared_key without public_key")?;
                    let k = decode_key_hex(value)?;
                    b.preshared_key_set = true;
                    b.preshared_key = if k == [0u8; 32] { None } else { Some(k) };
                }
                "endpoint" => {
                    let b = current.as_mut().ok_or("endpoint without public_key")?;
                    b.endpoint_set = true;
                    b.endpoint = if value.is_empty() {
                        None
                    } else {
                        Some(value.parse().map_err(|e| format!("bad endpoint: {e}"))?)
                    };
                }
                "allowed_ip" => {
                    let b = current.as_mut().ok_or("allowed_ip without public_key")?;
                    b.allowed_ips.push(AllowedIp::parse(value)?);
                }
                "replace_allowed_ips" => {
                    let b = current
                        .as_mut()
                        .ok_or("replace_allowed_ips without public_key")?;
                    b.replace_allowed_ips = parse_uapi_bool(value);
                }
                "persistent_keepalive_interval" => {
                    let b = current.as_mut().ok_or("keepalive without public_key")?;
                    let secs: u16 = value.parse().map_err(|_| "bad keepalive".to_string())?;
                    b.keepalive_set = true;
                    b.keepalive = if secs == 0 { None } else { Some(secs) };
                }
                "remove" => {
                    let b = current.as_mut().ok_or("remove without public_key")?;
                    b.remove = parse_uapi_bool(value);
                }
                other => return Err(format!("unsupported UAPI key: {other}")),
            }
        }
        flush(&mut current, &mut ops)?;

        let mut staged = {
            let st = self
                .state
                .read()
                .map_err(|_| "state lock poisoned".to_string())?;
            st.clone()
        };
        let mut planned: Vec<(ShardTask, ShardTask)> = Vec::new();
        let mut removed_gids: Vec<usize> = Vec::new();
        let mut added_gids: Vec<(usize, Key32)> = Vec::new();

        if replace_peers {
            let mut entries = Vec::new();
            let mut seen = std::collections::HashSet::new();
            for mut b in ops {
                if b.remove {
                    continue;
                }
                let pk = b.public_key.ok_or("public_key missing")?;
                if !seen.insert(pk) {
                    return Err("duplicate public_key in replace_peers".to_string());
                }
                entries.push(PeerEntry {
                    public_key: pk,
                    preshared_key: b.preshared_key,
                    endpoint: b.endpoint,
                    allowed_ips: std::mem::take(&mut b.allowed_ips),
                    persistent_keepalive_secs: b.keepalive,
                });
            }
            let old_entries: Vec<(usize, PeerEntry)> = staged
                .peers
                .iter()
                .enumerate()
                .filter_map(|(gid, p)| p.as_ref().map(|e| (gid, e.clone())))
                .collect();
            for p in staged.peers.iter_mut() {
                *p = None;
            }
            staged.route_table = RouteTable::new();
            staged.peer_owner.clear();
            staged.free_gids = (0..staged.peers.len()).collect();
            for (gid, entry) in &old_entries {
                let inverse = ShardTask::AddPeer {
                    global_id: *gid,
                    peer: runtime_peer_from_entry(entry),
                };
                planned.push((ShardTask::RemovePeer { global_id: *gid }, inverse));
                removed_gids.push(*gid);
            }
            for entry in entries {
                let gid = Self::stage_add(&mut staged, entry.clone(), &mut planned)?;
                added_gids.push((gid, entry.public_key));
            }
        } else {
            for mut b in ops {
                let pubkey = b.public_key.ok_or("public_key missing")?;
                if b.remove {
                    if let Some((gid, old)) = Self::stage_remove(&mut staged, &pubkey) {
                        let task = ShardTask::RemovePeer { global_id: gid };
                        let inverse = ShardTask::AddPeer {
                            global_id: gid,
                            peer: runtime_peer_from_entry(&old),
                        };
                        planned.push((task, inverse));
                        removed_gids.push(gid);
                    }
                    continue;
                }
                let existing = staged.peer_owner.get(&pubkey).copied().and_then(|gid| {
                    staged
                        .peers
                        .get(gid)
                        .and_then(|p| p.as_ref())
                        .cloned()
                        .map(|entry| (gid, entry))
                });
                if let Some((gid, old)) = existing {
                    let incoming_allowed = std::mem::take(&mut b.allowed_ips);
                    let mut allowed_ips = if b.replace_allowed_ips {
                        Vec::new()
                    } else {
                        old.allowed_ips.clone()
                    };
                    if b.replace_allowed_ips {
                        allowed_ips = incoming_allowed;
                    } else {
                        for net in incoming_allowed {
                            if !allowed_ips.iter().any(|existing_net| existing_net == &net) {
                                allowed_ips.push(net);
                            }
                        }
                    }
                    let entry = PeerEntry {
                        public_key: pubkey,
                        preshared_key: if b.preshared_key_set {
                            b.preshared_key
                        } else {
                            old.preshared_key
                        },
                        endpoint: if b.endpoint_set {
                            b.endpoint
                        } else {
                            old.endpoint
                        },
                        allowed_ips,
                        persistent_keepalive_secs: if b.keepalive_set {
                            b.keepalive
                        } else {
                            old.persistent_keepalive_secs
                        },
                    };
                    Self::stage_update(&mut staged, gid, &old, entry, &mut planned)?;
                } else {
                    let entry = PeerEntry {
                        public_key: pubkey,
                        preshared_key: b.preshared_key,
                        endpoint: b.endpoint,
                        allowed_ips: std::mem::take(&mut b.allowed_ips),
                        persistent_keepalive_secs: b.keepalive,
                    };
                    let gid = Self::stage_add(&mut staged, entry, &mut planned)?;
                    added_gids.push((gid, pubkey));
                }
            }
        }

        if planned.is_empty() {
            return Ok(());
        }
        self.send_planned_and_sync(planned)?;
        self.commit_peer_changes(staged, &removed_gids, &added_gids)
    }
}

fn shard_task_global_id(task: &ShardTask) -> usize {
    match task {
        ShardTask::AddPeer { global_id, .. }
        | ShardTask::UpdatePeer { global_id, .. }
        | ShardTask::RemovePeer { global_id } => *global_id,
        _ => 0,
    }
}

const MAX_UAPI_LINE_BYTES: usize = 64 * 1024;
const MAX_UAPI_TOTAL_BYTES: usize = 128 * 1024 * 1024;
const MAX_UAPI_LINES: usize = 4_000_000;
const UAPI_CONN_DEADLINE: Duration = Duration::from_secs(30);

fn read_bounded_line(
    reader: &mut BufReader<std::os::unix::net::UnixStream>,
    max_line: usize,
) -> io::Result<Option<Vec<u8>>> {
    let mut out = Vec::new();
    loop {
        let (consume, done) = {
            let buf = reader.fill_buf()?;
            if buf.is_empty() {
                return Ok(if out.is_empty() { None } else { Some(out) });
            }
            if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                if out.len().saturating_add(pos) > max_line {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "UAPI line too long",
                    ));
                }
                out.extend_from_slice(&buf[..pos]);
                (pos + 1, true)
            } else {
                if out.len().saturating_add(buf.len()) > max_line {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "UAPI line too long",
                    ));
                }
                out.extend_from_slice(buf);
                (buf.len(), false)
            }
        };
        reader.consume(consume);
        if done {
            return Ok(Some(out));
        }
    }
}

fn read_uapi_line(
    stream: &UnixStream,
    reader: &mut BufReader<UnixStream>,
    deadline: Instant,
    total_bytes: &mut usize,
) -> io::Result<Option<String>> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(io::Error::new(io::ErrorKind::TimedOut, "UAPI deadline"));
    }
    let _ = stream.set_read_timeout(Some(remaining.min(Duration::from_millis(750))));
    let Some(bytes) = read_bounded_line(reader, MAX_UAPI_LINE_BYTES)? else {
        return Ok(None);
    };
    *total_bytes = total_bytes.saturating_add(bytes.len());
    if *total_bytes > MAX_UAPI_TOTAL_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "UAPI request too large",
        ));
    }
    let text = String::from_utf8(bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UAPI UTF-8"))?;
    Ok(Some(text))
}

fn handle_uapi_conn(stream: &mut std::os::unix::net::UnixStream, ctx: &UapiContext) {
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let clone = match stream.try_clone() {
        Ok(c) => c,
        Err(_) => return,
    };
    let mut reader = BufReader::new(clone);
    let deadline = Instant::now() + UAPI_CONN_DEADLINE;
    let mut total_bytes = 0usize;
    let Some(first_raw) = read_uapi_line(stream, &mut reader, deadline, &mut total_bytes)
        .ok()
        .flatten()
    else {
        return;
    };
    let first = first_raw.trim();
    let mut lines = Vec::new();
    loop {
        let line = match read_uapi_line(stream, &mut reader, deadline, &mut total_bytes) {
            Ok(Some(line)) => line,
            Ok(None) => break,
            Err(_) => return,
        };
        let t = line.trim();
        if t.is_empty() {
            break;
        }
        if lines.len() >= MAX_UAPI_LINES {
            return;
        }
        lines.push(t.to_string());
    }
    let response = match first {
        "get=1" => match ctx.handle_get() {
            Ok(s) => s,
            Err(e) => {
                super::log::event("error", "uapi_get_failed", "\"errno\":-1");
                format!("errno=-1\n\n# {e}\n\n")
            }
        },
        "set=1" => match ctx.handle_set(&lines) {
            Ok(()) => "errno=0\n\n".to_string(),
            Err(e) => {
                super::log::event("error", "uapi_set_failed", "\"errno\":-1");
                format!("errno=-1\n\n# {e}\n\n")
            }
        },
        _ => {
            super::log::event("warn", "uapi_unknown_command", "\"errno\":-1");
            "errno=-1\n\n".to_string()
        }
    };
    let mut response = response;
    let _ = stream.write_all(response.as_bytes());
    let _ = stream.flush();
    response.zeroize();
}

pub(super) fn spawn_uapi(
    path: String,
    ctx: UapiContext,
    stop_uapi: Arc<AtomicBool>,
    runtime_stop: Arc<AtomicBool>,
    panicked: Arc<AtomicBool>,
) -> Result<JoinHandle<()>, String> {
    if let Some(parent) = Path::new(&path).parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("create UAPI dir {}: {e}", parent.display()))?;
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))
                .map_err(|e| format!("chmod UAPI dir {}: {e}", parent.display()))?;
        }
    }
    if Path::new(&path).exists() {
        if UnixStream::connect(&path).is_ok() {
            return Err(format!("UAPI socket {path} is already in use"));
        }
        let _ = std::fs::remove_file(&path);
    }
    let listener = UnixListener::bind(&path).map_err(|e| format!("bind UAPI {path}: {e}"))?;
    if let Err(e) = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)) {
        let _ = std::fs::remove_file(&path);
        return Err(format!("chmod UAPI {path}: {e}"));
    }
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("UAPI nonblocking: {e}"))?;
    let path_for_thread = path.clone();
    let ctx = Arc::new(ctx);
    let handle = thread::spawn(move || {
        let guard = catch_unwind(AssertUnwindSafe(|| {
            const MAX_UAPI_CONNS: usize = 16;
            let mut handlers: Vec<JoinHandle<()>> = Vec::new();
            let listener_fd = listener.as_raw_fd();
            while !stop_uapi.load(Ordering::Relaxed) {
                let mut pfd = libc::pollfd {
                    fd: listener_fd,
                    events: libc::POLLIN,
                    revents: 0,
                };
                let ready = unsafe { libc::poll(&mut pfd, 1, 100) };
                if ready < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    break;
                }
                if ready == 0 {
                    continue;
                }
                let mut i = 0;
                while i < handlers.len() {
                    if handlers[i].is_finished() {
                        let h = handlers.swap_remove(i);
                        let _ = h.join();
                    } else {
                        i += 1;
                    }
                }
                loop {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let mut i = 0;
                            while i < handlers.len() {
                                if handlers[i].is_finished() {
                                    let h = handlers.swap_remove(i);
                                    let _ = h.join();
                                } else {
                                    i += 1;
                                }
                            }
                            if handlers.len() >= MAX_UAPI_CONNS {
                                let _ =
                                    stream.write_all(b"errno=-1\n\n# too many UAPI clients\n\n");
                                continue;
                            }
                            let ctx = ctx.clone();
                            if let Ok(h) = thread::Builder::new()
                                .name("wg-uapi-client".to_string())
                                .spawn(move || {
                                    handle_uapi_conn(&mut stream, &ctx);
                                })
                            {
                                handlers.push(h);
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(_) => break,
                    }
                }
            }
            for h in handlers {
                let _ = h.join();
            }
            let _ = std::fs::remove_file(&path_for_thread);
        }));
        if guard.is_err() {
            super::log::event("error", "worker_panicked", "\"worker\":\"wg-uapi\"");
            panicked.store(true, std::sync::atomic::Ordering::SeqCst);
            runtime_stop.store(true, std::sync::atomic::Ordering::SeqCst);
            ctx.analytics.set_ready(false);
        }
    });
    Ok(handle)
}

pub(super) enum ShardTask {
    Udp {
        src: SocketAddr,
        data: Vec<u8>,
    },
    PreparedInit {
        src: SocketAddr,
        data: Vec<u8>,
        rstate: ResponderState,
    },
    Tun {
        packet: Vec<u8>,
    },
    AddPeer {
        global_id: usize,
        peer: RuntimePeer,
    },
    UpdatePeer {
        global_id: usize,
        peer: RuntimePeer,
    },
    RemovePeer {
        global_id: usize,
    },
    Barrier {
        reply: SyncSender<()>,
    },
    Shutdown,
}

#[cfg(test)]
mod uapi_tests {
    use super::*;
    use crate::constants::SHARD_TASK_QUEUE_CAPACITY;
    use crate::ipnet::RouteTable;
    use crate::runtime::network::sanitize_ifname;
    use std::sync::mpsc;

    fn key_hex(byte: u8) -> String {
        hex_encode(&[byte; 32])
    }

    fn test_uapi_context() -> UapiContext {
        let state = Arc::new(RwLock::new(DynamicState {
            route_table: RouteTable::new(),
            peer_owner: HashMap::new(),
            peers: Vec::new(),
            free_gids: Vec::new(),
        }));
        let (tx, rx) = mpsc::sync_channel(SHARD_TASK_QUEUE_CAPACITY);
        std::thread::spawn(move || {
            while let Ok(task) = rx.recv() {
                if let ShardTask::Barrier { reply } = task {
                    let _ = reply.send(());
                }
            }
        });
        UapiContext {
            state,
            shard_senders: vec![tx],
            analytics: AnalyticsHandle::new(1, Vec::new()),
            metrics: Arc::new(PeerMetricsStore::new(1)),
            workers: 1,
            local_private: [7u8; 32],
            listen_port: 51820,
            op_lock: Arc::new(Mutex::new(())),
            persist_path: None,
            base_peers: Arc::new(HashMap::new()),
        }
    }

    fn lines(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn uapi_listen_port_is_read_only() {
        let ctx = test_uapi_context();
        let out = ctx.handle_get().unwrap();
        assert!(out.contains("listen_port=51820"));
        ctx.handle_set(&lines(&["listen_port=51820"])).unwrap();
        let err = ctx.handle_set(&lines(&["listen_port=51821"])).unwrap_err();
        assert!(err.contains("listen_port"));
        let same_key = hex_encode(&[7u8; 32]);
        ctx.handle_set(&lines(&[&format!("private_key={same_key}")]))
            .unwrap();
        let other_key = hex_encode(&[8u8; 32]);
        assert!(ctx
            .handle_set(&lines(&[&format!("private_key={other_key}")]))
            .is_err());
    }

    #[test]
    fn uapi_rejects_unsupported_global_keys_and_accepts_supported_ones() {
        let ctx = test_uapi_context();
        for bad in [
            "fwmark=1",
            "protocol_version=2",
            "update_only=true",
            "unknown_key=value",
        ] {
            let err = ctx.handle_set(&lines(&[bad])).unwrap_err();
            assert!(!err.is_empty(), "{bad} must be rejected");
        }
        ctx.handle_set(&lines(&[
            "fwmark=0",
            "protocol_version=1",
            "update_only=false",
        ]))
        .unwrap();
        assert!(ctx.handle_get().unwrap().contains("fwmark=0"));
    }

    #[test]
    fn persistent_state_path_is_namespaced_and_state_load_checks_permissions() {
        let path = persistent_state_path("wg0");
        assert!(path.ends_with(&format!(".{}.peers", netns_inode())));
        let dir = std::env::temp_dir().join(format!(
            "wg-peer-state-perm-{}-{}",
            std::process::id(),
            netns_inode()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let file = dir.join("wg0.peers");
        std::fs::write(&file, "version=1\n").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = PersistentPeers::load(file.to_str().unwrap()).err().unwrap();
        assert!(err.contains("chmod 600"), "{err}");
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(PersistentPeers::load(file.to_str().unwrap()).is_ok());
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let err = PersistentPeers::load(file.to_str().unwrap()).err().unwrap();
        assert!(err.contains("chmod 700"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn uapi_partial_update_preserves_unspecified_fields() {
        let ctx = test_uapi_context();
        let pk = key_hex(1);
        let psk = key_hex(2);
        ctx.handle_set(&lines(&[
            &format!("public_key={pk}"),
            &format!("preshared_key={psk}"),
            "endpoint=127.0.0.1:1111",
            "allowed_ip=10.0.0.1/32",
            "persistent_keepalive_interval=25",
        ]))
        .unwrap();
        let before = ctx.handle_get().unwrap();
        assert!(before.contains("endpoint=127.0.0.1:1111"));
        assert!(before.contains(&format!("preshared_key={psk}")));
        assert!(before.contains("allowed_ip=10.0.0.1/32"));
        assert!(before.contains("persistent_keepalive_interval=25"));

        // Partial update: replace only AllowedIPs; PSK/endpoint/keepalive stay.
        ctx.handle_set(&lines(&[
            &format!("public_key={pk}"),
            "allowed_ip=10.0.0.2/32",
            "replace_allowed_ips=true",
        ]))
        .unwrap();
        let after = ctx.handle_get().unwrap();
        assert!(after.contains("endpoint=127.0.0.1:1111"));
        assert!(after.contains(&format!("preshared_key={psk}")));
        assert!(after.contains("persistent_keepalive_interval=25"));
        assert!(after.contains("allowed_ip=10.0.0.2/32"));
        assert!(!after.contains("allowed_ip=10.0.0.1/32"));

        // Without replace_allowed_ips, a new prefix is appended.
        ctx.handle_set(&lines(&[
            &format!("public_key={pk}"),
            "allowed_ip=10.0.0.3/32",
        ]))
        .unwrap();
        let merged = ctx.handle_get().unwrap();
        assert!(merged.contains("allowed_ip=10.0.0.2/32"));
        assert!(merged.contains("allowed_ip=10.0.0.3/32"));

        // Endpoint can be cleared explicitly.
        ctx.handle_set(&lines(&[&format!("public_key={pk}"), "endpoint="]))
            .unwrap();
        assert!(!ctx.handle_get().unwrap().contains("endpoint="));
    }

    #[test]
    fn uapi_replace_peers_is_single_state_update() {
        let ctx = test_uapi_context();
        let pk1 = key_hex(1);
        let pk2 = key_hex(2);
        ctx.handle_set(&lines(&[
            &format!("public_key={pk1}"),
            "allowed_ip=10.0.0.1/32",
        ]))
        .unwrap();
        ctx.handle_set(&lines(&[
            "replace_peers=true",
            &format!("public_key={pk2}"),
            "allowed_ip=10.0.0.2/32",
        ]))
        .unwrap();
        let out = ctx.handle_get().unwrap();
        assert!(!out.contains(&pk1));
        assert!(out.contains(&pk2));
        assert_eq!(ctx.analytics.peer_count(), 1);
        let st = ctx.state.read().unwrap();
        assert_eq!(st.peer_owner.len(), 1);
        assert_eq!(st.peers.iter().flatten().count(), 1);
    }

    #[test]
    fn uapi_peer_churn_reuses_slots_and_bounds_state() {
        let ctx = test_uapi_context();
        for i in 1..=100u8 {
            let pk = key_hex(i);
            ctx.handle_set(&lines(&[
                &format!("public_key={pk}"),
                &format!("allowed_ip=10.0.0.{i}/32"),
            ]))
            .unwrap();
            ctx.handle_set(&lines(&[&format!("public_key={pk}"), "remove=true"]))
                .unwrap();
        }
        {
            let st = ctx.state.read().unwrap();
            assert_eq!(st.peers.len(), 1);
            assert!(st.peer_owner.is_empty());
            assert_eq!(st.free_gids.len(), 1);
        }
        assert_eq!(ctx.analytics.peer_count(), 0);
        assert_eq!(ctx.metrics.len(), 0);

        let pk1 = key_hex(11);
        let pk2 = key_hex(22);
        for i in 0..100u8 {
            let (pk, ip) = if i % 2 == 0 {
                (&pk1, "10.0.0.11/32")
            } else {
                (&pk2, "10.0.0.22/32")
            };
            ctx.handle_set(&lines(&[
                "replace_peers=true",
                &format!("public_key={pk}"),
                &format!("allowed_ip={ip}"),
            ]))
            .unwrap();
        }
        let st = ctx.state.read().unwrap();
        assert_eq!(st.peers.len(), 1);
        assert_eq!(st.peer_owner.len(), 1);
        assert_eq!(st.peers.iter().flatten().count(), 1);
        assert_eq!(ctx.analytics.peer_count(), 1);
        assert_eq!(ctx.metrics.len(), 1);
    }

    #[test]
    fn uapi_get_reports_real_peer_metrics() {
        let ctx = test_uapi_context();
        let pk = key_hex(3);
        ctx.handle_set(&lines(&[
            &format!("public_key={pk}"),
            "allowed_ip=10.0.0.1/32",
        ]))
        .unwrap();
        let gid = *ctx
            .state
            .read()
            .unwrap()
            .peer_owner
            .values()
            .next()
            .unwrap();
        ctx.metrics.insert(
            gid,
            UapiPeerMetrics {
                last_handshake_unix_ms: Some(1_700_000_000_123),
                tx_bytes: 1234,
                rx_bytes: 5678,
            },
        );
        let out = ctx.handle_get().unwrap();
        assert!(out.contains("last_handshake_time_sec=1700000000"));
        assert!(out.contains("last_handshake_time_nsec=123000000"));
        assert!(out.contains("rx_bytes=5678"));
        assert!(out.contains("tx_bytes=1234"));
    }

    #[test]
    fn analytics_handle_is_sparse_and_handles_dynamic_peers() {
        let handle = AnalyticsHandle::new(4, vec!["k0".into(), "k1".into()]);
        assert_eq!(handle.peer_count(), 2);
        handle.add_peer_key("k2".into());
        assert_eq!(handle.peer_count(), 3);
        assert_eq!(handle.totals(), crate::tcp::TcpStats::default());
        handle.remove_peer_key(1);
        assert_eq!(handle.peer_count(), 2);
        let page = handle.json_page(0, 10, None);
        assert!(page.contains("\"total_peers\":2"));
        assert!(page.contains("\"peer\":0"));
        assert!(page.contains("\"peer\":2"));
        assert!(!page.contains("\"peer\":1"));
    }

    #[test]
    fn analytics_registry_can_be_reinitialized_after_startup_merge() {
        let handle = AnalyticsHandle::new(2, vec!["old0".into(), "old1".into()]);
        handle.initialize_peer_keys(vec!["new0".into(), "new1".into(), "new2".into()]);
        let page = handle.json_page(0, 10, None);
        assert!(page.contains("\"total_peers\":3"));
        assert!(page.contains("new2"));
        assert!(!page.contains("old0"));
        assert_eq!(handle.peer_count(), 3);
    }

    #[test]
    fn sanitize_ifname_namespaces_network_state() {
        assert_eq!(sanitize_ifname("wg0"), "wg0");
        assert_eq!(sanitize_ifname("wg-0"), "wg_2d0");
        assert_eq!(sanitize_ifname("wg_0"), "wg_5f0");
        assert_ne!(sanitize_ifname("wg-0"), sanitize_ifname("wg_0"));
    }

    #[test]
    fn uapi_bounded_line_accepts_normal_and_rejects_oversized_lines() {
        let (mut writer, stream) = UnixStream::pair().unwrap();
        writer.write_all(b"get=1\nnext\n").unwrap();
        let mut reader = BufReader::new(stream);
        assert_eq!(
            read_bounded_line(&mut reader, 16).unwrap().unwrap(),
            b"get=1"
        );
        assert_eq!(
            read_bounded_line(&mut reader, 16).unwrap().unwrap(),
            b"next"
        );

        let (mut writer, stream) = UnixStream::pair().unwrap();
        writer.write_all(b"0123456789\n").unwrap();
        let mut reader = BufReader::new(stream);
        assert!(read_bounded_line(&mut reader, 8).is_err());
    }

    #[test]
    fn uapi_spawn_handles_concurrent_clients_and_stops() {
        use std::io::Read;
        let ctx = test_uapi_context();
        let path = format!("/tmp/wg-road-uapi-test-{}.sock", std::process::id());
        let _ = std::fs::remove_file(&path);
        let stop = Arc::new(AtomicBool::new(false));
        let handle = spawn_uapi(
            path.clone(),
            ctx,
            stop.clone(),
            stop.clone(),
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();
        let mut threads = Vec::new();
        for _ in 0..8 {
            let p = path.clone();
            threads.push(std::thread::spawn(move || {
                let mut stream = UnixStream::connect(&p).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                stream.write_all(b"get=1\n\n").unwrap();
                let mut out = String::new();
                stream.read_to_string(&mut out).unwrap();
                assert!(
                    out.contains("listen_port=51820"),
                    "unexpected UAPI reply: {out}"
                );
            }));
        }
        for t in threads {
            t.join().unwrap();
        }
        stop.store(true, Ordering::SeqCst);
        handle.join().unwrap();
        assert!(!Path::new(&path).exists());
    }

    #[test]
    fn uapi_replace_peers_waits_for_shard_barrier() {
        let state = Arc::new(RwLock::new(DynamicState {
            route_table: RouteTable::new(),
            peer_owner: HashMap::new(),
            peers: Vec::new(),
            free_gids: Vec::new(),
        }));
        let (tx, rx) = mpsc::sync_channel(SHARD_TASK_QUEUE_CAPACITY);
        let ctx = UapiContext {
            state,
            shard_senders: vec![tx],
            analytics: AnalyticsHandle::new(1, Vec::new()),
            metrics: Arc::new(PeerMetricsStore::new(1)),
            workers: 1,
            local_private: [7u8; 32],
            listen_port: 51820,
            op_lock: Arc::new(Mutex::new(())),
            persist_path: None,
            base_peers: Arc::new(HashMap::new()),
        };
        let applied = Arc::new(AtomicBool::new(false));
        let applied_thread = applied.clone();
        let worker = std::thread::spawn(move || {
            while let Ok(task) = rx.recv() {
                match task {
                    ShardTask::AddPeer { .. } | ShardTask::RemovePeer { .. } => {
                        applied_thread.store(true, Ordering::SeqCst);
                    }
                    ShardTask::Barrier { reply } => {
                        let _ = reply.send(());
                        break;
                    }
                    _ => {}
                }
            }
        });
        let pk = key_hex(42);
        ctx.handle_set(&lines(&[
            "replace_peers=true",
            &format!("public_key={pk}"),
            "allowed_ip=10.0.0.42/32",
        ]))
        .unwrap();
        assert!(applied.load(Ordering::SeqCst));
        worker.join().unwrap();
    }

    #[test]
    fn uapi_shard_barrier_queue_send_times_out() {
        let state = Arc::new(RwLock::new(DynamicState {
            route_table: RouteTable::new(),
            peer_owner: HashMap::new(),
            peers: Vec::new(),
            free_gids: Vec::new(),
        }));
        // Capacity 1, pre-filled so Barrier cannot be enqueued.
        let (tx, _rx) = mpsc::sync_channel(1);
        tx.send(ShardTask::Shutdown).unwrap();
        let ctx = UapiContext {
            state,
            shard_senders: vec![tx],
            analytics: AnalyticsHandle::new(1, Vec::new()),
            metrics: Arc::new(PeerMetricsStore::new(1)),
            workers: 1,
            local_private: [7u8; 32],
            listen_port: 51820,
            op_lock: Arc::new(Mutex::new(())),
            persist_path: None,
            base_peers: Arc::new(HashMap::new()),
        };
        let err = ctx
            .sync_shards_with_timeout(Duration::from_millis(50))
            .unwrap_err();
        assert!(err.contains("timeout"), "unexpected error: {err}");
    }

    #[test]
    fn uapi_shard_barrier_times_out() {
        let state = Arc::new(RwLock::new(DynamicState {
            route_table: RouteTable::new(),
            peer_owner: HashMap::new(),
            peers: Vec::new(),
            free_gids: Vec::new(),
        }));
        let (tx, rx) = mpsc::sync_channel(SHARD_TASK_QUEUE_CAPACITY);
        let ctx = UapiContext {
            state,
            shard_senders: vec![tx],
            analytics: AnalyticsHandle::new(1, Vec::new()),
            metrics: Arc::new(PeerMetricsStore::new(1)),
            workers: 1,
            local_private: [7u8; 32],
            listen_port: 51820,
            op_lock: Arc::new(Mutex::new(())),
            persist_path: None,
            base_peers: Arc::new(HashMap::new()),
        };
        let worker = std::thread::spawn(move || {
            if let Ok(ShardTask::Barrier { reply }) = rx.recv() {
                std::thread::sleep(Duration::from_millis(150));
                drop(reply);
            }
        });
        let err = ctx
            .sync_shards_with_timeout(Duration::from_millis(50))
            .unwrap_err();
        assert!(err.contains("timeout"), "unexpected error: {err}");
        worker.join().unwrap();
    }
    #[test]
    fn uapi_shard_failure_leaves_state_and_analytics_unchanged() {
        let state = Arc::new(RwLock::new(DynamicState {
            route_table: RouteTable::new(),
            peer_owner: HashMap::new(),
            peers: Vec::new(),
            free_gids: Vec::new(),
        }));
        let (tx, rx) = mpsc::sync_channel(1);
        drop(rx);
        let ctx = UapiContext {
            state: state.clone(),
            shard_senders: vec![tx],
            analytics: AnalyticsHandle::new(1, Vec::new()),
            metrics: Arc::new(PeerMetricsStore::new(1)),
            workers: 1,
            local_private: [7u8; 32],
            listen_port: 51820,
            op_lock: Arc::new(Mutex::new(())),
            persist_path: None,
            base_peers: Arc::new(HashMap::new()),
        };
        let pk = key_hex(9);
        let err = ctx
            .handle_set(&lines(&[
                &format!("public_key={pk}"),
                "allowed_ip=10.0.0.9/32",
            ]))
            .unwrap_err();
        assert!(
            err.contains("closed") || err.contains("timeout"),
            "unexpected: {err}"
        );
        let st = state.read().unwrap();
        assert!(st.peer_owner.is_empty());
        assert_eq!(st.peers.iter().flatten().count(), 0);
        assert_eq!(ctx.analytics.peer_count(), 0);
        assert_eq!(ctx.metrics.len(), 0);
    }

    #[test]
    fn uapi_partial_multishard_failure_rolls_back_previous_shard_task() {
        let state = Arc::new(RwLock::new(DynamicState {
            route_table: RouteTable::new(),
            peer_owner: HashMap::new(),
            peers: Vec::new(),
            free_gids: Vec::new(),
        }));
        let (tx0, rx0) = mpsc::sync_channel(16);
        let (tx1, rx1) = mpsc::sync_channel(1);
        drop(rx1);
        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_worker = seen.clone();
        let worker = std::thread::spawn(move || {
            while let Ok(task) = rx0.recv() {
                match task {
                    ShardTask::AddPeer { global_id, .. } => {
                        seen_worker.lock().unwrap().push(format!("add:{global_id}"));
                    }
                    ShardTask::RemovePeer { global_id } => {
                        seen_worker
                            .lock()
                            .unwrap()
                            .push(format!("remove:{global_id}"));
                    }
                    ShardTask::Barrier { reply } => {
                        let _ = reply.send(());
                    }
                    ShardTask::Shutdown => break,
                    _ => {}
                }
            }
        });
        let ctx = UapiContext {
            state: state.clone(),
            shard_senders: vec![tx0.clone(), tx1],
            analytics: AnalyticsHandle::new(2, Vec::new()),
            metrics: Arc::new(PeerMetricsStore::new(2)),
            workers: 2,
            local_private: [7u8; 32],
            listen_port: 51820,
            op_lock: Arc::new(Mutex::new(())),
            persist_path: None,
            base_peers: Arc::new(HashMap::new()),
        };
        let pk0 = key_hex(21);
        let pk1 = key_hex(22);
        let err = ctx
            .handle_set(&lines(&[
                &format!("public_key={pk0}"),
                "allowed_ip=10.0.0.21/32",
                &format!("public_key={pk1}"),
                "allowed_ip=10.0.0.22/32",
            ]))
            .unwrap_err();
        assert!(
            err.contains("closed") || err.contains("timeout"),
            "unexpected: {err}"
        );
        for _ in 0..100 {
            if seen.lock().unwrap().len() >= 2 {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let recorded = seen.lock().unwrap().clone();
        assert!(recorded.contains(&"add:0".to_string()), "{recorded:?}");
        assert!(recorded.contains(&"remove:0".to_string()), "{recorded:?}");
        let st = state.read().unwrap();
        assert!(st.peer_owner.is_empty());
        assert_eq!(st.peers.iter().flatten().count(), 0);
        assert_eq!(ctx.analytics.peer_count(), 0);
        drop(st);
        let _ = tx0.send(ShardTask::Shutdown);
        worker.join().unwrap();
    }

    #[test]
    fn uapi_concurrent_set_operations_are_serialized_and_consistent() {
        let ctx = test_uapi_context();
        let mut handles = Vec::new();
        for i in 1..=8u8 {
            let ctx = ctx.clone();
            handles.push(std::thread::spawn(move || {
                let pk = key_hex(100 + i);
                ctx.handle_set(&lines(&[
                    &format!("public_key={pk}"),
                    &format!("allowed_ip=10.0.1.{i}/32"),
                ]))
                .unwrap();
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        let st = ctx.state.read().unwrap();
        assert_eq!(st.peer_owner.len(), 8);
        assert_eq!(st.peers.iter().flatten().count(), 8);
        drop(st);
        assert_eq!(ctx.analytics.peer_count(), 8);
        assert_eq!(ctx.metrics.len(), 8);
        let out = ctx.handle_get().unwrap();
        assert!(out.contains("errno=0"));
    }
    #[test]
    fn uapi_duplicate_allowed_ip_transfers_ownership_consistently() {
        let ctx = test_uapi_context();
        let pk1 = key_hex(31);
        let pk2 = key_hex(32);
        ctx.handle_set(&lines(&[
            &format!("public_key={pk1}"),
            "allowed_ip=10.0.0.0/8",
        ]))
        .unwrap();
        ctx.handle_set(&lines(&[
            &format!("public_key={pk2}"),
            "allowed_ip=10.0.0.0/8",
        ]))
        .unwrap();
        let st = ctx.state.read().unwrap();
        let peers: Vec<_> = st.peers.iter().flatten().collect();
        assert_eq!(peers.len(), 2);
        let p1 = peers
            .iter()
            .find(|p| p.public_key == decode_key_hex(&pk1).unwrap())
            .unwrap();
        let p2 = peers
            .iter()
            .find(|p| p.public_key == decode_key_hex(&pk2).unwrap())
            .unwrap();
        assert!(p1.allowed_ips.is_empty());
        assert_eq!(p2.allowed_ips.len(), 1);
        assert_eq!(
            st.route_table.lookup("10.2.3.4".parse().unwrap()),
            Some(st.peer_owner[&decode_key_hex(&pk2).unwrap()])
        );
        drop(st);
        let out = ctx.handle_get().unwrap();
        let pk1_hex = pk1.clone();
        let pk2_hex = pk2.clone();
        let p1_pos = out.find(&format!("public_key={pk1_hex}")).unwrap();
        let p2_pos = out.find(&format!("public_key={pk2_hex}")).unwrap();
        let p1_end = out[p1_pos..]
            .find("public_key=")
            .map(|i| p1_pos + i)
            .unwrap_or(out.len());
        let p2_end = out[p2_pos + "public_key=".len()..]
            .find("public_key=")
            .map(|i| p2_pos + "public_key=".len() + i)
            .unwrap_or(out.len());
        assert!(!out[p1_pos..p1_end].contains("allowed_ip=10.0.0.0/8"));
        assert!(out[p2_pos..p2_end].contains("allowed_ip=10.0.0.0/8"));
    }
    #[test]
    fn persistent_peer_state_roundtrip_and_delta_merge() {
        let dir = std::env::temp_dir().join(format!("wg-persist-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("wg0.peers");
        let path_str = path.to_str().unwrap();
        let pk_a = decode_key_hex(&key_hex(101)).unwrap();
        let pk_c = decode_key_hex(&key_hex(102)).unwrap();
        let base_entry = PeerEntry {
            public_key: pk_a,
            preshared_key: Some([9u8; 32]),
            endpoint: Some("127.0.0.1:1111".parse().unwrap()),
            allowed_ips: vec![AllowedIp::parse("10.0.0.1/32").unwrap()],
            persistent_keepalive_secs: Some(25),
        };
        let base: HashMap<Key32, PeerEntry> = HashMap::from([(pk_a, base_entry.clone())]);
        let staged = DynamicState {
            route_table: RouteTable::new(),
            peer_owner: HashMap::from([(pk_c, 0usize)]),
            peers: vec![Some(PeerEntry {
                public_key: pk_c,
                preshared_key: None,
                endpoint: None,
                allowed_ips: vec![AllowedIp::parse("10.0.0.2/32").unwrap()],
                persistent_keepalive_secs: None,
            })],
            free_gids: Vec::new(),
        };
        let delta = compute_persistent_delta(&base, &staged);
        assert_eq!(delta.removed, vec![pk_a]);
        assert_eq!(delta.overrides.len(), 1);
        delta.write_atomic(path_str).unwrap();
        let loaded = PersistentPeers::load(path_str).unwrap();
        assert_eq!(loaded.removed, delta.removed);
        assert_eq!(loaded.overrides.len(), 1);
        assert_eq!(loaded.overrides[0].public_key, pk_c);
        let merged = merge_config_with_persisted(vec![base_entry], &loaded);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].public_key, pk_c);
        assert_eq!(merged[0].allowed_ips[0].to_string(), "10.0.0.2/32");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn uapi_set_persists_dynamic_peer_delta() {
        let dir = std::env::temp_dir().join(format!("wg-uapi-persist-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("wg1.peers");
        let base_key = decode_key_hex(&key_hex(111)).unwrap();
        let base_entry = PeerEntry {
            public_key: base_key,
            preshared_key: None,
            endpoint: None,
            allowed_ips: vec![AllowedIp::parse("10.0.9.1/32").unwrap()],
            persistent_keepalive_secs: None,
        };
        let base_peers = Arc::new(HashMap::from([(base_key, base_entry.clone())]));
        let state = Arc::new(RwLock::new(DynamicState {
            route_table: RouteTable::new(),
            peer_owner: HashMap::new(),
            peers: Vec::new(),
            free_gids: Vec::new(),
        }));
        let (tx, rx) = mpsc::sync_channel(SHARD_TASK_QUEUE_CAPACITY);
        std::thread::spawn(move || {
            while let Ok(task) = rx.recv() {
                if let ShardTask::Barrier { reply } = task {
                    let _ = reply.send(());
                }
            }
        });
        let ctx = UapiContext {
            state,
            shard_senders: vec![tx],
            analytics: AnalyticsHandle::new(1, Vec::new()),
            metrics: Arc::new(PeerMetricsStore::new(1)),
            workers: 1,
            local_private: [7u8; 32],
            listen_port: 51820,
            op_lock: Arc::new(Mutex::new(())),
            persist_path: Some(path.to_str().unwrap().to_string()),
            base_peers: base_peers.clone(),
        };
        let dyn_key = key_hex(112);
        ctx.handle_set(&lines(&[
            &format!("public_key={dyn_key}"),
            "allowed_ip=10.0.9.2/32",
            "endpoint=127.0.0.1:51821",
            "persistent_keepalive_interval=15",
        ]))
        .unwrap();
        let loaded = PersistentPeers::load(path.to_str().unwrap()).unwrap();
        assert_eq!(loaded.removed, vec![base_key]);
        assert_eq!(loaded.overrides.len(), 1);
        assert_eq!(
            loaded.overrides[0].public_key,
            decode_key_hex(&dyn_key).unwrap()
        );
        assert_eq!(loaded.overrides[0].persistent_keepalive_secs, Some(15));
        // Removing the dynamic peer clears the persisted delta again.
        ctx.handle_set(&lines(&[&format!("public_key={dyn_key}"), "remove=true"]))
            .unwrap();
        let loaded = PersistentPeers::load(path.to_str().unwrap()).unwrap();
        assert_eq!(loaded.overrides.len(), 0);
        assert_eq!(loaded.removed, vec![base_key]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

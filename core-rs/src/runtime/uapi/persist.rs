//! UAPI peer state, metrics store and persistent peer delta files.

use super::super::network::sanitize_ifname;
use super::super::paths::netns_inode;
use super::parser::UapiPeerBuilder;
use crate::crypto::Key32;
use crate::ipnet::{AllowedIp, RouteTable};
use crate::runtime::RuntimePeer;
use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::net::SocketAddr;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::Mutex;
use zeroize::{Zeroize, Zeroizing};

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct PeerEntry {
    pub(crate) public_key: Key32,
    pub(crate) preshared_key: Option<Key32>,
    pub(crate) endpoint: Option<SocketAddr>,
    pub(crate) allowed_ips: Vec<AllowedIp>,
    pub(crate) persistent_keepalive_secs: Option<u16>,
}

impl Drop for PeerEntry {
    fn drop(&mut self) {
        if let Some(psk) = self.preshared_key.as_mut() {
            psk.zeroize();
        }
    }
}

#[derive(Clone, Copy, Default)]
pub(crate) struct UapiPeerMetrics {
    pub(crate) last_handshake_unix_ms: Option<u64>,
    pub(crate) tx_bytes: u64,
    pub(crate) rx_bytes: u64,
}

/// Sharded peer metrics store: each shard updates its own mutex, avoiding a
/// single global lock across all workers every publish interval.
pub(crate) struct PeerMetricsStore {
    shards: Vec<Mutex<HashMap<usize, UapiPeerMetrics>>>,
}

impl PeerMetricsStore {
    pub(crate) fn new(workers: usize) -> Self {
        Self {
            shards: (0..workers.max(1))
                .map(|_| Mutex::new(HashMap::new()))
                .collect(),
        }
    }

    fn shard(&self, gid: usize) -> usize {
        gid % self.shards.len()
    }

    pub(crate) fn insert(&self, gid: usize, metrics: UapiPeerMetrics) {
        if let Some(lock) = self.shards.get(self.shard(gid)) {
            if let Ok(mut map) = lock.lock() {
                map.insert(gid, metrics);
            }
        }
    }

    pub(crate) fn remove(&self, gid: usize) {
        if let Some(lock) = self.shards.get(self.shard(gid)) {
            if let Ok(mut map) = lock.lock() {
                map.remove(&gid);
            }
        }
    }

    pub(crate) fn clear(&self) {
        for lock in &self.shards {
            if let Ok(mut map) = lock.lock() {
                map.clear();
            }
        }
    }

    pub(crate) fn get(&self, gid: usize) -> UapiPeerMetrics {
        self.shards
            .get(self.shard(gid))
            .and_then(|lock| lock.lock().ok())
            .and_then(|map| map.get(&gid).copied())
            .unwrap_or_default()
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.shards
            .iter()
            .filter_map(|lock| lock.lock().ok())
            .map(|map| map.len())
            .sum()
    }
}

#[derive(Clone)]
pub(crate) struct DynamicState {
    pub(crate) route_table: RouteTable,
    pub(crate) peer_owner: HashMap<Key32, usize>,
    pub(crate) peers: Vec<Option<PeerEntry>>,
    pub(crate) free_gids: Vec<usize>,
}

impl DynamicState {
    /// Claim an exact AllowedIP prefix for `gid`. If another peer owned the
    /// same prefix, remove it from that peer's AllowedIPs so UAPI state,
    /// routing and inbound validation stay consistent. Returns the previous
    /// owner entry (before and after) when it was modified.
    pub(crate) fn claim_route(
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
pub(crate) struct PersistentPeers {
    pub(crate) removed: Vec<Key32>,
    pub(crate) overrides: Vec<PeerEntry>,
}

pub(crate) fn persistent_state_path(tun: &str) -> String {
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

pub(crate) fn peer_entry_from_runtime(peer: &RuntimePeer) -> PeerEntry {
    PeerEntry {
        public_key: peer.public_key,
        preshared_key: peer.preshared_key,
        endpoint: peer.endpoint,
        allowed_ips: peer.allowed_ips.clone(),
        persistent_keepalive_secs: peer.persistent_keepalive_secs,
    }
}

impl PersistentPeers {
    pub(crate) fn load(path: &str) -> Result<Self, String> {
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
                        update_only: false,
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

    pub(crate) fn format(&self) -> String {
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

    pub(crate) fn write_atomic(&self, path: &str) -> Result<(), String> {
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
            // Fsync the directory so the rename is durable across a power
            // loss, not only across a process crash.
            if let Some(parent) = p.parent() {
                let dir = File::open(parent)?;
                dir.sync_all()?;
            }
            Ok(())
        })();
        if let Err(e) = res {
            if let Err(rm) = std::fs::remove_file(&tmp) {
                if rm.kind() != std::io::ErrorKind::NotFound {
                    super::super::log::event(
                        "warn",
                        "peer_state_temp_remove_failed",
                        &format!(
                            "\"error\":\"{}\"",
                            super::super::log::json_escape(&format!("remove {tmp}: {rm}"))
                        ),
                    );
                }
            }
            return Err(format!("write peer state {path}: {e}"));
        }
        Ok(())
    }
}

pub(crate) fn compute_persistent_delta(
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

pub(crate) fn merge_config_with_persisted(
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

pub(crate) fn runtime_peer_from_entry(entry: &PeerEntry) -> RuntimePeer {
    RuntimePeer {
        public_key: entry.public_key,
        preshared_key: entry.preshared_key,
        endpoint: entry.endpoint,
        allowed_ips: entry.allowed_ips.clone(),
        persistent_keepalive_secs: entry.persistent_keepalive_secs,
    }
}

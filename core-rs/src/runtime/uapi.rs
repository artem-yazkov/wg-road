//! WireGuard-compatible UAPI Unix socket and dynamic peer state.

use super::{AnalyticsHandle, RuntimePeer};
use crate::crypto::Key32;
use crate::handshake::ResponderState;
use crate::ipnet::{AllowedIp, RouteTable};
use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, Write};
use std::net::SocketAddr;
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::SyncSender;
use std::sync::{Arc, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;

#[derive(Clone)]
pub(super) struct PeerEntry {
    pub(super) public_key: Key32,
    pub(super) preshared_key: Option<Key32>,
    pub(super) endpoint: Option<SocketAddr>,
    pub(super) allowed_ips: Vec<AllowedIp>,
    pub(super) persistent_keepalive_secs: Option<u16>,
}

#[derive(Clone, Copy, Default)]
pub(super) struct UapiPeerMetrics {
    pub(super) last_handshake_unix_ms: Option<u64>,
    pub(super) tx_bytes: u64,
    pub(super) rx_bytes: u64,
}

pub(super) struct DynamicState {
    pub(super) route_table: RouteTable,
    pub(super) peer_owner: HashMap<Key32, usize>,
    pub(super) peers: Vec<Option<PeerEntry>>,
    pub(super) free_gids: Vec<usize>,
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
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
    let v = hex_decode(s)?;
    if v.len() != 32 {
        return Err("key must be 32 bytes".to_string());
    }
    let mut k = [0u8; 32];
    k.copy_from_slice(&v);
    Ok(k)
}

fn parse_uapi_bool(v: &str) -> bool {
    v == "true" || v == "1"
}

fn runtime_peer_from_entry(entry: &PeerEntry) -> RuntimePeer {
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

#[derive(Clone)]
pub(super) struct UapiContext {
    pub(super) state: Arc<RwLock<DynamicState>>,
    pub(super) shard_senders: Vec<SyncSender<ShardTask>>,
    pub(super) analytics: AnalyticsHandle,
    pub(super) metrics: Arc<Mutex<HashMap<usize, UapiPeerMetrics>>>,
    pub(super) workers: usize,
    pub(super) local_private: Key32,
    pub(super) listen_port: u16,
}

impl UapiContext {
    fn remove_peer(&self, public_key: &Key32) -> Result<(), String> {
        let (global_id, entry) = {
            let mut st = self
                .state
                .write()
                .map_err(|_| "state lock poisoned".to_string())?;
            let Some(gid) = st.peer_owner.remove(public_key) else {
                return Ok(());
            };
            let entry = st.peers.get_mut(gid).and_then(|p| p.take());
            if let Some(e) = &entry {
                for net in &e.allowed_ips {
                    st.route_table.remove(net, gid);
                }
                st.free_gids.push(gid);
            }
            (gid, entry)
        };
        if entry.is_some() {
            if let Ok(mut m) = self.metrics.lock() {
                m.remove(&global_id);
            }
            self.analytics.remove_peer_key(global_id);
            let shard = global_id % self.workers;
            if let Some(tx) = self.shard_senders.get(shard) {
                let _ = tx.send(ShardTask::RemovePeer { global_id });
            }
        }
        Ok(())
    }

    fn add_peer(&self, entry: PeerEntry) -> Result<(), String> {
        let pubkey = entry.public_key;
        let global_id = {
            let mut st = self
                .state
                .write()
                .map_err(|_| "state lock poisoned".to_string())?;
            if st.peer_owner.contains_key(&pubkey) {
                return Err("peer already exists".to_string());
            }
            let gid = if let Some(gid) = st.free_gids.pop() {
                gid
            } else {
                let gid = st.peers.len();
                st.peers.push(None);
                gid
            };
            for net in &entry.allowed_ips {
                st.route_table.insert(net, gid);
            }
            st.peer_owner.insert(pubkey, gid);
            st.peers[gid] = Some(entry.clone());
            gid
        };
        if let Ok(mut m) = self.metrics.lock() {
            m.insert(global_id, UapiPeerMetrics::default());
        }
        let shard = global_id % self.workers;
        if let Some(tx) = self.shard_senders.get(shard) {
            let _ = tx.send(ShardTask::AddPeer {
                global_id,
                peer: runtime_peer_from_entry(&entry),
            });
        }
        self.analytics
            .set_peer_key(global_id, crate::encode_key_base64(&entry.public_key));
        Ok(())
    }

    fn update_peer(
        &self,
        global_id: usize,
        old: &PeerEntry,
        entry: PeerEntry,
    ) -> Result<(), String> {
        {
            let mut st = self
                .state
                .write()
                .map_err(|_| "state lock poisoned".to_string())?;
            let current = st
                .peers
                .get(global_id)
                .and_then(|p| p.as_ref())
                .ok_or_else(|| "peer disappeared".to_string())?;
            if current.public_key != entry.public_key || current.public_key != old.public_key {
                return Err("peer public key changed during update".to_string());
            }
            for net in &old.allowed_ips {
                st.route_table.remove(net, global_id);
            }
            for net in &entry.allowed_ips {
                st.route_table.insert(net, global_id);
            }
            st.peer_owner.insert(entry.public_key, global_id);
            st.peers[global_id] = Some(entry.clone());
        }
        let shard = global_id % self.workers;
        if let Some(tx) = self.shard_senders.get(shard) {
            let _ = tx.send(ShardTask::UpdatePeer {
                global_id,
                peer: runtime_peer_from_entry(&entry),
            });
        }
        Ok(())
    }

    fn replace_peers(&self, entries: Vec<PeerEntry>) -> Result<(), String> {
        let (old_ids, new_entries) = {
            let mut st = self
                .state
                .write()
                .map_err(|_| "state lock poisoned".to_string())?;
            let old_ids: Vec<usize> = st
                .peers
                .iter()
                .enumerate()
                .filter_map(|(id, p)| p.as_ref().map(|_| id))
                .collect();
            for p in st.peers.iter_mut() {
                *p = None;
            }
            st.route_table = RouteTable::new();
            st.peer_owner.clear();
            st.free_gids.extend(old_ids.iter().copied());
            let mut new_entries = Vec::with_capacity(entries.len());
            for entry in entries {
                let gid = if let Some(gid) = st.free_gids.pop() {
                    gid
                } else {
                    let gid = st.peers.len();
                    st.peers.push(None);
                    gid
                };
                for net in &entry.allowed_ips {
                    st.route_table.insert(net, gid);
                }
                st.peer_owner.insert(entry.public_key, gid);
                st.peers[gid] = Some(entry.clone());
                new_entries.push((gid, entry));
            }
            (old_ids, new_entries)
        };
        if let Ok(mut m) = self.metrics.lock() {
            for gid in &old_ids {
                m.remove(gid);
            }
            for (gid, _) in &new_entries {
                m.insert(*gid, UapiPeerMetrics::default());
            }
        }
        for gid in &old_ids {
            self.analytics.remove_peer_key(*gid);
        }
        for gid in old_ids {
            let shard = gid % self.workers;
            if let Some(tx) = self.shard_senders.get(shard) {
                let _ = tx.send(ShardTask::RemovePeer { global_id: gid });
            }
        }
        for (gid, entry) in new_entries {
            let shard = gid % self.workers;
            if let Some(tx) = self.shard_senders.get(shard) {
                let _ = tx.send(ShardTask::AddPeer {
                    global_id: gid,
                    peer: runtime_peer_from_entry(&entry),
                });
            }
            self.analytics
                .set_peer_key(gid, crate::encode_key_base64(&entry.public_key));
        }
        Ok(())
    }

    fn handle_get(&self) -> Result<String, String> {
        let st = self
            .state
            .read()
            .map_err(|_| "state lock poisoned".to_string())?;
        let metrics = self
            .metrics
            .lock()
            .map_err(|_| "metrics lock poisoned".to_string())?;
        let mut out = String::new();
        out.push_str(&format!(
            "private_key={}\n",
            hex_encode(&self.local_private)
        ));
        out.push_str(&format!("listen_port={}\n", self.listen_port));
        out.push_str("fwmark=0\n");
        for (gid, peer) in st.peers.iter().enumerate() {
            let Some(peer) = peer else {
                continue;
            };
            let m = metrics.get(&gid).copied().unwrap_or_default();
            out.push_str(&format!("public_key={}\n", hex_encode(&peer.public_key)));
            let psk = peer.preshared_key.unwrap_or([0u8; 32]);
            out.push_str(&format!("preshared_key={}\n", hex_encode(&psk)));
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
                continue;
            };
            let value = value.trim();
            match key.trim() {
                "private_key" => {
                    let k = decode_key_hex(value)?;
                    if k != self.local_private {
                        return Err("private_key cannot be changed at runtime".to_string());
                    }
                }
                "listen_port" => {
                    let port: u16 = value.parse().map_err(|_| "bad listen_port".to_string())?;
                    if port != self.listen_port {
                        return Err("listen_port cannot be changed at runtime".to_string());
                    }
                }
                "fwmark" | "protocol_version" | "update_only" => {}
                "replace_peers" => {
                    replace_peers = parse_uapi_bool(value);
                }
                "public_key" => {
                    flush(&mut current, &mut ops)?;
                    let k = decode_key_hex(value)?;
                    current = Some(UapiPeerBuilder {
                        public_key: Some(k),
                        ..Default::default()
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
                _ => {}
            }
        }
        flush(&mut current, &mut ops)?;

        if replace_peers {
            let mut entries = Vec::new();
            let mut seen = std::collections::HashSet::new();
            for b in ops {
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
                    allowed_ips: b.allowed_ips,
                    persistent_keepalive_secs: b.keepalive,
                });
            }
            return self.replace_peers(entries);
        }

        for b in ops {
            let pubkey = b.public_key.ok_or("public_key missing")?;
            if b.remove {
                self.remove_peer(&pubkey)?;
                continue;
            }
            let existing = {
                let st = self
                    .state
                    .read()
                    .map_err(|_| "state lock poisoned".to_string())?;
                st.peer_owner.get(&pubkey).copied().and_then(|gid| {
                    st.peers
                        .get(gid)
                        .and_then(|p| p.as_ref())
                        .cloned()
                        .map(|entry| (gid, entry))
                })
            };
            if let Some((gid, old)) = existing {
                let mut allowed_ips = if b.replace_allowed_ips {
                    Vec::new()
                } else {
                    old.allowed_ips.clone()
                };
                if b.replace_allowed_ips {
                    allowed_ips = b.allowed_ips;
                } else {
                    for net in b.allowed_ips {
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
                self.update_peer(gid, &old, entry)?;
            } else {
                self.add_peer(PeerEntry {
                    public_key: pubkey,
                    preshared_key: b.preshared_key,
                    endpoint: b.endpoint,
                    allowed_ips: b.allowed_ips,
                    persistent_keepalive_secs: b.keepalive,
                })?;
            }
        }
        Ok(())
    }
}

fn handle_uapi_conn(stream: &mut std::os::unix::net::UnixStream, ctx: &UapiContext) {
    let _ = stream.set_read_timeout(Some(Duration::from_millis(750)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(750)));
    let clone = match stream.try_clone() {
        Ok(c) => c,
        Err(_) => return,
    };
    let mut reader = BufReader::new(clone);
    let mut first = String::new();
    if reader.read_line(&mut first).unwrap_or(0) == 0 {
        return;
    }
    let first = first.trim();
    let mut lines = Vec::new();
    let mut line = String::new();
    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {
                let t = line.trim();
                if t.is_empty() {
                    break;
                }
                lines.push(t.to_string());
            }
            Err(_) => break,
        }
    }
    let response = match first {
        "get=1" => match ctx.handle_get() {
            Ok(s) => s,
            Err(e) => format!("errno=-1\n\n# {e}\n\n"),
        },
        "set=1" => match ctx.handle_set(&lines) {
            Ok(()) => "errno=0\n\n".to_string(),
            Err(e) => format!("errno=-1\n\n# {e}\n\n"),
        },
        _ => "errno=-1\n\n".to_string(),
    };
    let _ = stream.write_all(response.as_bytes());
    let _ = stream.flush();
}

pub(super) fn spawn_uapi(
    path: String,
    ctx: UapiContext,
    stop_uapi: Arc<AtomicBool>,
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
                        if handlers.len() >= MAX_UAPI_CONNS {
                            let _ = stream.write_all(b"errno=-1\n\n# too many UAPI clients\n\n");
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
        let (tx, _rx) = mpsc::sync_channel(SHARD_TASK_QUEUE_CAPACITY);
        UapiContext {
            state,
            shard_senders: vec![tx],
            analytics: AnalyticsHandle::new(1, Vec::new()),
            metrics: Arc::new(Mutex::new(HashMap::new())),
            workers: 1,
            local_private: [7u8; 32],
            listen_port: 51820,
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
        assert_eq!(ctx.metrics.lock().unwrap().len(), 0);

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
        assert_eq!(ctx.metrics.lock().unwrap().len(), 1);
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
        ctx.metrics.lock().unwrap().insert(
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
    fn sanitize_ifname_namespaces_network_state() {
        assert_eq!(sanitize_ifname("wg0"), "wg0");
        assert_eq!(sanitize_ifname("wg-1.2"), "wg_1_2");
    }
}

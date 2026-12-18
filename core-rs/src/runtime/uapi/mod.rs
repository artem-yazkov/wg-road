//! WireGuard-compatible UAPI Unix socket and dynamic peer state.

mod parser;
mod persist;
#[cfg(test)]
mod tests;

use super::{AnalyticsHandle, RuntimeControl, RuntimePeer, RuntimeShared};
use crate::crypto::Key32;
use crate::handshake::ResponderState;
use crate::ipnet::RouteTable;
pub(crate) use parser::{hex_encode, hex_encode_secret, parse_set_lines, UapiSetRequest};
pub(crate) use persist::{
    compute_persistent_delta, merge_config_with_persisted, peer_entry_from_runtime,
    persistent_state_path, runtime_peer_from_entry, DynamicState, PeerEntry, PeerMetricsStore,
    PersistentPeers, UapiPeerMetrics,
};
use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, Write};
use std::net::SocketAddr;
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

#[derive(Clone)]
pub(super) struct UapiContext {
    pub(super) state: Arc<RwLock<DynamicState>>,
    pub(super) shard_senders: Vec<SyncSender<ShardTask>>,
    pub(super) analytics: AnalyticsHandle,
    pub(super) metrics: Arc<PeerMetricsStore>,
    pub(super) workers: usize,
    pub(super) shared: Arc<RuntimeShared>,
    pub(super) op_lock: Arc<Mutex<()>>,
    pub(super) persist_path: Option<String>,
    pub(super) base_peers: Arc<HashMap<Key32, PeerEntry>>,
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

    fn send_control_private_key(&self, key: Key32) -> Result<(), String> {
        let tx = self
            .shared
            .control_tx
            .as_ref()
            .ok_or_else(|| "runtime control channel unavailable".to_string())?;
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        tx.send(RuntimeControl::PrivateKey {
            key,
            reply: reply_tx,
        })
        .map_err(|_| "runtime control channel unavailable".to_string())?;
        reply_rx
            .recv_timeout(Duration::from_secs(3))
            .map_err(|_| "runtime control timeout".to_string())?
    }

    fn send_control_listen_port(&self, port: u16) -> Result<u16, String> {
        let tx = self
            .shared
            .control_tx
            .as_ref()
            .ok_or_else(|| "runtime control channel unavailable".to_string())?;
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        tx.send(RuntimeControl::ListenPort {
            port,
            reply: reply_tx,
        })
        .map_err(|_| "runtime control channel unavailable".to_string())?;
        reply_rx
            .recv_timeout(Duration::from_secs(3))
            .map_err(|_| "runtime control timeout".to_string())?
    }

    fn send_control_fwmark(&self, mark: u32) -> Result<(), String> {
        let tx = self
            .shared
            .control_tx
            .as_ref()
            .ok_or_else(|| "runtime control channel unavailable".to_string())?;
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        tx.send(RuntimeControl::Fwmark {
            mark,
            reply: reply_tx,
        })
        .map_err(|_| "runtime control channel unavailable".to_string())?;
        reply_rx
            .recv_timeout(Duration::from_secs(3))
            .map_err(|_| "runtime control timeout".to_string())?
    }

    fn handle_get(&self) -> Result<String, String> {
        let st = self
            .state
            .read()
            .map_err(|_| "state lock poisoned".to_string())?;
        let mut out = String::new();
        let private_key = Zeroizing::new(self.shared.identity.private_key());
        out.push_str(&format!(
            "private_key={}\n",
            &*hex_encode_secret(&private_key[..])
        ));
        out.push_str(&format!(
            "listen_port={}\n",
            self.shared.listen_port.load(Ordering::Relaxed)
        ));
        out.push_str(&format!(
            "fwmark={}\n",
            self.shared.fwmark.load(Ordering::Relaxed)
        ));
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
        let UapiSetRequest {
            replace_peers,
            private_key: new_private_key,
            listen_port: new_listen_port,
            fwmark: new_fwmark,
            ops,
        } = parse_set_lines(lines)?;
        let old_key = Zeroizing::new(self.shared.identity.private_key());
        let old_port = self.shared.listen_port.load(Ordering::Relaxed);
        let old_fwmark = self.shared.fwmark.load(Ordering::Relaxed);
        let mut applied_key = false;
        let mut applied_port = false;
        let mut applied_fwmark = false;
        let result = (|| -> Result<(), String> {
            if let Some(k) = new_private_key.as_deref() {
                if *k != *old_key {
                    self.send_control_private_key(*k)?;
                    applied_key = true;
                }
            }
            if let Some(p) = new_listen_port {
                if p != old_port {
                    self.send_control_listen_port(p)?;
                    applied_port = true;
                }
            }
            if let Some(m) = new_fwmark {
                if m != old_fwmark {
                    self.send_control_fwmark(m)?;
                    applied_fwmark = true;
                }
            }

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
                    if b.update_only {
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
                        if b.update_only {
                            continue;
                        }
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
        })();
        if let Err(e) = result {
            if applied_fwmark {
                if let Err(rb) = self.send_control_fwmark(old_fwmark) {
                    super::log::event(
                        "error",
                        "uapi_rollback_failed",
                        &format!(
                            "\"field\":\"fwmark\",\"error\":\"{}\"",
                            super::log::json_escape(&rb)
                        ),
                    );
                }
            }
            if applied_port {
                if let Err(rb) = self.send_control_listen_port(old_port) {
                    super::log::event(
                        "error",
                        "uapi_rollback_failed",
                        &format!(
                            "\"field\":\"listen_port\",\"error\":\"{}\"",
                            super::log::json_escape(&rb)
                        ),
                    );
                }
            }
            if applied_key {
                if let Err(rb) = self.send_control_private_key(*old_key) {
                    super::log::event(
                        "error",
                        "uapi_rollback_failed",
                        &format!(
                            "\"field\":\"private_key\",\"error\":\"{}\"",
                            super::log::json_escape(&rb)
                        ),
                    );
                }
            }
            return Err(e);
        }
        Ok(())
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
    stream.set_read_timeout(Some(remaining.min(Duration::from_millis(750))))?;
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
    if let Err(e) = stream.set_write_timeout(Some(Duration::from_secs(5))) {
        super::log::event(
            "warn",
            "uapi_socket_config_failed",
            &format!("\"error\":\"{}\"", super::log::json_escape(&e.to_string())),
        );
        return;
    }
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
    if let Err(e) = stream
        .write_all(response.as_bytes())
        .and_then(|()| stream.flush())
    {
        // A client disconnect is expected when wg tooling exits early; log at
        // debug/rate-limited level without failing the daemon.
        super::log::event(
            "debug",
            "uapi_response_write_failed",
            &format!("\"error\":\"{}\"", super::log::json_escape(&e.to_string())),
        );
    }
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
    UdpBatch {
        items: Vec<(SocketAddr, Vec<u8>, u8)>,
    },
    PreparedInit {
        src: SocketAddr,
        data: Vec<u8>,
        rstate: ResponderState,
    },
    Tun {
        packet: Vec<u8>,
    },
    TunBatch {
        packets: Vec<Vec<u8>>,
        recycle: Option<SyncSender<Vec<Vec<u8>>>>,
    },
    TxOffloaded {
        global_id: usize,
        packets: u64,
        bytes: u64,
    },
    RxOffloaded {
        global_id: usize,
        packets: u64,
        bytes: u64,
        endpoint: Option<SocketAddr>,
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
    SetPrivateKey {
        key: Key32,
    },
    Shutdown,
}

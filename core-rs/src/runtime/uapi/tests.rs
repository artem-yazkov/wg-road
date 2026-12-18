//! Unit tests for UAPI parsing, transactions, persistence and socket lifecycle.

use super::*;
use crate::ipnet::AllowedIp;
use crate::runtime::network::sanitize_ifname;
use crate::runtime::uapi::parser::decode_key_hex;
use crate::runtime::{RuntimeShared, SharedIdentity};

fn test_shared_with_log() -> (Arc<RuntimeShared>, Arc<Mutex<Vec<String>>>) {
    let identity = Arc::new(SharedIdentity::new([7u8; 32]));
    let (tx, rx) = mpsc::channel::<RuntimeControl>();
    let shared = Arc::new(RuntimeShared::new(identity.clone(), 51820, Some(tx)));
    let weak = Arc::downgrade(&shared);
    let log = Arc::new(Mutex::new(Vec::new()));
    let log_thread = log.clone();
    std::thread::spawn(move || {
        while let Ok(ctrl) = rx.recv() {
            let Some(shared) = weak.upgrade() else {
                break;
            };
            match ctrl {
                RuntimeControl::PrivateKey { key, reply } => {
                    shared.identity.set_private_key(key);
                    if let Ok(mut l) = log_thread.lock() {
                        l.push(format!("key={}", hex_encode(&key)));
                    }
                    let _ = reply.send(Ok(()));
                }
                RuntimeControl::ListenPort { port, reply } => {
                    let actual = if port == 0 { 40000 } else { port };
                    shared.listen_port.store(actual, Ordering::SeqCst);
                    if let Ok(mut l) = log_thread.lock() {
                        l.push(format!("port={actual}"));
                    }
                    let _ = reply.send(Ok(actual));
                }
                RuntimeControl::Fwmark { mark, reply } => {
                    shared.fwmark.store(mark, Ordering::SeqCst);
                    if let Ok(mut l) = log_thread.lock() {
                        l.push(format!("fwmark={mark}"));
                    }
                    let _ = reply.send(Ok(()));
                }
            }
        }
    });
    (shared, log)
}

fn test_shared() -> Arc<RuntimeShared> {
    test_shared_with_log().0
}
use crate::constants::SHARD_TASK_QUEUE_CAPACITY;
use crate::ipnet::RouteTable;
use crate::runtime::paths::netns_inode;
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
        shared: test_shared(),
        op_lock: Arc::new(Mutex::new(())),
        persist_path: None,
        base_peers: Arc::new(HashMap::new()),
    }
}

fn lines(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| s.to_string()).collect()
}

#[test]
fn uapi_dynamic_key_port_and_fwmark_updates() {
    let ctx = test_uapi_context();
    let out = ctx.handle_get().unwrap();
    assert!(out.contains("listen_port=51820"));
    assert!(out.contains(&format!("private_key={}", key_hex(7))));
    assert!(out.contains("fwmark=0"));

    // No-op updates are accepted without changing control state.
    ctx.handle_set(&lines(&["listen_port=51820"])).unwrap();
    let same_key = hex_encode(&[7u8; 32]);
    ctx.handle_set(&lines(&[&format!("private_key={same_key}")]))
        .unwrap();

    let other_key = hex_encode(&[8u8; 32]);
    ctx.handle_set(&lines(&[&format!("private_key={other_key}")]))
        .unwrap();
    assert_eq!(ctx.shared.identity.private_key(), [8u8; 32]);
    ctx.handle_set(&lines(&["listen_port=51821"])).unwrap();
    assert_eq!(ctx.shared.listen_port.load(Ordering::SeqCst), 51821);
    ctx.handle_set(&lines(&["fwmark=4660"])).unwrap();
    assert_eq!(ctx.shared.fwmark.load(Ordering::SeqCst), 4660);
    let out = ctx.handle_get().unwrap();
    assert!(out.contains("listen_port=51821"));
    assert!(out.contains("fwmark=4660"));
    assert!(out.contains(&format!("private_key={other_key}")));

    // listen_port=0 chooses a fresh ephemeral port.
    ctx.handle_set(&lines(&["listen_port=0"])).unwrap();
    assert_eq!(ctx.shared.listen_port.load(Ordering::SeqCst), 40000);
    assert!(ctx.handle_get().unwrap().contains("listen_port=40000"));
}

#[test]
fn uapi_control_updates_roll_back_on_peer_transaction_failure() {
    let (shared, log) = test_shared_with_log();
    let state = Arc::new(RwLock::new(DynamicState {
        route_table: RouteTable::new(),
        peer_owner: HashMap::new(),
        peers: Vec::new(),
        free_gids: Vec::new(),
    }));
    // A disconnected shard makes the peer transaction fail after the
    // global control updates were applied.
    let (tx, rx) = mpsc::sync_channel(SHARD_TASK_QUEUE_CAPACITY);
    drop(rx);
    let ctx = UapiContext {
        state,
        shard_senders: vec![tx],
        analytics: AnalyticsHandle::new(1, Vec::new()),
        metrics: Arc::new(PeerMetricsStore::new(1)),
        workers: 1,
        shared: shared.clone(),
        op_lock: Arc::new(Mutex::new(())),
        persist_path: None,
        base_peers: Arc::new(HashMap::new()),
    };
    let other_key = hex_encode(&[8u8; 32]);
    let peer_key = hex_encode(&[9u8; 32]);
    let err = ctx
        .handle_set(&lines(&[
            &format!("private_key={other_key}"),
            "listen_port=51821",
            "fwmark=4660",
            &format!("public_key={peer_key}"),
            "allowed_ip=10.9.0.1/32",
        ]))
        .unwrap_err();
    assert!(!err.is_empty());
    assert_eq!(shared.identity.private_key(), [7u8; 32]);
    assert_eq!(shared.listen_port.load(Ordering::SeqCst), 51820);
    assert_eq!(shared.fwmark.load(Ordering::SeqCst), 0);
    let recorded = log.lock().unwrap().clone();
    assert_eq!(
        recorded,
        vec![
            format!("key={other_key}"),
            "port=51821".to_string(),
            "fwmark=4660".to_string(),
            "fwmark=0".to_string(),
            "port=51820".to_string(),
            format!("key={}", key_hex(7)),
        ]
    );
    let out = ctx.handle_get().unwrap();
    assert!(out.contains("listen_port=51820"));
    assert!(out.contains("fwmark=0"));
    assert!(out.contains(&format!("private_key={}", key_hex(7))));
}

#[test]
fn uapi_rejects_unsupported_global_keys_and_accepts_supported_ones() {
    let ctx = test_uapi_context();
    for bad in [
        "protocol_version=2",
        "update_only=true",
        "unknown_key=value",
    ] {
        let err = ctx.handle_set(&lines(&[bad])).unwrap_err();
        assert!(!err.is_empty(), "{bad} must be rejected");
    }
    ctx.handle_set(&lines(&["fwmark=1", "protocol_version=1"]))
        .unwrap();
    assert!(ctx.handle_get().unwrap().contains("fwmark=1"));
}

#[test]
fn uapi_update_only_updates_existing_peer_and_skips_missing_peer() {
    let ctx = test_uapi_context();
    let pk_existing = key_hex(0x11);
    let pk_missing = key_hex(0x22);
    let ep: SocketAddr = "127.0.0.1:51820".parse().unwrap();

    // Create one peer normally.
    ctx.handle_set(&lines(&[
        &format!("public_key={pk_existing}"),
        "allowed_ip=10.10.0.1/32",
    ]))
    .unwrap();

    // update_only for a missing peer must be ignored rather than rejected or
    // creating the peer.
    ctx.handle_set(&lines(&[
        &format!("public_key={pk_missing}"),
        "update_only=true",
        "allowed_ip=10.10.0.2/32",
        &format!("endpoint={ep}"),
    ]))
    .unwrap();
    let out = ctx.handle_get().unwrap();
    assert!(!out.contains(&pk_missing));
    assert!(out.contains(&pk_existing));

    // update_only for an existing peer updates its fields.
    ctx.handle_set(&lines(&[
        &format!("public_key={pk_existing}"),
        "update_only=true",
        &format!("endpoint={ep}"),
        "persistent_keepalive_interval=25",
        "allowed_ip=10.10.0.3/32",
    ]))
    .unwrap();
    let out = ctx.handle_get().unwrap();
    assert!(out.contains(&format!("endpoint={ep}")));
    assert!(out.contains("persistent_keepalive_interval=25"));
    assert!(out.contains("allowed_ip=10.10.0.3/32"));
    assert!(out.contains("allowed_ip=10.10.0.1/32"));

    // replace_peers with update_only must not create a new peer.
    ctx.handle_set(&lines(&[
        "replace_peers=true",
        &format!("public_key={pk_missing}"),
        "update_only=true",
    ]))
    .unwrap();
    let out = ctx.handle_get().unwrap();
    assert!(!out.contains(&pk_existing));
    assert!(!out.contains(&pk_missing));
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
        shared: test_shared(),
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
        shared: test_shared(),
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
        shared: test_shared(),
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
        shared: test_shared(),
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
        shared: test_shared(),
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
        shared: test_shared(),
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

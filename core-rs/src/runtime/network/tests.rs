//! Unit and property tests for the network guard, rollback journal and
//! crash-reconciliation transitions.

use super::*;
use std::os::unix::fs::PermissionsExt;

fn legacy_route(v6: bool, line: &str) -> RouteSpec {
    RouteSpec::parse_ip_route_line(v6, line).unwrap()
}

fn prefix_route(v6: bool, prefix: &str) -> RouteSpec {
    RouteSpec::from_prefix(v6, prefix).unwrap()
}

#[test]
fn detects_other_active_tun_state_but_not_own_or_stale() {
    let base = std::env::temp_dir().join(format!("wg-net-state-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let run = base.join("run");
    let sys = base.join("sysnet");
    std::fs::create_dir_all(&run).unwrap();
    std::fs::create_dir_all(&sys).unwrap();
    let guard = NetworkGuard::new("wg10");
    let own = run.join("wg-rs-net-state-wg10");
    std::fs::write(
        &own,
        NetworkState {
            tun: "wg10".into(),
            ..Default::default()
        }
        .format(),
    )
    .unwrap();
    std::fs::create_dir_all(sys.join("wg10")).unwrap();
    assert!(!guard.other_active_state_present_in(&run, &sys));
    let other = run.join("wg-rs-net-state-wg20");
    std::fs::write(
        &other,
        NetworkState {
            tun: "wg20".into(),
            ..Default::default()
        }
        .format(),
    )
    .unwrap();
    // State file without a live TUN is stale and must not count as active.
    assert!(!guard.other_active_state_present_in(&run, &sys));
    std::fs::create_dir_all(sys.join("wg20")).unwrap();
    assert!(guard.other_active_state_present_in(&run, &sys));
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn resource_owners_are_separated_by_resource_kind() {
    let base = std::env::temp_dir().join(format!("wg-net-owners-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let run = base.join("run");
    let sys = base.join("sysnet");
    std::fs::create_dir_all(&run).unwrap();
    std::fs::create_dir_all(&sys).unwrap();
    let guard = NetworkGuard::new("wg10");
    std::fs::create_dir_all(sys.join("wg20")).unwrap();
    let path = run.join("wg-rs-net-state-wg20");
    std::fs::write(
        &path,
        NetworkState {
            tun: "wg20".into(),
            nft4: true,
            ..Default::default()
        }
        .format(),
    )
    .unwrap();
    let owners = guard.other_resource_owners_in(&run, &sys);
    assert!(owners.gateway);
    assert!(!owners.redirect4);
    assert!(!owners.redirect6);
    assert!(!owners.resolv_dns);

    std::fs::write(
        &path,
        NetworkState {
            tun: "wg20".into(),
            redirect4: true,
            dns: "resolv".into(),
            ..Default::default()
        }
        .format(),
    )
    .unwrap();
    let owners = guard.other_resource_owners_in(&run, &sys);
    assert!(!owners.gateway);
    assert!(owners.redirect4);
    assert!(!owners.redirect6);
    assert!(owners.resolv_dns);
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn selects_newest_active_ancestor_by_order() {
    let base = std::env::temp_dir().join(format!("wg-net-order-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let run = base.join("run");
    let sys = base.join("sysnet");
    std::fs::create_dir_all(&run).unwrap();
    for (tun, order) in [("wgA", 1), ("wgB", 2)] {
        std::fs::create_dir_all(sys.join(tun)).unwrap();
        std::fs::write(
            run.join(format!("wg-rs-net-state-{tun}")),
            NetworkState {
                tun: tun.into(),
                redirect4: true,
                order,
                ..Default::default()
            }
            .format(),
        )
        .unwrap();
    }
    let mut guard = NetworkGuard::new("wgC");
    guard.order = 3;
    let newest = guard
        .newest_other_state_in(|st| st.redirect4, Some(guard.order), &run, &sys)
        .unwrap();
    assert_eq!(newest.tun, "wgB");
    let older = guard
        .newest_other_state_in(|st| st.redirect4, Some(2), &run, &sys)
        .unwrap();
    assert_eq!(older.tun, "wgA");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn detects_other_active_instance_using_same_endpoint_route() {
    let base = std::env::temp_dir().join(format!("wg-net-route-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let run = base.join("run");
    let sys = base.join("sysnet");
    std::fs::create_dir_all(&run).unwrap();
    std::fs::create_dir_all(&sys).unwrap();
    let guard = NetworkGuard::new("wg10");
    std::fs::create_dir_all(sys.join("wg20")).unwrap();
    std::fs::write(
        run.join("wg-rs-net-state-wg20"),
        NetworkState {
            tun: "wg20".into(),
            routes4: vec![prefix_route(false, "198.51.100.1/32")],
            ..Default::default()
        }
        .format(),
    )
    .unwrap();
    assert!(guard.other_active_uses_route_in(
        &prefix_route(false, "198.51.100.1/32"),
        false,
        &run,
        &sys
    ));
    assert!(!guard.other_active_uses_route_in(
        &prefix_route(false, "198.51.100.2/32"),
        false,
        &run,
        &sys
    ));
    let _ = std::fs::remove_dir_all(&base);
}
#[test]
fn exclusive_tun_lock_rejects_second_instance() {
    let base = std::env::temp_dir().join(format!("wg-net-lock-test-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&base);
    let path = base.join("tun.lock");
    let path_str = path.to_str().unwrap();
    let first = acquire_lock(path_str, true).unwrap();
    assert!(acquire_lock(path_str, true).is_err());
    drop(first);
    let third = acquire_lock(path_str, true);
    assert!(third.is_ok());
    drop(third);
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn lock_and_state_writes_refuse_symlinks() {
    use std::os::unix::fs::symlink;
    let base = std::env::temp_dir().join(format!("wg-net-symlink-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir(&base).unwrap();
    let target = base.join("target");
    std::fs::write(&target, b"do-not-touch").unwrap();
    let lock_link = base.join("lock-link");
    symlink(&target, &lock_link).unwrap();
    let err = acquire_lock_io(lock_link.to_str().unwrap(), false).unwrap_err();
    assert_eq!(err.raw_os_error(), Some(libc::ELOOP));
    let state_link = base.join("state-link");
    symlink(&target, &state_link).unwrap();
    let err = write_state_file_at(state_link.to_str().unwrap(), "pid=1\n").unwrap_err();
    assert!(err.contains("network state"), "unexpected error: {err}");
    assert_eq!(std::fs::read(&target).unwrap(), b"do-not-touch");
    // Regular write succeeds with mode 0600.
    let state_path = base.join("state");
    write_state_file_at(state_path.to_str().unwrap(), "pid=1\n").unwrap();
    let meta = std::fs::metadata(&state_path).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    assert_eq!(std::fs::read_to_string(&state_path).unwrap(), "pid=1\n");
    let _ = std::fs::remove_dir_all(&base);
}

static FAKE_RUN_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn fake_run_dir(label: &str) -> String {
    let seq = FAKE_RUN_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("wg-net-txn-{label}-{}-{seq}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir.to_string_lossy().to_string()
}

fn fake_config(
    redirect: bool,
    gateway: bool,
    dns: Option<IpAddr>,
    endpoint: Option<std::net::SocketAddr>,
) -> RuntimeConfig {
    RuntimeConfig {
        private_key: [1u8; 32],
        listen: "127.0.0.1:0".parse().unwrap(),
        tun_name: "wgtest".to_string(),
        peers: vec![crate::runtime::RuntimePeer {
            public_key: [2u8; 32],
            preshared_key: None,
            endpoint,
            allowed_ips: vec![AllowedIp::parse("10.99.0.0/24").unwrap()],
            persistent_keepalive_secs: None,
        }],
        under_load: false,
        address: Some("10.99.0.1/24".to_string()),
        address6: None,
        mtu: None,
        dns,
        redirect_gateway: redirect,
        gateway,
        workers: 1,
        auto_under_load: true,
        uapi_path: None,
        manage_network: true,
        persist_peers: true,
        network_backend: super::NetworkBackendKind::Auto,
    }
}

#[test]
fn transactional_redirect_failure_rolls_back_endpoint_route_and_state() {
    use backend::FakeBackend;
    let run = fake_run_dir("redirect");
    let fake = Arc::new(FakeBackend::new());
    let cfg = fake_config(
        true,
        false,
        None,
        Some("198.51.100.1:51820".parse().unwrap()),
    );
    fake.set_failure("ip route replace default", true);
    let err = NetworkGuard::apply_fake(&cfg, "wgT1", fake.clone(), &run)
        .err()
        .expect("apply must fail");
    assert!(err.contains("injected failure"), "unexpected err: {err}");
    assert!(!err.contains("rollback failed"), "unexpected err: {err}");
    let cmds = fake.commands();
    let add = cmds
        .iter()
        .position(|c| c == "ip route add 198.51.100.1/32 via 192.0.2.1 dev eth0")
        .expect("endpoint route add missing");
    let del = cmds
        .iter()
        .position(|c| c == "ip route del 198.51.100.1/32")
        .expect("rollback endpoint route delete missing");
    assert!(del > add, "rollback must delete route after adding it");
    assert!(
        !Path::new(&run).join("wg-rs-net-state-wgT1").exists(),
        "state file must be removed after successful rollback"
    );
    let _ = std::fs::remove_dir_all(&run);
}

#[test]
fn failed_rollback_preserves_state_file_for_reconciliation() {
    use backend::FakeBackend;
    let run = fake_run_dir("rollback-fail");
    let fake = Arc::new(FakeBackend::new());
    let cfg = fake_config(
        true,
        false,
        None,
        Some("198.51.100.1:51820".parse().unwrap()),
    );
    fake.set_failure("ip route replace default", true);
    fake.add_failure("ip route del 198.51.100.1/32", false);
    let err = NetworkGuard::apply_fake(&cfg, "wgT2", fake.clone(), &run)
        .err()
        .expect("apply must fail");
    assert!(err.contains("rollback failed"), "unexpected err: {err}");
    let state = Path::new(&run).join("wg-rs-net-state-wgT2");
    assert!(
        state.exists(),
        "failed rollback must keep state for next-start reconciliation"
    );
    let text = std::fs::read_to_string(&state).unwrap();
    assert!(text.contains("route4=198.51.100.1/32"), "state={text}");
    fake.clear_failure();
    let _ = std::fs::remove_dir_all(&run);
}

#[test]
fn gateway_failure_rolls_back_forwarding_and_removes_state() {
    use backend::FakeBackend;
    let run = fake_run_dir("gateway");
    let fake = Arc::new(FakeBackend::new());
    fake.files
        .lock()
        .unwrap()
        .insert("/proc/sys/net/ipv4/ip_forward".to_string(), "0".to_string());
    let cfg = fake_config(false, true, None, None);
    fake.set_failure("nft -f -", true);
    let err = NetworkGuard::apply_fake(&cfg, "wgT3", fake.clone(), &run)
        .err()
        .expect("apply must fail");
    assert!(err.contains("injected failure"), "unexpected err: {err}");
    assert_eq!(
        fake.files
            .lock()
            .unwrap()
            .get("/proc/sys/net/ipv4/ip_forward")
            .map(String::as_str),
        Some("0"),
        "forwarding sysctl must be restored"
    );
    let cmds = fake.commands();
    let writes = cmds
        .iter()
        .filter(|c| *c == "write /proc/sys/net/ipv4/ip_forward")
        .count();
    assert!(
        writes >= 2,
        "expected enable + restore writes, got {cmds:?}"
    );
    assert!(!Path::new(&run).join("wg-rs-net-state-wgT3").exists());
    let _ = std::fs::remove_dir_all(&run);
}

#[test]
fn dns_failure_after_apply_restores_resolv_conf_and_removes_backup() {
    use backend::FakeBackend;
    let run = fake_run_dir("dns-rollback");
    let fake = Arc::new(FakeBackend::new());
    fake.files.lock().unwrap().insert(
        "/etc/resolv.conf".to_string(),
        "nameserver 192.0.2.1\n".to_string(),
    );
    let cfg = fake_config(true, false, Some("1.1.1.1".parse().unwrap()), None);
    fake.set_failure("ip route replace default", true);
    let err = NetworkGuard::apply_fake(&cfg, "wgT4", fake.clone(), &run)
        .err()
        .expect("apply must fail");
    assert!(err.contains("injected failure"), "unexpected err: {err}");
    let files = fake.files.lock().unwrap();
    assert_eq!(
        files.get("/etc/resolv.conf").map(String::as_str),
        Some("nameserver 192.0.2.1\n")
    );
    assert!(
        !files.keys().any(|k| k.contains("wg-rs-resolv-backup-wgT4")),
        "backup file must be removed after rollback"
    );
    assert!(!Path::new(&run).join("wg-rs-net-state-wgT4").exists());
    let _ = std::fs::remove_dir_all(&run);
}

#[test]
fn resolv_conf_write_failure_cleans_backup_and_preserves_state() {
    use backend::FakeBackend;
    let run = fake_run_dir("dns-write-fail");
    let fake = Arc::new(FakeBackend::new());
    fake.files.lock().unwrap().insert(
        "/etc/resolv.conf".to_string(),
        "nameserver 192.0.2.1\n".to_string(),
    );
    let cfg = fake_config(false, false, Some("1.1.1.1".parse().unwrap()), None);
    fake.set_failure("write /etc/resolv.conf", true);
    let err = NetworkGuard::apply_fake(&cfg, "wgT5", fake.clone(), &run)
        .err()
        .expect("apply must fail");
    assert!(
        err.contains("write /etc/resolv.conf"),
        "unexpected err: {err}"
    );
    let files = fake.files.lock().unwrap();
    assert_eq!(
        files.get("/etc/resolv.conf").map(String::as_str),
        Some("nameserver 192.0.2.1\n")
    );
    assert!(!files.keys().any(|k| k.contains("wg-rs-resolv-backup-wgT5")));
    assert!(!Path::new(&run).join("wg-rs-net-state-wgT5").exists());
    let _ = std::fs::remove_dir_all(&run);
}

#[test]
fn resolv_conf_absent_before_apply_is_removed_on_rollback() {
    use backend::FakeBackend;
    let run = fake_run_dir("dns-absent");
    let fake = Arc::new(FakeBackend::new());
    let cfg = fake_config(true, false, Some("1.1.1.1".parse().unwrap()), None);
    fake.set_failure("ip route replace default", true);
    let err = NetworkGuard::apply_fake(&cfg, "wgT7", fake.clone(), &run)
        .err()
        .expect("apply must fail");
    assert!(err.contains("injected failure"), "unexpected err: {err}");
    assert!(!fake.files.lock().unwrap().contains_key("/etc/resolv.conf"));
    let _ = std::fs::remove_dir_all(&run);
}

fn stale_state(tun: &str) -> NetworkState {
    NetworkState {
        pid: 4_000_000,
        starttime: 0,
        tun: tun.to_string(),
        orig4: Some(legacy_route(false, "default via 192.0.2.1 dev eth0")),
        fallback4: Some(legacy_route(false, "default via 192.0.2.1 dev eth0")),
        routes4: vec![prefix_route(false, "198.51.100.1/32")],
        orig6: Some(legacy_route(true, "default via fe80::1 dev eth0")),
        fallback6: Some(legacy_route(true, "default via fe80::1 dev eth0")),
        routes6: vec![prefix_route(true, "2001:db8::1/128")],
        dns: "resolv".to_string(),
        dns_server: "1.1.1.1".to_string(),
        fwd4: "0".to_string(),
        fwd6: "0".to_string(),
        nft4: true,
        nft6: true,
        redirect4: true,
        redirect6: true,
        order: 10,
    }
}

fn state_path_for(run: &str, tun: &str) -> std::path::PathBuf {
    Path::new(run).join(format!("wg-rs-net-state-{}", sanitize_ifname(tun)))
}

fn write_state_for_test(run: &str, state: &NetworkState) {
    std::fs::create_dir_all(run).unwrap();
    std::fs::write(state_path_for(run, &state.tun), state.format()).unwrap();
}

fn add_active_other(run: &str, state: &NetworkState) {
    std::fs::create_dir_all(Path::new(run).join("sys").join(&state.tun)).unwrap();
    write_state_for_test(run, state);
}

fn run_reconcile_fail_retry(label: &str, state: NetworkState, fail_template: &str) {
    use backend::FakeBackend;
    let run = fake_run_dir(&format!("reconcile-{label}"));
    std::fs::create_dir_all(Path::new(&run).join("sys")).unwrap();
    let fake = Arc::new(FakeBackend::new());
    let tun = state.tun.clone();
    let backup = format!("{}/wg-rs-resolv-backup-{}", run, sanitize_ifname(&tun));
    if state.dns == "resolv" {
        fake.files.lock().unwrap().insert(
            "/etc/resolv.conf".to_string(),
            format!("nameserver {}\n", state.dns_server),
        );
        fake.files
            .lock()
            .unwrap()
            .insert(backup.clone(), "nameserver 192.0.2.1\n".to_string());
    }
    fake.files
        .lock()
        .unwrap()
        .insert("/proc/sys/net/ipv4/ip_forward".to_string(), "1".to_string());
    fake.files.lock().unwrap().insert(
        "/proc/sys/net/ipv6/conf/all/forwarding".to_string(),
        "1".to_string(),
    );
    *fake.ip_default.lock().unwrap() = format!("default via 10.0.0.1 dev {tun}\n");
    *fake.ip_default_v6.lock().unwrap() = format!("default via fe80::1 dev {tun}\n");
    if let Some(r4) = state.routes4.first() {
        fake.ip_exact
            .lock()
            .unwrap()
            .insert(r4.destination_cidr(), "present".to_string());
    }
    if let Some(r6) = state.routes6.first() {
        fake.ip_exact
            .lock()
            .unwrap()
            .insert(r6.destination_cidr(), "present".to_string());
    }
    write_state_for_test(&run, &state);
    let state_path = state_path_for(&run, &tun);
    let pattern = fail_template
        .replace("@RUN@", &run)
        .replace("@BACKUP@", &backup)
        .replace("@TUN@", &tun);
    fake.set_failure(&pattern, true);
    let err = NetworkGuard::reconcile_fake(&tun, fake.clone(), &run)
        .err()
        .unwrap_or_else(|| panic!("reconcile must fail for pattern {pattern:?}"));
    assert!(
        err.contains("state preserved"),
        "unexpected reconcile error for {pattern:?}: {err}"
    );
    assert!(
        state_path.exists(),
        "state must be preserved after failed reconcile ({pattern:?})"
    );
    fake.clear_failure();
    NetworkGuard::reconcile_fake(&tun, fake.clone(), &run)
        .unwrap_or_else(|e| panic!("retry reconcile failed after {pattern:?}: {e}"));
    assert!(
        !state_path.exists(),
        "state must be removed after successful retry ({pattern:?})"
    );
    let _ = std::fs::remove_dir_all(&run);
}

#[test]
fn reconcile_fails_safely_and_retries_after_any_step_failure() {
    let tun = "wgR1";
    let cases: Vec<(&str, &str)> = vec![
        ("nft-v4", "nft delete table ip wg_rs_nat_@TUN@"),
        ("nft-v6", "nft delete table ip6 wg_rs_nat6_@TUN@"),
        ("fwd-v4", "write /proc/sys/net/ipv4/ip_forward"),
        ("fwd-v6", "write /proc/sys/net/ipv6/conf/all/forwarding"),
        (
            "default-v4",
            "ip route replace default via 192.0.2.1 dev eth0",
        ),
        (
            "default-v6",
            "ip -6 route replace default via fe80::1 dev eth0",
        ),
        ("dns-restore", "copy @BACKUP@ /etc/resolv.conf"),
        ("dns-backup-remove", "remove @BACKUP@"),
        ("route-v4", "ip route del 198.51.100.1/32"),
        ("route-v6", "ip -6 route del 2001:db8::1/128"),
        ("route-check", "ip route list exact 198.51.100.1/32"),
    ];
    for (label, pattern) in cases {
        run_reconcile_fail_retry(label, stale_state(tun), pattern);
    }
    let mut systemd_state = stale_state(tun);
    systemd_state.dns = "systemd".to_string();
    systemd_state.dns_server.clear();
    run_reconcile_fail_retry("systemd-dns", systemd_state, "resolvectl revert @TUN@");
}

#[test]
fn reconcile_respects_shared_routes_forwarding_and_nat_across_instances() {
    use backend::FakeBackend;
    let tun = "wgR2";
    let run = fake_run_dir("reconcile-shared");
    std::fs::create_dir_all(Path::new(&run).join("sys")).unwrap();
    let fake = Arc::new(FakeBackend::new());
    fake.files
        .lock()
        .unwrap()
        .insert("/proc/sys/net/ipv4/ip_forward".to_string(), "1".to_string());
    fake.files.lock().unwrap().insert(
        "/proc/sys/net/ipv6/conf/all/forwarding".to_string(),
        "1".to_string(),
    );
    for route in [
        "198.51.100.1/32",
        "198.51.100.2/32",
        "2001:db8::1/128",
        "2001:db8::2/128",
    ] {
        fake.ip_exact
            .lock()
            .unwrap()
            .insert(route.to_string(), "present".to_string());
    }
    add_active_other(
        &run,
        &NetworkState {
            tun: "wgO".to_string(),
            pid: 4_000_001,
            routes4: vec![prefix_route(false, "198.51.100.1/32")],
            routes6: vec![prefix_route(true, "2001:db8::1/128")],
            fwd4: "0".to_string(),
            fwd6: "0".to_string(),
            nft4: true,
            nft6: true,
            order: 5,
            ..Default::default()
        },
    );
    let mut state = stale_state(tun);
    state.orig4 = None;
    state.fallback4 = None;
    state.orig6 = None;
    state.fallback6 = None;
    state.redirect4 = false;
    state.redirect6 = false;
    state.dns.clear();
    state.dns_server.clear();
    state.routes4 = vec![
        prefix_route(false, "198.51.100.1/32"),
        prefix_route(false, "198.51.100.2/32"),
    ];
    state.routes6 = vec![
        prefix_route(true, "2001:db8::1/128"),
        prefix_route(true, "2001:db8::2/128"),
    ];
    write_state_for_test(&run, &state);
    NetworkGuard::reconcile_fake(tun, fake.clone(), &run).expect("reconcile should succeed");
    assert!(!state_path_for(&run, tun).exists());
    let cmds = fake.commands();
    assert!(cmds
        .iter()
        .any(|c| c == "nft delete table ip wg_rs_nat_wgR2"));
    assert!(cmds
        .iter()
        .any(|c| c == "nft delete table ip6 wg_rs_nat6_wgR2"));
    assert!(cmds.iter().any(|c| c == "ip route del 198.51.100.2/32"));
    assert!(cmds.iter().any(|c| c == "ip -6 route del 2001:db8::2/128"));
    assert!(
        !cmds.iter().any(|c| c == "ip route del 198.51.100.1/32"),
        "shared endpoint route must not be deleted: {cmds:?}"
    );
    assert!(
        !cmds.iter().any(|c| c == "ip -6 route del 2001:db8::1/128"),
        "shared IPv6 endpoint route must not be deleted: {cmds:?}"
    );
    assert!(
        !cmds
            .iter()
            .any(|c| c.starts_with("write /proc/sys/net/ipv")),
        "forwarding must not be restored while another gateway is active: {cmds:?}"
    );
    let files = fake.files.lock().unwrap();
    assert_eq!(
        files
            .get("/proc/sys/net/ipv4/ip_forward")
            .map(String::as_str),
        Some("1")
    );
    drop(files);
    let _ = std::fs::remove_dir_all(&run);
}

#[test]
fn reconcile_follows_stacked_instance_for_default_and_dns_with_retry() {
    use backend::FakeBackend;
    let tun = "wgR3";
    let run = fake_run_dir("reconcile-stacked");
    std::fs::create_dir_all(Path::new(&run).join("sys")).unwrap();
    let fake = Arc::new(FakeBackend::new());
    let backup = format!("{}/wg-rs-resolv-backup-{}", run, sanitize_ifname(tun));
    fake.files.lock().unwrap().insert(
        "/etc/resolv.conf".to_string(),
        "nameserver 1.1.1.1\n".to_string(),
    );
    fake.files
        .lock()
        .unwrap()
        .insert(backup.clone(), "nameserver 192.0.2.1\n".to_string());
    *fake.ip_default.lock().unwrap() = format!("default via 10.0.0.1 dev {tun}\n");
    add_active_other(
        &run,
        &NetworkState {
            tun: "wgO".to_string(),
            pid: 4_000_002,
            redirect4: true,
            dns: "resolv".to_string(),
            dns_server: "9.9.9.9".to_string(),
            order: 5,
            ..Default::default()
        },
    );
    let state = NetworkState {
        pid: 4_000_003,
        starttime: 0,
        tun: tun.to_string(),
        orig4: Some(legacy_route(false, "default via 192.0.2.1 dev eth0")),
        fallback4: Some(legacy_route(false, "default via 192.0.2.1 dev eth0")),
        dns: "resolv".to_string(),
        dns_server: "1.1.1.1".to_string(),
        redirect4: true,
        order: 10,
        ..Default::default()
    };
    write_state_for_test(&run, &state);
    fake.set_failure("write /etc/resolv.conf", true);
    let err = NetworkGuard::reconcile_fake(tun, fake.clone(), &run)
        .err()
        .expect("reconcile must fail");
    assert!(err.contains("state preserved"), "{err}");
    assert!(state_path_for(&run, tun).exists());
    assert!(
        fake.files.lock().unwrap().contains_key(&backup),
        "backup must be kept when restoring DNS fails"
    );
    fake.clear_failure();
    NetworkGuard::reconcile_fake(tun, fake.clone(), &run).expect("retry should succeed");
    assert!(!state_path_for(&run, tun).exists());
    let cmds = fake.commands();
    assert!(
        cmds.iter().any(|c| c == "ip route replace default dev wgO"),
        "default route must follow the other active instance: {cmds:?}"
    );
    let files = fake.files.lock().unwrap();
    assert_eq!(
        files.get("/etc/resolv.conf").map(String::as_str),
        Some("nameserver 9.9.9.9\n")
    );
    assert!(!files.contains_key(&backup));
    drop(files);
    let _ = std::fs::remove_dir_all(&run);
}

#[test]
fn successful_apply_cleanup_rolls_back_journal_and_removes_state() {
    use backend::FakeBackend;
    let run = fake_run_dir("cleanup-ok");
    let fake = Arc::new(FakeBackend::new());
    let cfg = fake_config(
        true,
        false,
        None,
        Some("198.51.100.1:51820".parse().unwrap()),
    );
    let mut guard = NetworkGuard::apply_fake(&cfg, "wgT6", fake.clone(), &run).expect("apply ok");
    assert!(Path::new(&run).join("wg-rs-net-state-wgT6").exists());
    let before = fake.commands();
    assert!(before
        .iter()
        .any(|c| c == "ip route add 198.51.100.1/32 via 192.0.2.1 dev eth0"));
    guard.cleanup();
    let cmds = fake.commands();
    assert!(cmds.iter().any(|c| c == "ip route del 198.51.100.1/32"));
    assert!(!Path::new(&run).join("wg-rs-net-state-wgT6").exists());
    let _ = std::fs::remove_dir_all(&run);
}

#[test]
fn property_rollback_matrix_preserves_cleanup_invariants() {
    use backend::FakeBackend;
    struct Case {
        name: &'static str,
        redirect: bool,
        gateway: bool,
        dns: Option<IpAddr>,
        endpoint: Option<std::net::SocketAddr>,
        apply_failures: &'static [&'static str],
        rollback_failures: &'static [Option<&'static str>],
    }
    let cases = [
        Case {
            name: "redirect",
            redirect: true,
            gateway: false,
            dns: None,
            endpoint: Some("198.51.100.1:51820".parse().unwrap()),
            apply_failures: &["ip route add 198.51.100.1/32", "ip route replace default"],
            rollback_failures: &[None, Some("ip route del 198.51.100.1/32")],
        },
        Case {
            name: "dns-redirect",
            redirect: true,
            gateway: false,
            dns: Some("1.1.1.1".parse().unwrap()),
            endpoint: Some("198.51.100.1:51820".parse().unwrap()),
            apply_failures: &["write /etc/resolv.conf", "ip route replace default"],
            rollback_failures: &[None, Some("copy ")],
        },
        Case {
            name: "gateway",
            redirect: false,
            gateway: true,
            dns: None,
            endpoint: None,
            apply_failures: &["write /proc/sys/net/ipv4/ip_forward", "nft -f -"],
            rollback_failures: &[None, Some("write /proc/sys/net/ipv4/ip_forward")],
        },
    ];
    for case in cases {
        for (fi, apply_failure) in case.apply_failures.iter().enumerate() {
            for (ri, rollback_failure) in case.rollback_failures.iter().enumerate() {
                let label = format!("{}-{fi}-{ri}", case.name);
                let run = fake_run_dir(&label);
                let fake = Arc::new(FakeBackend::new());
                fake.files.lock().unwrap().insert(
                    "/etc/resolv.conf".to_string(),
                    "nameserver 192.0.2.1\n".to_string(),
                );
                fake.files
                    .lock()
                    .unwrap()
                    .insert("/proc/sys/net/ipv4/ip_forward".to_string(), "0".to_string());
                let cfg = fake_config(case.redirect, case.gateway, case.dns, case.endpoint);
                let tun = format!("wgP{fi}{ri}");
                fake.set_failure(apply_failure, true);
                if let Some(pattern) = rollback_failure {
                    fake.add_failure(pattern, false);
                }
                let state_path = state_path_for(&run, &tun);
                match NetworkGuard::apply_fake(&cfg, &tun, fake.clone(), &run) {
                    Ok(mut guard) => {
                        assert!(
                            state_path.exists(),
                            "{label}: successful apply must write state"
                        );
                        guard.cleanup();
                    }
                    Err(e) if e.contains("rollback failed") => {
                        assert!(
                            state_path.exists(),
                            "{label}: failed rollback must preserve state: {e}"
                        );
                        fake.clear_failure();
                        NetworkGuard::reconcile_fake(&tun, fake.clone(), &run)
                            .unwrap_or_else(|e| panic!("{label}: reconcile retry failed: {e}"));
                    }
                    Err(_) => {}
                }
                assert!(
                    !state_path.exists(),
                    "{label}: state must be removed after cleanup/reconcile"
                );
                let files = fake.files.lock().unwrap();
                assert_eq!(
                    files.get("/etc/resolv.conf").map(String::as_str),
                    Some("nameserver 192.0.2.1\n"),
                    "{label}: resolv.conf must be restored"
                );
                assert_eq!(
                    files
                        .get("/proc/sys/net/ipv4/ip_forward")
                        .map(String::as_str),
                    Some("0"),
                    "{label}: forwarding sysctl must be restored"
                );
                drop(files);
                let _ = std::fs::remove_dir_all(&run);
            }
        }
    }
}

#[test]
fn property_reconcile_transitions_are_fail_safe_and_idempotent() {
    use backend::FakeBackend;
    for seed in 0..18u64 {
        let tun = format!("wgQ{seed}");
        let redirect4 = seed % 2 == 0;
        let redirect6 = seed % 3 == 0;
        let nft4 = seed % 4 == 0 || (!redirect4 && seed % 5 == 0);
        let nft6 = seed % 6 == 0;
        let fwd4 = if nft4 && seed % 2 == 0 { "0" } else { "" };
        let fwd6 = if nft6 && seed % 2 == 0 { "0" } else { "" };
        let dns_mode = match seed % 3 {
            0 => "",
            1 => "resolv",
            _ => "systemd",
        };
        let route4 = if seed % 5 == 0 {
            Some(prefix_route(false, "198.51.100.1/32"))
        } else {
            None
        };
        let route6 = if seed % 7 == 0 {
            Some(prefix_route(true, "2001:db8::1/128"))
        } else {
            None
        };
        let state = NetworkState {
            pid: 4_000_000,
            starttime: 0,
            tun: tun.clone(),
            orig4: redirect4.then(|| legacy_route(false, "default via 192.0.2.1 dev eth0")),
            fallback4: redirect4.then(|| legacy_route(false, "default via 192.0.2.1 dev eth0")),
            routes4: route4.clone().into_iter().collect(),
            orig6: redirect6.then(|| legacy_route(true, "default via fe80::1 dev eth0")),
            fallback6: redirect6.then(|| legacy_route(true, "default via fe80::1 dev eth0")),
            routes6: route6.clone().into_iter().collect(),
            dns: dns_mode.to_string(),
            dns_server: if dns_mode == "resolv" {
                "1.1.1.1".to_string()
            } else {
                String::new()
            },
            fwd4: fwd4.to_string(),
            fwd6: fwd6.to_string(),
            nft4,
            nft6,
            redirect4,
            redirect6,
            order: 10 + seed,
        };
        let run = fake_run_dir(&format!("prop-reconcile-{seed}"));
        std::fs::create_dir_all(Path::new(&run).join("sys")).unwrap();
        let fake = Arc::new(FakeBackend::new());
        fake.files
            .lock()
            .unwrap()
            .insert("/proc/sys/net/ipv4/ip_forward".to_string(), "1".to_string());
        fake.files.lock().unwrap().insert(
            "/proc/sys/net/ipv6/conf/all/forwarding".to_string(),
            "1".to_string(),
        );
        if dns_mode == "resolv" {
            fake.files.lock().unwrap().insert(
                "/etc/resolv.conf".to_string(),
                "nameserver 1.1.1.1\n".to_string(),
            );
            let backup = format!("{}/wg-rs-resolv-backup-{}", run, sanitize_ifname(&tun));
            fake.files
                .lock()
                .unwrap()
                .insert(backup, "nameserver 192.0.2.1\n".to_string());
        }
        *fake.ip_default.lock().unwrap() = format!("default via 10.0.0.1 dev {tun}\n");
        *fake.ip_default_v6.lock().unwrap() = format!("default via fe80::1 dev {tun}\n");
        if let Some(r) = &route4 {
            fake.ip_exact
                .lock()
                .unwrap()
                .insert(r.destination_cidr(), "present".to_string());
        }
        if let Some(r) = &route6 {
            fake.ip_exact
                .lock()
                .unwrap()
                .insert(r.destination_cidr(), "present".to_string());
        }
        write_state_for_test(&run, &state);
        let state_path = state_path_for(&run, &tun);

        let mut failures: Vec<String> = Vec::new();
        if redirect4 {
            failures.push("ip route replace default".to_string());
        }
        if redirect6 {
            failures.push("ip -6 route replace default".to_string());
        }
        if nft4 {
            failures.push(format!(
                "nft delete table ip wg_rs_nat_{}",
                sanitize_ifname(&tun)
            ));
        }
        if nft6 {
            failures.push(format!(
                "nft delete table ip6 wg_rs_nat6_{}",
                sanitize_ifname(&tun)
            ));
        }
        if !fwd4.is_empty() {
            failures.push("write /proc/sys/net/ipv4/ip_forward".to_string());
        }
        if !fwd6.is_empty() {
            failures.push("write /proc/sys/net/ipv6/conf/all/forwarding".to_string());
        }
        if dns_mode == "resolv" {
            failures.push(format!(
                "copy {run}/wg-rs-resolv-backup-{} /etc/resolv.conf",
                sanitize_ifname(&tun)
            ));
        } else if dns_mode == "systemd" {
            failures.push(format!("resolvectl revert {tun}"));
        }
        if let Some(r) = &route4 {
            failures.push(format!("ip route del {}", r.destination_cidr()));
        }
        if let Some(r) = &route6 {
            failures.push(format!("ip -6 route del {}", r.destination_cidr()));
        }
        assert!(
            !failures.is_empty(),
            "seed {seed} generated no failure point"
        );
        let pattern = &failures[(seed as usize) % failures.len()];
        fake.set_failure(pattern, true);
        let err = NetworkGuard::reconcile_fake(&tun, fake.clone(), &run)
            .err()
            .unwrap_or_else(|| panic!("seed {seed}: reconcile must fail for {pattern:?}"));
        assert!(
            err.contains("state preserved"),
            "seed {seed}: unexpected error for {pattern:?}: {err}"
        );
        assert!(state_path.exists(), "seed {seed}: state must be preserved");
        fake.clear_failure();
        NetworkGuard::reconcile_fake(&tun, fake.clone(), &run)
            .unwrap_or_else(|e| panic!("seed {seed}: retry failed: {e}"));
        assert!(!state_path.exists(), "seed {seed}: state must be removed");

        let cmds = fake.commands();
        if redirect4 {
            assert!(cmds
                .iter()
                .any(|c| c.starts_with("ip route replace default")));
        }
        if redirect6 {
            assert!(cmds
                .iter()
                .any(|c| c.starts_with("ip -6 route replace default")));
        }
        if nft4 {
            assert!(cmds.iter().any(|c| {
                c == &format!("nft delete table ip wg_rs_nat_{}", sanitize_ifname(&tun))
            }));
        }
        if nft6 {
            assert!(cmds.iter().any(|c| {
                c == &format!("nft delete table ip6 wg_rs_nat6_{}", sanitize_ifname(&tun))
            }));
        }
        if let Some(r) = &route4 {
            assert!(cmds
                .iter()
                .any(|c| c == &format!("ip route del {}", r.destination_cidr())));
        }
        if let Some(r) = &route6 {
            assert!(cmds
                .iter()
                .any(|c| c == &format!("ip -6 route del {}", r.destination_cidr())));
        }
        if dns_mode == "systemd" {
            assert!(cmds
                .iter()
                .any(|c| c == &format!("resolvectl revert {tun}")));
        }
        let files = fake.files.lock().unwrap();
        if !fwd4.is_empty() {
            assert_eq!(
                files
                    .get("/proc/sys/net/ipv4/ip_forward")
                    .map(String::as_str),
                Some(fwd4)
            );
        }
        if !fwd6.is_empty() {
            assert_eq!(
                files
                    .get("/proc/sys/net/ipv6/conf/all/forwarding")
                    .map(String::as_str),
                Some(fwd6)
            );
        }
        if dns_mode == "resolv" {
            assert_eq!(
                files.get("/etc/resolv.conf").map(String::as_str),
                Some("nameserver 192.0.2.1\n")
            );
            assert!(!files.keys().any(|k| k.contains("wg-rs-resolv-backup-")));
        }
        drop(files);
        let _ = std::fs::remove_dir_all(&run);
    }
}

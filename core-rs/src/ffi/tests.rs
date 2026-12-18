use super::*;
use crate::engine::Stats;
use crate::runtime::{test_runtime, AnalyticsHandle};
use crate::tcp::{AnalyticsSnapshot, PeerTcpStats, TcpStats, TrafficStats};
use crate::{encode_key_base64, generate_private_key, public_key};
use std::ffi::{CStr, CString};
use std::net::UdpSocket;
use std::os::raw::c_char;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};

fn cstr(s: &str) -> CString {
    CString::new(s).unwrap()
}

fn last_error() -> String {
    unsafe {
        CStr::from_ptr(wg_last_error())
            .to_string_lossy()
            .into_owned()
    }
}

fn read_c_buf(buf: &[c_char]) -> String {
    unsafe { CStr::from_ptr(buf.as_ptr()).to_string_lossy().into_owned() }
}

fn key_strings() -> (String, String, String) {
    let private = random_key_string();
    let public = encode_key_base64(&public_key(&crate::parse_key_base64(&private).unwrap()));
    (private, public, encode_key_base64(&[9u8; 32]))
}

fn random_key_string() -> String {
    encode_key_base64(&generate_private_key().unwrap())
}

struct ConfigStrings {
    private_key: CString,
    listen_addr: CString,
    tun_name: CString,
    peer_public_key: CString,
    preshared_key: CString,
    endpoint: CString,
    allowed_ips: CString,
    address: CString,
    address6: CString,
    dns: CString,
    uapi_path: CString,
}

impl ConfigStrings {
    fn new(private: &str, public: &str) -> Self {
        Self {
            private_key: cstr(private),
            listen_addr: cstr("127.0.0.1:0"),
            tun_name: cstr("wgffi0"),
            peer_public_key: cstr(public),
            preshared_key: cstr(""),
            endpoint: cstr(""),
            allowed_ips: cstr("10.77.0.0/24, fd00:77::/64"),
            address: cstr(""),
            address6: cstr(""),
            dns: cstr(""),
            uapi_path: cstr(""),
        }
    }

    fn config(&self) -> WgConfig {
        WgConfig {
            private_key: self.private_key.as_ptr(),
            listen_addr: self.listen_addr.as_ptr(),
            tun_name: self.tun_name.as_ptr(),
            peer_public_key: self.peer_public_key.as_ptr(),
            preshared_key: self.preshared_key.as_ptr(),
            endpoint: self.endpoint.as_ptr(),
            allowed_ips: self.allowed_ips.as_ptr(),
            persistent_keepalive_secs: 0,
            under_load: 0,
            address: self.address.as_ptr(),
            mtu: 0,
            redirect_gateway: 0,
            gateway: 0,
            workers: 0,
            address6: self.address6.as_ptr(),
            dns: self.dns.as_ptr(),
            auto_under_load: 0,
            uapi_path: self.uapi_path.as_ptr(),
        }
    }
}

fn with_ctx_inner<R>(ctx: *mut WgCtx, f: impl FnOnce(&WgCtxInner) -> R) -> R {
    let ctx = unsafe { &*ctx };
    let inner = ctx.inner.lock().unwrap();
    f(&inner)
}

fn with_ctx_inner_mut<R>(ctx: *mut WgCtx, f: impl FnOnce(&mut WgCtxInner) -> R) -> R {
    let ctx = unsafe { &*ctx };
    let mut inner = ctx.inner.lock().unwrap();
    f(&mut inner)
}

fn assert_new_error(cfg: &WgConfig, needle: &str) {
    let ctx = unsafe { wg_ctx_new(cfg) };
    assert!(ctx.is_null(), "expected wg_ctx_new to fail ({needle})");
    let err = last_error();
    assert!(
        err.contains(needle),
        "expected error containing {needle:?}, got {err:?}"
    );
}

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempPath {
    path: PathBuf,
    is_dir: bool,
}

impl TempPath {
    fn new(suffix: &str) -> Self {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        Self {
            path: std::env::temp_dir().join(format!(
                "wg-road-ffi-test-{}-{}-{suffix}",
                std::process::id(),
                seq
            )),
            is_dir: false,
        }
    }

    fn write_config(contents: &str, mode: u32) -> Self {
        let guard = Self::new("conf");
        let mut file = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(mode)
            .open(&guard.path)
            .unwrap();
        std::io::Write::write_all(&mut file, contents.as_bytes()).unwrap();
        std::fs::set_permissions(&guard.path, std::fs::Permissions::from_mode(mode)).unwrap();
        guard
    }

    fn dir() -> Self {
        let mut guard = Self::new("dir");
        std::fs::create_dir(&guard.path).unwrap();
        guard.is_dir = true;
        guard
    }

    fn cstring(&self) -> CString {
        cstr(&self.path.to_string_lossy())
    }
}

impl Drop for TempPath {
    fn drop(&mut self) {
        if self.is_dir {
            let _ = std::fs::remove_dir_all(&self.path);
        } else {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

fn sample_snapshot() -> AnalyticsSnapshot {
    let peer = |id: usize, key: &str, opened: u64, tx: u64| PeerTcpStats {
        peer: id,
        public_key: key.to_string(),
        tcp: TcpStats {
            opened,
            closed: opened.saturating_sub(1),
            active: 1,
            failed: 0,
        },
        traffic: TrafficStats {
            tx_packets: tx,
            tx_bytes: tx * 100,
            rx_packets: tx + 1,
            rx_bytes: (tx + 1) * 100,
            handshakes: id as u64 + 1,
        },
    };
    AnalyticsSnapshot {
        tcp: TcpStats {
            opened: 6,
            closed: 3,
            active: 3,
            failed: 1,
        },
        peers: vec![
            peer(0, "peer-key-0", 1, 10),
            peer(1, "peer-key-1", 2, 20),
            peer(2, "peer-key-2", 3, 30),
        ],
    }
}

#[test]
fn version_and_error_helpers() {
    assert_eq!(wg_abi_version(), 1);
    let version = unsafe { CStr::from_ptr(wg_version()).to_str().unwrap() };
    assert!(version.starts_with("wg-road "));
    assert!(version.len() > "wg-road ".len());

    clear_last_error();
    assert_eq!(last_error(), "");
    set_last_error("failed\0detail");
    assert_eq!(last_error(), "failed?detail");
    clear_last_error();
    assert_eq!(last_error(), "");

    let bad = [0xffu8, 0];
    let bad_ptr = bad.as_ptr() as *const c_char;
    let err = unsafe { cstr_required(bad_ptr, "field") }.unwrap_err();
    assert_eq!(err, "field is not valid UTF-8");
    let err = unsafe { cstr_optional(bad_ptr, "opt") }.unwrap_err();
    assert_eq!(err, "opt is not valid UTF-8");
    assert_eq!(
        unsafe { cstr_required(ptr::null(), "req") }.unwrap_err(),
        "req is NULL"
    );
    assert_eq!(unsafe { cstr_optional(ptr::null(), "opt") }.unwrap(), None);
    let empty = cstr("");
    assert_eq!(
        unsafe { cstr_optional(empty.as_ptr(), "opt") }.unwrap(),
        None
    );
    let value = cstr("hello");
    assert_eq!(
        unsafe { cstr_optional(value.as_ptr(), "opt") }.unwrap(),
        Some("hello".to_string())
    );
    assert_eq!(
        unsafe { cstr_required(value.as_ptr(), "req") }.unwrap(),
        "hello"
    );
}

#[test]
fn keypair_and_public_key_api() {
    let mut priv_buf = [0 as c_char; 45];
    let mut pub_buf = [0 as c_char; 45];
    set_last_error("stale");
    unsafe { wg_generate_keypair(priv_buf.as_mut_ptr(), pub_buf.as_mut_ptr()) };
    assert_eq!(last_error(), "");
    let priv_b64 = read_c_buf(&priv_buf);
    let pub_b64 = read_c_buf(&pub_buf);
    assert_eq!(priv_b64.len(), 44);
    assert_eq!(pub_b64.len(), 44);

    let mut derived = [0 as c_char; 45];
    let priv_c = cstr(&priv_b64);
    set_last_error("stale");
    assert_eq!(
        unsafe { wg_public_key(priv_c.as_ptr(), derived.as_mut_ptr()) },
        0
    );
    assert_eq!(last_error(), "");
    assert_eq!(read_c_buf(&derived), pub_b64);

    // NULL optional outputs are accepted and do not crash.
    unsafe { wg_generate_keypair(ptr::null_mut(), ptr::null_mut()) };
    assert_eq!(last_error(), "");

    // Invalid inputs to wg_public_key.
    assert_eq!(
        unsafe { wg_public_key(priv_c.as_ptr(), ptr::null_mut()) },
        -1
    );
    assert!(last_error().contains("pub_b64 is NULL"));
    assert_eq!(
        unsafe { wg_public_key(ptr::null(), derived.as_mut_ptr()) },
        -1
    );
    assert!(last_error().contains("priv_b64 is NULL"));
    let bad_b64 = cstr("not-base64");
    assert_eq!(
        unsafe { wg_public_key(bad_b64.as_ptr(), derived.as_mut_ptr()) },
        -1
    );
    assert!(last_error().contains("invalid base64"));
    let short_b64 = cstr("AAAA");
    assert_eq!(
        unsafe { wg_public_key(short_b64.as_ptr(), derived.as_mut_ptr()) },
        -1
    );
    let bad_utf8 = [0xffu8, 0];
    assert_eq!(
        unsafe { wg_public_key(bad_utf8.as_ptr() as *const c_char, derived.as_mut_ptr(),) },
        -1
    );
    assert!(last_error().contains("not valid UTF-8"));

    // Injected RNG failure path (unreachable through the OS RNG in normal tests).
    let mut priv_err = [0x41 as c_char; 45];
    let mut pub_err = [0x41 as c_char; 45];
    unsafe {
        generate_keypair_into(
            priv_err.as_mut_ptr(),
            pub_err.as_mut_ptr(),
            Err("rng down".to_string()),
        );
    }
    assert_eq!(last_error(), "rng down");
    assert_eq!(read_c_buf(&priv_err), "");
    assert_eq!(read_c_buf(&pub_err), "");

    unsafe { write_c_string(ptr::null_mut(), "ignored") };
    let mut small = [0 as c_char; 8];
    unsafe { write_c_string(small.as_mut_ptr(), "ok") };
    assert_eq!(read_c_buf(&small), "ok");
}

#[test]
fn ctx_new_parses_full_config() {
    let (private, public, psk) = key_strings();
    let mut strings = ConfigStrings::new(&private, &public);
    strings.tun_name = cstr("wgfull");
    strings.listen_addr = cstr("127.0.0.1:51821");
    strings.preshared_key = cstr(&psk);
    strings.endpoint = cstr("127.0.0.1:51822");
    strings.allowed_ips = cstr(" 10.0.0.0/8 , 2001:db8::/32 ,, ");
    strings.address = cstr("10.99.0.1/24");
    strings.address6 = cstr("fd00::1/64");
    strings.dns = cstr("1.1.1.1");
    strings.uapi_path = cstr("/tmp/wg-road-ffi.sock");
    let mut cfg = strings.config();
    cfg.persistent_keepalive_secs = 25;
    cfg.under_load = 1;
    cfg.mtu = 1420;
    cfg.gateway = 1;
    cfg.workers = 2;
    cfg.auto_under_load = 1;

    set_last_error("stale");
    let ctx = unsafe { wg_ctx_new(&cfg) };
    assert!(!ctx.is_null());
    assert_eq!(last_error(), "");
    with_ctx_inner(ctx, |inner| {
        let c = &inner.config;
        assert_eq!(c.private_key, crate::parse_key_base64(&private).unwrap());
        assert_eq!(c.listen, "127.0.0.1:51821".parse().unwrap());
        assert_eq!(c.tun_name, "wgfull");
        assert_eq!(c.peers.len(), 1);
        let p = &c.peers[0];
        assert_eq!(p.public_key, crate::parse_key_base64(&public).unwrap());
        assert_eq!(
            p.preshared_key,
            Some(crate::parse_key_base64(&psk).unwrap())
        );
        assert_eq!(p.endpoint, Some("127.0.0.1:51822".parse().unwrap()));
        assert_eq!(p.allowed_ips.len(), 2);
        assert_eq!(p.persistent_keepalive_secs, Some(25));
        assert!(c.under_load);
        assert_eq!(c.address.as_deref(), Some("10.99.0.1/24"));
        assert_eq!(c.address6.as_deref(), Some("fd00::1/64"));
        assert_eq!(c.mtu, Some(1420));
        assert_eq!(c.dns, Some("1.1.1.1".parse().unwrap()));
        assert_eq!(c.uapi_path.as_deref(), Some("/tmp/wg-road-ffi.sock"));
        assert_eq!(c.workers, 2);
        assert!(c.auto_under_load);
        assert!(c.gateway);
        assert!(!c.redirect_gateway);
        assert!(c.manage_network);
        assert!(c.persist_peers);
        assert_eq!(c.network_backend, NetworkBackendKind::Auto);
        assert_eq!(inner.last_analytics.peers.len(), 1);
        assert_eq!(inner.last_analytics.peers[0].public_key, public);
    });
    unsafe { wg_ctx_free(ctx) };
}

#[test]
fn ctx_new_defaults_and_flags() {
    let (private, public, _) = key_strings();
    let strings = ConfigStrings::new(&private, &public);
    let mut cfg = strings.config();
    cfg.tun_name = ptr::null();
    cfg.auto_under_load = 0;
    let ctx = unsafe { wg_ctx_new(&cfg) };
    assert!(!ctx.is_null());
    with_ctx_inner(ctx, |inner| {
        let c = &inner.config;
        assert_eq!(c.tun_name, "wg0");
        assert!(!c.under_load);
        assert!(c.auto_under_load);
        assert!(!c.redirect_gateway);
        assert!(!c.gateway);
        assert_eq!(c.workers, crate::runtime::default_workers());
        assert!(c.peers[0].preshared_key.is_none());
        assert!(c.peers[0].endpoint.is_none());
        assert_eq!(c.peers[0].persistent_keepalive_secs, None);
        assert!(c.address.is_none());
        assert!(c.address6.is_none());
        assert!(c.mtu.is_none());
        assert!(c.dns.is_none());
        assert!(c.uapi_path.is_none());
    });
    unsafe { wg_ctx_free(ctx) };

    // auto_under_load = 0 means default-enabled in ABI v1.
    let mut cfg2 = strings.config();
    cfg2.auto_under_load = 0;
    let ctx = unsafe { wg_ctx_new(&cfg2) };
    assert!(!ctx.is_null());
    with_ctx_inner(ctx, |inner| assert!(inner.config.auto_under_load));
    unsafe { wg_ctx_free(ctx) };

    let mut cfg3 = strings.config();
    cfg3.auto_under_load = -1;
    cfg3.redirect_gateway = 1;
    cfg3.mtu = 68;
    cfg3.workers = MAX_WORKERS as u32;
    let ctx = unsafe { wg_ctx_new(&cfg3) };
    assert!(!ctx.is_null());
    with_ctx_inner(ctx, |inner| {
        assert!(!inner.config.auto_under_load);
        assert!(inner.config.redirect_gateway);
        assert_eq!(inner.config.mtu, Some(68));
        assert_eq!(inner.config.workers, MAX_WORKERS);
    });
    unsafe { wg_ctx_free(ctx) };
}

#[test]
fn ctx_new_rejects_invalid_configs() {
    let (private, public, psk) = key_strings();
    let strings = ConfigStrings::new(&private, &public);

    assert!(unsafe { wg_ctx_new(ptr::null()) }.is_null());
    assert!(last_error().contains("config is NULL"));

    let base = strings.config();
    let mut cfg = base;
    cfg.private_key = ptr::null();
    assert_new_error(&cfg, "private_key is NULL");

    let bad_key = cstr("not-base64");
    cfg = base;
    cfg.private_key = bad_key.as_ptr();
    assert_new_error(&cfg, "invalid base64");

    cfg = base;
    cfg.listen_addr = ptr::null();
    assert_new_error(&cfg, "listen_addr is NULL");

    let bad_listen = cstr("not-an-address");
    cfg = base;
    cfg.listen_addr = bad_listen.as_ptr();
    assert_new_error(&cfg, "invalid listen_addr");

    cfg = base;
    cfg.peer_public_key = ptr::null();
    assert_new_error(&cfg, "peer_public_key is NULL");

    cfg = base;
    cfg.peer_public_key = bad_key.as_ptr();
    assert_new_error(&cfg, "invalid base64");

    let bad_utf8 = [0xffu8, 0];
    let bad_utf8_ptr = bad_utf8.as_ptr() as *const c_char;
    cfg = base;
    cfg.preshared_key = bad_utf8_ptr;
    assert_new_error(&cfg, "preshared_key is not valid UTF-8");

    let bad_psk = cstr("not-a-key");
    cfg = base;
    cfg.preshared_key = bad_psk.as_ptr();
    assert_new_error(&cfg, "invalid base64");

    let bad_endpoint = cstr("not-an-endpoint");
    cfg = base;
    cfg.endpoint = bad_endpoint.as_ptr();
    assert_new_error(&cfg, "invalid endpoint");

    cfg = base;
    cfg.endpoint = bad_utf8_ptr;
    assert_new_error(&cfg, "endpoint is not valid UTF-8");

    cfg = base;
    cfg.allowed_ips = ptr::null();
    assert_new_error(&cfg, "allowed_ips is NULL");

    let bad_cidr = cstr("not-a-cidr");
    cfg = base;
    cfg.allowed_ips = bad_cidr.as_ptr();
    assert_new_error(&cfg, "invalid IP");

    let empty_list = cstr(" , , ");
    cfg = base;
    cfg.allowed_ips = empty_list.as_ptr();
    assert_new_error(&cfg, "allowed_ips is empty");

    cfg = base;
    cfg.mtu = 67;
    assert_new_error(&cfg, "invalid mtu: 67");

    let bad_dns = cstr("not-an-ip");
    cfg = base;
    cfg.dns = bad_dns.as_ptr();
    assert_new_error(&cfg, "invalid dns");

    cfg = base;
    cfg.dns = bad_utf8_ptr;
    assert_new_error(&cfg, "dns is not valid UTF-8");

    cfg = base;
    cfg.address = bad_utf8_ptr;
    assert_new_error(&cfg, "address is not valid UTF-8");

    cfg = base;
    cfg.address6 = bad_utf8_ptr;
    assert_new_error(&cfg, "address6 is not valid UTF-8");

    cfg = base;
    cfg.uapi_path = bad_utf8_ptr;
    assert_new_error(&cfg, "uapi_path is not valid UTF-8");

    cfg = base;
    cfg.workers = MAX_WORKERS as u32 + 1;
    assert_new_error(&cfg, "invalid workers");

    // A valid PSK parses successfully.
    let psk_c = cstr(&psk);
    cfg = base;
    cfg.preshared_key = psk_c.as_ptr();
    let ctx = unsafe { wg_ctx_new(&cfg) };
    assert!(!ctx.is_null());
    unsafe { wg_ctx_free(ctx) };
}

#[test]
fn ctx_new_from_file_valid_and_rest_handling() {
    let (private, public, psk) = key_strings();
    let (private2, public2, _) = key_strings();
    let config = format!(
        "[Interface]\nPrivateKey = {private}\nListen = 127.0.0.1:0\nTun = wgfile\nAddress = 10.99.0.2/24\nAddress6 = fd00::2/64\nMTU = 1400\nDNS = 1.1.1.1\nUnderLoad = true\nAutoUnderLoad = false\nGateway = true\nUAPI = /tmp/wg-ffi-file.sock\nWorkers = 2\nNetworkBackend = cli\nRest = 127.0.0.1:9191\n\n[Peer]\nPublicKey = {public}\nPresharedKey = {psk}\nEndpoint = 127.0.0.1:51820\nAllowedIPs = 10.99.0.0/24\nPersistentKeepalive = 25\n\n[Peer]\nPublicKey = {public2}\nAllowedIPs = 10.99.1.0/24\n"
    );
    let file = TempPath::write_config(&config, 0o600);
    let path_c = file.cstring();
    let mut rest_buf = [0 as c_char; 64];
    set_last_error("stale");
    let ctx =
        unsafe { wg_ctx_new_from_file(path_c.as_ptr(), rest_buf.as_mut_ptr(), rest_buf.len()) };
    assert!(!ctx.is_null());
    assert_eq!(last_error(), "");
    assert_eq!(read_c_buf(&rest_buf), "127.0.0.1:9191");
    with_ctx_inner(ctx, |inner| {
        let c = &inner.config;
        assert_eq!(c.private_key, crate::parse_key_base64(&private).unwrap());
        assert_eq!(c.listen, "127.0.0.1:0".parse().unwrap());
        assert_eq!(c.tun_name, "wgfile");
        assert_eq!(c.address.as_deref(), Some("10.99.0.2/24"));
        assert_eq!(c.address6.as_deref(), Some("fd00::2/64"));
        assert_eq!(c.mtu, Some(1400));
        assert_eq!(c.dns, Some("1.1.1.1".parse().unwrap()));
        assert!(c.under_load);
        assert!(!c.auto_under_load);
        assert!(c.gateway);
        assert_eq!(c.uapi_path.as_deref(), Some("/tmp/wg-ffi-file.sock"));
        assert_eq!(c.workers, 2);
        assert_eq!(c.network_backend, NetworkBackendKind::Cli);
        assert_eq!(c.peers.len(), 2);
        assert_eq!(
            c.peers[0].public_key,
            crate::parse_key_base64(&public).unwrap()
        );
        assert_eq!(
            c.peers[0].preshared_key,
            Some(crate::parse_key_base64(&psk).unwrap())
        );
        assert_eq!(
            c.peers[0].endpoint,
            Some("127.0.0.1:51820".parse().unwrap())
        );
        assert_eq!(c.peers[0].persistent_keepalive_secs, Some(25));
        assert_eq!(
            c.peers[1].public_key,
            crate::parse_key_base64(&public2).unwrap()
        );
        assert!(c.peers[1].preshared_key.is_none());
        assert!(c.peers[1].endpoint.is_none());
        assert_eq!(inner.last_analytics.peers.len(), 2);
    });
    unsafe { wg_ctx_free(ctx) };

    // Rest present but no output buffer.
    let ctx = unsafe { wg_ctx_new_from_file(path_c.as_ptr(), ptr::null_mut(), 0) };
    assert!(ctx.is_null());
    assert!(last_error().contains("rest_buf is NULL/empty"));
    let mut zero_len = [0 as c_char; 4];
    let ctx = unsafe { wg_ctx_new_from_file(path_c.as_ptr(), zero_len.as_mut_ptr(), 0) };
    assert!(ctx.is_null());
    assert!(last_error().contains("rest_buf is NULL/empty"));

    // Rest buffer too small.
    let mut tiny = [0 as c_char; 4];
    let ctx = unsafe { wg_ctx_new_from_file(path_c.as_ptr(), tiny.as_mut_ptr(), tiny.len()) };
    assert!(ctx.is_null());
    assert!(last_error().contains("rest buffer too small"));

    // No Rest in file: null buffer is accepted; provided buffer becomes empty.
    let no_rest = format!(
        "[Interface]\nPrivateKey = {private2}\n[Peer]\nPublicKey = {public}\nAllowedIPs = 10.0.0.0/8\n"
    );
    let file_no_rest = TempPath::write_config(&no_rest, 0o600);
    let path_no_rest = file_no_rest.cstring();
    let ctx = unsafe { wg_ctx_new_from_file(path_no_rest.as_ptr(), ptr::null_mut(), 0) };
    assert!(!ctx.is_null());
    unsafe { wg_ctx_free(ctx) };
    let mut empty_rest = [0x41 as c_char; 8];
    let ctx = unsafe {
        wg_ctx_new_from_file(
            path_no_rest.as_ptr(),
            empty_rest.as_mut_ptr(),
            empty_rest.len(),
        )
    };
    assert!(!ctx.is_null());
    assert_eq!(read_c_buf(&empty_rest), "");
    unsafe { wg_ctx_free(ctx) };

    // Error branches for file loading.
    assert!(unsafe { wg_ctx_new_from_file(ptr::null(), ptr::null_mut(), 0) }.is_null());
    assert!(last_error().contains("path is NULL"));
    let bad_utf8 = [0xffu8, 0];
    assert!(unsafe {
        wg_ctx_new_from_file(bad_utf8.as_ptr() as *const c_char, ptr::null_mut(), 0)
    }
    .is_null());
    assert!(last_error().contains("path is not valid UTF-8"));

    let missing = TempPath::new("missing");
    let missing_c = missing.cstring();
    assert!(unsafe { wg_ctx_new_from_file(missing_c.as_ptr(), ptr::null_mut(), 0) }.is_null());
    assert!(last_error().contains("stat config"));

    let dir = TempPath::dir();
    let dir_c = dir.cstring();
    assert!(unsafe { wg_ctx_new_from_file(dir_c.as_ptr(), ptr::null_mut(), 0) }.is_null());
    assert!(last_error().contains("not a regular file"));

    let loose = TempPath::write_config(&no_rest, 0o644);
    let loose_c = loose.cstring();
    assert!(unsafe { wg_ctx_new_from_file(loose_c.as_ptr(), ptr::null_mut(), 0) }.is_null());
    assert!(last_error().contains("accessible by group/other"));

    let invalid = TempPath::write_config("[Interface]\nUnknown = 1\n", 0o600);
    let invalid_c = invalid.cstring();
    assert!(unsafe { wg_ctx_new_from_file(invalid_c.as_ptr(), ptr::null_mut(), 0) }.is_null());
    assert!(last_error().contains("unknown Interface key"));

    let no_private = TempPath::write_config(
        &format!("[Peer]\nPublicKey = {public}\nAllowedIPs = 10.0.0.0/8\n"),
        0o600,
    );
    let no_private_c = no_private.cstring();
    assert!(unsafe { wg_ctx_new_from_file(no_private_c.as_ptr(), ptr::null_mut(), 0) }.is_null());
    assert!(last_error().contains("config is missing PrivateKey"));
}

#[test]
fn stopped_stats_analytics_and_prometheus_api() {
    let (private, public, _) = key_strings();
    let strings = ConfigStrings::new(&private, &public);
    let cfg = strings.config();
    let ctx = unsafe { wg_ctx_new(&cfg) };
    assert!(!ctx.is_null());

    // Initial context statistics and mapping of every WgStats field.
    let mut stats = WgStats::default();
    let expected = Stats {
        tx_packets: 1,
        rx_packets: 2,
        tx_bytes: 3,
        rx_bytes: 4,
        handshakes: 5,
        rekeys: 6,
        cookies_sent: 7,
        dropped: 8,
        queued: 9,
    };
    with_ctx_inner_mut(ctx, |inner| {
        inner.last_stats = expected.clone();
        inner.last_analytics = sample_snapshot();
    });
    assert_eq!(unsafe { wg_ctx_stats(ctx, &mut stats) }, 0);
    assert_eq!(stats.tx_packets, 1);
    assert_eq!(stats.rx_packets, 2);
    assert_eq!(stats.tx_bytes, 3);
    assert_eq!(stats.rx_bytes, 4);
    assert_eq!(stats.handshakes, 5);
    assert_eq!(stats.rekeys, 6);
    assert_eq!(stats.cookies_sent, 7);
    assert_eq!(stats.dropped, 8);
    assert_eq!(stats.queued, 9);
    assert_eq!(unsafe { wg_ctx_stats(ctx, ptr::null_mut()) }, -1);
    assert_eq!(unsafe { wg_ctx_stats(ptr::null(), &mut stats) }, -1);

    let mut big = [0 as c_char; 4096];
    assert_eq!(
        unsafe { wg_ctx_analytics_json(ctx, ptr::null_mut(), big.len()) },
        -1
    );
    assert!(last_error().contains("output buffer is NULL or empty"));
    assert_eq!(
        unsafe { wg_ctx_analytics_json(ctx, big.as_mut_ptr(), 0) },
        -1
    );
    let mut small = [0 as c_char; 4];
    assert_eq!(
        unsafe { wg_ctx_analytics_json(ctx, small.as_mut_ptr(), small.len()) },
        -1
    );
    assert!(last_error().contains("analytics buffer too small"));
    assert_eq!(
        unsafe { wg_ctx_analytics_json(ctx, big.as_mut_ptr(), big.len()) },
        0
    );
    let json = read_c_buf(&big);
    assert!(json.contains("\"total_peers\":3"));
    assert!(json.contains("\"peer-key-0\""));
    assert!(json.contains("\"opened\":6"));
    assert_eq!(
        unsafe { wg_ctx_analytics_json(ptr::null(), big.as_mut_ptr(), big.len()) },
        -1
    );
    assert!(last_error().contains("ctx is NULL"));

    // Paginated / filtered queries.
    big.fill(0);
    assert_eq!(
        unsafe { wg_ctx_analytics_json_page(ctx, 0, 2, -1, big.as_mut_ptr(), big.len()) },
        0
    );
    let page = read_c_buf(&big);
    assert!(page.contains("\"total_peers\":3"));
    assert!(page.contains("\"limit\":2"));
    assert!(page.contains("\"peer\":0"));
    assert!(page.contains("\"peer\":1"));
    assert!(!page.contains("\"peer\":2"));

    big.fill(0);
    assert_eq!(
        unsafe { wg_ctx_analytics_json_page(ctx, 0, 5, 1, big.as_mut_ptr(), big.len()) },
        0
    );
    let filtered = read_c_buf(&big);
    assert!(filtered.contains("\"peer\":1"));
    assert!(!filtered.contains("\"peer\":0"));
    assert!(!filtered.contains("\"peer\":2"));

    // Filter with offset > 0 or limit 0 returns no peers.
    big.fill(0);
    assert_eq!(
        unsafe { wg_ctx_analytics_json_page(ctx, 1, 5, 1, big.as_mut_ptr(), big.len()) },
        0
    );
    assert!(!read_c_buf(&big).contains("\"peer\":1"));
    big.fill(0);
    assert_eq!(
        unsafe { wg_ctx_analytics_json_page(ctx, 0, 0, 1, big.as_mut_ptr(), big.len()) },
        0
    );
    assert!(!read_c_buf(&big).contains("\"peer\":1"));

    // Missing filter and out-of-range offset.
    big.fill(0);
    assert_eq!(
        unsafe { wg_ctx_analytics_json_page(ctx, 0, 5, 99, big.as_mut_ptr(), big.len()) },
        0
    );
    assert!(!read_c_buf(&big).contains("\"peer\":"));
    big.fill(0);
    assert_eq!(
        unsafe { wg_ctx_analytics_json_page(ctx, 99, 5, -1, big.as_mut_ptr(), big.len()) },
        0
    );
    assert!(!read_c_buf(&big).contains("\"peer\":"));
    assert_eq!(
        unsafe { wg_ctx_analytics_json_page(ptr::null(), 0, 1, -1, big.as_mut_ptr(), big.len()) },
        -1
    );
    assert!(last_error().contains("ctx is NULL"));
    assert_eq!(
        unsafe { wg_ctx_analytics_json_page(ctx, 0, 1, -1, ptr::null_mut(), big.len()) },
        -1
    );
    assert!(last_error().contains("output buffer is NULL or empty"));

    // Prometheus text.
    big.fill(0);
    assert_eq!(
        unsafe { wg_ctx_prometheus(ctx, big.as_mut_ptr(), big.len()) },
        0
    );
    let prom = read_c_buf(&big);
    assert!(prom.contains("wg_tcp_connections_opened_total 6"));
    assert!(prom.contains("wg_peers_total 3"));
    assert!(prom.contains("peer-key-1"));
    assert!(prom.contains("wg_peer_handshakes_total"));
    assert_eq!(
        unsafe { wg_ctx_prometheus(ctx, ptr::null_mut(), big.len()) },
        -1
    );
    assert!(last_error().contains("output buffer is NULL or empty"));
    assert_eq!(unsafe { wg_ctx_prometheus(ctx, big.as_mut_ptr(), 0) }, -1);
    assert_eq!(
        unsafe { wg_ctx_prometheus(ptr::null(), big.as_mut_ptr(), big.len()) },
        -1
    );
    assert!(last_error().contains("ctx is NULL"));

    // Direct helper coverage for stopped snapshot pagination edge cases.
    let snap = sample_snapshot();
    let filtered_absent = stopped_analytics_json(&snap, 0, 10, 42);
    assert!(!filtered_absent.contains("\"peer\":"));
    let paged = stopped_analytics_json(&snap, 1, 1, -1);
    assert!(paged.contains("\"peer\":1"));
    assert!(!paged.contains("\"peer\":0"));
    assert!(!paged.contains("\"peer\":2"));
    let beyond = stopped_analytics_json(&snap, 99, 10, -1);
    assert!(!beyond.contains("\"peer\":"));
    let zero_limit = stopped_analytics_json(&snap, 0, 0, -1);
    assert!(!zero_limit.contains("\"peer\":"));

    // Direct buffer helper edge cases.
    let mut exact = vec![0 as c_char; 3];
    assert_eq!(
        unsafe { write_analytics_buffer("ab".to_string(), exact.as_mut_ptr(), 3) },
        0
    );
    assert_eq!(read_c_buf(&exact), "ab");
    assert_eq!(
        unsafe { write_analytics_buffer("ab".to_string(), exact.as_mut_ptr(), 2) },
        -1
    );
    assert_eq!(
        unsafe { write_analytics_buffer("ab".to_string(), ptr::null_mut(), 4) },
        -1
    );

    unsafe { wg_ctx_free(ctx) };
}

#[test]
fn runtime_backed_context_api() {
    let (private, public, _) = key_strings();
    let strings = ConfigStrings::new(&private, &public);
    let cfg = strings.config();

    let peer_key = encode_key_base64(&public_key(&generate_private_key().unwrap()));
    let analytics = AnalyticsHandle::new(1, vec![peer_key.clone()]);
    let running_stats = Stats {
        tx_packets: 11,
        rx_packets: 12,
        tx_bytes: 13,
        rx_bytes: 14,
        handshakes: 15,
        rekeys: 16,
        cookies_sent: 17,
        dropped: 18,
        queued: 19,
    };
    let stop_stats = Stats {
        tx_packets: 21,
        rx_packets: 22,
        tx_bytes: 23,
        rx_bytes: 24,
        handshakes: 25,
        rekeys: 26,
        cookies_sent: 27,
        dropped: 28,
        queued: 29,
    };

    let ctx = unsafe { wg_ctx_new(&cfg) };
    assert!(!ctx.is_null());

    // Injected runtime start failure and success through the internal helper.
    assert_eq!(
        unsafe { wg_ctx_start_with(ctx, |_| Err("injected start failure".to_string())) },
        -1
    );
    assert_eq!(last_error(), "injected start failure");
    let runtime = test_runtime(
        vec![running_stats.clone()],
        analytics.clone(),
        false,
        true,
        Ok(stop_stats.clone()),
    );
    assert_eq!(unsafe { wg_ctx_start_with(ctx, |_| Ok(runtime)) }, 0);
    assert_eq!(last_error(), "");

    // Double start is rejected.
    assert_eq!(unsafe { wg_ctx_start(ctx) }, -1);
    assert_eq!(last_error(), "runtime already started");

    // Runtime state queries.
    assert_eq!(unsafe { wg_ctx_is_finished(ctx) }, 0);
    assert_eq!(unsafe { wg_ctx_is_secondary(ctx) }, 0);
    assert_eq!(unsafe { wg_ctx_is_ready(ctx) }, 1);
    analytics.set_ready(false);
    assert_eq!(unsafe { wg_ctx_is_ready(ctx) }, 0);
    analytics.set_ready(true);
    assert_eq!(unsafe { wg_ctx_is_ready(ctx) }, 1);

    // Stats come from the running runtime.
    let mut stats = WgStats::default();
    assert_eq!(unsafe { wg_ctx_stats(ctx, &mut stats) }, 0);
    assert_eq!(stats.tx_packets, 11);
    assert_eq!(stats.queued, 19);

    // Analytics JSON/page and Prometheus use the live AnalyticsHandle branches.
    let mut big = [0 as c_char; 4096];
    assert_eq!(
        unsafe { wg_ctx_analytics_json(ctx, big.as_mut_ptr(), big.len()) },
        0
    );
    let json = read_c_buf(&big);
    assert!(json.contains(&peer_key));
    assert!(json.contains("\"total_peers\":1"));

    big.fill(0);
    assert_eq!(
        unsafe { wg_ctx_analytics_json_page(ctx, 0, 1, -1, big.as_mut_ptr(), big.len()) },
        0
    );
    assert!(read_c_buf(&big).contains("\"total_peers\":1"));
    big.fill(0);
    assert_eq!(
        unsafe { wg_ctx_analytics_json_page(ctx, 0, 1, 0, big.as_mut_ptr(), big.len()) },
        0
    );
    assert!(read_c_buf(&big).contains(&peer_key));
    big.fill(0);
    assert_eq!(
        unsafe { wg_ctx_analytics_json_page(ctx, 0, 1, 5, big.as_mut_ptr(), big.len()) },
        0
    );
    assert!(!read_c_buf(&big).contains("\"peer\":"));

    big.fill(0);
    assert_eq!(
        unsafe { wg_ctx_prometheus(ctx, big.as_mut_ptr(), big.len()) },
        0
    );
    let prom = read_c_buf(&big);
    assert!(prom.contains("wg_peers_total 1"));
    assert!(prom.contains(&peer_key));

    // Stop stores the final stats/analytics snapshot and returns 0.
    assert_eq!(unsafe { wg_ctx_stop(ctx) }, 0);
    let mut stopped_stats = WgStats::default();
    assert_eq!(unsafe { wg_ctx_stats(ctx, &mut stopped_stats) }, 0);
    assert_eq!(stopped_stats.tx_packets, 21);
    assert_eq!(stopped_stats.queued, 29);
    big.fill(0);
    assert_eq!(
        unsafe { wg_ctx_analytics_json(ctx, big.as_mut_ptr(), big.len()) },
        0
    );
    assert!(read_c_buf(&big).contains(&peer_key));
    // Stopping again is a no-op.
    assert_eq!(unsafe { wg_ctx_stop(ctx) }, 0);
    // After stop the runtime is no longer considered running.
    assert_eq!(unsafe { wg_ctx_is_finished(ctx) }, 0);
    assert_eq!(unsafe { wg_ctx_is_ready(ctx) }, 0);
    assert_eq!(unsafe { wg_ctx_is_secondary(ctx) }, 0);
    unsafe { wg_ctx_free(ctx) };

    // Running runtime finished/branch coverage: stopped fake has is_finished()=true.
    let ctx = unsafe { wg_ctx_new(&cfg) };
    assert!(!ctx.is_null());
    let analytics2 = AnalyticsHandle::new(1, vec![peer_key.clone()]);
    let stopped_runtime = test_runtime(
        vec![Stats::default()],
        analytics2,
        true,
        false,
        Ok(Stats::default()),
    );
    assert_eq!(
        unsafe { wg_ctx_start_with(ctx, |_| Ok(stopped_runtime)) },
        0
    );
    assert_eq!(unsafe { wg_ctx_is_finished(ctx) }, 1);
    assert_eq!(unsafe { wg_ctx_is_ready(ctx) }, 0);
    assert_eq!(unsafe { wg_ctx_is_secondary(ctx) }, 1);
    unsafe { wg_ctx_free(ctx) };

    // Stop error branch.
    let ctx = unsafe { wg_ctx_new(&cfg) };
    assert!(!ctx.is_null());
    let analytics3 = AnalyticsHandle::new(1, vec![peer_key.clone()]);
    let failing_stop = test_runtime(
        vec![Stats::default()],
        analytics3,
        false,
        true,
        Err("stop failed".to_string()),
    );
    assert_eq!(unsafe { wg_ctx_start_with(ctx, |_| Ok(failing_stop)) }, 0);
    assert_eq!(unsafe { wg_ctx_stop(ctx) }, -1);
    assert_eq!(last_error(), "stop failed");
    assert_eq!(unsafe { wg_ctx_stop(ctx) }, 0);
    unsafe { wg_ctx_free(ctx) };

    // wg_ctx_free stops a running runtime and reports stop errors.
    let ctx = unsafe { wg_ctx_new(&cfg) };
    assert!(!ctx.is_null());
    let analytics4 = AnalyticsHandle::new(1, vec![peer_key.clone()]);
    let runtime = test_runtime(
        vec![Stats::default()],
        analytics4,
        false,
        true,
        Ok(Stats::default()),
    );
    assert_eq!(unsafe { wg_ctx_start_with(ctx, |_| Ok(runtime)) }, 0);
    unsafe { wg_ctx_free(ctx) };

    let ctx = unsafe { wg_ctx_new(&cfg) };
    assert!(!ctx.is_null());
    let analytics5 = AnalyticsHandle::new(1, vec![peer_key]);
    let runtime = test_runtime(
        vec![Stats::default()],
        analytics5,
        false,
        true,
        Err("free stop failed".to_string()),
    );
    assert_eq!(unsafe { wg_ctx_start_with(ctx, |_| Ok(runtime)) }, 0);
    unsafe { wg_ctx_free(ctx) };
    assert_eq!(last_error(), "stop runtime: free stop failed");
}

#[test]
fn runtime_start_failure_and_null_handles() {
    let (private, public, _) = key_strings();
    let strings = ConfigStrings::new(&private, &public);

    // NULL/error paths for lifecycle and stats APIs.
    assert_eq!(unsafe { wg_ctx_start(ptr::null_mut()) }, -1);
    assert!(last_error().contains("ctx is NULL"));
    assert_eq!(unsafe { wg_ctx_stop(ptr::null_mut()) }, -1);
    assert!(last_error().contains("ctx is NULL"));
    assert_eq!(unsafe { wg_ctx_is_finished(ptr::null()) }, 1);
    assert_eq!(unsafe { wg_ctx_is_secondary(ptr::null()) }, 0);
    assert_eq!(unsafe { wg_ctx_is_ready(ptr::null()) }, 0);
    let mut stats = WgStats::default();
    assert_eq!(unsafe { wg_ctx_stats(ptr::null(), &mut stats) }, -1);
    assert_eq!(unsafe { wg_ctx_stats(ptr::null(), ptr::null_mut()) }, -1);
    unsafe { wg_ctx_free(ptr::null_mut()) };

    // Real Runtime::start failure path (busy UDP port) before touching TUN.
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = socket.local_addr().unwrap().to_string();
    let listen = cstr(&addr);
    let mut cfg = strings.config();
    cfg.listen_addr = listen.as_ptr();
    let ctx = unsafe { wg_ctx_new(&cfg) };
    assert!(!ctx.is_null());
    assert_eq!(unsafe { wg_ctx_start(ctx) }, -1);
    assert!(last_error().contains("bind UDP"), "err={}", last_error());
    assert_eq!(unsafe { wg_ctx_stop(ctx) }, 0);
    assert_eq!(unsafe { wg_ctx_is_finished(ctx) }, 0);
    unsafe { wg_ctx_free(ctx) };
    drop(socket);
}

#[test]
fn poisoned_context_lock_returns_errors() {
    let (private, public, _) = key_strings();
    let strings = ConfigStrings::new(&private, &public);
    let cfg = strings.config();
    let ctx = unsafe { wg_ctx_new(&cfg) };
    assert!(!ctx.is_null());

    let ctx_ref = unsafe { &*ctx };
    std::thread::scope(|scope| {
        let handle = scope.spawn(|| {
            let _guard = ctx_ref.inner.lock().unwrap();
            panic!("intentional lock poison");
        });
        let _ = handle.join();
    });

    assert_eq!(unsafe { wg_ctx_start(ctx) }, -1);
    assert_eq!(last_error(), "context lock poisoned");
    assert_eq!(unsafe { wg_ctx_stop(ctx) }, -1);
    assert_eq!(last_error(), "context lock poisoned");
    let mut stats = WgStats::default();
    assert_eq!(unsafe { wg_ctx_stats(ctx, &mut stats) }, -1);
    assert_eq!(last_error(), "context lock poisoned");
    let mut buf = [0 as c_char; 64];
    assert_eq!(
        unsafe { wg_ctx_analytics_json(ctx, buf.as_mut_ptr(), buf.len()) },
        -1
    );
    assert_eq!(last_error(), "context lock poisoned");
    assert_eq!(
        unsafe { wg_ctx_analytics_json_page(ctx, 0, 1, -1, buf.as_mut_ptr(), buf.len()) },
        -1
    );
    assert_eq!(last_error(), "context lock poisoned");
    assert_eq!(
        unsafe { wg_ctx_prometheus(ctx, buf.as_mut_ptr(), buf.len()) },
        -1
    );
    assert_eq!(last_error(), "context lock poisoned");
    assert_eq!(unsafe { wg_ctx_is_finished(ctx) }, 1);
    assert_eq!(unsafe { wg_ctx_is_secondary(ctx) }, 0);
    assert_eq!(unsafe { wg_ctx_is_ready(ctx) }, 0);
    // Free recovers the poisoned mutex and still releases the context.
    unsafe { wg_ctx_free(ctx) };
}

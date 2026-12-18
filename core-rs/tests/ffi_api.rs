//! Public C ABI tests from the perspective of an external Rust crate.
//!
//! These complement the white-box unit tests in `src/ffi/tests.rs`: they
//! exercise every exported symbol through the crate boundary, including
//! invalid arguments and the stopped-runtime analytics/stats paths.

use std::ffi::{CStr, CString};
use std::net::UdpSocket;
use std::os::raw::c_char;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};
use wg_road::ffi::*;
use wg_road::{encode_key_base64, generate_private_key, parse_key_base64, public_key};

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
    let private = generate_private_key().unwrap();
    let public = public_key(&private);
    (
        encode_key_base64(&private),
        encode_key_base64(&public),
        encode_key_base64(&[9u8; 32]),
    )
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

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempPath {
    path: PathBuf,
}

impl TempPath {
    fn write_config(contents: &str, mode: u32) -> Self {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "wg-road-ffi-api-test-{}-{seq}.conf",
            std::process::id()
        ));
        let mut file = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(mode)
            .open(&path)
            .unwrap();
        std::io::Write::write_all(&mut file, contents.as_bytes()).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        Self { path }
    }

    fn cstring(&self) -> CString {
        cstr(&self.path.to_string_lossy())
    }
}

impl Drop for TempPath {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn assert_new_error(cfg: &WgConfig, needle: &str) {
    let ctx = unsafe { wg_ctx_new(cfg) };
    assert!(ctx.is_null(), "expected config rejection ({needle})");
    let err = last_error();
    assert!(
        err.contains(needle),
        "expected error containing {needle:?}, got {err:?}"
    );
}

#[test]
fn exported_versions_errors_and_keys() {
    assert_eq!(wg_abi_version(), 1);
    let version = unsafe { CStr::from_ptr(wg_version()).to_str().unwrap() };
    assert!(version.starts_with("wg-road "));
    assert_eq!(last_error(), "");
    assert!(last_error().is_empty());

    let mut priv_buf = [0 as c_char; 45];
    let mut pub_buf = [0 as c_char; 45];
    unsafe { wg_generate_keypair(priv_buf.as_mut_ptr(), pub_buf.as_mut_ptr()) };
    let priv_b64 = read_c_buf(&priv_buf);
    let pub_b64 = read_c_buf(&pub_buf);
    assert_eq!(priv_b64.len(), 44);
    assert_eq!(pub_b64.len(), 44);
    assert_eq!(
        encode_key_base64(&public_key(&parse_key_base64(&priv_b64).unwrap())),
        pub_b64
    );
    unsafe { wg_generate_keypair(ptr::null_mut(), ptr::null_mut()) };

    let priv_c = cstr(&priv_b64);
    let mut derived = [0 as c_char; 45];
    assert_eq!(
        unsafe { wg_public_key(priv_c.as_ptr(), derived.as_mut_ptr()) },
        0
    );
    assert_eq!(read_c_buf(&derived), pub_b64);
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
    let bad = cstr("not-a-key");
    assert_eq!(
        unsafe { wg_public_key(bad.as_ptr(), derived.as_mut_ptr()) },
        -1
    );
    assert!(last_error().contains("invalid base64"));
    let short = cstr("AAAA");
    assert_eq!(
        unsafe { wg_public_key(short.as_ptr(), derived.as_mut_ptr()) },
        -1
    );
    let invalid_utf8 = [0xffu8, 0];
    assert_eq!(
        unsafe { wg_public_key(invalid_utf8.as_ptr() as *const c_char, derived.as_mut_ptr(),) },
        -1
    );
    assert!(last_error().contains("not valid UTF-8"));
}

#[test]
fn exported_context_config_and_stats() {
    let (private, public, psk) = key_strings();
    let mut strings = ConfigStrings::new(&private, &public);
    strings.preshared_key = cstr(&psk);
    strings.endpoint = cstr("127.0.0.1:51820");
    strings.address = cstr("10.99.0.1/24");
    strings.address6 = cstr("fd00::1/64");
    strings.dns = cstr("1.1.1.1");
    strings.uapi_path = cstr("/tmp/wg-road-ffi-api.sock");
    let mut cfg = strings.config();
    cfg.persistent_keepalive_secs = 25;
    cfg.under_load = 1;
    cfg.mtu = 1420;
    cfg.gateway = 1;
    cfg.workers = 2;
    cfg.auto_under_load = -1;

    assert!(unsafe { wg_ctx_new(ptr::null()) }.is_null());
    assert!(last_error().contains("config is NULL"));
    let ctx = unsafe { wg_ctx_new(&cfg) };
    assert!(!ctx.is_null());
    assert_eq!(last_error(), "");

    let mut stats = WgStats::default();
    assert_eq!(unsafe { wg_ctx_stats(ctx, &mut stats) }, 0);
    assert_eq!(stats.tx_packets, 0);
    assert_eq!(unsafe { wg_ctx_stats(ctx, ptr::null_mut()) }, -1);
    assert_eq!(unsafe { wg_ctx_stats(ptr::null(), &mut stats) }, -1);

    let mut buf = [0 as c_char; 4096];
    assert_eq!(
        unsafe { wg_ctx_analytics_json(ctx, buf.as_mut_ptr(), buf.len()) },
        0
    );
    let json = read_c_buf(&buf);
    assert!(json.contains("\"total_peers\":1"));
    assert!(json.contains(&public));
    assert_eq!(
        unsafe { wg_ctx_analytics_json(ctx, ptr::null_mut(), buf.len()) },
        -1
    );
    assert!(last_error().contains("output buffer is NULL or empty"));
    assert_eq!(
        unsafe { wg_ctx_analytics_json(ctx, buf.as_mut_ptr(), 2) },
        -1
    );
    assert!(last_error().contains("analytics buffer too small"));
    assert_eq!(
        unsafe { wg_ctx_analytics_json(ptr::null(), buf.as_mut_ptr(), buf.len()) },
        -1
    );
    assert!(last_error().contains("ctx is NULL"));
    assert_eq!(
        unsafe { wg_ctx_analytics_json(ctx, buf.as_mut_ptr(), 0) },
        -1
    );

    let page_cases: [(usize, usize, i32); 4] = [(0, 1, -1), (0, 1, 0), (1, 1, 0), (0, 1, 5)];
    for (offset, limit, filter) in page_cases {
        buf.fill(0);
        assert_eq!(
            unsafe {
                wg_ctx_analytics_json_page(ctx, offset, limit, filter, buf.as_mut_ptr(), buf.len())
            },
            0
        );
        assert!(read_c_buf(&buf).contains("\"total_peers\":1"));
    }
    assert_eq!(
        unsafe { wg_ctx_analytics_json_page(ctx, 0, 1, -1, buf.as_mut_ptr(), 2) },
        -1
    );
    assert_eq!(
        unsafe { wg_ctx_analytics_json_page(ptr::null(), 0, 1, -1, buf.as_mut_ptr(), buf.len()) },
        -1
    );
    assert_eq!(
        unsafe { wg_ctx_analytics_json_page(ctx, 0, 1, -1, ptr::null_mut(), buf.len()) },
        -1
    );

    buf.fill(0);
    assert_eq!(
        unsafe { wg_ctx_prometheus(ctx, buf.as_mut_ptr(), buf.len()) },
        0
    );
    let prom = read_c_buf(&buf);
    assert!(prom.contains("wg_peers_total 1"));
    assert!(prom.contains(&public));
    assert_eq!(
        unsafe { wg_ctx_prometheus(ctx, ptr::null_mut(), buf.len()) },
        -1
    );
    assert_eq!(unsafe { wg_ctx_prometheus(ctx, buf.as_mut_ptr(), 0) }, -1);
    assert_eq!(
        unsafe { wg_ctx_prometheus(ptr::null(), buf.as_mut_ptr(), buf.len()) },
        -1
    );

    assert_eq!(unsafe { wg_ctx_is_finished(ctx) }, 0);
    assert_eq!(unsafe { wg_ctx_is_secondary(ctx) }, 0);
    assert_eq!(unsafe { wg_ctx_is_ready(ctx) }, 0);
    assert_eq!(unsafe { wg_ctx_stop(ctx) }, 0);
    unsafe { wg_ctx_free(ctx) };
}

#[test]
fn exported_context_rejects_bad_configs() {
    let (private, public, _) = key_strings();
    let strings = ConfigStrings::new(&private, &public);
    let base = strings.config();

    let mut cfg = base;
    cfg.private_key = ptr::null();
    assert_new_error(&cfg, "private_key is NULL");
    cfg = base;
    cfg.listen_addr = ptr::null();
    assert_new_error(&cfg, "listen_addr is NULL");
    let bad = cstr("bad");
    cfg = base;
    cfg.listen_addr = bad.as_ptr();
    assert_new_error(&cfg, "invalid listen_addr");
    cfg = base;
    cfg.peer_public_key = ptr::null();
    assert_new_error(&cfg, "peer_public_key is NULL");
    let bad_utf8 = [0xffu8, 0];
    cfg = base;
    cfg.allowed_ips = bad_utf8.as_ptr() as *const c_char;
    assert_new_error(&cfg, "allowed_ips is not valid UTF-8");
    let empty = cstr(" , ");
    cfg = base;
    cfg.allowed_ips = empty.as_ptr();
    assert_new_error(&cfg, "allowed_ips is empty");
    cfg = base;
    cfg.mtu = 12;
    assert_new_error(&cfg, "invalid mtu");
    cfg = base;
    cfg.workers = 999;
    assert_new_error(&cfg, "invalid workers");
    let bad_dns = cstr("dns");
    cfg = base;
    cfg.dns = bad_dns.as_ptr();
    assert_new_error(&cfg, "invalid dns");
    let bad_prefix = cstr("999.1.1.0/24");
    cfg = base;
    cfg.allowed_ips = bad_prefix.as_ptr();
    assert_new_error(&cfg, "invalid");
    let bad_key = cstr("bad");
    cfg = base;
    cfg.peer_public_key = bad_key.as_ptr();
    assert_new_error(&cfg, "invalid base64");
    let bad_endpoint = cstr("localhost");
    cfg = base;
    cfg.endpoint = bad_endpoint.as_ptr();
    assert_new_error(&cfg, "invalid endpoint");
}

#[test]
fn exported_config_file_api() {
    let (private, public, psk) = key_strings();
    let (private2, public2, _) = key_strings();
    let config = format!(
        "[Interface]\nPrivateKey = {private}\nListen = 127.0.0.1:0\nAddress = 10.99.0.2/24\nGateway = true\nRest = 127.0.0.1:9191\n\n[Peer]\nPublicKey = {public}\nPresharedKey = {psk}\nAllowedIPs = 10.99.0.0/24\nPersistentKeepalive = 25\n\n[Peer]\nPublicKey = {public2}\nAllowedIPs = 10.99.1.0/24\n"
    );
    let file = TempPath::write_config(&config, 0o600);
    let path = file.cstring();
    let mut rest = [0 as c_char; 64];
    let ctx = unsafe { wg_ctx_new_from_file(path.as_ptr(), rest.as_mut_ptr(), rest.len()) };
    assert!(!ctx.is_null());
    assert_eq!(read_c_buf(&rest), "127.0.0.1:9191");
    let mut buf = [0 as c_char; 4096];
    assert_eq!(
        unsafe { wg_ctx_analytics_json(ctx, buf.as_mut_ptr(), buf.len()) },
        0
    );
    let json = read_c_buf(&buf);
    assert!(json.contains("\"total_peers\":2"));
    assert!(json.contains(&public));
    assert!(json.contains(&public2));
    assert_eq!(
        unsafe { wg_ctx_analytics_json_page(ctx, 0, 1, 1, buf.as_mut_ptr(), buf.len()) },
        0
    );
    assert!(read_c_buf(&buf).contains(&public2));

    assert!(unsafe { wg_ctx_new_from_file(path.as_ptr(), ptr::null_mut(), 0) }.is_null());
    assert!(last_error().contains("rest_buf is NULL/empty"));
    let mut tiny = [0 as c_char; 3];
    assert!(
        unsafe { wg_ctx_new_from_file(path.as_ptr(), tiny.as_mut_ptr(), tiny.len()) }.is_null()
    );
    assert!(last_error().contains("rest buffer too small"));
    unsafe { wg_ctx_free(ctx) };

    let no_rest = format!(
        "[Interface]\nPrivateKey = {private2}\n[Peer]\nPublicKey = {public}\nAllowedIPs = 10.0.0.0/8\n"
    );
    let file2 = TempPath::write_config(&no_rest, 0o600);
    let path2 = file2.cstring();
    let mut rest2 = [0x41 as c_char; 8];
    let ctx = unsafe { wg_ctx_new_from_file(path2.as_ptr(), rest2.as_mut_ptr(), rest2.len()) };
    assert!(!ctx.is_null());
    assert_eq!(read_c_buf(&rest2), "");
    unsafe { wg_ctx_free(ctx) };
    let ctx = unsafe { wg_ctx_new_from_file(path2.as_ptr(), ptr::null_mut(), 0) };
    assert!(!ctx.is_null());
    unsafe { wg_ctx_free(ctx) };

    assert!(unsafe { wg_ctx_new_from_file(ptr::null(), ptr::null_mut(), 0) }.is_null());
    assert!(last_error().contains("path is NULL"));
    let missing = cstr("/definitely/not/a/wg-road-config");
    assert!(unsafe { wg_ctx_new_from_file(missing.as_ptr(), ptr::null_mut(), 0) }.is_null());
    assert!(last_error().contains("stat config"));
    let loose = TempPath::write_config(&no_rest, 0o644);
    let loose_path = loose.cstring();
    assert!(unsafe { wg_ctx_new_from_file(loose_path.as_ptr(), ptr::null_mut(), 0) }.is_null());
    assert!(last_error().contains("accessible by group/other"));
    let missing_key = TempPath::write_config(
        &format!("[Peer]\nPublicKey = {public}\nAllowedIPs = 10.0.0.0/8\n"),
        0o600,
    );
    let missing_key_path = missing_key.cstring();
    assert!(
        unsafe { wg_ctx_new_from_file(missing_key_path.as_ptr(), ptr::null_mut(), 0) }.is_null()
    );
    assert!(last_error().contains("config is missing PrivateKey"));
}

#[test]
fn exported_lifecycle_errors_and_runtime_start_failure() {
    assert_eq!(unsafe { wg_ctx_start(ptr::null_mut()) }, -1);
    assert!(last_error().contains("ctx is NULL"));
    assert_eq!(unsafe { wg_ctx_stop(ptr::null_mut()) }, -1);
    assert_eq!(unsafe { wg_ctx_is_finished(ptr::null()) }, 1);
    assert_eq!(unsafe { wg_ctx_is_secondary(ptr::null()) }, 0);
    assert_eq!(unsafe { wg_ctx_is_ready(ptr::null()) }, 0);
    let mut stats = WgStats::default();
    assert_eq!(unsafe { wg_ctx_stats(ptr::null(), &mut stats) }, -1);
    unsafe { wg_ctx_free(ptr::null_mut()) };

    let (private, public, _) = key_strings();
    let strings = ConfigStrings::new(&private, &public);
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = cstr(&socket.local_addr().unwrap().to_string());
    let tun = cstr("wgffi-start");
    let mut cfg = strings.config();
    cfg.listen_addr = addr.as_ptr();
    cfg.tun_name = tun.as_ptr();
    let ctx = unsafe { wg_ctx_new(&cfg) };
    assert!(!ctx.is_null());
    assert_eq!(unsafe { wg_ctx_start(ctx) }, -1);
    assert!(last_error().contains("bind UDP"), "err={}", last_error());
    assert_eq!(unsafe { wg_ctx_stop(ctx) }, 0);
    assert_eq!(unsafe { wg_ctx_is_finished(ctx) }, 0);
    unsafe { wg_ctx_free(ctx) };
    drop(socket);
}

//! C ABI wrapper exported from wg-road.so (see include/wg_road.h).

use crate::config::parse_config_file;
use crate::constants::MAX_WORKERS;
use crate::engine::Stats;
use crate::ipnet::AllowedIp;
use crate::runtime::{default_workers, NetworkBackendKind, Runtime, RuntimeConfig, RuntimePeer};
use crate::tcp::{AnalyticsSnapshot, PeerTcpStats, TcpStats};
use crate::{encode_key_base64, parse_key_base64};
use std::cell::RefCell;
use std::ffi::{CStr, CString};
use std::net::SocketAddr;
use std::os::raw::{c_char, c_int};
use std::ptr;
use std::sync::Mutex;
use zeroize::Zeroizing;

thread_local! {
    static LAST_ERROR: RefCell<CString> = RefCell::new(CString::new("").unwrap());
}

fn set_last_error(msg: impl AsRef<str>) {
    LAST_ERROR.with(|e| {
        let s = msg.as_ref().replace('\0', "?");
        *e.borrow_mut() = CString::new(s).unwrap_or_else(|_| CString::new("error").unwrap());
    });
}

fn clear_last_error() {
    LAST_ERROR.with(|e| {
        *e.borrow_mut() = CString::new("").unwrap();
    });
}

unsafe fn cstr_required(p: *const c_char, name: &str) -> Result<String, String> {
    if p.is_null() {
        return Err(format!("{name} is NULL"));
    }
    CStr::from_ptr(p)
        .to_str()
        .map(|s| s.to_string())
        .map_err(|_| format!("{name} is not valid UTF-8"))
}

unsafe fn cstr_optional(p: *const c_char, name: &str) -> Result<Option<String>, String> {
    if p.is_null() {
        return Ok(None);
    }
    let s = CStr::from_ptr(p)
        .to_str()
        .map_err(|_| format!("{name} is not valid UTF-8"))?;
    if s.is_empty() {
        Ok(None)
    } else {
        Ok(Some(s.to_string()))
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
/// C ABI single-peer tunnel configuration (see `wg_road.h`).
pub struct WgConfig {
    /// Local Curve25519 private key (zeroized on drop).
    pub private_key: *const c_char,
    /// UDP listen address (string).
    pub listen_addr: *const c_char,
    /// TUN interface name.
    pub tun_name: *const c_char,
    /// Remote peer static public key (base64 string).
    pub peer_public_key: *const c_char,
    /// Optional pre-shared symmetric key.
    pub preshared_key: *const c_char,
    /// Optional remote UDP endpoint.
    pub endpoint: *const c_char,
    /// Allowed IP prefixes routed to this peer.
    pub allowed_ips: *const c_char,
    /// Persistent keepalive interval in seconds (0/None disables).
    pub persistent_keepalive_secs: u16,
    /// Always require valid MAC2 cookie replies.
    pub under_load: c_int,
    /// Optional IPv4 CIDR assigned to the TUN interface.
    pub address: *const c_char,
    /// Optional TUN MTU.
    pub mtu: u16,
    /// Redirect the IPv4 (and optional IPv6) default route through the tunnel.
    pub redirect_gateway: c_int,
    /// Enable IP forwarding and NAT to the egress interface.
    pub gateway: c_int,
    /// Number of protocol worker shards.
    pub workers: u32,
    /// Optional IPv6 TUN address.
    pub address6: *const c_char,
    /// Optional DNS resolver configured while running.
    pub dns: *const c_char,
    /// Automatically enable cookie replies under handshake load.
    pub auto_under_load: c_int,
    /// Optional UAPI Unix socket path.
    pub uapi_path: *const c_char,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
/// C ABI runtime statistics (see `wg_road.h`).
pub struct WgStats {
    /// Transmitted packets.
    pub tx_packets: u64,
    /// Received packets.
    pub rx_packets: u64,
    /// Transmitted bytes.
    pub tx_bytes: u64,
    /// Received bytes.
    pub rx_bytes: u64,
    /// Completed handshakes.
    pub handshakes: u64,
    /// Completed rekeys.
    pub rekeys: u64,
    /// Cookie replies sent.
    pub cookies_sent: u64,
    /// Dropped packets.
    pub dropped: u64,
    /// Packets currently queued waiting for a session.
    pub queued: u64,
}

impl From<Stats> for WgStats {
    fn from(s: Stats) -> Self {
        Self {
            tx_packets: s.tx_packets,
            rx_packets: s.rx_packets,
            tx_bytes: s.tx_bytes,
            rx_bytes: s.rx_bytes,
            handshakes: s.handshakes,
            rekeys: s.rekeys,
            cookies_sent: s.cookies_sent,
            dropped: s.dropped,
            queued: s.queued,
        }
    }
}

struct WgCtxInner {
    config: RuntimeConfig,
    runtime: Option<Runtime>,
    last_stats: Stats,
    last_analytics: AnalyticsSnapshot,
}

/// Opaque C ABI tunnel context.
pub struct WgCtx {
    inner: Mutex<WgCtxInner>,
}

#[no_mangle]
/// Return the C ABI version.
pub extern "C" fn wg_abi_version() -> u32 {
    1
}

#[no_mangle]
/// Return a static library version string.
pub extern "C" fn wg_version() -> *const c_char {
    // Static NUL-terminated version string derived from Cargo metadata.
    const VERSION: &[u8] = concat!("wg-road ", env!("CARGO_PKG_VERSION"), "\0").as_bytes();
    VERSION.as_ptr() as *const c_char
}

#[no_mangle]
/// Return the thread-local last error message.
pub extern "C" fn wg_last_error() -> *const c_char {
    LAST_ERROR.with(|e| e.borrow().as_ptr())
}

/// Write a keypair generation result into output buffers.
///
/// # Safety
/// Both buffers must be valid writable pointers to at least 45 bytes each
/// (or NULL, in which case the corresponding output is skipped).
unsafe fn generate_keypair_into(
    priv_b64: *mut c_char,
    pub_b64: *mut c_char,
    result: Result<[u8; 32], String>,
) {
    clear_last_error();
    match result {
        Ok(private) => {
            let private = Zeroizing::new(private);
            let public = crate::public_key(&private);
            write_c_string(priv_b64, &encode_key_base64(&private));
            write_c_string(pub_b64, &encode_key_base64(&public));
        }
        Err(e) => {
            set_last_error(e);
            write_c_string(priv_b64, "");
            write_c_string(pub_b64, "");
        }
    }
}

/// Generate a Curve25519 keypair as NUL-terminated base64 strings.
///
/// # Safety
/// Both buffers must be valid writable pointers to at least 45 bytes each
/// (or NULL, in which case the corresponding output is skipped).
#[no_mangle]
pub unsafe extern "C" fn wg_generate_keypair(priv_b64: *mut c_char, pub_b64: *mut c_char) {
    generate_keypair_into(priv_b64, pub_b64, crate::generate_private_key());
}

/// Derive a base64 public key from a base64 private key.
///
/// # Safety
/// `priv_b64` must be NULL or a valid NUL-terminated string; `pub_b64` must be
/// a valid writable pointer to at least 45 bytes.
#[no_mangle]
pub unsafe extern "C" fn wg_public_key(priv_b64: *const c_char, pub_b64: *mut c_char) -> c_int {
    clear_last_error();
    let res = (|| -> Result<(), String> {
        if pub_b64.is_null() {
            return Err("pub_b64 is NULL".to_string());
        }
        let s = cstr_required(priv_b64, "priv_b64")?;
        let priv_key = Zeroizing::new(parse_key_base64(&s)?);
        let pub_key = crate::public_key(&priv_key);
        write_c_string(pub_b64, &encode_key_base64(&pub_key));
        Ok(())
    })();
    match res {
        Ok(()) => 0,
        Err(e) => {
            set_last_error(e);
            -1
        }
    }
}

unsafe fn write_c_string(dst: *mut c_char, s: &str) {
    if dst.is_null() {
        return;
    }
    let bytes = s.as_bytes();
    ptr::copy_nonoverlapping(bytes.as_ptr() as *const c_char, dst, bytes.len());
    *dst.add(bytes.len()) = 0;
}

/// Create a tunnel context from a single-peer configuration.
///
/// # Safety
/// `cfg` must be NULL or point to a valid `WgConfig` whose string fields are
/// NULL or valid NUL-terminated UTF-8 strings for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn wg_ctx_new(cfg: *const WgConfig) -> *mut WgCtx {
    clear_last_error();
    if cfg.is_null() {
        set_last_error("config is NULL");
        return ptr::null_mut();
    }
    let cfg = &*cfg;
    let build = (|| -> Result<RuntimeConfig, String> {
        let private_key = Zeroizing::new(parse_key_base64(&cstr_required(
            cfg.private_key,
            "private_key",
        )?)?);
        let listen: SocketAddr = cstr_required(cfg.listen_addr, "listen_addr")?
            .parse()
            .map_err(|e| format!("invalid listen_addr: {e}"))?;
        let tun_name =
            cstr_optional(cfg.tun_name, "tun_name")?.unwrap_or_else(|| "wg0".to_string());
        let peer_public_key =
            parse_key_base64(&cstr_required(cfg.peer_public_key, "peer_public_key")?)?;
        let preshared_key = match cstr_optional(cfg.preshared_key, "preshared_key")? {
            Some(s) => Some(Zeroizing::new(parse_key_base64(&s)?)),
            None => None,
        };
        let endpoint = match cstr_optional(cfg.endpoint, "endpoint")? {
            Some(s) => Some(crate::parse_or_resolve_endpoint(&s)?),
            None => None,
        };
        let allowed_str = cstr_required(cfg.allowed_ips, "allowed_ips")?;
        let mut allowed_ips = Vec::new();
        for part in allowed_str.split(',') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            allowed_ips.push(AllowedIp::parse(part)?);
        }
        if allowed_ips.is_empty() {
            return Err("allowed_ips is empty".to_string());
        }
        let keepalive = if cfg.persistent_keepalive_secs == 0 {
            None
        } else {
            Some(cfg.persistent_keepalive_secs)
        };
        if cfg.mtu != 0 && cfg.mtu < 68 {
            return Err(format!("invalid mtu: {}", cfg.mtu));
        }
        let mtu = if cfg.mtu == 0 { None } else { Some(cfg.mtu) };
        let address = cstr_optional(cfg.address, "address")?;
        let address6 = cstr_optional(cfg.address6, "address6")?;
        let uapi_path = cstr_optional(cfg.uapi_path, "uapi_path")?;
        let dns = match cstr_optional(cfg.dns, "dns")? {
            Some(s) => Some(s.parse().map_err(|e| format!("invalid dns: {e}"))?),
            None => None,
        };
        let workers = if cfg.workers == 0 {
            default_workers()
        } else {
            cfg.workers as usize
        };
        if workers == 0 || workers > MAX_WORKERS {
            return Err(format!(
                "invalid workers: {} (1..{MAX_WORKERS})",
                cfg.workers
            ));
        }
        Ok(RuntimeConfig {
            private_key: *private_key,
            listen,
            tun_name,
            peers: vec![RuntimePeer {
                public_key: peer_public_key,
                preshared_key: preshared_key.map(|k| *k),
                endpoint,
                allowed_ips,
                persistent_keepalive_secs: keepalive,
            }],
            under_load: cfg.under_load != 0,
            address,
            address6,
            mtu,
            dns,
            redirect_gateway: cfg.redirect_gateway != 0,
            gateway: cfg.gateway != 0,
            workers,
            // ABI v1: zero means default (enabled); negative explicitly disables.
            auto_under_load: cfg.auto_under_load >= 0,
            uapi_path,
            manage_network: true,
            persist_peers: true,
            network_backend: NetworkBackendKind::Auto,
        })
    })();
    match build {
        Ok(config) => box_ctx(config),
        Err(e) => {
            set_last_error(e);
            ptr::null_mut()
        }
    }
}

fn box_ctx(config: RuntimeConfig) -> *mut WgCtx {
    let peers = config
        .peers
        .iter()
        .enumerate()
        .map(|(i, p)| PeerTcpStats {
            peer: i,
            public_key: crate::encode_key_base64(&p.public_key),
            tcp: TcpStats::default(),
            traffic: crate::tcp::TrafficStats::default(),
        })
        .collect();
    Box::into_raw(Box::new(WgCtx {
        inner: Mutex::new(WgCtxInner {
            config,
            runtime: None,
            last_stats: Stats::default(),
            last_analytics: AnalyticsSnapshot {
                tcp: TcpStats::default(),
                peers,
            },
        }),
    }))
}

/// Create a context from a multi-peer configuration file. If the file contains
/// `Rest = ...`, it is copied into `rest_buf` (empty string when absent).
///
/// # Safety
/// `path` must be a valid NUL-terminated string. If `rest_buf` is non-NULL,
/// `rest_buf_len` must describe the writable buffer size in bytes.
#[no_mangle]
pub unsafe extern "C" fn wg_ctx_new_from_file(
    path: *const c_char,
    rest_buf: *mut c_char,
    rest_buf_len: usize,
) -> *mut WgCtx {
    clear_last_error();
    let res = (|| -> Result<*mut WgCtx, String> {
        let path = cstr_required(path, "path")?;
        let parsed = parse_config_file(&path)?;
        let (config, rest) = parsed.into_runtime_config()?;
        if !rest_buf.is_null() && rest_buf_len > 0 {
            let val = rest.as_deref().unwrap_or("");
            let bytes = val.as_bytes();
            if bytes.len() + 1 > rest_buf_len {
                return Err(format!(
                    "rest buffer too small: need {} bytes, got {}",
                    bytes.len() + 1,
                    rest_buf_len
                ));
            }
            ptr::copy_nonoverlapping(bytes.as_ptr() as *const c_char, rest_buf, bytes.len());
            *rest_buf.add(bytes.len()) = 0;
        } else if rest.is_some() {
            return Err("rest_buf is NULL/empty but config contains Rest".to_string());
        }
        Ok(box_ctx(config))
    })();
    match res {
        Ok(ctx) => ctx,
        Err(e) => {
            set_last_error(e);
            ptr::null_mut()
        }
    }
}

/// Stop (if running) and free a context.
///
/// # Safety
/// `ctx` must be NULL or a pointer previously returned by `wg_ctx_new` /
/// `wg_ctx_new_from_file` and not freed yet.
#[no_mangle]
pub unsafe extern "C" fn wg_ctx_free(ctx: *mut WgCtx) {
    if ctx.is_null() {
        return;
    }
    let boxed = Box::from_raw(ctx);
    let mut inner = match boxed.inner.into_inner() {
        Ok(inner) => inner,
        Err(poisoned) => poisoned.into_inner(),
    };
    if let Some(mut rt) = inner.runtime.take() {
        if let Err(e) = rt.stop() {
            set_last_error(format!("stop runtime: {e}"));
        }
    }
}

/// Start a context runtime using the supplied runtime starter.
///
/// # Safety
/// `ctx` must be NULL or a live pointer returned by the context constructors.
unsafe fn wg_ctx_start_with<F>(ctx: *mut WgCtx, start_runtime: F) -> c_int
where
    F: FnOnce(RuntimeConfig) -> Result<Runtime, String>,
{
    clear_last_error();
    if ctx.is_null() {
        set_last_error("ctx is NULL");
        return -1;
    }
    let ctx = &*ctx;
    let mut inner = match ctx.inner.lock() {
        Ok(inner) => inner,
        Err(_) => {
            set_last_error("context lock poisoned");
            return -1;
        }
    };
    if inner.runtime.is_some() {
        set_last_error("runtime already started");
        return -1;
    }
    match start_runtime(inner.config.clone()) {
        Ok(rt) => {
            inner.runtime = Some(rt);
            0
        }
        Err(e) => {
            set_last_error(e);
            -1
        }
    }
}

/// Start the background runtime for a context.
///
/// # Safety
/// `ctx` must be NULL or a live pointer returned by the context constructors.
#[no_mangle]
pub unsafe extern "C" fn wg_ctx_start(ctx: *mut WgCtx) -> c_int {
    wg_ctx_start_with(ctx, Runtime::start)
}

/// Stop the runtime (if started) and join its threads.
///
/// # Safety
/// `ctx` must be NULL or a live pointer returned by the context constructors.
#[no_mangle]
pub unsafe extern "C" fn wg_ctx_stop(ctx: *mut WgCtx) -> c_int {
    clear_last_error();
    if ctx.is_null() {
        set_last_error("ctx is NULL");
        return -1;
    }
    let ctx = &*ctx;
    let mut inner = match ctx.inner.lock() {
        Ok(inner) => inner,
        Err(_) => {
            set_last_error("context lock poisoned");
            return -1;
        }
    };
    match inner.runtime.take() {
        Some(mut rt) => match rt.stop() {
            Ok(stats) => {
                inner.last_stats = stats;
                inner.last_analytics = rt.analytics();
                0
            }
            Err(e) => {
                set_last_error(e);
                -1
            }
        },
        None => 0,
    }
}

/// Return 1 if the runtime thread has finished, 0 otherwise.
///
/// # Safety
/// `ctx` must be NULL or a live pointer returned by the context constructors.
#[no_mangle]
pub unsafe extern "C" fn wg_ctx_is_finished(ctx: *const WgCtx) -> c_int {
    if ctx.is_null() {
        return 1;
    }
    let ctx = &*ctx;
    match ctx.inner.lock() {
        Ok(inner) => match &inner.runtime {
            Some(rt) => {
                if rt.is_finished() {
                    1
                } else {
                    0
                }
            }
            None => 0,
        },
        Err(_) => 1,
    }
}

/// Return 1 if this context attached as a secondary TUN-queue helper to a
/// live primary instance on the same TUN, 0 otherwise.
///
/// # Safety
/// `ctx` must be NULL or a live context pointer.
#[no_mangle]
pub unsafe extern "C" fn wg_ctx_is_secondary(ctx: *const WgCtx) -> c_int {
    if ctx.is_null() {
        return 0;
    }
    let ctx = &*ctx;
    match ctx.inner.lock() {
        Ok(inner) => match &inner.runtime {
            Some(rt) => i32::from(rt.is_secondary()),
            None => 0,
        },
        Err(_) => 0,
    }
}

/// Return 1 if the runtime is running and its workers are healthy.
///
/// # Safety
/// `ctx` must be NULL or a live context pointer.
#[no_mangle]
pub unsafe extern "C" fn wg_ctx_is_ready(ctx: *const WgCtx) -> c_int {
    if ctx.is_null() {
        return 0;
    }
    let ctx = &*ctx;
    match ctx.inner.lock() {
        Ok(inner) => match &inner.runtime {
            Some(rt) => i32::from(!rt.is_finished() && rt.is_ready()),
            None => 0,
        },
        Err(_) => 0,
    }
}

/// Copy current statistics into `*out`.
///
/// # Safety
/// `ctx` must be NULL or a live context pointer; `out` must be NULL or a valid
/// writable pointer to a `WgStats`.
#[no_mangle]
pub unsafe extern "C" fn wg_ctx_stats(ctx: *const WgCtx, out: *mut WgStats) -> c_int {
    if ctx.is_null() || out.is_null() {
        set_last_error("ctx or out is NULL");
        return -1;
    }
    let ctx = &*ctx;
    let inner = match ctx.inner.lock() {
        Ok(inner) => inner,
        Err(_) => {
            set_last_error("context lock poisoned");
            return -1;
        }
    };
    let stats = match &inner.runtime {
        Some(rt) => rt.stats(),
        None => inner.last_stats.clone(),
    };
    *out = WgStats::from(stats);
    0
}

unsafe fn write_analytics_buffer(json: String, buf: *mut c_char, buf_len: usize) -> c_int {
    if buf.is_null() || buf_len == 0 {
        set_last_error("output buffer is NULL or empty");
        return -1;
    }
    let bytes = json.as_bytes();
    if bytes.len() + 1 > buf_len {
        set_last_error(format!(
            "analytics buffer too small: need {} bytes, got {}",
            bytes.len() + 1,
            buf_len
        ));
        return -1;
    }
    ptr::copy_nonoverlapping(bytes.as_ptr() as *const c_char, buf, bytes.len());
    *buf.add(bytes.len()) = 0;
    0
}

fn stopped_analytics_json(
    snapshot: &AnalyticsSnapshot,
    offset: usize,
    limit: usize,
    peer_filter: c_int,
) -> String {
    let total = snapshot.peers.len();
    if peer_filter >= 0 {
        let pf = peer_filter as usize;
        let peers = if offset == 0 && limit > 0 {
            snapshot
                .peers
                .iter()
                .find(|p| p.peer == pf)
                .cloned()
                .into_iter()
                .collect()
        } else {
            Vec::new()
        };
        let part = AnalyticsSnapshot {
            tcp: snapshot.tcp,
            peers,
        };
        return crate::tcp::analytics_json_page(&part, total, offset, limit);
    }
    let start = offset.min(total);
    let end = start.saturating_add(limit).min(total);
    let part = AnalyticsSnapshot {
        tcp: snapshot.tcp,
        peers: snapshot.peers[start..end].to_vec(),
    };
    crate::tcp::analytics_json_page(&part, total, offset, limit)
}

/// Write the current analytics snapshot (TCP connection counters per peer) as
/// JSON into `buf`. Returns 0 on success, -1 on error (buffer too small/NULL).
///
/// # Safety
/// `ctx` must be NULL or a live context pointer; `buf` must be NULL or point to
/// at least `buf_len` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn wg_ctx_analytics_json(
    ctx: *const WgCtx,
    buf: *mut c_char,
    buf_len: usize,
) -> c_int {
    clear_last_error();
    if ctx.is_null() {
        set_last_error("ctx is NULL");
        return -1;
    }
    let ctx = &*ctx;
    let (handle, stopped) = match ctx.inner.lock() {
        Ok(inner) => {
            let handle = inner.runtime.as_ref().map(|rt| rt.analytics_handle());
            let stopped = if handle.is_none() {
                Some(inner.last_analytics.clone())
            } else {
                None
            };
            (handle, stopped)
        }
        Err(_) => {
            set_last_error("context lock poisoned");
            return -1;
        }
    };
    let json = match handle {
        Some(handle) => handle.json_page(0, usize::MAX / 2, None),
        None => crate::tcp::analytics_json(stopped.as_ref().unwrap()),
    };
    write_analytics_buffer(json, buf, buf_len)
}

/// Paginated analytics JSON: offset/limit over configured peers, optional
/// peer_filter (< 0 means all peers). Returns 0 on success, -1 on error.
///
/// # Safety
/// `ctx` must be NULL or a live context pointer; `buf` must be NULL or point to
/// at least `buf_len` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn wg_ctx_analytics_json_page(
    ctx: *const WgCtx,
    offset: usize,
    limit: usize,
    peer_filter: c_int,
    buf: *mut c_char,
    buf_len: usize,
) -> c_int {
    clear_last_error();
    if ctx.is_null() {
        set_last_error("ctx is NULL");
        return -1;
    }
    let ctx = &*ctx;
    let (handle, stopped) = match ctx.inner.lock() {
        Ok(inner) => {
            let handle = inner.runtime.as_ref().map(|rt| rt.analytics_handle());
            let stopped = if handle.is_none() {
                Some(inner.last_analytics.clone())
            } else {
                None
            };
            (handle, stopped)
        }
        Err(_) => {
            set_last_error("context lock poisoned");
            return -1;
        }
    };
    let json = match handle {
        Some(handle) => {
            let pf = if peer_filter < 0 {
                None
            } else {
                Some(peer_filter as usize)
            };
            handle.json_page(offset, limit, pf)
        }
        None => stopped_analytics_json(stopped.as_ref().unwrap(), offset, limit, peer_filter),
    };
    write_analytics_buffer(json, buf, buf_len)
}

/// Write Prometheus exposition text for TCP analytics into `buf`.
///
/// # Safety
/// `ctx` must be NULL or a live context pointer; `buf` must be NULL or point to
/// at least `buf_len` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn wg_ctx_prometheus(
    ctx: *const WgCtx,
    buf: *mut c_char,
    buf_len: usize,
) -> c_int {
    clear_last_error();
    if ctx.is_null() {
        set_last_error("ctx is NULL");
        return -1;
    }
    let ctx = &*ctx;
    let (handle, stopped) = match ctx.inner.lock() {
        Ok(inner) => {
            let handle = inner.runtime.as_ref().map(|rt| rt.analytics_handle());
            let stopped = if handle.is_none() {
                Some(inner.last_analytics.clone())
            } else {
                None
            };
            (handle, stopped)
        }
        Err(_) => {
            set_last_error("context lock poisoned");
            return -1;
        }
    };
    let text = match handle {
        Some(handle) => handle.prometheus(),
        None => {
            let snap = stopped.as_ref().unwrap();
            crate::tcp::prometheus_metrics(&snap.tcp, snap.peers.len(), &snap.peers)
        }
    };
    write_analytics_buffer(text, buf, buf_len)
}

#[cfg(test)]
mod tests;

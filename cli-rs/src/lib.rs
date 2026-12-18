//! Rust CLI entry points, configuration builders and REST analytics server for
//! `wg-road`.

#![warn(missing_docs)]

use std::collections::{HashMap, VecDeque};
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::os::fd::{AsRawFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use wg_road::engine::Stats;
use wg_road::runtime::{
    parse_runtime_peer, AnalyticsHandle, NetworkBackendKind, Runtime, RuntimeConfig, RuntimePeer,
};
use wg_road::{parse_key_base64, parse_or_resolve_endpoint, Engine};
use zeroize::{Zeroize, Zeroizing};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// Public `Role` enum.
pub enum Role {
    /// Client role (initiates outbound endpoint connections).
    Client,
    /// Server role (listens for peer connections).
    Server,
}

static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn signal_handler(_: libc::c_int) {
    STOP.store(true, Ordering::SeqCst);
}

fn usage(role: Role) -> String {
    let mut text = match role {
        Role::Client => "usage: wg-road-cli --private-key BASE64 --peer-public-key BASE64 --endpoint IP:PORT [options]\n".to_string(),
        Role::Server => "usage: wg-road-srv --private-key BASE64 --peer-public-key BASE64 [--listen IP:PORT] [options]\n".to_string(),
    };
    text.push_str(
        "options:\n\
         \x20 --preshared-key BASE64\n\
         \x20 --listen IP:PORT\n\
         \x20 --tun NAME              (default wg0)\n\
         \x20 --allowed-ips CIDR[,CIDR...] (default 0.0.0.0/0)\n\
         \x20 --endpoint HOST:PORT    IP:PORT or DNS hostname:PORT\n\
         \x20 --address CIDR          assign address/MTU to the TUN interface\n\
         \x20 --mtu N                 TUN MTU (default 1420 with --address)\n\
         \x20 --redirect-gateway      redirect IPv4 (and IPv6 with --address6) default routes\n\
         \x20 --gateway               enable forwarding + NAT to egress interface\n\
         \x20 --rest IP:PORT          expose TCP analytics over HTTP REST (/analytics; loopback only by default)\n\
         \x20 --rest-allow-non-loopback allow plain-HTTP REST bind to a non-loopback address (use a TLS proxy)\n\
         \x20 --rest-token TOKEN      require Authorization: Bearer TOKEN / X-API-Key (deprecated, visible in ps)\n\
         \x20 --rest-token-file PATH  read REST token from a 0600 file\n\
         \x20 --config FILE           load multi-peer [Interface]/[Peer] config file\n\
         \x20 --workers N             number of protocol worker threads (1..64)\n\
         \x20 --address6 CIDR         assign IPv6 address to the TUN interface\n\
         \x20 --dns IP                override /etc/resolv.conf while running\n\
         \x20 --auto-under-load       enable cookies automatically under handshake flood\n\
         \x20 --uapi PATH             UAPI Unix socket path (wg showconf/setconf)\n\
         \x20 --network-backend NAME  link/address/route backend: auto|netlink|cli\n\
         \x20 --persistent-keepalive SECONDS\n\
         \x20 --under-load            enable cookie replies\n\
         \x20 --genkey                generate and print a keypair\n\
         \x20 --stats                 print stats JSON to stderr on exit\n",
    );
    text
}

struct CliOptions {
    private_key: Option<String>,
    peer_public_key: Option<String>,
    preshared_key: Option<String>,
    endpoint: Option<String>,
    listen: Option<String>,
    tun: Option<String>,
    allowed_ips: Option<String>,
    config: Option<String>,
    address: Option<String>,
    address6: Option<String>,
    mtu: Option<u16>,
    dns: Option<String>,
    rest: Option<String>,
    rest_token: Option<String>,
    rest_token_file: Option<String>,
    rest_allow_non_loopback: bool,
    workers: Option<usize>,
    persistent_keepalive: Option<u16>,
    under_load: bool,
    redirect_gateway: bool,
    gateway: bool,
    auto_under_load: bool,
    auto_under_load_set: bool,
    network_backend: Option<NetworkBackendKind>,
    uapi: Option<String>,
    print_stats: bool,
    genkey: bool,
    help: bool,
}

fn parse_args(args: &[String]) -> Result<CliOptions, String> {
    let mut o = CliOptions {
        private_key: None,
        peer_public_key: None,
        preshared_key: None,
        endpoint: None,
        listen: None,
        tun: None,
        allowed_ips: None,
        config: None,
        address: None,
        address6: None,
        mtu: None,
        dns: None,
        rest: None,
        rest_token: None,
        rest_token_file: None,
        rest_allow_non_loopback: false,
        workers: None,
        persistent_keepalive: None,
        under_load: false,
        redirect_gateway: false,
        gateway: false,
        auto_under_load: true,
        auto_under_load_set: false,
        network_backend: None,
        uapi: None,
        print_stats: false,
        genkey: false,
        help: false,
    };
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        let mut need = |name: &str| -> Result<String, String> {
            i += 1;
            if i >= args.len() {
                return Err(format!("missing value for {name}"));
            }
            Ok(args[i].clone())
        };
        match a.as_str() {
            "--help" | "-h" => o.help = true,
            "--under-load" => o.under_load = true,
            "--redirect-gateway" => o.redirect_gateway = true,
            "--gateway" => o.gateway = true,
            "--auto-under-load" => {
                o.auto_under_load = true;
                o.auto_under_load_set = true;
            }
            "--no-auto-under-load" => {
                o.auto_under_load = false;
                o.auto_under_load_set = true;
            }
            "--network-backend" => {
                let v = need("--network-backend")?;
                o.network_backend = Some(NetworkBackendKind::parse(&v)?);
            }
            "--uapi" => o.uapi = Some(need("--uapi")?),
            "--genkey" => o.genkey = true,
            "--print-stats" | "--stats" => o.print_stats = true,
            "--private-key" => o.private_key = Some(need("--private-key")?),
            "--peer-public-key" => o.peer_public_key = Some(need("--peer-public-key")?),
            "--preshared-key" => o.preshared_key = Some(need("--preshared-key")?),
            "--endpoint" => o.endpoint = Some(need("--endpoint")?),
            "--listen" => o.listen = Some(need("--listen")?),
            "--tun" => o.tun = Some(need("--tun")?),
            "--allowed-ips" => o.allowed_ips = Some(need("--allowed-ips")?),
            "--config" => o.config = Some(need("--config")?),
            "--address" => o.address = Some(need("--address")?),
            "--address6" => o.address6 = Some(need("--address6")?),
            "--dns" => o.dns = Some(need("--dns")?),
            "--rest" => o.rest = Some(need("--rest")?),
            "--rest-token" => o.rest_token = Some(need("--rest-token")?),
            "--rest-token-file" => o.rest_token_file = Some(need("--rest-token-file")?),
            "--rest-allow-non-loopback" => o.rest_allow_non_loopback = true,
            "--workers" => {
                let v = need("--workers")?;
                let n = v
                    .parse::<usize>()
                    .map_err(|_| format!("invalid workers value: {v}"))?;
                if n == 0 || n > wg_road::constants::MAX_WORKERS {
                    return Err(format!(
                        "invalid workers value: {v} (1..{})",
                        wg_road::constants::MAX_WORKERS
                    ));
                }
                o.workers = Some(n);
            }
            "--mtu" => {
                let v = need("--mtu")?;
                let mtu = v
                    .parse::<u16>()
                    .map_err(|_| format!("invalid mtu value: {v}"))?;
                if mtu < 68 {
                    return Err(format!("invalid mtu value: {v} (minimum 68)"));
                }
                o.mtu = Some(mtu);
            }
            "--persistent-keepalive" => {
                let v = need("--persistent-keepalive")?;
                o.persistent_keepalive = Some(
                    v.parse::<u16>()
                        .map_err(|_| format!("invalid keepalive value: {v}"))?,
                );
            }
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 1;
    }
    Ok(o)
}

impl Drop for CliOptions {
    fn drop(&mut self) {
        if let Some(s) = self.private_key.as_mut() {
            s.zeroize();
        }
        if let Some(s) = self.preshared_key.as_mut() {
            s.zeroize();
        }
        if let Some(s) = self.rest_token.as_mut() {
            s.zeroize();
        }
    }
}

fn build_config(
    role: Role,
    mut o: CliOptions,
) -> Result<(RuntimeConfig, Option<String>, bool), String> {
    let cli_rest = o.rest.clone();
    if let Some(path) = &o.config {
        let conflicting = o.private_key.is_some()
            || o.peer_public_key.is_some()
            || o.preshared_key.is_some()
            || o.endpoint.is_some()
            || o.listen.is_some()
            || o.tun.is_some()
            || o.allowed_ips.is_some()
            || o.address.is_some()
            || o.address6.is_some()
            || o.dns.is_some()
            || o.mtu.is_some()
            || o.persistent_keepalive.is_some()
            || o.under_load
            || o.auto_under_load_set
            || o.uapi.is_some()
            || o.redirect_gateway
            || o.gateway
            || o.workers.is_some();
        if conflicting {
            return Err(
                "config-file mode cannot be combined with other tunnel options".to_string(),
            );
        }
        let parsed = wg_road::config::parse_config_file(path)?;
        let (mut cfg, file_rest) = parsed.into_runtime_config()?;
        if let Some(kind) = o.network_backend {
            cfg.network_backend = kind;
        }
        return Ok((cfg, cli_rest.or(file_rest), o.rest_allow_non_loopback));
    }

    let private_key = {
        let s = Zeroizing::new(
            o.private_key
                .take()
                .ok_or_else(|| "--private-key is required".to_string())?,
        );
        parse_key_base64(&s)?
    };
    let peer_public_key = parse_key_base64(
        &o.peer_public_key
            .take()
            .ok_or_else(|| "--peer-public-key is required".to_string())?,
    )?;
    let preshared_key = match o.preshared_key.take() {
        Some(s) if !s.is_empty() => {
            let s = Zeroizing::new(s);
            Some(parse_key_base64(&s)?)
        }
        Some(mut s) => {
            s.zeroize();
            None
        }
        None => None,
    };
    let endpoint: Option<SocketAddr> = match o.endpoint.take() {
        Some(s) if !s.is_empty() => Some(parse_or_resolve_endpoint(&s)?),
        _ => {
            if role == Role::Client {
                return Err("--endpoint is required for client".to_string());
            }
            None
        }
    };
    let listen_default = match role {
        Role::Client => "0.0.0.0:0",
        Role::Server => "0.0.0.0:51820",
    };
    let listen: SocketAddr = o
        .listen
        .take()
        .unwrap_or_else(|| listen_default.to_string())
        .parse()
        .map_err(|e| format!("invalid --listen address: {e}"))?;
    let tun_name = o.tun.take().unwrap_or_else(|| "wg0".to_string());
    let allowed_raw = o
        .allowed_ips
        .take()
        .unwrap_or_else(|| "0.0.0.0/0".to_string());
    let allowed: Vec<String> = allowed_raw
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let peer: RuntimePeer = parse_runtime_peer(
        peer_public_key,
        preshared_key,
        endpoint,
        &allowed,
        o.persistent_keepalive,
    )?;
    let dns = match o.dns.take() {
        Some(d) => Some(d.parse().map_err(|e| format!("invalid --dns: {e}"))?),
        None => None,
    };
    let cfg = RuntimeConfig {
        private_key,
        listen,
        tun_name,
        peers: vec![peer],
        under_load: o.under_load,
        address: o.address.take(),
        address6: o.address6.take(),
        mtu: o.mtu,
        dns,
        redirect_gateway: o.redirect_gateway,
        gateway: o.gateway,
        workers: o.workers.unwrap_or_else(wg_road::runtime::default_workers),
        auto_under_load: o.auto_under_load,
        uapi_path: o.uapi.take(),
        manage_network: true,
        persist_peers: true,
        network_backend: o.network_backend.unwrap_or(NetworkBackendKind::Auto),
    };
    Ok((cfg, cli_rest, o.rest_allow_non_loopback))
}

/// Format runtime statistics as a single JSON line.
pub fn stats_to_line(stats: &Stats) -> String {
    format!(
        "{{\"tx_packets\":{},\"rx_packets\":{},\"tx_bytes\":{},\"rx_bytes\":{},\"handshakes\":{},\"rekeys\":{},\"cookies_sent\":{},\"dropped\":{},\"queued\":{}}}",
        stats.tx_packets,
        stats.rx_packets,
        stats.tx_bytes,
        stats.rx_bytes,
        stats.handshakes,
        stats.rekeys,
        stats.cookies_sent,
        stats.dropped,
        stats.queued
    )
}

fn parse_query(target: &str) -> (String, Vec<(String, String)>) {
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (target, ""),
    };
    let mut params = Vec::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        params.push((k.to_string(), v.to_string()));
    }
    (path.to_string(), params)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = a.len() ^ b.len();
    let n = a.len().max(b.len());
    for i in 0..n {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        diff |= (x ^ y) as usize;
    }
    diff == 0
}

fn request_authorized(request: &str, token: Option<&str>) -> bool {
    let Some(expected) = token else {
        return true;
    };
    if expected.is_empty() {
        return false;
    }
    let expected = expected.as_bytes();
    let mut auth_bearer = false;
    let mut api_key: Option<&str> = None;
    for line in request.lines().skip(1) {
        if let Some((name, value)) = line.split_once(':') {
            let v = value.trim();
            if name.eq_ignore_ascii_case("authorization") && v.starts_with("Bearer ") {
                auth_bearer = constant_time_eq(&v.as_bytes()[7..], expected);
            } else if name.eq_ignore_ascii_case("x-api-key") {
                api_key = Some(v);
            }
        }
    }
    auth_bearer
        || api_key
            .map(|k| constant_time_eq(k.as_bytes(), expected))
            .unwrap_or(false)
}

fn http_response_for(request: &str, analytics: &AnalyticsHandle, token: Option<&str>) -> String {
    let first = request.lines().next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let (path, params) = parse_query(target);
    let (status, body) = if !request_authorized(request, token) {
        (
            "401 Unauthorized",
            "{\"error\":\"unauthorized\"}".to_string(),
        )
    } else if method != "GET" {
        (
            "405 Method Not Allowed",
            "{\"error\":\"method not allowed\"}".to_string(),
        )
    } else {
        match path.as_str() {
            "/analytics" | "/metrics" => {
                let mut offset = 0usize;
                let mut limit = 1000usize;
                let mut peer: Option<usize> = None;
                let mut bad = false;
                for (k, v) in &params {
                    match k.as_str() {
                        "offset" => {
                            if let Ok(n) = v.parse::<usize>() {
                                offset = n;
                            } else {
                                bad = true;
                            }
                        }
                        "limit" => {
                            if let Ok(n) = v.parse::<usize>() {
                                limit = n.min(10_000);
                            } else {
                                bad = true;
                            }
                        }
                        "peer" => {
                            if let Ok(n) = v.parse::<usize>() {
                                peer = Some(n);
                            } else {
                                bad = true;
                            }
                        }
                        _ => {}
                    }
                }
                if bad {
                    (
                        "400 Bad Request",
                        "{\"error\":\"invalid query parameter\"}".to_string(),
                    )
                } else {
                    ("200 OK", analytics.json_page(offset, limit, peer))
                }
            }
            "/prometheus" => ("200 OK", analytics.prometheus()),
            "/health" => ("200 OK", "{\"status\":\"ok\"}".to_string()),
            "/ready" => {
                if analytics.is_ready() {
                    ("200 OK", "{\"status\":\"ready\"}".to_string())
                } else {
                    (
                        "503 Service Unavailable",
                        "{\"status\":\"not ready\"}".to_string(),
                    )
                }
            }
            _ => ("404 Not Found", "{\"error\":\"not found\"}".to_string()),
        }
    };
    let content_type = if path == "/prometheus" {
        "text/plain; version=0.0.4"
    } else {
        "application/json"
    };
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    )
}

const REST_WORKERS: usize = 8;
const MAX_REST_QUEUE: usize = 1024;
const MAX_REST_PENDING: usize = 1024;
const MAX_REST_REQUEST: usize = 16 * 1024;
const REST_RATE_WINDOW: Duration = Duration::from_secs(1);
const REST_RATE_LIMIT_PER_IP: u32 = 100;
const REST_RATE_MAX_IPS: usize = 4096;

fn rest_rate_allow(limits: &mut HashMap<IpAddr, (Instant, u32)>, ip: IpAddr, now: Instant) -> bool {
    if !limits.contains_key(&ip) && limits.len() >= REST_RATE_MAX_IPS {
        limits.retain(|_, (start, _)| now.saturating_duration_since(*start) < REST_RATE_WINDOW);
    }
    if !limits.contains_key(&ip) && limits.len() >= REST_RATE_MAX_IPS {
        return false;
    }
    let entry = limits.entry(ip).or_insert((now, 0));
    if now.saturating_duration_since(entry.0) >= REST_RATE_WINDOW {
        *entry = (now, 0);
    }
    if entry.1 >= REST_RATE_LIMIT_PER_IP {
        return false;
    }
    entry.1 = entry.1.saturating_add(1);
    true
}

fn parse_rest_bind(addr: &str) -> Result<SocketAddr, String> {
    addr.parse::<SocketAddr>()
        .map_err(|e| format!("invalid REST bind address {addr:?}: expected IP:PORT ({e})"))
}

fn validate_rest_bind(addr: &str, allow_non_loopback: bool) -> Result<(), String> {
    let parsed = parse_rest_bind(addr)?;
    if !parsed.ip().is_loopback() && !allow_non_loopback {
        return Err(format!(
            "refusing to bind REST API to non-loopback address {parsed} over plain HTTP; bind loopback, use a TLS reverse proxy, or pass --rest-allow-non-loopback"
        ));
    }
    Ok(())
}

struct RestRequest {
    stream: TcpStream,
    buf: Vec<u8>,
    too_large: bool,
}

struct RestQueue {
    requests: VecDeque<RestRequest>,
    stopping: bool,
}

struct PendingConn {
    stream: TcpStream,
    buf: Vec<u8>,
    deadline: Instant,
}

enum PendingStatus {
    Open,
    Complete { too_large: bool },
    Closed,
}

const REST_REQUEST_DEADLINE: Duration = Duration::from_secs(2);

fn read_pending_conn(p: &mut PendingConn, chunk: &mut [u8]) -> PendingStatus {
    loop {
        match p.stream.read(chunk) {
            Ok(0) => return PendingStatus::Closed,
            Ok(n) => {
                p.buf.extend_from_slice(&chunk[..n]);
                if p.buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    return PendingStatus::Complete { too_large: false };
                }
                if p.buf.len() >= MAX_REST_REQUEST {
                    return PendingStatus::Complete { too_large: true };
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(_) => return PendingStatus::Closed,
        }
    }
    if Instant::now() >= p.deadline {
        return PendingStatus::Complete { too_large: false };
    }
    PendingStatus::Open
}

fn handle_rest_request(mut req: RestRequest, analytics: &AnalyticsHandle, token: Option<&str>) {
    let _ = req
        .stream
        .set_write_timeout(Some(Duration::from_millis(500)));
    let resp = if req.too_large {
        let body = "{\"error\":\"request too large\"}";
        format!(
            "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        )
    } else {
        let req_str = String::from_utf8_lossy(&req.buf);
        http_response_for(&req_str, analytics, token)
    };
    let _ = req.stream.write_all(resp.as_bytes());
    let _ = req.stream.flush();
}

fn rest_worker(
    queue: Arc<(Mutex<RestQueue>, Condvar)>,
    analytics: AnalyticsHandle,
    token: Option<Arc<Zeroizing<String>>>,
) {
    let (lock, cv) = &*queue;
    loop {
        let req = {
            let mut q = match lock.lock() {
                Ok(q) => q,
                Err(_) => return,
            };
            loop {
                if q.stopping {
                    return;
                }
                if let Some(req) = q.requests.pop_front() {
                    break req;
                }
                q = match cv.wait(q) {
                    Ok(q) => q,
                    Err(_) => return,
                };
            }
        };
        handle_rest_request(req, &analytics, token.as_ref().map(|t| t.as_str()));
    }
}

/// Small fixed-size HTTP server for analytics/Prometheus endpoints.
pub struct RestServer {
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
    local_addr: SocketAddr,
}

impl RestServer {
    /// Start the REST server and return a handle for shutdown.
    pub fn start(
        addr: &str,
        analytics: AnalyticsHandle,
        token: Option<String>,
        allow_non_loopback: bool,
    ) -> Result<Self, String> {
        if token.as_deref().is_none_or(|t| t.is_empty()) {
            return Err(
                "REST server requires a non-empty token (--rest-token-file, WG_REST_TOKEN_FILE, WG_REST_TOKEN or --rest-token)"
                    .to_string(),
            );
        }
        let bind_addr = parse_rest_bind(addr)?;
        if !bind_addr.ip().is_loopback() && !allow_non_loopback {
            return Err(format!(
                "refusing to bind REST API to non-loopback address {bind_addr} over plain HTTP; bind loopback, use a TLS reverse proxy, or pass --rest-allow-non-loopback"
            ));
        }
        let token = token.map(|t| Arc::new(Zeroizing::new(t)));
        let listener =
            TcpListener::bind(bind_addr).map_err(|e| format!("bind REST API {addr}: {e}"))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| format!("REST local_addr: {e}"))?;
        if !local_addr.ip().is_loopback() {
            eprintln!(
                "warning: REST API is bound to non-loopback address {} over plain HTTP; bind loopback, use a TLS reverse proxy, or disable this with --rest-allow-non-loopback",
                local_addr.ip()
            );
        }
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("REST nonblocking: {e}"))?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = stop.clone();
        let (ready_tx, ready_rx) = mpsc::channel::<Result<(), String>>();
        let join = std::thread::Builder::new()
            .name("wg-rest-accept".to_string())
            .spawn(move || serve_rest(listener, analytics, token, stop_thread, ready_tx))
            .map_err(|e| format!("spawn REST server: {e}"))?;
        match ready_rx.recv() {
            Ok(Ok(())) => Ok(Self {
                stop,
                join: Some(join),
                local_addr,
            }),
            Ok(Err(e)) => {
                let _ = join.join();
                Err(e)
            }
            Err(_) => {
                let _ = join.join();
                Err("REST server exited during startup".to_string())
            }
        }
    }

    /// Return the bound local address of the server.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }
}

impl Drop for RestServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

fn serve_rest(
    listener: TcpListener,
    analytics: AnalyticsHandle,
    token: Option<Arc<Zeroizing<String>>>,
    stop: Arc<AtomicBool>,
    ready: mpsc::Sender<Result<(), String>>,
) {
    let queue = Arc::new((
        Mutex::new(RestQueue {
            requests: VecDeque::new(),
            stopping: false,
        }),
        Condvar::new(),
    ));
    let mut workers = Vec::new();
    let mut spawn_err = None;
    for i in 0..REST_WORKERS {
        let q = queue.clone();
        let a = analytics.clone();
        let t = token.clone();
        match std::thread::Builder::new()
            .name(format!("wg-rest-{i}"))
            .spawn(move || rest_worker(q, a, t))
        {
            Ok(h) => workers.push(h),
            Err(e) => {
                spawn_err = Some(e);
                break;
            }
        }
    }
    if let Some(e) = spawn_err {
        if let Ok(mut q) = queue.0.lock() {
            q.stopping = true;
        }
        queue.1.notify_all();
        for worker in workers {
            let _ = worker.join();
        }
        let _ = ready.send(Err(format!("spawn REST worker: {e}")));
        return;
    }
    let _ = ready.send(Ok(()));
    let listener_fd = listener.as_raw_fd();
    let mut pending: Vec<PendingConn> = Vec::new();
    let mut rate_limits: HashMap<IpAddr, (Instant, u32)> = HashMap::new();
    let mut chunk = [0u8; 1024];
    while !stop.load(Ordering::Relaxed) {
        let mut pfds = Vec::with_capacity(1 + pending.len());
        pfds.push(libc::pollfd {
            fd: listener_fd,
            events: libc::POLLIN,
            revents: 0,
        });
        for p in &pending {
            pfds.push(libc::pollfd {
                fd: p.stream.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
        }
        let ready_count = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as _, 25) };
        if ready_count < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if pfds[0].revents & libc::POLLIN != 0 {
            loop {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        if let Ok(peer) = stream.peer_addr() {
                            if !rest_rate_allow(&mut rate_limits, peer.ip(), Instant::now()) {
                                let _ = stream.set_nonblocking(false);
                                let _ = stream.set_write_timeout(Some(Duration::from_millis(200)));
                                let body = "{\"error\":\"rate limit exceeded\"}";
                                let resp = format!(
                                    "HTTP/1.1 429 Too Many Requests\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\nRetry-After: 1\r\n\r\n{}",
                                    body.len(),
                                    body
                                );
                                let _ = stream.write_all(resp.as_bytes());
                                continue;
                            }
                        }
                        if pending.len() >= MAX_REST_PENDING {
                            continue;
                        }
                        if stream.set_nonblocking(true).is_err() {
                            continue;
                        }
                        pending.push(PendingConn {
                            stream,
                            buf: Vec::with_capacity(256),
                            deadline: Instant::now() + REST_REQUEST_DEADLINE,
                        });
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        }
        // Drive all pending connections non-blocking in the accept thread. Slow
        // or trickling clients therefore never occupy the small worker pool;
        // workers only write prepared responses for fully received requests.
        let mut i = 0;
        while i < pending.len() {
            let status = read_pending_conn(&mut pending[i], &mut chunk);
            match status {
                PendingStatus::Open => {
                    i += 1;
                }
                PendingStatus::Closed => {
                    let conn = pending.swap_remove(i);
                    if conn.buf.is_empty() {
                        continue;
                    }
                    let _ = conn.stream.set_nonblocking(false);
                    let req = RestRequest {
                        stream: conn.stream,
                        buf: conn.buf,
                        too_large: false,
                    };
                    if let Ok(mut q) = queue.0.lock() {
                        if q.requests.len() < MAX_REST_QUEUE {
                            q.requests.push_back(req);
                            drop(q);
                            queue.1.notify_one();
                        }
                    }
                }
                PendingStatus::Complete { too_large } => {
                    let conn = pending.swap_remove(i);
                    let _ = conn.stream.set_nonblocking(false);
                    let req = RestRequest {
                        stream: conn.stream,
                        buf: conn.buf,
                        too_large,
                    };
                    if let Ok(mut q) = queue.0.lock() {
                        if q.requests.len() < MAX_REST_QUEUE {
                            q.requests.push_back(req);
                            drop(q);
                            queue.1.notify_one();
                        }
                    }
                }
            }
        }
    }
    pending.clear();
    if let Ok(mut q) = queue.0.lock() {
        q.stopping = true;
        q.requests.clear();
    }
    queue.1.notify_all();
    for worker in workers {
        let _ = worker.join();
    }
}

fn read_token_file(path: &str) -> Result<Zeroizing<String>, String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::metadata(path).map_err(|e| format!("stat token file {path}: {e}"))?;
        if !meta.is_file() {
            return Err(format!("token file {path} is not a regular file"));
        }
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(format!(
                "token file {path} mode {mode:04o} is accessible by group/other; chmod 600 it"
            ));
        }
    }
    let mut text =
        std::fs::read_to_string(path).map_err(|e| format!("read token file {path}: {e}"))?;
    let token = text.trim().to_string();
    text.zeroize();
    if token.is_empty() {
        return Err(format!("token file {path} is empty"));
    }
    Ok(Zeroizing::new(token))
}

/// Run the Rust client or server CLI in all-in-one single-peer mode.
pub fn run(role: Role, args: &[String]) -> Result<(), String> {
    let mut opts = parse_args(args)?;
    if opts.help {
        print!("{}", usage(role));
        return Ok(());
    }
    if opts.genkey {
        let (priv_b64, pub_b64) = keygen_b64()?;
        println!("{priv_b64} {pub_b64}");
        return Ok(());
    }
    let print_stats = opts.print_stats;
    let mut cli_token = opts.rest_token.take().map(Zeroizing::new);
    let cli_token_file = opts.rest_token_file.take();
    let used_cli_token = cli_token.is_some();
    let (config, rest, rest_allow_non_loopback) = build_config(role, opts)?;
    let rest_token: Option<Zeroizing<String>> = if rest.is_some() {
        if let Some(t) = cli_token.take() {
            Some(t)
        } else if let Some(path) = cli_token_file {
            Some(read_token_file(&path)?)
        } else if let Ok(path) = std::env::var("WG_REST_TOKEN_FILE") {
            if path.is_empty() {
                None
            } else {
                Some(read_token_file(&path)?)
            }
        } else {
            std::env::var("WG_REST_TOKEN")
                .ok()
                .filter(|s| !s.is_empty())
                .map(Zeroizing::new)
        }
    } else {
        None
    };
    if used_cli_token {
        eprintln!(
            "warning: --rest-token exposes the token in process arguments; prefer --rest-token-file or WG_REST_TOKEN_FILE"
        );
    }
    if rest.is_some() && rest_token.as_deref().is_none_or(|t| t.is_empty()) {
        return Err(
            "REST API requires a non-empty --rest-token-file, WG_REST_TOKEN_FILE, WG_REST_TOKEN or --rest-token"
                .to_string(),
        );
    }
    if let Some(addr) = &rest {
        validate_rest_bind(addr, rest_allow_non_loopback)?;
    }

    STOP.store(false, Ordering::SeqCst);
    install_signal_handlers(false);

    let mut runtime = Runtime::start(config)?;
    let rest_server = if let Some(addr) = rest.filter(|_| !runtime.is_secondary()) {
        match RestServer::start(
            &addr,
            runtime.analytics_handle(),
            rest_token.as_deref().map(|t| t.to_string()),
            rest_allow_non_loopback,
        ) {
            Ok(server) => Some(server),
            Err(e) => {
                let _ = runtime.stop();
                return Err(e);
            }
        }
    } else {
        None
    };
    while !STOP.load(Ordering::Relaxed) && !runtime.is_finished() {
        std::thread::sleep(Duration::from_millis(20));
    }
    let stats = runtime.stop()?;
    drop(rest_server);
    if print_stats {
        eprintln!("{}", stats_to_line(&stats));
    }
    Ok(())
}

fn install_signal_handlers(ignore_sighup: bool) {
    unsafe {
        libc::signal(
            libc::SIGINT,
            signal_handler as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGTERM,
            signal_handler as *const () as libc::sighandler_t,
        );
        if ignore_sighup {
            libc::signal(libc::SIGHUP, libc::SIG_IGN);
        }
    }
}

fn interface_usage() -> &'static str {
    "wg-road <interface> [--foreground] [--uapi PATH] [--workers N]\n\
     wg-road --genkey\n\
     \n\
     Linux userspace WireGuard implementation compatible with wg-quick:\n\
       WG_QUICK_USERSPACE_IMPLEMENTATION=/usr/bin/wg-road wg-quick up wg0\n"
}

fn validate_wg_ifname(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 15 {
        return Err(format!("invalid interface name {name:?}"));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'=' | b'+'))
    {
        return Err(format!(
            "interface name {name:?} contains unsupported characters"
        ));
    }
    Ok(())
}

fn default_uapi_path(ifname: &str) -> String {
    let dir = std::env::var("WG_UAPI_DIR")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "/run/wireguard".to_string());
    format!("{}/{}.sock", dir.trim_end_matches('/'), ifname)
}

struct InterfaceOptions {
    ifname: Option<String>,
    foreground: bool,
    uapi: Option<String>,
    workers: Option<usize>,
    help: bool,
    genkey: bool,
}

fn parse_interface_args(args: &[String], env_foreground: bool) -> Result<InterfaceOptions, String> {
    let mut o = InterfaceOptions {
        ifname: None,
        foreground: env_foreground,
        uapi: None,
        workers: None,
        help: false,
        genkey: false,
    };
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        let mut need = |name: &str| -> Result<String, String> {
            i += 1;
            if i >= args.len() {
                return Err(format!("missing value for {name}"));
            }
            Ok(args[i].clone())
        };
        match a.as_str() {
            "--help" | "-h" => o.help = true,
            "--genkey" => o.genkey = true,
            "--foreground" => o.foreground = true,
            "--uapi" => o.uapi = Some(need("--uapi")?),
            "--workers" => {
                let v = need("--workers")?;
                let n = v
                    .parse::<usize>()
                    .map_err(|_| format!("invalid workers value: {v}"))?;
                if n == 0 || n > wg_road::constants::MAX_WORKERS {
                    return Err(format!(
                        "invalid workers value: {v} (1..{})",
                        wg_road::constants::MAX_WORKERS
                    ));
                }
                o.workers = Some(n);
            }
            other if other.starts_with('-') => {
                return Err(format!("unknown argument: {other}"));
            }
            other => {
                if o.ifname.is_some() {
                    return Err(format!("unexpected argument: {other}"));
                }
                o.ifname = Some(other.to_string());
            }
        }
        i += 1;
    }
    Ok(o)
}

fn write_all_fd(fd: RawFd, mut buf: &[u8]) -> bool {
    while !buf.is_empty() {
        let n = unsafe { libc::write(fd, buf.as_ptr() as *const libc::c_void, buf.len()) };
        if n < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return false;
        }
        if n == 0 {
            return false;
        }
        buf = &buf[n as usize..];
    }
    true
}

fn read_one_fd(fd: RawFd) -> Option<u8> {
    let mut b = [0u8; 1];
    loop {
        let n = unsafe { libc::read(fd, b.as_mut_ptr() as *mut libc::c_void, 1) };
        if n == 1 {
            return Some(b[0]);
        }
        if n < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return None;
    }
}

fn close_fd(fd: RawFd) {
    unsafe {
        libc::close(fd);
    }
}

fn notify_daemon_ready(fd: RawFd) {
    let _ = write_all_fd(fd, &[0u8]);
    close_fd(fd);
}

fn notify_daemon_error(fd: RawFd, msg: &str) {
    let _ = write_all_fd(fd, &[1u8]);
    let _ = write_all_fd(fd, msg.as_bytes());
    close_fd(fd);
}

fn redirect_stdio_to_devnull() {
    let fd = unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_RDWR) };
    if fd < 0 {
        return;
    }
    for target in 0..=2 {
        unsafe {
            libc::dup2(fd, target);
        }
    }
    if fd > 2 {
        close_fd(fd);
    }
}

fn run_interface_daemon(config: RuntimeConfig) -> Result<(), String> {
    let mut fds = [0i32; 2];
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(format!("pipe: {}", io::Error::last_os_error()));
    }
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        let err = io::Error::last_os_error();
        close_fd(fds[0]);
        close_fd(fds[1]);
        return Err(format!("fork: {err}"));
    }
    if pid > 0 {
        close_fd(fds[1]);
        match read_one_fd(fds[0]) {
            Some(0) => {
                close_fd(fds[0]);
                Ok(())
            }
            Some(_) => {
                let mut msg = String::new();
                loop {
                    let mut b = [0u8; 256];
                    let n =
                        unsafe { libc::read(fds[0], b.as_mut_ptr() as *mut libc::c_void, b.len()) };
                    if n > 0 {
                        msg.push_str(&String::from_utf8_lossy(&b[..n as usize]));
                    } else if n < 0
                        && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted
                    {
                        continue;
                    } else {
                        break;
                    }
                }
                close_fd(fds[0]);
                let mut status = 0;
                unsafe {
                    libc::waitpid(pid, &mut status, 0);
                }
                let msg = msg.trim().to_string();
                if msg.is_empty() {
                    Err("wg-road daemon failed to start".to_string())
                } else {
                    Err(msg)
                }
            }
            None => {
                close_fd(fds[0]);
                let mut status = 0;
                unsafe {
                    libc::waitpid(pid, &mut status, 0);
                }
                Err("wg-road daemon exited before reporting readiness".to_string())
            }
        }
    } else {
        // Child: detach from the terminal and report readiness/errors through
        // the pipe so wg-quick only proceeds once the TUN and UAPI socket exist.
        close_fd(fds[0]);
        unsafe {
            libc::setsid();
        }
        redirect_stdio_to_devnull();
        STOP.store(false, Ordering::SeqCst);
        install_signal_handlers(true);
        let notify = fds[1];
        match Runtime::start(config) {
            Ok(mut runtime) => {
                notify_daemon_ready(notify);
                while !STOP.load(Ordering::Relaxed) && !runtime.is_finished() {
                    std::thread::sleep(Duration::from_millis(20));
                }
                let _ = runtime.stop();
                unsafe {
                    libc::_exit(0);
                }
            }
            Err(e) => {
                notify_daemon_error(notify, &e);
                unsafe {
                    libc::_exit(1);
                }
            }
        }
    }
}

/// Run in WireGuard userspace interface mode (`wg-road <interface>`).
///
/// Creates the TUN device and `/run/wireguard/<interface>.sock` UAPI socket
/// without requiring a private key or peers up front (wg-quick configures them
/// with `wg addconf`). Daemonizes unless `--foreground` or
/// `WG_ROAD_FOREGROUND=1` is set.
pub fn run_interface(args: &[String]) -> Result<(), String> {
    let env_foreground = std::env::var("WG_ROAD_FOREGROUND")
        .ok()
        .is_some_and(|v| matches!(v.as_str(), "1" | "true" | "yes" | "on"));
    let opts = parse_interface_args(args, env_foreground)?;
    if opts.help {
        print!("{}", interface_usage());
        return Ok(());
    }
    if opts.genkey {
        let (priv_b64, pub_b64) = keygen_b64()?;
        println!("{priv_b64} {pub_b64}");
        return Ok(());
    }
    let ifname = opts
        .ifname
        .ok_or_else(|| format!("interface name required\n{}", interface_usage()))?;
    validate_wg_ifname(&ifname)?;
    let uapi_path = opts.uapi.unwrap_or_else(|| default_uapi_path(&ifname));
    let workers = opts
        .workers
        .unwrap_or_else(wg_road::runtime::default_workers);
    let config = RuntimeConfig {
        private_key: [0u8; 32],
        listen: "0.0.0.0:0".parse().expect("valid default listen"),
        tun_name: ifname,
        peers: Vec::new(),
        under_load: false,
        address: None,
        address6: None,
        mtu: None,
        dns: None,
        redirect_gateway: false,
        gateway: false,
        workers,
        auto_under_load: true,
        uapi_path: Some(uapi_path),
        manage_network: false,
        persist_peers: false,
        network_backend: NetworkBackendKind::Auto,
    };
    if opts.foreground {
        STOP.store(false, Ordering::SeqCst);
        install_signal_handlers(false);
        let mut runtime = Runtime::start(config)?;
        while !STOP.load(Ordering::Relaxed) && !runtime.is_finished() {
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = runtime.stop()?;
        Ok(())
    } else {
        run_interface_daemon(config)
    }
}

/// Generate a base64 private/public key pair.
pub fn keygen_b64() -> Result<(String, String), String> {
    let priv_key = wg_road::generate_private_key()?;
    let pub_key = wg_road::public_key(&priv_key);
    Ok((
        wg_road::encode_key_base64(&priv_key),
        wg_road::encode_key_base64(&pub_key),
    ))
}

/// Derive a base64 public key from a base64 private key.
pub fn public_from_private(private_b64: &str) -> Result<String, String> {
    let k = parse_key_base64(private_b64)?;
    Ok(wg_road::encode_key_base64(&wg_road::public_key(&k)))
}

// Keep the Engine re-export referenced so downstream doc/tests can find it.
/// Compatibility helper exposing the core Engine type.
pub fn core_engine_type_available() -> bool {
    std::any::type_name::<Engine>().contains("Engine")
}

/// Unstable REST request parser entry point used by the fuzz harness.
#[doc(hidden)]
pub fn fuzz_rest_request(request: &str) {
    static EMPTY_ANALYTICS: std::sync::OnceLock<AnalyticsHandle> = std::sync::OnceLock::new();
    let analytics = EMPTY_ANALYTICS.get_or_init(|| AnalyticsHandle::new(1, Vec::new()));
    let _ = http_response_for(request, analytics, Some("fuzz-token"));
    let _ = request_authorized(request, Some("fuzz-token"));
}

/// Unstable CLI argument parser entry point used by the fuzz harness.
#[doc(hidden)]
pub fn fuzz_cli_args(args: &[String]) {
    let _ = parse_args(args);
    let _ = parse_interface_args(args, false);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;
    use wg_road::tcp::Analytics;

    fn sample_analytics() -> AnalyticsHandle {
        AnalyticsHandle::from_analytics(Analytics::new(vec!["KEY0".into(), "KEY1".into()]))
    }

    #[test]
    fn rest_response_builder_handles_routes_and_methods() {
        let analytics = sample_analytics();
        let body = http_response_for(
            "GET /analytics HTTP/1.1\r\nHost: x\r\n\r\n",
            &analytics,
            None,
        );
        assert!(body.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(body.contains("\"tcp\":{\"opened\":0,\"closed\":0,\"active\":0,\"failed\":0}"));
        assert!(body.contains("\"public_key\":\"KEY0\""));
        assert!(body.contains("\"public_key\":\"KEY1\""));
        assert!(body.contains("\"total_peers\":2"));

        // Pagination and peer filtering.
        let page = http_response_for(
            "GET /analytics?offset=1&limit=1 HTTP/1.1\r\n\r\n",
            &analytics,
            None,
        );
        assert!(page.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(page.contains("\"total_peers\":2"));
        assert!(page.contains("\"offset\":1,\"limit\":1"));
        assert!(page.contains("\"public_key\":\"KEY1\""));
        assert!(!page.contains("\"public_key\":\"KEY0\""));

        let filtered =
            http_response_for("GET /analytics?peer=1 HTTP/1.1\r\n\r\n", &analytics, None);
        assert!(filtered.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(filtered.contains("\"peer\":1"));
        assert!(!filtered.contains("\"peer\":0"));

        let bad = http_response_for(
            "GET /analytics?limit=abc HTTP/1.1\r\n\r\n",
            &analytics,
            None,
        );
        assert!(bad.starts_with("HTTP/1.1 400 Bad Request\r\n"));

        let metrics = http_response_for("GET /metrics?x=1 HTTP/1.1\r\n\r\n", &analytics, None);
        assert!(metrics.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(metrics.contains("\"tcp\""));

        let health = http_response_for("GET /health HTTP/1.1\r\n\r\n", &analytics, None);
        assert!(health.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(health.contains("{\"status\":\"ok\"}"));
        let ready = http_response_for("GET /ready HTTP/1.1\r\n\r\n", &analytics, None);
        assert!(ready.starts_with("HTTP/1.1 200 OK\r\n"));
        analytics.set_ready(false);
        let not_ready = http_response_for("GET /ready HTTP/1.1\r\n\r\n", &analytics, None);
        assert!(not_ready.starts_with("HTTP/1.1 503 Service Unavailable\r\n"));
        analytics.set_ready(true);

        let prom = http_response_for("GET /prometheus HTTP/1.1\r\n\r\n", &analytics, None);
        assert!(prom.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(prom.contains("wg_tcp_connections_opened_total 0"));
        assert!(prom.contains("wg_peers_total 2"));
        assert!(prom.contains("wg_handshakes_total 0"));
        analytics.bind_runtime_counters(
            Arc::new(AtomicU64::new(7)),
            Arc::new(AtomicU64::new(3)),
            Arc::new(AtomicU64::new(2)),
        );
        let prom_bound = analytics.prometheus();
        assert!(prom_bound.contains("wg_packets_dropped_total 9"));
        assert!(prom_bound.contains("wg_cookies_sent_total 3"));

        let missing = http_response_for("GET /missing HTTP/1.1\r\n\r\n", &analytics, None);
        assert!(missing.starts_with("HTTP/1.1 404 Not Found\r\n"));
        assert!(missing.contains("not found"));

        let post = http_response_for("POST /analytics HTTP/1.1\r\n\r\n", &analytics, None);
        assert!(post.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"));
        assert!(post.contains("method not allowed"));

        // Token authentication.
        let unauth = http_response_for(
            "GET /analytics HTTP/1.1\r\n\r\n",
            &analytics,
            Some("secret"),
        );
        assert!(unauth.starts_with("HTTP/1.1 401 Unauthorized\r\n"));
        let empty_token = http_response_for(
            "GET /analytics HTTP/1.1\r\nAuthorization: Bearer \r\n\r\n",
            &analytics,
            Some(""),
        );
        assert!(empty_token.starts_with("HTTP/1.1 401 Unauthorized\r\n"));
        let bearer = http_response_for(
            "GET /analytics HTTP/1.1\r\nAuthorization: Bearer secret\r\n\r\n",
            &analytics,
            Some("secret"),
        );
        assert!(bearer.starts_with("HTTP/1.1 200 OK\r\n"));
        let apikey = http_response_for(
            "GET /health HTTP/1.1\r\nX-API-Key: secret\r\n\r\n",
            &analytics,
            Some("secret"),
        );
        assert!(apikey.starts_with("HTTP/1.1 200 OK\r\n"));
        let wrong = http_response_for(
            "GET /analytics HTTP/1.1\r\nAuthorization: Bearer wrong\r\n\r\n",
            &analytics,
            Some("secret"),
        );
        assert!(wrong.starts_with("HTTP/1.1 401 Unauthorized\r\n"));

        // Malformed/empty request must not panic.
        let bad_req = http_response_for("", &analytics, None);
        assert!(bad_req.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"));
    }

    fn http_get(addr: SocketAddr, request: &str) -> String {
        let mut stream = TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        stream.write_all(request.as_bytes()).unwrap();
        let mut out = String::new();
        stream.read_to_string(&mut out).unwrap();
        out
    }

    #[test]
    fn rest_server_requires_token() {
        assert!(RestServer::start("127.0.0.1:0", sample_analytics(), None, false).is_err());
        assert!(RestServer::start(
            "127.0.0.1:0",
            sample_analytics(),
            Some(String::new()),
            false
        )
        .is_err());
    }

    #[test]
    fn rest_server_auth_parallel_requests_and_shutdown() {
        let server = RestServer::start(
            "127.0.0.1:0",
            sample_analytics(),
            Some("secret".to_string()),
            false,
        )
        .unwrap();
        let addr = server.local_addr();
        let unauth = http_get(addr, "GET /health HTTP/1.1\r\nHost: x\r\n\r\n");
        assert!(unauth.starts_with("HTTP/1.1 401 Unauthorized\r\n"));
        let auth = http_get(
            addr,
            "GET /health HTTP/1.1\r\nAuthorization: Bearer secret\r\nHost: x\r\n\r\n",
        );
        assert!(auth.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(auth.contains("{\"status\":\"ok\"}"));

        let mut handles = Vec::new();
        for i in 0..16 {
            handles.push(std::thread::spawn(move || {
                let req = if i % 2 == 0 {
                    "GET /analytics HTTP/1.1\r\nX-API-Key: secret\r\n\r\n"
                } else {
                    "GET /prometheus HTTP/1.1\r\nAuthorization: Bearer secret\r\n\r\n"
                };
                http_get(addr, req)
            }));
        }
        for h in handles {
            let resp = h.join().unwrap();
            assert!(
                resp.starts_with("HTTP/1.1 200 OK\r\n"),
                "unexpected response: {resp}"
            );
        }
        let mut big = vec![b'A'; MAX_REST_REQUEST + 10];
        big.extend_from_slice(b"GET /health HTTP/1.1\r\n\r\n");
        let mut stream = TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        stream.write_all(&big).unwrap();
        let mut resp = String::new();
        let _ = stream.read_to_string(&mut resp);
        assert!(resp.starts_with("HTTP/1.1 400 Bad Request\r\n"));
        drop(server);
    }

    #[test]
    fn rest_server_slow_clients_do_not_starve_fast_requests() {
        let server = RestServer::start(
            "127.0.0.1:0",
            sample_analytics(),
            Some("secret".to_string()),
            false,
        )
        .unwrap();
        let addr = server.local_addr();
        let mut slow = Vec::new();
        for _ in 0..64 {
            let mut stream = TcpStream::connect(addr).unwrap();
            // Partial headers only: the old blocking worker model let 8 such
            // connections occupy every worker for the full request deadline.
            stream.write_all(b"GET /health HTTP/1.1\r\n").unwrap();
            slow.push(stream);
        }
        std::thread::sleep(Duration::from_millis(100));
        let start = Instant::now();
        let mut stream = TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_millis(1500)))
            .unwrap();
        stream
            .write_all(b"GET /health HTTP/1.1\r\nAuthorization: Bearer secret\r\n\r\n")
            .unwrap();
        let mut resp = String::new();
        stream.read_to_string(&mut resp).unwrap();
        assert!(
            resp.starts_with("HTTP/1.1 200 OK\r\n"),
            "fast request was starved: {resp:?}"
        );
        // The pre-fix blocking worker model stalled this request for nearly
        // REST_REQUEST_DEADLINE (2s); allow generous CI scheduling headroom
        // while still distinguishing that behavior.
        assert!(
            start.elapsed() < Duration::from_millis(1200),
            "fast request took too long: {:?}",
            start.elapsed()
        );
        drop(slow);
        drop(server);
    }

    #[test]
    fn rest_server_rejects_non_loopback_unless_explicitly_allowed() {
        let analytics = sample_analytics();
        let err = RestServer::start("0.0.0.0:0", analytics.clone(), Some("secret".into()), false)
            .err()
            .expect("non-loopback bind must be rejected by default");
        assert!(err.contains("--rest-allow-non-loopback"), "{err}");
        let server =
            RestServer::start("0.0.0.0:0", analytics, Some("secret".into()), true).unwrap();
        assert!(!server.local_addr().ip().is_loopback());
    }

    #[test]
    fn rest_rate_limiter_enforces_per_ip_window() {
        let mut limits = HashMap::new();
        let now = Instant::now();
        let ip: IpAddr = "192.0.2.10".parse().unwrap();
        for _ in 0..REST_RATE_LIMIT_PER_IP {
            assert!(rest_rate_allow(&mut limits, ip, now));
        }
        assert!(!rest_rate_allow(&mut limits, ip, now));
        // A different IP has its own bucket.
        let other: IpAddr = "192.0.2.11".parse().unwrap();
        assert!(rest_rate_allow(&mut limits, other, now));
        // Window expiry resets the bucket.
        assert!(rest_rate_allow(
            &mut limits,
            ip,
            now + REST_RATE_WINDOW + Duration::from_millis(1)
        ));
    }

    #[test]
    fn rest_server_rate_limits_connection_bursts() {
        let server = RestServer::start(
            "127.0.0.1:0",
            sample_analytics(),
            Some("secret".to_string()),
            false,
        )
        .unwrap();
        let addr = server.local_addr();
        let mut handles = Vec::new();
        for _ in 0..(REST_RATE_LIMIT_PER_IP + 40) {
            handles.push(std::thread::spawn(move || {
                let mut stream = match TcpStream::connect(addr) {
                    Ok(s) => s,
                    Err(_) => return String::new(),
                };
                let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                let _ = stream
                    .write_all(b"GET /health HTTP/1.1\r\nAuthorization: Bearer secret\r\n\r\n");
                let mut out = String::new();
                let _ = stream.read_to_string(&mut out);
                out
            }));
        }
        let mut limited = 0usize;
        let mut ok = 0usize;
        for h in handles {
            let resp = h.join().unwrap();
            if resp.starts_with("HTTP/1.1 429 ") {
                limited += 1;
            } else if resp.starts_with("HTTP/1.1 200 ") {
                ok += 1;
            }
        }
        assert!(ok > 0, "expected some successful requests");
        assert!(limited > 0, "expected some 429 rate-limited requests");
    }

    #[test]
    fn cli_loads_multi_peer_config_file() {
        let (priv_b64, _) = keygen_b64().unwrap();
        let p1 = keygen_b64().unwrap().1;
        let p2 = keygen_b64().unwrap().1;
        let path = "/tmp/wg-road-cli-test-multi-peer.conf";
        let text = format!(
            "[Interface]\nPrivateKey={priv_b64}\nListen=0.0.0.0:51900\nAddress=10.99.0.2/24\nGateway=true\nWorkers=2\nRest=0.0.0.0:9091\n[Peer]\nPublicKey={p1}\nAllowedIPs=10.99.0.1/32\n[Peer]\nPublicKey={p2}\nAllowedIPs=10.99.0.2/32\n"
        );
        std::fs::write(path, text).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let opts = parse_args(&["--config".into(), path.into()]).unwrap();
        let (cfg, rest, _) = build_config(Role::Server, opts).unwrap();
        assert_eq!(cfg.peers.len(), 2);
        assert_eq!(cfg.workers, 2);
        assert!(cfg.gateway);
        assert_eq!(cfg.listen.port(), 51900);
        assert_eq!(rest.as_deref(), Some("0.0.0.0:9091"));
        // Config-file mode cannot be combined with other tunnel options.
        for extra in [
            vec!["--workers".to_string(), "3".to_string()],
            vec![
                "--config".to_string(),
                path.to_string(),
                "--peer-public-key".to_string(),
                p1.clone(),
            ],
        ] {
            let args = if extra.len() == 2 && extra[0] == "--workers" {
                vec![
                    "--config".to_string(),
                    path.to_string(),
                    extra[0].clone(),
                    extra[1].clone(),
                ]
            } else {
                extra
            };
            let opts = parse_args(&args).unwrap();
            assert!(build_config(Role::Server, opts).is_err());
        }
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn cli_parses_transparent_gateway_and_rest_options() {
        let args: Vec<String> = [
            "--private-key",
            "priv",
            "--peer-public-key",
            "pub",
            "--endpoint",
            "127.0.0.1:51820",
            "--address",
            "10.99.0.1/24",
            "--mtu",
            "1400",
            "--rest",
            "127.0.0.1:9090",
            "--workers",
            "4",
            "--address6",
            "fd00:99::1/64",
            "--dns",
            "1.1.1.1",
            "--rest-token",
            "secret",
            "--auto-under-load",
            "--redirect-gateway",
            "--persistent-keepalive",
            "25",
            "--under-load",
            "--stats",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let o = parse_args(&args).unwrap();
        assert_eq!(o.rest.as_deref(), Some("127.0.0.1:9090"));
        assert_eq!(o.workers, Some(4));
        assert_eq!(o.address.as_deref(), Some("10.99.0.1/24"));
        assert_eq!(o.address6.as_deref(), Some("fd00:99::1/64"));
        assert_eq!(o.dns.as_deref(), Some("1.1.1.1"));
        assert_eq!(o.rest_token.as_deref(), Some("secret"));
        assert!(o.auto_under_load);
        assert_eq!(o.mtu, Some(1400));
        assert!(o.redirect_gateway);
        assert!(!o.gateway);
        assert_eq!(o.persistent_keepalive, Some(25));
        assert!(o.under_load);
        assert!(o.print_stats);

        assert!(parse_args(&["--mtu".into(), "nope".into()]).is_err());
        assert!(parse_args(&["--mtu".into(), "10".into()]).is_err());
        assert!(parse_args(&["--rest".into()]).is_err());
        assert!(parse_args(&["--bogus".into()]).is_err());
        assert!(parse_args(&["--workers".into(), "0".into()]).is_err());
        assert!(parse_args(&["--workers".into(), "999".into()]).is_err());
    }

    #[test]
    fn cli_auto_under_load_defaults_on_and_can_be_disabled() {
        let default_opts = parse_args(&[]).unwrap();
        assert!(default_opts.auto_under_load);
        assert!(!default_opts.auto_under_load_set);
        let disabled = parse_args(&["--no-auto-under-load".into()]).unwrap();
        assert!(!disabled.auto_under_load);
        assert!(disabled.auto_under_load_set);
        // The default must not be treated as an explicit conflicting option
        // when config-file mode is used.
        let (priv_b64, _) = keygen_b64().unwrap();
        let peer = keygen_b64().unwrap().1;
        let path = "/tmp/wg-road-cli-test-auto-under-load.conf";
        let text = format!(
            "[Interface]\nPrivateKey={priv_b64}\n[Peer]\nPublicKey={peer}\nAllowedIPs=10.0.0.1/32\n"
        );
        std::fs::write(path, text).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let opts = parse_args(&["--config".into(), path.into()]).unwrap();
        let (cfg, _, _) = build_config(Role::Server, opts).unwrap();
        assert!(cfg.auto_under_load);
        let opts = parse_args(&[
            "--config".into(),
            path.into(),
            "--no-auto-under-load".into(),
        ])
        .unwrap();
        assert!(build_config(Role::Server, opts).is_err());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn cli_endpoint_accepts_dns_hostname() {
        let (priv_b64, _) = keygen_b64().unwrap();
        let peer = keygen_b64().unwrap().1;
        let args: Vec<String> = vec![
            "--private-key".into(),
            priv_b64,
            "--peer-public-key".into(),
            peer,
            "--endpoint".into(),
            "localhost:51820".into(),
            "--allowed-ips".into(),
            "10.0.0.0/24".into(),
        ];
        let o = parse_args(&args).unwrap();
        let (cfg, _, _) = build_config(Role::Client, o).unwrap();
        let ep = cfg.peers[0].endpoint.unwrap();
        assert_eq!(ep.port(), 51820);
        assert!(ep.ip().is_loopback());
    }

    #[test]
    fn cli_builds_runtime_config_and_keygen() {
        let (priv_b64, pub_b64) = keygen_b64().unwrap();
        assert_eq!(priv_b64.len(), 44);
        assert_eq!(pub_b64.len(), 44);
        assert_eq!(public_from_private(&priv_b64).unwrap(), pub_b64);
        let server_key = keygen_b64().unwrap().1;

        let args: Vec<String> = vec![
            "--private-key".into(),
            priv_b64,
            "--peer-public-key".into(),
            server_key,
            "--endpoint".into(),
            "192.168.250.20:51820".into(),
            "--address".into(),
            "10.99.0.1/24".into(),
            "--redirect-gateway".into(),
        ];
        let opts = parse_args(&args).unwrap();
        let (cfg, rest, _) = build_config(Role::Client, opts).unwrap();
        assert_eq!(rest, None);
        assert_eq!(cfg.address.as_deref(), Some("10.99.0.1/24"));
        assert!(cfg.redirect_gateway);
        assert!(!cfg.gateway);
        assert_eq!(cfg.peers.len(), 1);
        assert!(cfg.workers >= 1);

        let server_args: Vec<String> = vec![
            "--private-key".into(),
            keygen_b64().unwrap().0,
            "--peer-public-key".into(),
            keygen_b64().unwrap().1,
            "--address".into(),
            "10.99.0.2/24".into(),
            "--gateway".into(),
        ];
        let sopts = parse_args(&server_args).unwrap();
        let (scfg, _srest, _) = build_config(Role::Server, sopts).unwrap();
        assert!(scfg.gateway);
        assert!(!scfg.redirect_gateway);
        assert_eq!(scfg.listen.port(), 51820);
    }
    #[test]
    fn token_file_reader_checks_permissions_and_trims() {
        let path = format!("/tmp/wg-road-token-test-{}.txt", std::process::id());
        std::fs::write(&path, "secret-token\n").unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_token_file(&path).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(read_token_file(&path).unwrap().as_str(), "secret-token");
        std::fs::write(&path, "\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(read_token_file(&path).is_err());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn cli_accepts_rest_token_file_option() {
        let o = parse_args(&[
            "--rest-token-file".into(),
            "/tmp/token".into(),
            "--workers".into(),
            "2".into(),
        ])
        .unwrap();
        assert_eq!(o.rest_token_file.as_deref(), Some("/tmp/token"));
    }

    #[test]
    fn cli_rejects_rest_without_token() {
        let (priv_b64, _) = keygen_b64().unwrap();
        let pub_b64 = keygen_b64().unwrap().1;
        let args: Vec<String> = vec![
            "--private-key".into(),
            priv_b64,
            "--peer-public-key".into(),
            pub_b64,
            "--allowed-ips".into(),
            "10.0.0.0/24".into(),
            "--rest".into(),
            "127.0.0.1:0".into(),
        ];
        std::env::remove_var("WG_REST_TOKEN");
        std::env::remove_var("WG_REST_TOKEN_FILE");
        let err = run(Role::Server, &args).expect_err("must reject missing token");
        assert!(err.contains("rest-token"), "unexpected error: {err}");
    }

    #[test]
    fn interface_mode_parses_ifname_and_options() {
        let args: Vec<String> = [
            "wg0",
            "--foreground",
            "--uapi",
            "/tmp/x.sock",
            "--workers",
            "2",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let o = parse_interface_args(&args, false).unwrap();
        assert_eq!(o.ifname.as_deref(), Some("wg0"));
        assert!(o.foreground);
        assert_eq!(o.uapi.as_deref(), Some("/tmp/x.sock"));
        assert_eq!(o.workers, Some(2));

        let bad = vec!["wg0".to_string(), "extra".to_string()];
        assert!(parse_interface_args(&bad, false).is_err());
        let bad = vec!["wg/0".to_string()];
        let o = parse_interface_args(&bad, false).unwrap();
        assert!(validate_wg_ifname(o.ifname.as_deref().unwrap()).is_err());
        let bad = vec!["--workers".to_string(), "0".to_string(), "wg0".to_string()];
        assert!(parse_interface_args(&bad, false).is_err());
        let ok = vec!["wg+1".to_string()];
        let o = parse_interface_args(&ok, false).unwrap();
        assert!(validate_wg_ifname(o.ifname.as_deref().unwrap()).is_ok());
    }
}

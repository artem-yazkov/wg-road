use core_rs::engine::Stats;
use core_rs::runtime::{parse_runtime_peer, AnalyticsHandle, Runtime, RuntimeConfig, RuntimePeer};
use core_rs::{parse_key_base64, Engine};
use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Client,
    Server,
}

static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn signal_handler(_: libc::c_int) {
    STOP.store(true, Ordering::SeqCst);
}

fn usage(role: Role) -> &'static str {
    match role {
        Role::Client => "wg-client-rust --private-key BASE64 --peer-public-key BASE64 --endpoint IP:PORT [options]\n",
        Role::Server => "wg-server-rust --private-key BASE64 --peer-public-key BASE64 [--listen IP:PORT] [options]\n",
    }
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
    workers: Option<usize>,
    persistent_keepalive: Option<u16>,
    under_load: bool,
    redirect_gateway: bool,
    gateway: bool,
    auto_under_load: bool,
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
        workers: None,
        persistent_keepalive: None,
        under_load: false,
        redirect_gateway: false,
        gateway: false,
        auto_under_load: false,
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
            "--auto-under-load" => o.auto_under_load = true,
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
            "--workers" => {
                let v = need("--workers")?;
                let n = v
                    .parse::<usize>()
                    .map_err(|_| format!("invalid workers value: {v}"))?;
                if n == 0 || n > core_rs::constants::MAX_WORKERS {
                    return Err(format!(
                        "invalid workers value: {v} (1..{})",
                        core_rs::constants::MAX_WORKERS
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

fn build_config(role: Role, mut o: CliOptions) -> Result<(RuntimeConfig, Option<String>), String> {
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
            || o.auto_under_load
            || o.uapi.is_some()
            || o.redirect_gateway
            || o.gateway
            || o.workers.is_some();
        if conflicting {
            return Err(
                "config-file mode cannot be combined with other tunnel options".to_string(),
            );
        }
        let parsed = core_rs::config::parse_config_file(path)?;
        let (cfg, file_rest) = parsed.into_runtime_config()?;
        return Ok((cfg, cli_rest.or(file_rest)));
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
        Some(s) if !s.is_empty() => Some(s.parse().map_err(|e| format!("invalid endpoint: {e}"))?),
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
        workers: o.workers.unwrap_or_else(core_rs::runtime::default_workers),
        auto_under_load: o.auto_under_load,
        uapi_path: o.uapi.take(),
    };
    Ok((cfg, cli_rest))
}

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
const MAX_REST_REQUEST: usize = 16 * 1024;

struct RestQueue {
    streams: VecDeque<TcpStream>,
    stopping: bool,
}

const REST_REQUEST_DEADLINE: Duration = Duration::from_secs(2);

fn handle_rest_stream(mut stream: TcpStream, analytics: &AnalyticsHandle, token: Option<&str>) {
    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
    let deadline = Instant::now() + REST_REQUEST_DEADLINE;
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    let mut too_large = false;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let _ = stream.set_read_timeout(Some(remaining.min(Duration::from_millis(500))));
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
                if buf.len() >= MAX_REST_REQUEST {
                    too_large = true;
                    break;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    let resp = if too_large {
        let body = "{\"error\":\"request too large\"}";
        format!(
            "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        )
    } else {
        let req = String::from_utf8_lossy(&buf);
        http_response_for(&req, analytics, token)
    };
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

fn rest_worker(
    queue: Arc<(Mutex<RestQueue>, Condvar)>,
    analytics: AnalyticsHandle,
    token: Option<Arc<Zeroizing<String>>>,
) {
    let (lock, cv) = &*queue;
    loop {
        let stream = {
            let mut q = match lock.lock() {
                Ok(q) => q,
                Err(_) => return,
            };
            loop {
                if q.stopping {
                    return;
                }
                if let Some(stream) = q.streams.pop_front() {
                    break stream;
                }
                q = match cv.wait(q) {
                    Ok(q) => q,
                    Err(_) => return,
                };
            }
        };
        handle_rest_stream(stream, &analytics, token.as_ref().map(|t| t.as_str()));
    }
}

/// Small fixed-size HTTP server for analytics/Prometheus endpoints.
pub struct RestServer {
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
    local_addr: SocketAddr,
}

impl RestServer {
    pub fn start(
        addr: &str,
        analytics: AnalyticsHandle,
        token: Option<String>,
    ) -> Result<Self, String> {
        if token.as_deref().is_none_or(|t| t.is_empty()) {
            return Err(
                "REST server requires a non-empty token (--rest-token-file, WG_REST_TOKEN_FILE, WG_REST_TOKEN or --rest-token)"
                    .to_string(),
            );
        }
        let token = token.map(|t| Arc::new(Zeroizing::new(t)));
        if addr.starts_with("0.0.0.0") || addr.starts_with("[::]") || addr.starts_with("::") {
            eprintln!(
                "warning: REST API bound to a non-loopback address over plain HTTP; bind loopback or place it behind a TLS proxy"
            );
        }
        let listener = TcpListener::bind(addr).map_err(|e| format!("bind REST API {addr}: {e}"))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| format!("REST local_addr: {e}"))?;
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
            streams: VecDeque::new(),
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
    while !stop.load(Ordering::Relaxed) {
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
        loop {
            match listener.accept() {
                Ok((stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let mut q = match queue.0.lock() {
                        Ok(q) => q,
                        Err(_) => break,
                    };
                    if q.streams.len() < MAX_REST_QUEUE {
                        q.streams.push_back(stream);
                        drop(q);
                        queue.1.notify_one();
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
    }
    if let Ok(mut q) = queue.0.lock() {
        q.stopping = true;
        // Drop queued but not-yet-started requests so shutdown is not delayed
        // behind a backlog of slow clients.
        q.streams.clear();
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
    let (config, rest) = build_config(role, opts)?;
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

    STOP.store(false, Ordering::SeqCst);
    unsafe {
        libc::signal(libc::SIGINT, signal_handler as libc::sighandler_t);
        libc::signal(libc::SIGTERM, signal_handler as libc::sighandler_t);
    }

    let mut runtime = Runtime::start(config)?;
    let rest_server = if let Some(addr) = rest.filter(|_| !runtime.is_secondary()) {
        match RestServer::start(
            &addr,
            runtime.analytics_handle(),
            rest_token.as_deref().map(|t| t.to_string()),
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

pub fn keygen_b64() -> Result<(String, String), String> {
    let priv_key = core_rs::generate_private_key()?;
    let pub_key = core_rs::public_key(&priv_key);
    Ok((
        core_rs::encode_key_base64(&priv_key),
        core_rs::encode_key_base64(&pub_key),
    ))
}

pub fn public_from_private(private_b64: &str) -> Result<String, String> {
    let k = parse_key_base64(private_b64)?;
    Ok(core_rs::encode_key_base64(&core_rs::public_key(&k)))
}

// Keep the Engine re-export referenced so downstream doc/tests can find it.
pub fn core_engine_type_available() -> bool {
    std::any::type_name::<Engine>().contains("Engine")
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_rs::tcp::Analytics;
    use std::sync::atomic::AtomicU64;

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
        assert!(RestServer::start("127.0.0.1:0", sample_analytics(), None).is_err());
        assert!(RestServer::start("127.0.0.1:0", sample_analytics(), Some(String::new())).is_err());
    }

    #[test]
    fn rest_server_auth_parallel_requests_and_shutdown() {
        let server = RestServer::start(
            "127.0.0.1:0",
            sample_analytics(),
            Some("secret".to_string()),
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
    fn cli_loads_multi_peer_config_file() {
        let (priv_b64, _) = keygen_b64().unwrap();
        let p1 = keygen_b64().unwrap().1;
        let p2 = keygen_b64().unwrap().1;
        let path = "/tmp/cli-rs-test-multi-peer.conf";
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
        let (cfg, rest) = build_config(Role::Server, opts).unwrap();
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
        let (cfg, rest) = build_config(Role::Client, opts).unwrap();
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
        let (scfg, _srest) = build_config(Role::Server, sopts).unwrap();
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
}

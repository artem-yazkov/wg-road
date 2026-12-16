use core_rs::engine::Stats;
use core_rs::runtime::{parse_runtime_peer, AnalyticsHandle, Runtime, RuntimeConfig, RuntimePeer};
use core_rs::{parse_key_base64, Engine};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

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
            "--workers" => {
                let v = need("--workers")?;
                let n = v
                    .parse::<usize>()
                    .map_err(|_| format!("invalid workers value: {v}"))?;
                if n == 0 || n > 256 {
                    return Err(format!("invalid workers value: {v} (1..256)"));
                }
                o.workers = Some(n);
            }
            "--mtu" => {
                let v = need("--mtu")?;
                o.mtu = Some(
                    v.parse::<u16>()
                        .map_err(|_| format!("invalid mtu value: {v}"))?,
                );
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

fn build_config(role: Role, o: CliOptions) -> Result<(RuntimeConfig, Option<String>), String> {
    let cli_rest = o.rest.clone();
    if let Some(path) = &o.config {
        let single_peer_flags = o.peer_public_key.is_some()
            || o.preshared_key.is_some()
            || o.endpoint.is_some()
            || o.allowed_ips.is_some()
            || o.persistent_keepalive.is_some();
        if single_peer_flags {
            return Err("single-peer options cannot be combined with --config".to_string());
        }
        let parsed = core_rs::config::parse_config_file(path)?;
        let (mut cfg, file_rest) = parsed.into_runtime_config()?;
        if let Some(pk) = o.private_key {
            cfg.private_key = parse_key_base64(&pk)?;
        }
        if let Some(l) = o.listen {
            cfg.listen = l
                .parse()
                .map_err(|e| format!("invalid --listen address: {e}"))?;
        }
        if let Some(t) = o.tun {
            cfg.tun_name = t;
        }
        if let Some(a) = o.address {
            cfg.address = Some(a);
        }
        if let Some(a6) = o.address6 {
            cfg.address6 = Some(a6);
        }
        if let Some(d) = o.dns {
            cfg.dns = Some(d.parse().map_err(|e| format!("invalid --dns: {e}"))?);
        }
        if o.auto_under_load {
            cfg.auto_under_load = true;
        }
        if let Some(u) = o.uapi.clone() {
            cfg.uapi_path = Some(u);
        }
        if let Some(m) = o.mtu {
            cfg.mtu = Some(m);
        }
        if o.under_load {
            cfg.under_load = true;
        }
        if o.auto_under_load {
            cfg.auto_under_load = true;
        }
        if let Some(u) = o.uapi.clone() {
            cfg.uapi_path = Some(u);
        }
        if o.redirect_gateway {
            cfg.redirect_gateway = true;
        }
        if o.gateway {
            cfg.gateway = true;
        }
        if let Some(w) = o.workers {
            cfg.workers = w;
        }
        return Ok((cfg, cli_rest.or(file_rest)));
    }

    let private_key = parse_key_base64(
        &o.private_key
            .ok_or_else(|| "--private-key is required".to_string())?,
    )?;
    let peer_public_key = parse_key_base64(
        &o.peer_public_key
            .ok_or_else(|| "--peer-public-key is required".to_string())?,
    )?;
    let preshared_key = match o.preshared_key {
        Some(s) if !s.is_empty() => Some(parse_key_base64(&s)?),
        _ => None,
    };
    let endpoint: Option<SocketAddr> = match o.endpoint {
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
        .unwrap_or_else(|| listen_default.to_string())
        .parse()
        .map_err(|e| format!("invalid --listen address: {e}"))?;
    let tun_name = o.tun.unwrap_or_else(|| "wg0".to_string());
    let allowed_raw = o.allowed_ips.unwrap_or_else(|| "0.0.0.0/0".to_string());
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
    let dns = match o.dns {
        Some(d) => Some(d.parse().map_err(|e| format!("invalid --dns: {e}"))?),
        None => None,
    };
    let cfg = RuntimeConfig {
        private_key,
        listen,
        tun_name,
        peers: vec![peer],
        under_load: o.under_load,
        address: o.address,
        address6: o.address6,
        mtu: o.mtu,
        dns,
        redirect_gateway: o.redirect_gateway,
        gateway: o.gateway,
        workers: o.workers.unwrap_or_else(core_rs::runtime::default_workers),
        auto_under_load: o.auto_under_load,
        uapi_path: o.uapi,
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
        return true;
    }
    let expected = expected.as_bytes();
    let mut auth_bearer = false;
    let mut api_key: Option<&str> = None;
    for line in request.lines().skip(1) {
        if let Some((name, value)) = line.split_once(':') {
            let v = value.trim();
            if name.eq_ignore_ascii_case("authorization") && v.starts_with("Bearer ") {
                auth_bearer = constant_time_eq(v[7..].as_bytes(), expected);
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

fn handle_rest_stream(
    mut stream: std::net::TcpStream,
    analytics: &AnalyticsHandle,
    token: Option<&str>,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let mut buf = [0u8; 4096];
    let n = stream.read(&mut buf).unwrap_or(0);
    let req = String::from_utf8_lossy(&buf[..n]);
    let resp = http_response_for(&req, analytics, token);
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

fn serve_rest(listener: TcpListener, analytics: AnalyticsHandle, token: Option<String>) {
    const MAX_REST_WORKERS: usize = 64;
    let active = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        let Ok(stream) = stream else {
            continue;
        };
        if active.load(Ordering::Relaxed) >= MAX_REST_WORKERS {
            continue;
        }
        active.fetch_add(1, Ordering::Relaxed);
        let active_worker = active.clone();
        let analytics_worker = analytics.clone();
        let token_worker = token.clone();
        let spawn = std::thread::Builder::new()
            .name("wg-rest".to_string())
            .spawn(move || {
                handle_rest_stream(stream, &analytics_worker, token_worker.as_deref());
                active_worker.fetch_sub(1, Ordering::Relaxed);
            });
        if spawn.is_err() {
            active.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

pub fn run(role: Role, args: &[String]) -> Result<(), String> {
    let opts = parse_args(args)?;
    if opts.help {
        print!("{}", usage(role));
        return Ok(());
    }
    if opts.genkey {
        let (priv_b64, pub_b64) = keygen_b64();
        println!("{priv_b64} {pub_b64}");
        return Ok(());
    }
    let print_stats = opts.print_stats;
    let rest_token = opts.rest_token.clone().or_else(|| {
        std::env::var("WG_REST_TOKEN")
            .ok()
            .filter(|s| !s.is_empty())
    });
    let (config, rest) = build_config(role, opts)?;

    STOP.store(false, Ordering::SeqCst);
    unsafe {
        libc::signal(libc::SIGINT, signal_handler as libc::sighandler_t);
        libc::signal(libc::SIGTERM, signal_handler as libc::sighandler_t);
    }

    let mut runtime = Runtime::start(config)?;
    if let Some(addr) = rest {
        let listener = match TcpListener::bind(&addr) {
            Ok(l) => l,
            Err(e) => {
                let _ = runtime.stop();
                return Err(format!("bind REST API {addr}: {e}"));
            }
        };
        let analytics = runtime.analytics_handle();
        let token = rest_token.clone();
        std::thread::spawn(move || serve_rest(listener, analytics, token));
    }
    while !STOP.load(Ordering::Relaxed) && !runtime.is_finished() {
        std::thread::sleep(Duration::from_millis(20));
    }
    let stats = runtime.stop()?;
    if print_stats {
        eprintln!("{}", stats_to_line(&stats));
    }
    Ok(())
}

pub fn keygen_b64() -> (String, String) {
    let priv_key = core_rs::generate_private_key();
    let pub_key = core_rs::public_key(&priv_key);
    (
        core_rs::encode_key_base64(&priv_key),
        core_rs::encode_key_base64(&pub_key),
    )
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

        let prom = http_response_for("GET /prometheus HTTP/1.1\r\n\r\n", &analytics, None);
        assert!(prom.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(prom.contains("wg_tcp_connections_opened_total 0"));
        assert!(prom.contains("wg_peers_total 2"));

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

    #[test]
    fn cli_loads_multi_peer_config_file() {
        let (priv_b64, _) = keygen_b64();
        let p1 = keygen_b64().1;
        let p2 = keygen_b64().1;
        let path = "/tmp/cli-rs-test-multi-peer.conf";
        let text = format!(
            "[Interface]\nPrivateKey={priv_b64}\nListen=0.0.0.0:51900\nAddress=10.99.0.2/24\nGateway=true\nRest=0.0.0.0:9091\n[Peer]\nPublicKey={p1}\nAllowedIPs=10.99.0.1/32\n[Peer]\nPublicKey={p2}\nAllowedIPs=10.99.0.2/32\n"
        );
        std::fs::write(path, text).unwrap();
        let opts = parse_args(&[
            "--config".into(),
            path.into(),
            "--workers".into(),
            "3".into(),
        ])
        .unwrap();
        let (cfg, rest) = build_config(Role::Server, opts).unwrap();
        assert_eq!(cfg.peers.len(), 2);
        assert_eq!(cfg.workers, 3);
        assert!(cfg.gateway);
        assert_eq!(cfg.listen.port(), 51900);
        assert_eq!(rest.as_deref(), Some("0.0.0.0:9091"));
        // Combining --config with single-peer flags is rejected.
        let opts = parse_args(&[
            "--config".into(),
            path.into(),
            "--peer-public-key".into(),
            p1,
        ])
        .unwrap();
        assert!(build_config(Role::Server, opts).is_err());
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
        assert!(parse_args(&["--rest".into()]).is_err());
        assert!(parse_args(&["--bogus".into()]).is_err());
        assert!(parse_args(&["--workers".into(), "0".into()]).is_err());
        assert!(parse_args(&["--workers".into(), "999".into()]).is_err());
    }

    #[test]
    fn cli_builds_runtime_config_and_keygen() {
        let (priv_b64, pub_b64) = keygen_b64();
        assert_eq!(priv_b64.len(), 44);
        assert_eq!(pub_b64.len(), 44);
        assert_eq!(public_from_private(&priv_b64).unwrap(), pub_b64);
        let server_key = keygen_b64().1;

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
            keygen_b64().0,
            "--peer-public-key".into(),
            keygen_b64().1,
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
}

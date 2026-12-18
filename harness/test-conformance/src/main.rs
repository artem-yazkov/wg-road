//! Conformance test orchestrator.
//!
//! Creates two Linux network namespaces connected by a veth pair, starts a
//! userspace WireGuard server in one namespace and a client in the other,
//! configures overlay IPs on the TUN interfaces and verifies connectivity.
//! Any combination of Rust/C client and Rust/C server binaries can be tested.

use core_rs::engine::Stats;
use core_rs::{encode_key_base64, generate_private_key, parse_key_base64, public_key};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const NS_CLIENT: &str = "wgconf_c";
const NS_SERVER: &str = "wgconf_s";
const UNDERLAY_SERVER: &str = "172.31.70.2";
const SERVER_PORT: u16 = 51820;
const OVERLAY_CLIENT: &str = "10.99.0.1";
const OVERLAY_SERVER: &str = "10.99.0.2";
const OVERLAY_CLIENT_V6: &str = "fd00:99::1";
const OVERLAY_SERVER_V6: &str = "fd00:99::2";
const ALLOWED: &str = "10.99.0.0/24,fd00:99::/64";
const LOG_DIR: &str = "/tmp/wgconf";
const MULTI_CLIENT_COUNT: usize = 3;
const MULTI_SERVER_OVERLAY: &str = "10.99.0.254";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Impl {
    Rust,
    C,
}

impl Impl {
    fn label(self) -> &'static str {
        match self {
            Impl::Rust => "rust",
            Impl::C => "c",
        }
    }
}

#[derive(Clone)]
struct Paths {
    client_rust: PathBuf,
    server_rust: PathBuf,
    client_c: PathBuf,
    server_c: PathBuf,
}

impl Paths {
    fn binary(&self, imp: Impl, is_client: bool) -> PathBuf {
        match (imp, is_client) {
            (Impl::Rust, true) => self.client_rust.clone(),
            (Impl::Rust, false) => self.server_rust.clone(),
            (Impl::C, true) => self.client_c.clone(),
            (Impl::C, false) => self.server_c.clone(),
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum ScenarioKind {
    Basic,
    Psk,
    Cookie,
    Flood,
    Ipv6,
    Mtu,
    Impairment,
    Combined,
    MultiClient,
}

#[derive(Clone, Copy, Debug)]
struct Scenario {
    kind: ScenarioKind,
    name: &'static str,
}

impl Scenario {
    const ALL: [Scenario; 9] = [
        Scenario {
            kind: ScenarioKind::Basic,
            name: "basic",
        },
        Scenario {
            kind: ScenarioKind::Psk,
            name: "psk",
        },
        Scenario {
            kind: ScenarioKind::Cookie,
            name: "cookie",
        },
        Scenario {
            kind: ScenarioKind::Flood,
            name: "flood",
        },
        Scenario {
            kind: ScenarioKind::Ipv6,
            name: "ipv6",
        },
        Scenario {
            kind: ScenarioKind::Mtu,
            name: "mtu",
        },
        Scenario {
            kind: ScenarioKind::Impairment,
            name: "impairment",
        },
        Scenario {
            kind: ScenarioKind::Combined,
            name: "combined",
        },
        Scenario {
            kind: ScenarioKind::MultiClient,
            name: "multi-client",
        },
    ];
}

#[derive(Debug, Default)]
struct LogStats {
    values: BTreeMap<String, u64>,
}

impl LogStats {
    fn parse(log: &str) -> Self {
        let mut values = BTreeMap::new();
        if let Some(line) = log.lines().rev().find(|l| l.trim_start().starts_with('{')) {
            for key in [
                "tx_packets",
                "rx_packets",
                "tx_bytes",
                "rx_bytes",
                "handshakes",
                "rekeys",
                "cookies_sent",
                "dropped",
                "queued",
            ] {
                let pat = format!("\"{key}\":");
                if let Some(pos) = line.find(&pat) {
                    let rest = &line[pos + pat.len()..];
                    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
                    if let Ok(v) = digits.parse::<u64>() {
                        values.insert(key.to_string(), v);
                    }
                }
            }
        }
        Self { values }
    }
    fn get(&self, key: &str) -> u64 {
        *self.values.get(key).unwrap_or(&0)
    }
}

fn ip_cmd(args: &[&str]) -> Result<String, String> {
    let output = Command::new("ip")
        .args(args)
        .output()
        .map_err(|e| format!("failed to run ip {:?}: {e}", args))?;
    if !output.status.success() {
        return Err(format!(
            "ip {:?} failed: {}\n{}",
            args,
            String::from_utf8_lossy(&output.stderr).trim(),
            String::from_utf8_lossy(&output.stdout).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

fn ip_ns(ns: &str, args: &[&str]) -> Result<String, String> {
    let mut full = vec!["netns", "exec", ns, "ip"];
    full.extend_from_slice(args);
    ip_cmd(&full)
}

struct NetnsGuard {
    nets: Vec<String>,
}

impl NetnsGuard {
    fn new(nets: &[&str]) -> Self {
        let owned: Vec<String> = nets.iter().map(|s| s.to_string()).collect();
        Self { nets: owned }
    }
}

impl Drop for NetnsGuard {
    fn drop(&mut self) {
        for ns in &self.nets {
            let _ = Command::new("ip")
                .args(["netns", "del", ns.as_str()])
                .output();
        }
    }
}

fn read_log(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_default()
}

fn stop_child(child: &mut Child, log_path: &Path) -> LogStats {
    let pid = child.id() as i32;
    unsafe {
        libc::kill(pid, libc::SIGTERM);
    }
    let deadline = Instant::now() + Duration::from_secs(4);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
                thread::sleep(Duration::from_millis(20));
            }
            Err(_) => break,
        }
    }
    LogStats::parse(&read_log(log_path))
}

fn spawn_tunnel(ns: &str, bin: &Path, args: &[String], log_path: &Path) -> Result<Child, String> {
    if !bin.exists() {
        return Err(format!("binary not found: {}", bin.display()));
    }
    let log_file =
        File::create(log_path).map_err(|e| format!("create log {}: {e}", log_path.display()))?;
    let err_file = log_file
        .try_clone()
        .map_err(|e| format!("clone log handle: {e}"))?;
    let child = Command::new("ip")
        .args(["netns", "exec", ns])
        .arg(bin)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::from(log_file))
        .stderr(Stdio::from(err_file))
        .spawn()
        .map_err(|e| format!("spawn {} in {ns}: {e}", bin.display()))?;
    Ok(child)
}

fn wait_for_tun(ns: &str, child: &mut Child, log_path: &Path) -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(Some(status)) = child.try_wait() {
            return Err(format!(
                "process exited early in {ns} with {status}\n--- log ---\n{}",
                read_log(log_path)
            ));
        }
        if ip_ns(ns, &["link", "show", "dev", "wg0"]).is_ok() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "timeout waiting for wg0 in {ns}\n--- log ---\n{}",
                read_log(log_path)
            ));
        }
        thread::sleep(Duration::from_millis(25));
    }
}

fn configure_overlay(ns: &str, addr: &str, addr6: &str) -> Result<(), String> {
    let cidr = format!("{addr}/24");
    ip_ns(ns, &["addr", "add", &cidr, "dev", "wg0"])?;
    let cidr6 = format!("{addr6}/64");
    ip_ns(ns, &["-6", "addr", "add", &cidr6, "dev", "wg0", "nodad"])?;
    ip_ns(ns, &["link", "set", "dev", "wg0", "mtu", "1420"])?;
    ip_ns(ns, &["link", "set", "dev", "wg0", "up"])?;
    Ok(())
}

fn ns_cmd(ns: &str, prog: &str, args: &[&str]) -> Result<String, String> {
    let output = Command::new("ip")
        .args(["netns", "exec", ns, prog])
        .args(args)
        .output()
        .map_err(|e| format!("failed to run {prog} {:?}: {e}", args))?;
    if !output.status.success() {
        return Err(format!(
            "{prog} {:?} failed: {} {}",
            args,
            String::from_utf8_lossy(&output.stdout).trim(),
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

fn uapi_get(path: &str) -> Result<String, String> {
    let mut stream = UnixStream::connect(path).map_err(|e| format!("connect UAPI {path}: {e}"))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .map_err(|e| format!("set UAPI read timeout: {e}"))?;
    stream
        .set_write_timeout(Some(Duration::from_secs(2)))
        .map_err(|e| format!("set UAPI write timeout: {e}"))?;
    stream
        .write_all(b"get=1\n\n")
        .map_err(|e| format!("write UAPI {path}: {e}"))?;
    let mut out = String::new();
    stream
        .read_to_string(&mut out)
        .map_err(|e| format!("read UAPI {path}: {e}"))?;
    if out.lines().any(|line| line.trim() == "errno=0") {
        Ok(out)
    } else {
        Err(format!("UAPI {path} returned error: {}", out.trim()))
    }
}

fn key_hex(b64: &str) -> Result<String, String> {
    let key = parse_key_base64(b64)?;
    Ok(key.iter().map(|b| format!("{b:02x}")).collect())
}

fn ping(ns: &str, target: &str, extra: &[&str]) -> Result<(), String> {
    let mut full = vec!["netns", "exec", ns, "ping"];
    full.extend_from_slice(extra);
    full.push(target);
    let output = Command::new("ip")
        .args(&full)
        .output()
        .map_err(|e| format!("failed to run ping: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "ping {:?} {} failed with {}\nstdout: {}\nstderr: {}",
            extra,
            target,
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    Ok(())
}

fn setup_namespaces() -> Result<NetnsGuard, String> {
    // Remove leftovers from an unclean previous run (ignore errors).
    let _ = Command::new("ip")
        .args(["netns", "del", NS_CLIENT])
        .output();
    let _ = Command::new("ip")
        .args(["netns", "del", NS_SERVER])
        .output();
    let _ = Command::new("ip")
        .args(["link", "del", "wgconf_vc"])
        .output();

    let guard = NetnsGuard::new(&[NS_CLIENT, NS_SERVER]);
    ip_cmd(&["netns", "add", NS_CLIENT])?;
    ip_cmd(&["netns", "add", NS_SERVER])?;
    ip_cmd(&[
        "link",
        "add",
        "wgconf_vc",
        "type",
        "veth",
        "peer",
        "name",
        "wgconf_vs",
    ])?;
    ip_cmd(&["link", "set", "wgconf_vc", "netns", NS_CLIENT])?;
    ip_cmd(&["link", "set", "wgconf_vs", "netns", NS_SERVER])?;
    ip_ns(
        NS_CLIENT,
        &["addr", "add", "172.31.70.1/24", "dev", "wgconf_vc"],
    )?;
    ip_ns(
        NS_SERVER,
        &["addr", "add", "172.31.70.2/24", "dev", "wgconf_vs"],
    )?;
    ip_ns(NS_CLIENT, &["link", "set", "wgconf_vc", "up"])?;
    ip_ns(NS_SERVER, &["link", "set", "wgconf_vs", "up"])?;
    ip_ns(NS_CLIENT, &["link", "set", "lo", "up"])?;
    ip_ns(NS_SERVER, &["link", "set", "lo", "up"])?;
    Ok(guard)
}

struct MultiNetnsGuard {
    nets: Vec<String>,
    bridge: String,
    host_links: Vec<String>,
}

impl Drop for MultiNetnsGuard {
    fn drop(&mut self) {
        for ns in &self.nets {
            let _ = Command::new("ip")
                .args(["netns", "del", ns.as_str()])
                .output();
        }
        for link in &self.host_links {
            let _ = Command::new("ip")
                .args(["link", "del", link.as_str()])
                .output();
        }
        let _ = Command::new("ip")
            .args(["link", "del", self.bridge.as_str()])
            .output();
    }
}

fn setup_multi_namespaces() -> Result<MultiNetnsGuard, String> {
    let client_ns: Vec<String> = (1..=MULTI_CLIENT_COUNT)
        .map(|i| format!("wgconf_c{i}"))
        .collect();
    let host_links: Vec<String> = (1..=MULTI_CLIENT_COUNT)
        .map(|i| format!("wgconf_c{i}b"))
        .collect();
    let mut nets = vec![NS_SERVER.to_string()];
    nets.extend(client_ns.iter().cloned());
    let guard = MultiNetnsGuard {
        nets: nets.clone(),
        bridge: "wgconf_br".to_string(),
        host_links: host_links
            .iter()
            .cloned()
            .chain(std::iter::once("wgconf_sb".to_string()))
            .collect(),
    };
    // Best-effort cleanup from a previous unclean run before re-creating links.
    for ns in &nets {
        let _ = Command::new("ip")
            .args(["netns", "del", ns.as_str()])
            .output();
    }
    for link in guard.host_links.iter() {
        let _ = Command::new("ip")
            .args(["link", "del", link.as_str()])
            .output();
    }
    let _ = Command::new("ip")
        .args(["link", "del", "wgconf_br"])
        .output();
    for ns in &nets {
        ip_cmd(&["netns", "add", ns.as_str()])?;
    }

    ip_cmd(&["link", "add", "wgconf_br", "type", "bridge"])?;
    ip_cmd(&["link", "set", "wgconf_br", "up"])?;

    ip_cmd(&[
        "link",
        "add",
        "wgconf_sb",
        "type",
        "veth",
        "peer",
        "name",
        "wgconf_vs",
    ])?;
    ip_cmd(&["link", "set", "wgconf_sb", "master", "wgconf_br"])?;
    ip_cmd(&["link", "set", "wgconf_sb", "up"])?;
    ip_cmd(&["link", "set", "wgconf_vs", "netns", NS_SERVER])?;

    for (i, ns) in client_ns.iter().enumerate() {
        let host = format!("wgconf_c{}b", i + 1);
        let peer = format!("wgconf_vc{}", i + 1);
        ip_cmd(&["link", "add", &host, "type", "veth", "peer", "name", &peer])?;
        ip_cmd(&["link", "set", &host, "master", "wgconf_br"])?;
        ip_cmd(&["link", "set", &host, "up"])?;
        ip_cmd(&["link", "set", &peer, "netns", ns])?;
        ip_ns(ns, &["link", "set", "lo", "up"])?;
        let cidr = format!("172.31.70.{}/24", 11 + i);
        ip_ns(ns, &["addr", "add", &cidr, "dev", &peer])?;
        ip_ns(ns, &["link", "set", &peer, "up"])?;
    }
    ip_ns(NS_SERVER, &["link", "set", "lo", "up"])?;
    ip_ns(
        NS_SERVER,
        &["addr", "add", "172.31.70.2/24", "dev", "wgconf_vs"],
    )?;
    ip_ns(NS_SERVER, &["link", "set", "wgconf_vs", "up"])?;
    Ok(guard)
}

fn configure_overlay_v4(ns: &str, addr: &str) -> Result<(), String> {
    let cidr = format!("{addr}/24");
    ip_ns(ns, &["addr", "add", &cidr, "dev", "wg0"])?;
    ip_ns(ns, &["link", "set", "dev", "wg0", "mtu", "1420"])?;
    ip_ns(ns, &["link", "set", "dev", "wg0", "up"])?;
    Ok(())
}

fn parallel_pings(pairs: &[(String, String)]) -> Result<(), String> {
    let handles: Vec<_> = pairs
        .iter()
        .cloned()
        .map(|(ns, target)| {
            thread::spawn(move || ping(&ns, &target, &["-c", "3", "-W", "4", "-i", "0.2"]))
        })
        .collect();
    let mut first_err: Option<String> = None;
    for handle in handles {
        match handle.join() {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
            Err(_) => {
                if first_err.is_none() {
                    first_err = Some("ping worker thread panicked".to_string());
                }
            }
        }
    }
    match first_err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

fn run_multi_client(
    paths: &Paths,
    client_imp: Impl,
    server_imp: Impl,
    scenario: Scenario,
) -> Result<(LogStats, LogStats), String> {
    fs::create_dir_all(LOG_DIR).map_err(|e| format!("create {LOG_DIR}: {e}"))?;
    // Let the runtime create /var/run/wireguard with its expected 0700
    // permissions instead of inheriting test process umask/mode.
    let _ = fs::remove_dir_all("/var/run/wireguard");
    let combo = format!("{}-{}", client_imp.label(), server_imp.label());
    let server_log = PathBuf::from(format!("{LOG_DIR}/{combo}-{}-server.log", scenario.name));
    let client_logs: Vec<PathBuf> = (1..=MULTI_CLIENT_COUNT)
        .map(|i| PathBuf::from(format!("{LOG_DIR}/{combo}-{}-client{i}.log", scenario.name)))
        .collect();
    let _guard = setup_multi_namespaces()?;

    let s_priv = generate_private_key().unwrap();
    let s_priv_b64 = encode_key_base64(&s_priv);
    let s_pub_b64 = encode_key_base64(&public_key(&s_priv));
    let clients: Vec<(String, String)> = (1..=MULTI_CLIENT_COUNT)
        .map(|_| {
            let priv_key = generate_private_key().unwrap();
            (
                encode_key_base64(&priv_key),
                encode_key_base64(&public_key(&priv_key)),
            )
        })
        .collect();

    let config_dir = PathBuf::from(LOG_DIR);
    let server_conf_path = config_dir.join(format!("{combo}-{}-server.conf", scenario.name));
    let mut server_conf = String::new();
    server_conf.push_str("[Interface]\n");
    server_conf.push_str(&format!("PrivateKey = {s_priv_b64}\n"));
    server_conf.push_str(&format!("Listen = {UNDERLAY_SERVER}:{SERVER_PORT}\n"));
    server_conf.push_str("Tun = wg0\n");
    server_conf.push_str("UAPI = /var/run/wireguard/wg0.sock\n");
    for (i, (_, client_pub)) in clients.iter().enumerate() {
        server_conf.push_str("[Peer]\n");
        server_conf.push_str(&format!("PublicKey = {client_pub}\n"));
        server_conf.push_str(&format!("AllowedIPs = 10.99.0.{}/32\n", i + 1));
    }
    {
        let mut f = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&server_conf_path)
            .map_err(|e| format!("create server config {}: {e}", server_conf_path.display()))?;
        f.write_all(server_conf.as_bytes())
            .map_err(|e| format!("write server config: {e}"))?;
        fs::set_permissions(&server_conf_path, fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod server config: {e}"))?;
    }

    let server_args = vec![
        "--config".to_string(),
        server_conf_path.to_string_lossy().to_string(),
        "--stats".to_string(),
    ];
    let server_bin = paths.binary(server_imp, false);
    let client_bin = paths.binary(client_imp, true);
    let mut server = spawn_tunnel(NS_SERVER, &server_bin, &server_args, &server_log)?;

    let mut client_children: Vec<(String, Child, PathBuf)> = Vec::new();
    let result: Result<(), String> = (|| {
        wait_for_tun(NS_SERVER, &mut server, &server_log)?;
        configure_overlay_v4(NS_SERVER, MULTI_SERVER_OVERLAY)?;
        for (i, (client_priv, _)) in clients.iter().enumerate() {
            let idx = i + 1;
            let ns = format!("wgconf_c{idx}");
            let client_args = vec![
                "--private-key".to_string(),
                client_priv.clone(),
                "--listen".to_string(),
                "0.0.0.0:0".to_string(),
                "--peer-public-key".to_string(),
                s_pub_b64.clone(),
                "--endpoint".to_string(),
                format!("{UNDERLAY_SERVER}:{SERVER_PORT}"),
                "--allowed-ips".to_string(),
                format!("{MULTI_SERVER_OVERLAY}/32"),
                "--tun".to_string(),
                "wg0".to_string(),
                "--stats".to_string(),
            ];
            let mut child = spawn_tunnel(&ns, &client_bin, &client_args, &client_logs[i])?;
            wait_for_tun(&ns, &mut child, &client_logs[i])?;
            configure_overlay_v4(&ns, &format!("10.99.0.{idx}"))?;
            client_children.push((ns, child, client_logs[i].clone()));
        }

        let to_server: Vec<(String, String)> = client_children
            .iter()
            .map(|(ns, _, _)| (ns.clone(), MULTI_SERVER_OVERLAY.to_string()))
            .collect();
        parallel_pings(&to_server)?;
        let from_server: Vec<(String, String)> = client_children
            .iter()
            .enumerate()
            .map(|(i, _)| (NS_SERVER.to_string(), format!("10.99.0.{}", i + 1)))
            .collect();
        parallel_pings(&from_server)?;

        // Shard stats are published periodically; poll the UAPI socket
        // directly until every client peer reports both directions.
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut last_dump = String::new();
        let mut last_problem = String::from("server UAPI was not yet available");
        loop {
            // Keep the test-only UAPI socket accessible if a CI sandbox runs
            // helper processes under a different UID/umask.
            let _ = fs::set_permissions("/var/run/wireguard", fs::Permissions::from_mode(0o755));
            let _ = fs::set_permissions(
                "/var/run/wireguard/wg0.sock",
                fs::Permissions::from_mode(0o666),
            );
            match uapi_get("/var/run/wireguard/wg0.sock") {
                Ok(dump) => {
                    last_dump = dump.clone();
                    let mut peers = BTreeMap::new();
                    let mut current: Option<String> = None;
                    let mut hs = 0u64;
                    let mut rx = 0u64;
                    let mut tx = 0u64;
                    for line in dump.lines() {
                        let Some((k, v)) = line.split_once('=') else {
                            continue;
                        };
                        match k {
                            "public_key" => {
                                if let Some(prev) = current.take() {
                                    peers.insert(prev, (hs, rx, tx));
                                }
                                current = Some(v.to_string());
                                hs = 0;
                                rx = 0;
                                tx = 0;
                            }
                            "last_handshake_time_sec" => {
                                hs = v.parse::<u64>().unwrap_or(0);
                            }
                            "rx_bytes" => rx = v.parse::<u64>().unwrap_or(0),
                            "tx_bytes" => tx = v.parse::<u64>().unwrap_or(0),
                            _ => {}
                        }
                    }
                    if let Some(prev) = current.take() {
                        peers.insert(prev, (hs, rx, tx));
                    }
                    let mut complete = true;
                    for (_, client_pub) in &clients {
                        let lookup = key_hex(client_pub)?;
                        match peers.get(&lookup) {
                            Some(&(hs, rx, tx)) if hs > 0 && rx > 0 && tx > 0 => {}
                            Some(&(hs, rx, tx)) => {
                                complete = false;
                                last_problem = format!(
                                    "client peer {client_pub} has missing per-peer stats: handshake={hs} rx={rx} tx={tx}"
                                );
                            }
                            None => {
                                complete = false;
                                last_problem =
                                    format!("server UAPI does not list client peer {client_pub}");
                            }
                        }
                    }
                    if complete {
                        return Ok(());
                    }
                }
                Err(e) => {
                    let diag = ns_cmd(
                        NS_SERVER,
                        "sh",
                        &[
                            "-c",
                            "id; grep -E '^(Uid|Gid|CapEff|Seccomp):' /proc/self/status; cat /proc/self/attr/current 2>/dev/null; ls -ld /var/run /var/run/wireguard 2>&1; ls -la /var/run/wireguard 2>&1",
                        ],
                    )
                    .unwrap_or_default();
                    last_problem = format!("uapi get failed: {e}\n--- uapi diag ---\n{diag}");
                }
            }
            if Instant::now() >= deadline {
                return Err(format!("{last_problem}\n--- uapi dump ---\n{last_dump}"));
            }
            thread::sleep(Duration::from_millis(100));
        }
    })();

    let mut client_stats = Vec::new();
    for (ns, mut child, log_path) in client_children.drain(..) {
        let stats = stop_child(&mut child, &log_path);
        client_stats.push((ns, log_path, stats));
    }
    let server_stats = stop_child(&mut server, &server_log);

    if let Err(e) = result {
        let mut detail = format!("{e}\n--- server log ---\n{}", read_log(&server_log));
        for (ns, log_path, _) in &client_stats {
            detail.push_str(&format!("\n--- {ns} log ---\n{}", read_log(log_path)));
        }
        return Err(detail);
    }

    if server_stats.get("handshakes") < MULTI_CLIENT_COUNT as u64 {
        return Err(format!(
            "expected at least {} server handshakes, got {:?}",
            MULTI_CLIENT_COUNT, server_stats
        ));
    }
    if server_stats.get("rx_packets") == 0 || server_stats.get("tx_packets") == 0 {
        return Err(format!(
            "expected server traffic in both directions, got {:?}",
            server_stats
        ));
    }
    let mut combined = LogStats::default();
    for (ns, log_path, stats) in &client_stats {
        if stats.get("handshakes") == 0
            || stats.get("rx_packets") == 0
            || stats.get("tx_packets") == 0
        {
            return Err(format!(
                "client {ns} missing handshake or bidirectional traffic: {:?}\n--- log ---\n{}",
                stats,
                read_log(log_path)
            ));
        }
        for (key, value) in &stats.values {
            *combined.values.entry(key.clone()).or_default() += *value;
        }
    }
    Ok((server_stats, combined))
}

fn run_one(
    paths: &Paths,
    client_imp: Impl,
    server_imp: Impl,
    scenario: Scenario,
) -> Result<(LogStats, LogStats), String> {
    fs::create_dir_all(LOG_DIR).map_err(|e| format!("create {LOG_DIR}: {e}"))?;
    let combo = format!("{}-{}", client_imp.label(), server_imp.label());
    let client_log = PathBuf::from(format!("{LOG_DIR}/{combo}-{}-client.log", scenario.name));
    let server_log = PathBuf::from(format!("{LOG_DIR}/{combo}-{}-server.log", scenario.name));

    if matches!(scenario.kind, ScenarioKind::MultiClient) {
        return run_multi_client(paths, client_imp, server_imp, scenario);
    }

    let _guard = setup_namespaces()?;

    let c_priv = generate_private_key().unwrap();
    let s_priv = generate_private_key().unwrap();
    let c_pub = public_key(&c_priv);
    let s_pub = public_key(&s_priv);
    let c_priv_b64 = encode_key_base64(&c_priv);
    let s_priv_b64 = encode_key_base64(&s_priv);
    let c_pub_b64 = encode_key_base64(&c_pub);
    let s_pub_b64 = encode_key_base64(&s_pub);

    let psk = generate_private_key().unwrap();
    let psk_b64 = encode_key_base64(&psk);
    let use_psk = matches!(scenario.kind, ScenarioKind::Psk | ScenarioKind::Combined);
    let under_load = matches!(scenario.kind, ScenarioKind::Cookie | ScenarioKind::Combined);
    let persistent_ka = matches!(scenario.kind, ScenarioKind::Combined);

    let server_addr: SocketAddr = format!("{UNDERLAY_SERVER}:{SERVER_PORT}").parse().unwrap();
    let mut server_args: Vec<String> = vec![
        "--private-key".into(),
        s_priv_b64.clone(),
        "--listen".into(),
        format!("{UNDERLAY_SERVER}:{SERVER_PORT}"),
        "--peer-public-key".into(),
        c_pub_b64.clone(),
        "--allowed-ips".into(),
        ALLOWED.into(),
        "--tun".into(),
        "wg0".into(),
        "--stats".into(),
    ];
    if use_psk {
        server_args.push("--preshared-key".into());
        server_args.push(psk_b64.clone());
    }
    if under_load {
        server_args.push("--under-load".into());
    }
    let mut client_args: Vec<String> = vec![
        "--private-key".into(),
        c_priv_b64.clone(),
        "--listen".into(),
        "0.0.0.0:0".into(),
        "--peer-public-key".into(),
        s_pub_b64.clone(),
        "--endpoint".into(),
        server_addr.to_string(),
        "--allowed-ips".into(),
        ALLOWED.into(),
        "--tun".into(),
        "wg0".into(),
        "--stats".into(),
    ];
    if use_psk {
        client_args.push("--preshared-key".into());
        client_args.push(psk_b64.clone());
    }
    if persistent_ka {
        client_args.push("--persistent-keepalive".into());
        client_args.push("1".into());
    }

    if matches!(scenario.kind, ScenarioKind::Impairment) {
        for (ns, dev) in [(NS_CLIENT, "wgconf_vc"), (NS_SERVER, "wgconf_vs")] {
            ns_cmd(
                ns,
                "tc",
                &[
                    "qdisc", "add", "dev", dev, "root", "netem", "delay", "2ms", "loss", "5%",
                    "reorder", "25%", "50%",
                ],
            )?;
        }
    }

    let server_bin = paths.binary(server_imp, false);
    let client_bin = paths.binary(client_imp, true);

    let mut server = spawn_tunnel(NS_SERVER, &server_bin, &server_args, &server_log)?;
    let mut client = match spawn_tunnel(NS_CLIENT, &client_bin, &client_args, &client_log) {
        Ok(c) => c,
        Err(e) => {
            let _ = stop_child(&mut server, &server_log);
            return Err(e);
        }
    };

    let result: Result<(), String> = (|| {
        wait_for_tun(NS_SERVER, &mut server, &server_log)?;
        configure_overlay(NS_SERVER, OVERLAY_SERVER, OVERLAY_SERVER_V6)?;
        wait_for_tun(NS_CLIENT, &mut client, &client_log)?;
        configure_overlay(NS_CLIENT, OVERLAY_CLIENT, OVERLAY_CLIENT_V6)?;

        match scenario.kind {
            ScenarioKind::Basic => {
                ping(
                    NS_CLIENT,
                    OVERLAY_SERVER,
                    &["-c", "3", "-W", "4", "-i", "0.2"],
                )?;
                ping(
                    NS_SERVER,
                    OVERLAY_CLIENT,
                    &["-c", "3", "-W", "4", "-i", "0.2"],
                )?;
                ping(
                    NS_CLIENT,
                    OVERLAY_SERVER,
                    &["-c", "3", "-s", "1300", "-W", "4", "-i", "0.2"],
                )?;
            }
            ScenarioKind::Psk => {
                ping(
                    NS_CLIENT,
                    OVERLAY_SERVER,
                    &["-c", "3", "-W", "4", "-i", "0.2"],
                )?;
                ping(
                    NS_SERVER,
                    OVERLAY_CLIENT,
                    &["-c", "3", "-W", "4", "-i", "0.2"],
                )?;
            }
            ScenarioKind::Cookie => {
                // The first initiation receives a cookie reply; the client retries after
                // REKEY_TIMEOUT (~5s) with MAC2. Allow enough time for that retry.
                ping(
                    NS_CLIENT,
                    OVERLAY_SERVER,
                    &["-c", "2", "-W", "12", "-i", "1"],
                )?;
                ping(
                    NS_SERVER,
                    OVERLAY_CLIENT,
                    &["-c", "2", "-W", "4", "-i", "0.2"],
                )?;
            }
            ScenarioKind::Flood => {
                ping(NS_CLIENT, OVERLAY_SERVER, &["-c", "1", "-W", "4"])?;
                ping(
                    NS_CLIENT,
                    OVERLAY_SERVER,
                    &["-f", "-c", "200", "-W", "6", "-q"],
                )?;
                ping(
                    NS_SERVER,
                    OVERLAY_CLIENT,
                    &["-f", "-c", "200", "-W", "6", "-q"],
                )?;
            }
            ScenarioKind::Ipv6 => {
                ping(
                    NS_CLIENT,
                    OVERLAY_SERVER_V6,
                    &["-6", "-c", "3", "-W", "4", "-i", "0.2"],
                )?;
                ping(
                    NS_SERVER,
                    OVERLAY_CLIENT_V6,
                    &["-6", "-c", "3", "-W", "4", "-i", "0.2"],
                )?;
                ping(
                    NS_CLIENT,
                    OVERLAY_SERVER_V6,
                    &["-6", "-c", "2", "-s", "1300", "-W", "4", "-i", "0.2"],
                )?;
            }
            ScenarioKind::Mtu => {
                // 20 IPv4 + 8 ICMP + 1392 payload = 1420 bytes, exactly wg0 MTU.
                ping(
                    NS_CLIENT,
                    OVERLAY_SERVER,
                    &["-c", "2", "-s", "1392", "-W", "4", "-i", "0.2"],
                )?;
                // Force IP fragmentation with a payload larger than the tunnel MTU.
                ping(
                    NS_CLIENT,
                    OVERLAY_SERVER,
                    &[
                        "-c", "2", "-s", "2000", "-M", "dont", "-W", "4", "-i", "0.2",
                    ],
                )?;
                ping(
                    NS_SERVER,
                    OVERLAY_CLIENT,
                    &["-c", "2", "-s", "1392", "-W", "4", "-i", "0.2"],
                )?;
            }
            ScenarioKind::Impairment => {
                ping(
                    NS_CLIENT,
                    OVERLAY_SERVER,
                    &["-c", "10", "-W", "10", "-i", "0.1"],
                )?;
                ping(
                    NS_SERVER,
                    OVERLAY_CLIENT,
                    &["-c", "10", "-W", "4", "-i", "0.1"],
                )?;
            }
            ScenarioKind::Combined => {
                ping(
                    NS_CLIENT,
                    OVERLAY_SERVER,
                    &["-c", "2", "-W", "12", "-i", "1"],
                )?;
                ping(
                    NS_SERVER,
                    OVERLAY_CLIENT,
                    &["-c", "2", "-W", "4", "-i", "0.2"],
                )?;
            }
            ScenarioKind::MultiClient => {
                unreachable!("multi-client handled before setup_namespaces")
            }
        }
        Ok(())
    })();

    let server_stats = stop_child(&mut server, &server_log);
    let client_stats = stop_child(&mut client, &client_log);

    if let Err(e) = result {
        return Err(format!(
            "{e}\n--- server log ---\n{}\n--- client log ---\n{}",
            read_log(&server_log),
            read_log(&client_log)
        ));
    }

    // Basic sanity checks on engine statistics reported by the CLI on exit.
    let total_handshakes = server_stats.get("handshakes") + client_stats.get("handshakes");
    if total_handshakes == 0 {
        return Err(format!(
            "no handshake recorded in stats\nserver: {:?}\nclient: {:?}",
            server_stats, client_stats
        ));
    }
    if server_stats.get("rx_packets") == 0 || client_stats.get("rx_packets") == 0 {
        return Err(format!(
            "expected traffic on both sides\nserver: {:?}\nclient: {:?}",
            server_stats, client_stats
        ));
    }
    if under_load && server_stats.get("cookies_sent") == 0 {
        return Err(format!(
            "under_load server did not report any cookie replies: {:?}",
            server_stats
        ));
    }
    if matches!(scenario.kind, ScenarioKind::Flood)
        && (server_stats.get("rx_packets") < 50 || client_stats.get("rx_packets") < 50)
    {
        return Err(format!(
            "flood traffic did not reach both sides\nserver: {:?}\nclient: {:?}",
            server_stats, client_stats
        ));
    }
    Ok((server_stats, client_stats))
}

fn parse_impl(s: &str) -> Result<Impl, String> {
    match s {
        "rust" | "r" => Ok(Impl::Rust),
        "c" => Ok(Impl::C),
        other => Err(format!("unknown implementation {other:?} (use c or rust)")),
    }
}

fn parse_scenario(s: &str) -> Result<Scenario, String> {
    match s {
        "basic" => Ok(Scenario {
            kind: ScenarioKind::Basic,
            name: "basic",
        }),
        "psk" => Ok(Scenario {
            kind: ScenarioKind::Psk,
            name: "psk",
        }),
        "cookie" | "under-load" => Ok(Scenario {
            kind: ScenarioKind::Cookie,
            name: "cookie",
        }),
        "flood" | "stress" => Ok(Scenario {
            kind: ScenarioKind::Flood,
            name: "flood",
        }),
        "ipv6" => Ok(Scenario {
            kind: ScenarioKind::Ipv6,
            name: "ipv6",
        }),
        "mtu" => Ok(Scenario {
            kind: ScenarioKind::Mtu,
            name: "mtu",
        }),
        "impairment" | "netem" | "loss" => Ok(Scenario {
            kind: ScenarioKind::Impairment,
            name: "impairment",
        }),
        "combined" | "combo" => Ok(Scenario {
            kind: ScenarioKind::Combined,
            name: "combined",
        }),
        "multi-client" | "multi" | "multiclient" => Ok(Scenario {
            kind: ScenarioKind::MultiClient,
            name: "multi-client",
        }),
        other => Err(format!("unknown scenario {other:?}")),
    }
}

fn usage(prog: &str) {
    eprintln!(
        "usage: {prog} [options]\n\
         options:\n\
         \x20 --client-rust PATH   (default build/wg-client-rust)\n\
         \x20 --server-rust PATH   (default build/wg-server-rust)\n\
         \x20 --client-c PATH      (default build/wg-client-c)\n\
         \x20 --server-c PATH      (default build/wg-server-c)\n\
         \x20 --combos LIST        comma-separated client-server pairs, e.g. c-rust,rust-rust (default all 4)\n\
         \x20 --scenarios LIST     comma-separated: basic,psk,cookie,flood,ipv6,mtu,impairment,combined,multi-client (default all)\n\
         \x20 --list               list combinations/scenarios and exit\n"
    );
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let prog = args
        .first()
        .cloned()
        .unwrap_or_else(|| "test-conformance".to_string());
    let mut paths = Paths {
        client_rust: PathBuf::from("build/wg-client-rust"),
        server_rust: PathBuf::from("build/wg-server-rust"),
        client_c: PathBuf::from("build/wg-client-c"),
        server_c: PathBuf::from("build/wg-server-c"),
    };
    let mut combos: Vec<(Impl, Impl)> = vec![
        (Impl::C, Impl::C),
        (Impl::C, Impl::Rust),
        (Impl::Rust, Impl::C),
        (Impl::Rust, Impl::Rust),
    ];
    let mut scenarios: Vec<Scenario> = Scenario::ALL.to_vec();
    let mut list_only = false;

    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        let mut next_val = |name: &str| -> String {
            i += 1;
            if i >= args.len() {
                eprintln!("missing value for {name}");
                std::process::exit(2);
            }
            args[i].clone()
        };
        match a {
            "--client-rust" => paths.client_rust = PathBuf::from(next_val(a)),
            "--server-rust" => paths.server_rust = PathBuf::from(next_val(a)),
            "--client-c" => paths.client_c = PathBuf::from(next_val(a)),
            "--server-c" => paths.server_c = PathBuf::from(next_val(a)),
            "--combos" => {
                let v = next_val(a);
                combos.clear();
                for part in v.split(',') {
                    let part = part.trim();
                    if part.is_empty() {
                        continue;
                    }
                    let parsed = part
                        .split_once('-')
                        .ok_or_else(|| format!("invalid combo {part:?}, expected client-server"))
                        .and_then(|(c, s)| Ok((parse_impl(c)?, parse_impl(s)?)));
                    match parsed {
                        Ok(pair) => combos.push(pair),
                        Err(e) => {
                            eprintln!("{e}");
                            std::process::exit(2);
                        }
                    }
                }
            }
            "--scenarios" => {
                let v = next_val(a);
                scenarios.clear();
                for part in v.split(',') {
                    let part = part.trim();
                    if part.is_empty() {
                        continue;
                    }
                    match parse_scenario(part) {
                        Ok(s) => scenarios.push(s),
                        Err(e) => {
                            eprintln!("{e}");
                            std::process::exit(2);
                        }
                    }
                }
            }
            "--list" => list_only = true,
            "--help" | "-h" => {
                usage(&prog);
                return;
            }
            other => {
                eprintln!("unknown argument: {other}");
                usage(&prog);
                std::process::exit(2);
            }
        }
        i += 1;
    }

    if list_only {
        for (c, s) in &combos {
            for sc in &scenarios {
                println!(
                    "client={} server={} scenario={}",
                    c.label(),
                    s.label(),
                    sc.name
                );
            }
        }
        return;
    }

    if let Err(e) = fs::create_dir_all(LOG_DIR) {
        eprintln!("cannot create {LOG_DIR}: {e}");
        std::process::exit(2);
    }

    let mut passed = 0usize;
    let mut failed = 0usize;
    let mut failures = Vec::new();
    for (client_imp, server_imp) in &combos {
        for scenario in &scenarios {
            let title = format!(
                "client={} server={} scenario={}",
                client_imp.label(),
                server_imp.label(),
                scenario.name
            );
            let start = Instant::now();
            match run_one(&paths, *client_imp, *server_imp, *scenario) {
                Ok((ss, cs)) => {
                    passed += 1;
                    println!(
                        "[PASS] {title} ({:.2}s) handshakes s/c={}/{} rx s/c={}/{}",
                        start.elapsed().as_secs_f64(),
                        ss.get("handshakes"),
                        cs.get("handshakes"),
                        ss.get("rx_packets"),
                        cs.get("rx_packets")
                    );
                }
                Err(e) => {
                    failed += 1;
                    let elapsed = start.elapsed().as_secs_f64();
                    println!("[FAIL] {title} ({elapsed:.2}s)\n{e}");
                    // Workflow-command annotation makes the exact failing
                    // scenario and error visible in check-run annotations even
                    // when full job logs are not accessible from the API.
                    let escaped = e
                        .replace('%', "%25")
                        .replace('\r', "%0D")
                        .replace('\n', "%0A");
                    let truncated: String = escaped.chars().take(6000).collect();
                    eprintln!("::error title=conformance::{title} ({elapsed:.2}s): {truncated}");
                    failures.push(title);
                }
            }
        }
    }
    println!(
        "conformance summary: {} passed, {} failed, {} total",
        passed,
        failed,
        passed + failed
    );
    if failed > 0 {
        for f in failures {
            eprintln!("failed: {f}");
        }
        std::process::exit(1);
    }
    // Keep Stats import used for documentation/type checking of the helper.
    let _: Option<Stats> = None;
}

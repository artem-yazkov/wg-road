//! Conformance test orchestrator.
//!
//! Creates two Linux network namespaces connected by a veth pair, starts a
//! userspace WireGuard server in one namespace and a client in the other,
//! configures overlay IPs on the TUN interfaces and verifies connectivity.
//! Any combination of Rust/C client and Rust/C server binaries can be tested.

use core_rs::engine::Stats;
use core_rs::{encode_key_base64, generate_private_key, public_key};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::net::SocketAddr;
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
}

#[derive(Clone, Copy, Debug)]
struct Scenario {
    kind: ScenarioKind,
    name: &'static str,
}

impl Scenario {
    const ALL: [Scenario; 8] = [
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
         \x20 --scenarios LIST     comma-separated: basic,psk,cookie,flood,ipv6,mtu,impairment,combined (default all)\n\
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
                    println!(
                        "[FAIL] {title} ({:.2}s)\n{e}",
                        start.elapsed().as_secs_f64()
                    );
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

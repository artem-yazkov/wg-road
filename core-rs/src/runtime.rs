//! Linux userspace runtime: TUN device + UDP socket + protocol engine event loop.

use crate::constants::*;
use crate::crypto::Key32;
use crate::engine::{ip_destination, Action, Engine, PeerConfig, Stats};
use crate::handshake::{process_initiation, ResponderState};
use crate::ipnet::{AllowedIp, RouteTable};
use crate::tcp::{Analytics, AnalyticsShard, AnalyticsSnapshot};
use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone)]
pub struct RuntimePeer {
    pub public_key: Key32,
    pub preshared_key: Option<Key32>,
    pub endpoint: Option<SocketAddr>,
    pub allowed_ips: Vec<AllowedIp>,
    pub persistent_keepalive_secs: Option<u16>,
}

#[derive(Debug, Clone)]
pub struct RuntimeConfig {
    pub private_key: Key32,
    pub listen: SocketAddr,
    pub tun_name: String,
    pub peers: Vec<RuntimePeer>,
    pub under_load: bool,
    /// Optional CIDR address assigned to the TUN interface (e.g. "10.99.0.1/24").
    pub address: Option<String>,
    /// Optional IPv6 CIDR address assigned to the TUN interface.
    pub address6: Option<String>,
    /// Optional TUN MTU (default 1420 when an address is configured).
    pub mtu: Option<u16>,
    /// Optional DNS resolver written to /etc/resolv.conf while the client runs.
    pub dns: Option<IpAddr>,
    /// Client mode: redirect the IPv4/IPv6 default routes through the tunnel.
    pub redirect_gateway: bool,
    /// Server mode: enable forwarding and NAT from the tunnel to the egress interface.
    pub gateway: bool,
    /// Number of protocol worker threads (shards). 0 or 1 means one worker.
    pub workers: usize,
    /// Automatically enter cookie/under-load mode under a handshake flood.
    pub auto_under_load: bool,
    /// Optional path for the WireGuard UAPI Unix socket.
    pub uapi_path: Option<String>,
}

pub fn default_workers() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .clamp(1, 8)
}

const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
const IFF_TUN: libc::c_short = 0x0001;
const IFF_NO_PI: libc::c_short = 0x1000;
const IFF_MULTI_QUEUE: libc::c_short = 0x0100;

#[repr(C)]
struct IfReq {
    name: [libc::c_char; libc::IFNAMSIZ],
    flags: libc::c_short,
    _pad: [u8; 22],
}

struct TunDevice {
    fd: RawFd,
}

impl Drop for TunDevice {
    fn drop(&mut self) {
        if self.fd >= 0 {
            unsafe {
                libc::close(self.fd);
            }
        }
    }
}

fn open_tun_multi(name: &str) -> Result<TunDevice, String> {
    // First queue / single queue creation with IFF_MULTI_QUEUE enabled.
    open_tun_with_flags(name, IFF_TUN | IFF_NO_PI | IFF_MULTI_QUEUE)
}

fn open_tun_extra_queue(name: &str) -> Result<TunDevice, String> {
    open_tun_with_flags(name, IFF_TUN | IFF_NO_PI | IFF_MULTI_QUEUE)
}

fn open_tun_with_flags(name: &str, flags: libc::c_short) -> Result<TunDevice, String> {
    let cpath = std::ffi::CString::new("/dev/net/tun").unwrap();
    let fd = unsafe {
        libc::open(
            cpath.as_ptr(),
            libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(format!("/dev/net/tun: {}", io::Error::last_os_error()));
    }
    let mut req = IfReq {
        name: [0 as libc::c_char; libc::IFNAMSIZ],
        flags: 0,
        _pad: [0u8; 22],
    };
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() >= libc::IFNAMSIZ {
        unsafe { libc::close(fd) };
        return Err(format!("invalid tun name: {name:?}"));
    }
    for (i, b) in bytes.iter().enumerate() {
        req.name[i] = *b as libc::c_char;
    }
    req.flags = flags;
    let res = unsafe { libc::ioctl(fd, TUNSETIFF as _, &req as *const IfReq) };
    if res < 0 {
        let err = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(format!("TUNSETIFF({name}): {err}"));
    }
    Ok(TunDevice { fd })
}

fn write_tun(fd: RawFd, data: &[u8]) -> io::Result<bool> {
    let n = unsafe { libc::write(fd, data.as_ptr() as *const libc::c_void, data.len()) };
    if n < 0 {
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::WouldBlock || err.kind() == io::ErrorKind::Interrupted {
            return Ok(false);
        }
        return Err(err);
    }
    Ok(n as usize == data.len())
}

#[derive(Clone)]
pub struct AnalyticsHandle {
    registry: Arc<RwLock<Vec<Option<String>>>>,
    shards: Arc<Vec<Arc<Mutex<AnalyticsShard>>>>,
}

impl AnalyticsHandle {
    pub fn new(workers: usize, peer_keys: Vec<String>) -> Self {
        let worker_count = workers.max(1);
        let shards = (0..worker_count)
            .map(|_| Arc::new(Mutex::new(AnalyticsShard::new())))
            .collect();
        Self {
            registry: Arc::new(RwLock::new(peer_keys.into_iter().map(Some).collect())),
            shards: Arc::new(shards),
        }
    }

    pub fn from_analytics(analytics: Analytics) -> Self {
        let (keys, shard) = analytics.into_shard_parts();
        Self {
            registry: Arc::new(RwLock::new(keys.into_iter().map(Some).collect())),
            shards: Arc::new(vec![Arc::new(Mutex::new(shard))]),
        }
    }

    pub fn shard_handles(&self) -> Vec<Arc<Mutex<AnalyticsShard>>> {
        self.shards.as_ref().clone()
    }

    fn shard_count(&self) -> usize {
        self.shards.len()
    }

    fn shard_for(&self, peer: usize) -> &Arc<Mutex<AnalyticsShard>> {
        &self.shards[peer % self.shard_count()]
    }

    pub fn tick(&self, now_ms: u64) {
        for shard in self.shards.iter() {
            if let Ok(mut a) = shard.lock() {
                a.tick(now_ms);
            }
        }
    }

    pub fn totals(&self) -> crate::tcp::TcpStats {
        let mut total = crate::tcp::TcpStats::default();
        for s in self.shards.iter() {
            if let Ok(a) = s.lock() {
                let t = a.totals();
                total.opened += t.opened;
                total.closed += t.closed;
                total.active += t.active;
                total.failed += t.failed;
            }
        }
        total
    }

    pub fn peer_count(&self) -> usize {
        self.registry
            .read()
            .map(|reg| reg.iter().filter(|key| key.is_some()).count())
            .unwrap_or(0)
    }

    fn selected_peers(&self, offset: usize, limit: usize) -> (usize, Vec<(usize, String)>) {
        let Ok(reg) = self.registry.read() else {
            return (0, Vec::new());
        };
        let total = reg.iter().filter(|key| key.is_some()).count();
        let start = offset.min(total);
        let end = start.saturating_add(limit).min(total);
        let mut selected = Vec::with_capacity(end.saturating_sub(start));
        let mut active_idx = 0usize;
        for (id, key) in reg.iter().enumerate() {
            let Some(key) = key else {
                continue;
            };
            if active_idx >= start && active_idx < end {
                selected.push((id, key.clone()));
            }
            active_idx += 1;
            if active_idx >= end {
                break;
            }
        }
        (total, selected)
    }

    fn peer_snapshot(&self, id: usize, key: String) -> crate::tcp::PeerTcpStats {
        match self.shard_for(id).lock() {
            Ok(shard) => shard.peer_stats(id, key),
            Err(_) => crate::tcp::PeerTcpStats {
                peer: id,
                public_key: key,
                tcp: Default::default(),
                traffic: Default::default(),
            },
        }
    }

    pub fn snapshot(&self) -> AnalyticsSnapshot {
        let (_, selected) = self.selected_peers(0, usize::MAX / 2);
        let peers = selected
            .into_iter()
            .map(|(id, key)| self.peer_snapshot(id, key))
            .collect();
        AnalyticsSnapshot {
            tcp: self.totals(),
            peers,
        }
    }

    fn snapshot_range(&self, offset: usize, limit: usize) -> (usize, AnalyticsSnapshot) {
        let (total_peers, selected) = self.selected_peers(offset, limit);
        let peers = selected
            .into_iter()
            .map(|(id, key)| self.peer_snapshot(id, key))
            .collect();
        (
            total_peers,
            AnalyticsSnapshot {
                tcp: self.totals(),
                peers,
            },
        )
    }

    pub fn json_page(&self, offset: usize, limit: usize, peer_filter: Option<usize>) -> String {
        let total_peers = self.peer_count();
        if let Some(peer) = peer_filter {
            let key = self
                .registry
                .read()
                .ok()
                .and_then(|reg| reg.get(peer).and_then(|k| k.clone()));
            let peers = if offset == 0 && limit > 0 {
                key.map(|k| self.peer_snapshot(peer, k))
                    .into_iter()
                    .collect()
            } else {
                Vec::new()
            };
            let snap = AnalyticsSnapshot {
                tcp: self.totals(),
                peers,
            };
            return crate::tcp::analytics_json_page(&snap, total_peers, offset, limit);
        }
        let (_, snap) = self.snapshot_range(offset, limit);
        crate::tcp::analytics_json_page(&snap, total_peers, offset, limit)
    }

    pub fn prometheus(&self) -> String {
        let snap = self.snapshot();
        crate::tcp::prometheus_metrics(&snap.tcp, snap.peers.len(), &snap.peers)
    }

    pub fn add_peer_key(&self, key: String) {
        if let Ok(mut reg) = self.registry.write() {
            reg.push(Some(key));
        }
    }

    pub fn remove_peer_key(&self, peer: usize) {
        let existed = self
            .registry
            .write()
            .ok()
            .and_then(|mut reg| reg.get_mut(peer).and_then(|slot| slot.take()))
            .is_some();
        if existed {
            if let Ok(mut shard) = self.shard_for(peer).lock() {
                shard.remove_peer(peer);
            }
        }
    }
}

fn run_cmd(program: &str, args: &[&str]) -> Result<String, String> {
    let output = Command::new(program)
        .args(args)
        .output()
        .map_err(|e| format!("failed to run {program}: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "{program} {:?} failed: {} {}",
            args,
            String::from_utf8_lossy(&output.stdout).trim(),
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

fn ip(args: &[&str]) -> Result<String, String> {
    run_cmd("ip", args)
}

fn run_nft_stdin(script: &str) -> Result<String, String> {
    use std::io::Write as _;
    use std::process::Stdio;
    let mut child = Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to run nft: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(script.as_bytes())
            .map_err(|e| format!("write nft stdin: {e}"))?;
    }
    let output = child
        .wait_with_output()
        .map_err(|e| format!("wait nft: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "nft -f - failed: {} {}",
            String::from_utf8_lossy(&output.stdout).trim(),
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

fn network_cidr(net: &AllowedIp) -> Result<String, String> {
    match net.addr {
        IpAddr::V4(a) => {
            let mask = if net.prefix == 0 {
                0u32
            } else {
                u32::MAX << (32 - net.prefix)
            };
            let n = Ipv4Addr::from(u32::from(a) & mask);
            Ok(format!("{n}/{}", net.prefix))
        }
        IpAddr::V6(_) => {
            Err("gateway NAT currently supports IPv4 overlay addresses only".to_string())
        }
    }
}

fn route_dev(line: &str) -> Option<&str> {
    let toks: Vec<&str> = line.split_whitespace().collect();
    toks.iter()
        .position(|t| *t == "dev")
        .and_then(|i| toks.get(i + 1).copied())
}

fn sanitize_ifname(tun: &str) -> String {
    tun.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// Network redirection/gateway setup with RAII cleanup on drop.
struct NetworkGuard {
    tun: String,
    redirect_default: bool,
    original_default: Option<String>,
    endpoint_route: Option<String>,
    redirect_default_v6: bool,
    original_default_v6: Option<String>,
    endpoint_route_v6: Option<String>,
    nft_table: bool,
    nft_table_v6: bool,
    forwarding_old: Option<String>,
    forwarding_v6_old: Option<String>,
    dns_replaced: bool,
    dns_systemd: bool,
    state_file: Option<String>,
}

impl NetworkGuard {
    fn new(tun: &str) -> Self {
        Self {
            tun: tun.to_string(),
            redirect_default: false,
            original_default: None,
            endpoint_route: None,
            redirect_default_v6: false,
            original_default_v6: None,
            endpoint_route_v6: None,
            nft_table: false,
            nft_table_v6: false,
            forwarding_old: None,
            forwarding_v6_old: None,
            dns_replaced: false,
            dns_systemd: false,
            state_file: None,
        }
    }

    fn state_path(&self) -> String {
        format!("/run/wg-rs-net-state-{}", sanitize_ifname(&self.tun))
    }

    fn resolv_backup_path(&self) -> String {
        format!("/run/wg-rs-resolv-backup-{}", sanitize_ifname(&self.tun))
    }

    fn nft_table_v4(&self) -> String {
        format!("wg_rs_nat_{}", sanitize_ifname(&self.tun))
    }

    fn nft_table_v6(&self) -> String {
        format!("wg_rs_nat6_{}", sanitize_ifname(&self.tun))
    }

    fn apply(config: &RuntimeConfig, tun: &str) -> Result<Self, String> {
        let mut guard = Self::new(tun);
        if config.redirect_gateway && config.gateway {
            return Err("--redirect-gateway and --gateway cannot be used together".to_string());
        }
        if (config.address.is_some()
            || config.address6.is_some()
            || config.redirect_gateway
            || config.gateway
            || config.mtu.is_some())
            && config.address.is_none()
            && config.address6.is_none()
        {
            return Err(
                "--address or --address6 is required when configuring the TUN link".to_string(),
            );
        }

        // Reconcile stale state from a previous crashed run (SIGKILL) before touching routes.
        guard.reconcile_stale_state();

        if config.address.is_some() || config.address6.is_some() {
            if let Some(addr) = &config.address {
                let addr = addr.trim();
                if addr.is_empty() {
                    return Err("empty --address".to_string());
                }
                AllowedIp::parse(addr).map_err(|e| format!("invalid --address {addr:?}: {e}"))?;
                ip(&["addr", "add", addr, "dev", tun])?;
            }
            if let Some(addr6) = &config.address6 {
                let addr6 = addr6.trim();
                if addr6.is_empty() {
                    return Err("empty --address6".to_string());
                }
                AllowedIp::parse(addr6)
                    .map_err(|e| format!("invalid --address6 {addr6:?}: {e}"))?;
                ip(&["-6", "addr", "add", addr6, "dev", tun])?;
            }
            let mtu = config.mtu.unwrap_or(1420).to_string();
            ip(&["link", "set", "dev", tun, "mtu", &mtu])?;
            ip(&["link", "set", "dev", tun, "up"])?;
        }

        if let Some(dns) = config.dns {
            let systemd_resolved = std::path::Path::new("/run/systemd/resolve").exists()
                && run_cmd("resolvectl", &["dns", tun, &dns.to_string()]).is_ok();
            if systemd_resolved {
                let _ = run_cmd("resolvectl", &["domain", tun, "~."]);
                guard.dns_systemd = true;
            } else {
                let backup = guard.resolv_backup_path();
                if std::path::Path::new("/etc/resolv.conf").exists() {
                    std::fs::copy("/etc/resolv.conf", &backup)
                        .map_err(|e| format!("backup /etc/resolv.conf: {e}"))?;
                }
                std::fs::write("/etc/resolv.conf", format!("nameserver {dns}\n"))
                    .map_err(|e| format!("write /etc/resolv.conf: {e}"))?;
                guard.dns_replaced = true;
            }
        }

        if config.redirect_gateway {
            // Preserve an endpoint route through the original uplink before replacing default.
            let default_out = ip(&["-4", "route", "show", "default"])?;
            let original_line = default_out
                .lines()
                .map(str::trim)
                .find(|l| !l.is_empty())
                .map(|s| s.to_string());
            guard.original_default = original_line.clone();

            let endpoint_v4 = config.peers.iter().find_map(|p| match p.endpoint {
                Some(ep) => match ep.ip() {
                    IpAddr::V4(v4) => Some(v4),
                    IpAddr::V6(_) => None,
                },
                None => None,
            });
            if let (Some(ep), Some(orig)) = (endpoint_v4, original_line.as_deref()) {
                let toks: Vec<&str> = orig.split_whitespace().collect();
                let via = toks
                    .iter()
                    .position(|t| *t == "via")
                    .and_then(|i| toks.get(i + 1).copied());
                let dev = route_dev(orig);
                if via.is_some() || dev.is_some() {
                    let route = format!("{ep}/32");
                    let mut args: Vec<&str> = vec!["route", "replace", &route];
                    if let Some(gw) = via {
                        args.extend(["via", gw]);
                    }
                    if let Some(d) = dev {
                        args.extend(["dev", d]);
                    }
                    ip(&args)?;
                    guard.endpoint_route = Some(route);
                }
            }

            let tun_arg = tun.to_string();
            ip(&["route", "replace", "default", "dev", &tun_arg])?;
            guard.redirect_default = true;

            if config.address6.is_some() {
                let out6 = ip(&["-6", "route", "show", "default"])?;
                let orig6 = out6
                    .lines()
                    .map(str::trim)
                    .find(|l| !l.is_empty())
                    .map(|s| s.to_string());
                guard.original_default_v6 = orig6.clone();
                let endpoint_v6 = config.peers.iter().find_map(|p| match p.endpoint {
                    Some(ep) => match ep.ip() {
                        IpAddr::V6(v6) => Some(v6),
                        IpAddr::V4(_) => None,
                    },
                    None => None,
                });
                if let (Some(ep), Some(orig)) = (endpoint_v6, orig6.as_deref()) {
                    let toks: Vec<&str> = orig.split_whitespace().collect();
                    let via = toks
                        .iter()
                        .position(|t| *t == "via")
                        .and_then(|i| toks.get(i + 1).copied());
                    let dev = route_dev(orig);
                    if via.is_some() || dev.is_some() {
                        let route = format!("{ep}/128");
                        let mut args: Vec<&str> = vec!["-6", "route", "replace", &route];
                        if let Some(gw) = via {
                            args.extend(["via", gw]);
                        }
                        if let Some(d) = dev {
                            args.extend(["dev", d]);
                        }
                        ip(&args)?;
                        guard.endpoint_route_v6 = Some(route);
                    }
                }
                ip(&["-6", "route", "replace", "default", "dev", &tun_arg])?;
                guard.redirect_default_v6 = true;
            }
            guard.write_state();
        }

        if config.gateway {
            let addr = config
                .address
                .as_deref()
                .ok_or("--address is required for --gateway")?;
            let net =
                AllowedIp::parse(addr.trim()).map_err(|e| format!("invalid --address: {e}"))?;
            let overlay_network = network_cidr(&net)?;

            // Enable IPv4 forwarding and remember the previous value.
            let old_fwd = std::fs::read_to_string("/proc/sys/net/ipv4/ip_forward")
                .unwrap_or_else(|_| "0".to_string())
                .trim()
                .to_string();
            if old_fwd != "1" {
                std::fs::write("/proc/sys/net/ipv4/ip_forward", "1")
                    .map_err(|e| format!("enable ip_forward: {e}"))?;
                guard.forwarding_old = Some(old_fwd);
            }

            let defaults = ip(&["-4", "route", "show", "default"])?;
            let egress_iface = defaults
                .lines()
                .filter_map(route_dev)
                .find(|d| *d != tun && !d.starts_with("wg"))
                .ok_or_else(|| {
                    format!("no default egress route found (route output: {defaults:?})")
                })?
                .to_string();

            // Remove a stale table from a previous run, then install a clean NAT table.
            let table4 = guard.nft_table_v4();
            let table6 = guard.nft_table_v6();
            let _ = run_cmd("nft", &["delete", "table", "ip", &table4]);
            let mut script = format!(
                "table ip {table4} {{\n  chain postrouting {{\n    type nat hook postrouting priority srcnat; policy accept;\n    ip saddr {overlay_network} oifname \"{egress_iface}\" masquerade\n  }}\n}}\n"
            );
            if let Some(addr6) = &config.address6 {
                let net6 = AllowedIp::parse(addr6.trim())
                    .map_err(|e| format!("invalid --address6: {e}"))?;
                let overlay_v6 = match net6.addr {
                    IpAddr::V6(a) => {
                        let prefix = net6.prefix;
                        let raw = u128::from(a);
                        let mask = if prefix == 0 {
                            0u128
                        } else {
                            u128::MAX << (128 - prefix)
                        };
                        format!("{}/{}", std::net::Ipv6Addr::from(raw & mask), prefix)
                    }
                    IpAddr::V4(_) => return Err("--address6 must be IPv6".to_string()),
                };
                let old_fwd6 = std::fs::read_to_string("/proc/sys/net/ipv6/conf/all/forwarding")
                    .unwrap_or_else(|_| "0".to_string())
                    .trim()
                    .to_string();
                if old_fwd6 != "1" {
                    std::fs::write("/proc/sys/net/ipv6/conf/all/forwarding", "1")
                        .map_err(|e| format!("enable ipv6 forwarding: {e}"))?;
                    guard.forwarding_v6_old = Some(old_fwd6);
                }
                let out6 = ip(&["-6", "route", "show", "default"])?;
                if let Some(egress6) = out6
                    .lines()
                    .filter_map(route_dev)
                    .find(|d| *d != tun && !d.starts_with("wg"))
                {
                    script.push_str(&format!(
                        "table ip6 {table6} {{\n  chain postrouting {{\n    type nat hook postrouting priority srcnat; policy accept;\n    ip6 saddr {overlay_v6} oifname \"{egress6}\" masquerade\n  }}\n}}\n"
                    ));
                }
            }
            let _ = run_cmd("nft", &["delete", "table", "ip6", &table6]);
            run_nft_stdin(&script)?;
            guard.nft_table = true;
            if config.address6.is_some() {
                guard.nft_table_v6 = true;
            }
        }

        Ok(guard)
    }

    fn write_state(&mut self) {
        let path = self.state_path();
        let mut s = String::new();
        s.push_str(&format!("tun={}\n", self.tun));
        s.push_str(&format!(
            "orig4={}\n",
            self.original_default.clone().unwrap_or_default()
        ));
        s.push_str(&format!(
            "route4={}\n",
            self.endpoint_route.clone().unwrap_or_default()
        ));
        s.push_str(&format!(
            "orig6={}\n",
            self.original_default_v6.clone().unwrap_or_default()
        ));
        s.push_str(&format!(
            "route6={}\n",
            self.endpoint_route_v6.clone().unwrap_or_default()
        ));
        if std::fs::write(&path, s).is_ok() {
            self.state_file = Some(path);
        }
    }

    fn reconcile_stale_state(&mut self) {
        let path = self.state_path();
        let Ok(text) = std::fs::read_to_string(&path) else {
            return;
        };
        let mut orig4 = String::new();
        let mut route4 = String::new();
        let mut orig6 = String::new();
        let mut route6 = String::new();
        for line in text.lines() {
            if let Some((k, v)) = line.split_once('=') {
                match k {
                    "orig4" => orig4 = v.to_string(),
                    "route4" => route4 = v.to_string(),
                    "orig6" => orig6 = v.to_string(),
                    "route6" => route6 = v.to_string(),
                    _ => {}
                }
            }
        }
        if !orig4.is_empty() {
            let toks: Vec<&str> = orig4.split_whitespace().collect();
            let mut args = vec!["route", "replace"];
            args.extend(toks);
            let _ = ip(&args);
        }
        if !route4.is_empty() {
            let _ = ip(&["route", "del", &route4]);
        }
        if !orig6.is_empty() {
            let toks: Vec<&str> = orig6.split_whitespace().collect();
            let mut args = vec!["-6", "route", "replace"];
            args.extend(toks);
            let _ = ip(&args);
        }
        if !route6.is_empty() {
            let _ = ip(&["-6", "route", "del", &route6]);
        }
        let _ = std::fs::remove_file(&path);
    }

    fn other_gateway_tables_present(&self) -> bool {
        let Ok(out) = run_cmd("nft", &["list", "tables"]) else {
            return false;
        };
        let own4 = format!("table ip {}", self.nft_table_v4());
        let own6 = format!("table ip6 {}", self.nft_table_v6());
        out.lines().any(|line| {
            let line = line.trim();
            (line.starts_with("table ip wg_rs_nat_") || line.starts_with("table ip6 wg_rs_nat6_"))
                && line != own4
                && line != own6
        })
    }

    fn cleanup(&mut self) {
        if std::mem::take(&mut self.nft_table) {
            let table = self.nft_table_v4();
            let _ = run_cmd("nft", &["delete", "table", "ip", &table]);
        }
        if std::mem::take(&mut self.nft_table_v6) {
            let table = self.nft_table_v6();
            let _ = run_cmd("nft", &["delete", "table", "ip6", &table]);
        }
        let other_gateway = self.other_gateway_tables_present();
        if let Some(old) = self.forwarding_old.take() {
            if !other_gateway {
                let _ = std::fs::write("/proc/sys/net/ipv4/ip_forward", old);
            }
        }
        if let Some(old) = self.forwarding_v6_old.take() {
            if !other_gateway {
                let _ = std::fs::write("/proc/sys/net/ipv6/conf/all/forwarding", old);
            }
        }
        if std::mem::take(&mut self.redirect_default) {
            if let Some(orig) = self.original_default.take() {
                let toks: Vec<String> = orig.split_whitespace().map(|s| s.to_string()).collect();
                let mut args: Vec<&str> = vec!["route", "replace"];
                args.extend(toks.iter().map(|s| s.as_str()));
                let _ = ip(&args);
            } else {
                let tun = self.tun.clone();
                let _ = ip(&["route", "del", "default", "dev", &tun]);
            }
        }
        if let Some(route) = self.endpoint_route.take() {
            let _ = ip(&["route", "del", &route]);
        }
        if std::mem::take(&mut self.redirect_default_v6) {
            if let Some(orig) = self.original_default_v6.take() {
                let toks: Vec<String> = orig.split_whitespace().map(|s| s.to_string()).collect();
                let mut args: Vec<&str> = vec!["-6", "route", "replace"];
                args.extend(toks.iter().map(|s| s.as_str()));
                let _ = ip(&args);
            } else {
                let tun = self.tun.clone();
                let _ = ip(&["-6", "route", "del", "default", "dev", &tun]);
            }
        }
        if let Some(route) = self.endpoint_route_v6.take() {
            let _ = ip(&["-6", "route", "del", &route]);
        }
        if std::mem::take(&mut self.dns_systemd) {
            let _ = run_cmd("resolvectl", &["revert", &self.tun]);
        }
        if std::mem::take(&mut self.dns_replaced) {
            let backup = self.resolv_backup_path();
            if std::path::Path::new(&backup).exists() {
                let _ = std::fs::copy(&backup, "/etc/resolv.conf");
                let _ = std::fs::remove_file(&backup);
            }
        }
        if let Some(state) = self.state_file.take() {
            let _ = std::fs::remove_file(state);
        }
    }
}

impl Drop for NetworkGuard {
    fn drop(&mut self) {
        self.cleanup();
    }
}

#[derive(Clone)]
struct PeerEntry {
    public_key: Key32,
    preshared_key: Option<Key32>,
    endpoint: Option<SocketAddr>,
    allowed_ips: Vec<AllowedIp>,
    persistent_keepalive_secs: Option<u16>,
}

#[derive(Clone, Copy, Default)]
struct UapiPeerMetrics {
    last_handshake_unix_ms: Option<u64>,
    tx_bytes: u64,
    rx_bytes: u64,
}

struct DynamicState {
    route_table: RouteTable,
    peer_owner: HashMap<Key32, usize>,
    peers: Vec<Option<PeerEntry>>,
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        return Err("odd hex length".to_string());
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    let val = |c: u8| -> Result<u8, String> {
        match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            b'A'..=b'F' => Ok(c - b'A' + 10),
            _ => Err("invalid hex".to_string()),
        }
    };
    let mut i = 0;
    while i < s.len() {
        out.push((val(bytes[i])? << 4) | val(bytes[i + 1])?);
        i += 2;
    }
    Ok(out)
}

fn decode_key_hex(s: &str) -> Result<Key32, String> {
    let v = hex_decode(s)?;
    if v.len() != 32 {
        return Err("key must be 32 bytes".to_string());
    }
    let mut k = [0u8; 32];
    k.copy_from_slice(&v);
    Ok(k)
}

fn parse_uapi_bool(v: &str) -> bool {
    v == "true" || v == "1"
}

fn runtime_peer_from_entry(entry: &PeerEntry) -> RuntimePeer {
    RuntimePeer {
        public_key: entry.public_key,
        preshared_key: entry.preshared_key,
        endpoint: entry.endpoint,
        allowed_ips: entry.allowed_ips.clone(),
        persistent_keepalive_secs: entry.persistent_keepalive_secs,
    }
}

#[derive(Default)]
struct UapiPeerBuilder {
    public_key: Option<Key32>,
    preshared_key: Option<Key32>,
    preshared_key_set: bool,
    endpoint: Option<SocketAddr>,
    endpoint_set: bool,
    allowed_ips: Vec<AllowedIp>,
    replace_allowed_ips: bool,
    keepalive: Option<u16>,
    keepalive_set: bool,
    remove: bool,
}

struct UapiContext {
    state: Arc<RwLock<DynamicState>>,
    shard_senders: Vec<SyncSender<ShardTask>>,
    analytics: AnalyticsHandle,
    metrics: Arc<Mutex<HashMap<usize, UapiPeerMetrics>>>,
    workers: usize,
    local_private: Key32,
    listen_port: u16,
}

impl UapiContext {
    fn remove_peer(&self, public_key: &Key32) -> Result<(), String> {
        let (global_id, entry) = {
            let mut st = self
                .state
                .write()
                .map_err(|_| "state lock poisoned".to_string())?;
            let Some(gid) = st.peer_owner.remove(public_key) else {
                return Ok(());
            };
            let entry = st.peers.get_mut(gid).and_then(|p| p.take());
            if let Some(e) = &entry {
                for net in &e.allowed_ips {
                    st.route_table.remove(net, gid);
                }
            }
            (gid, entry)
        };
        if entry.is_some() {
            if let Ok(mut m) = self.metrics.lock() {
                m.remove(&global_id);
            }
            self.analytics.remove_peer_key(global_id);
            let shard = global_id % self.workers;
            if let Some(tx) = self.shard_senders.get(shard) {
                let _ = tx.send(ShardTask::RemovePeer { global_id });
            }
        }
        Ok(())
    }

    fn add_peer(&self, entry: PeerEntry) -> Result<(), String> {
        let pubkey = entry.public_key;
        let global_id = {
            let mut st = self
                .state
                .write()
                .map_err(|_| "state lock poisoned".to_string())?;
            if st.peer_owner.contains_key(&pubkey) {
                return Err("peer already exists".to_string());
            }
            let gid = st.peers.len();
            for net in &entry.allowed_ips {
                st.route_table.insert(net, gid);
            }
            st.peer_owner.insert(pubkey, gid);
            st.peers.push(Some(entry.clone()));
            gid
        };
        if let Ok(mut m) = self.metrics.lock() {
            m.insert(global_id, UapiPeerMetrics::default());
        }
        let shard = global_id % self.workers;
        if let Some(tx) = self.shard_senders.get(shard) {
            let _ = tx.send(ShardTask::AddPeer {
                global_id,
                peer: runtime_peer_from_entry(&entry),
            });
        }
        self.analytics
            .add_peer_key(crate::encode_key_base64(&entry.public_key));
        Ok(())
    }

    fn update_peer(
        &self,
        global_id: usize,
        old: &PeerEntry,
        entry: PeerEntry,
    ) -> Result<(), String> {
        {
            let mut st = self
                .state
                .write()
                .map_err(|_| "state lock poisoned".to_string())?;
            let current = st
                .peers
                .get(global_id)
                .and_then(|p| p.as_ref())
                .ok_or_else(|| "peer disappeared".to_string())?;
            if current.public_key != entry.public_key || current.public_key != old.public_key {
                return Err("peer public key changed during update".to_string());
            }
            for net in &old.allowed_ips {
                st.route_table.remove(net, global_id);
            }
            for net in &entry.allowed_ips {
                st.route_table.insert(net, global_id);
            }
            st.peer_owner.insert(entry.public_key, global_id);
            st.peers[global_id] = Some(entry.clone());
        }
        let shard = global_id % self.workers;
        if let Some(tx) = self.shard_senders.get(shard) {
            let _ = tx.send(ShardTask::UpdatePeer {
                global_id,
                peer: runtime_peer_from_entry(&entry),
            });
        }
        Ok(())
    }

    fn replace_peers(&self, entries: Vec<PeerEntry>) -> Result<(), String> {
        let (old_ids, new_entries) = {
            let mut st = self
                .state
                .write()
                .map_err(|_| "state lock poisoned".to_string())?;
            let old_ids: Vec<usize> = st
                .peers
                .iter()
                .enumerate()
                .filter_map(|(id, p)| p.as_ref().map(|_| id))
                .collect();
            for p in st.peers.iter_mut() {
                *p = None;
            }
            st.route_table = RouteTable::new();
            st.peer_owner.clear();
            let base = st.peers.len();
            let mut new_entries = Vec::with_capacity(entries.len());
            for (i, entry) in entries.into_iter().enumerate() {
                let gid = base + i;
                for net in &entry.allowed_ips {
                    st.route_table.insert(net, gid);
                }
                st.peer_owner.insert(entry.public_key, gid);
                st.peers.push(Some(entry.clone()));
                new_entries.push((gid, entry));
            }
            (old_ids, new_entries)
        };
        if let Ok(mut m) = self.metrics.lock() {
            for gid in &old_ids {
                m.remove(gid);
            }
            for (gid, _) in &new_entries {
                m.insert(*gid, UapiPeerMetrics::default());
            }
        }
        for gid in &old_ids {
            self.analytics.remove_peer_key(*gid);
        }
        for gid in old_ids {
            let shard = gid % self.workers;
            if let Some(tx) = self.shard_senders.get(shard) {
                let _ = tx.send(ShardTask::RemovePeer { global_id: gid });
            }
        }
        for (gid, entry) in new_entries {
            let shard = gid % self.workers;
            if let Some(tx) = self.shard_senders.get(shard) {
                let _ = tx.send(ShardTask::AddPeer {
                    global_id: gid,
                    peer: runtime_peer_from_entry(&entry),
                });
            }
            self.analytics
                .add_peer_key(crate::encode_key_base64(&entry.public_key));
        }
        Ok(())
    }

    fn handle_get(&self) -> Result<String, String> {
        let st = self
            .state
            .read()
            .map_err(|_| "state lock poisoned".to_string())?;
        let metrics = self
            .metrics
            .lock()
            .map_err(|_| "metrics lock poisoned".to_string())?;
        let mut out = String::new();
        out.push_str(&format!(
            "private_key={}\n",
            hex_encode(&self.local_private)
        ));
        out.push_str(&format!("listen_port={}\n", self.listen_port));
        out.push_str("fwmark=0\n");
        for (gid, peer) in st.peers.iter().enumerate() {
            let Some(peer) = peer else {
                continue;
            };
            let m = metrics.get(&gid).copied().unwrap_or_default();
            out.push_str(&format!("public_key={}\n", hex_encode(&peer.public_key)));
            let psk = peer.preshared_key.unwrap_or([0u8; 32]);
            out.push_str(&format!("preshared_key={}\n", hex_encode(&psk)));
            if let Some(ep) = peer.endpoint {
                out.push_str(&format!("endpoint={ep}\n"));
            }
            for net in &peer.allowed_ips {
                out.push_str(&format!("allowed_ip={net}\n"));
            }
            out.push_str(&format!(
                "persistent_keepalive_interval={}\n",
                peer.persistent_keepalive_secs.unwrap_or(0)
            ));
            let (sec, nsec) = match m.last_handshake_unix_ms {
                Some(ms) => (ms / 1000, (ms % 1000) * 1_000_000),
                None => (0, 0),
            };
            out.push_str(&format!(
                "last_handshake_time_sec={sec}\nlast_handshake_time_nsec={nsec}\n"
            ));
            out.push_str(&format!(
                "rx_bytes={}\ntx_bytes={}\n",
                m.rx_bytes, m.tx_bytes
            ));
        }
        out.push_str("errno=0\n\n");
        Ok(out)
    }

    fn handle_set(&self, lines: &[String]) -> Result<(), String> {
        let mut replace_peers = false;
        let mut current: Option<UapiPeerBuilder> = None;
        let mut ops: Vec<UapiPeerBuilder> = Vec::new();
        let flush = |cur: &mut Option<UapiPeerBuilder>,
                     ops: &mut Vec<UapiPeerBuilder>|
         -> Result<(), String> {
            if let Some(b) = cur.take() {
                if b.public_key.is_none() {
                    return Err("public_key missing in peer block".to_string());
                }
                ops.push(b);
            }
            Ok(())
        };
        for line in lines {
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let value = value.trim();
            match key.trim() {
                "private_key" => {
                    let k = decode_key_hex(value)?;
                    if k != self.local_private {
                        return Err("private_key cannot be changed at runtime".to_string());
                    }
                }
                "listen_port" | "fwmark" | "protocol_version" | "update_only" => {}
                "replace_peers" => {
                    replace_peers = parse_uapi_bool(value);
                }
                "public_key" => {
                    flush(&mut current, &mut ops)?;
                    let k = decode_key_hex(value)?;
                    current = Some(UapiPeerBuilder {
                        public_key: Some(k),
                        ..Default::default()
                    });
                }
                "preshared_key" => {
                    let b = current.as_mut().ok_or("preshared_key without public_key")?;
                    let k = decode_key_hex(value)?;
                    b.preshared_key_set = true;
                    b.preshared_key = if k == [0u8; 32] { None } else { Some(k) };
                }
                "endpoint" => {
                    let b = current.as_mut().ok_or("endpoint without public_key")?;
                    b.endpoint_set = true;
                    b.endpoint = if value.is_empty() {
                        None
                    } else {
                        Some(value.parse().map_err(|e| format!("bad endpoint: {e}"))?)
                    };
                }
                "allowed_ip" => {
                    let b = current.as_mut().ok_or("allowed_ip without public_key")?;
                    b.allowed_ips.push(AllowedIp::parse(value)?);
                }
                "replace_allowed_ips" => {
                    let b = current
                        .as_mut()
                        .ok_or("replace_allowed_ips without public_key")?;
                    b.replace_allowed_ips = parse_uapi_bool(value);
                }
                "persistent_keepalive_interval" => {
                    let b = current.as_mut().ok_or("keepalive without public_key")?;
                    let secs: u16 = value.parse().map_err(|_| "bad keepalive".to_string())?;
                    b.keepalive_set = true;
                    b.keepalive = if secs == 0 { None } else { Some(secs) };
                }
                "remove" => {
                    let b = current.as_mut().ok_or("remove without public_key")?;
                    b.remove = parse_uapi_bool(value);
                }
                _ => {}
            }
        }
        flush(&mut current, &mut ops)?;

        if replace_peers {
            let mut entries = Vec::new();
            let mut seen = std::collections::HashSet::new();
            for b in ops {
                if b.remove {
                    continue;
                }
                let pk = b.public_key.ok_or("public_key missing")?;
                if !seen.insert(pk) {
                    return Err("duplicate public_key in replace_peers".to_string());
                }
                entries.push(PeerEntry {
                    public_key: pk,
                    preshared_key: b.preshared_key,
                    endpoint: b.endpoint,
                    allowed_ips: b.allowed_ips,
                    persistent_keepalive_secs: b.keepalive,
                });
            }
            return self.replace_peers(entries);
        }

        for b in ops {
            let pubkey = b.public_key.ok_or("public_key missing")?;
            if b.remove {
                self.remove_peer(&pubkey)?;
                continue;
            }
            let existing = {
                let st = self
                    .state
                    .read()
                    .map_err(|_| "state lock poisoned".to_string())?;
                st.peer_owner.get(&pubkey).copied().and_then(|gid| {
                    st.peers
                        .get(gid)
                        .and_then(|p| p.as_ref())
                        .cloned()
                        .map(|entry| (gid, entry))
                })
            };
            if let Some((gid, old)) = existing {
                let mut allowed_ips = if b.replace_allowed_ips {
                    Vec::new()
                } else {
                    old.allowed_ips.clone()
                };
                if b.replace_allowed_ips {
                    allowed_ips = b.allowed_ips;
                } else {
                    for net in b.allowed_ips {
                        if !allowed_ips.iter().any(|existing_net| existing_net == &net) {
                            allowed_ips.push(net);
                        }
                    }
                }
                let entry = PeerEntry {
                    public_key: pubkey,
                    preshared_key: if b.preshared_key_set {
                        b.preshared_key
                    } else {
                        old.preshared_key
                    },
                    endpoint: if b.endpoint_set {
                        b.endpoint
                    } else {
                        old.endpoint
                    },
                    allowed_ips,
                    persistent_keepalive_secs: if b.keepalive_set {
                        b.keepalive
                    } else {
                        old.persistent_keepalive_secs
                    },
                };
                self.update_peer(gid, &old, entry)?;
            } else {
                self.add_peer(PeerEntry {
                    public_key: pubkey,
                    preshared_key: b.preshared_key,
                    endpoint: b.endpoint,
                    allowed_ips: b.allowed_ips,
                    persistent_keepalive_secs: b.keepalive,
                })?;
            }
        }
        Ok(())
    }
}

fn handle_uapi_conn(stream: &mut std::os::unix::net::UnixStream, ctx: &UapiContext) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let clone = match stream.try_clone() {
        Ok(c) => c,
        Err(_) => return,
    };
    let mut reader = BufReader::new(clone);
    let mut first = String::new();
    if reader.read_line(&mut first).unwrap_or(0) == 0 {
        return;
    }
    let first = first.trim();
    let mut lines = Vec::new();
    let mut line = String::new();
    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {
                let t = line.trim();
                if t.is_empty() {
                    break;
                }
                lines.push(t.to_string());
            }
            Err(_) => break,
        }
    }
    let response = match first {
        "get=1" => match ctx.handle_get() {
            Ok(s) => s,
            Err(e) => format!("errno=-1\n\n# {e}\n\n"),
        },
        "set=1" => match ctx.handle_set(&lines) {
            Ok(()) => "errno=0\n\n".to_string(),
            Err(e) => format!("errno=-1\n\n# {e}\n\n"),
        },
        _ => "errno=-1\n\n".to_string(),
    };
    let _ = stream.write_all(response.as_bytes());
    let _ = stream.flush();
}

fn spawn_uapi(
    path: String,
    ctx: UapiContext,
    stop_uapi: Arc<AtomicBool>,
) -> Result<JoinHandle<()>, String> {
    if let Some(parent) = Path::new(&path).parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("create UAPI dir {}: {e}", parent.display()))?;
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))
                .map_err(|e| format!("chmod UAPI dir {}: {e}", parent.display()))?;
        }
    }
    if Path::new(&path).exists() {
        if UnixStream::connect(&path).is_ok() {
            return Err(format!("UAPI socket {path} is already in use"));
        }
        let _ = std::fs::remove_file(&path);
    }
    let listener = UnixListener::bind(&path).map_err(|e| format!("bind UAPI {path}: {e}"))?;
    if let Err(e) = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)) {
        let _ = std::fs::remove_file(&path);
        return Err(format!("chmod UAPI {path}: {e}"));
    }
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("UAPI nonblocking: {e}"))?;
    let path_for_thread = path.clone();
    let handle = thread::spawn(move || {
        loop {
            if stop_uapi.load(Ordering::Relaxed) {
                break;
            }
            match listener.accept() {
                Ok((mut stream, _)) => {
                    handle_uapi_conn(&mut stream, &ctx);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(20));
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        let _ = std::fs::remove_file(&path_for_thread);
    });
    Ok(handle)
}

enum ShardTask {
    Udp {
        src: SocketAddr,
        data: Vec<u8>,
    },
    PreparedInit {
        src: SocketAddr,
        data: Vec<u8>,
        rstate: ResponderState,
    },
    Tun {
        packet: Vec<u8>,
    },
    AddPeer {
        global_id: usize,
        peer: RuntimePeer,
    },
    UpdatePeer {
        global_id: usize,
        peer: RuntimePeer,
    },
    RemovePeer {
        global_id: usize,
    },
    Shutdown,
}

fn bind_udp_reuseport(addr: SocketAddr) -> io::Result<UdpSocket> {
    let (domain, storage_len) = match addr {
        SocketAddr::V4(_) => (libc::AF_INET, std::mem::size_of::<libc::sockaddr_in>()),
        SocketAddr::V6(_) => (libc::AF_INET6, std::mem::size_of::<libc::sockaddr_in6>()),
    };
    let fd = unsafe {
        libc::socket(
            domain,
            libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let one: libc::c_int = 1;
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            &one as *const _ as *const _,
            std::mem::size_of_val(&one) as _,
        );
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_REUSEPORT,
            &one as *const _ as *const _,
            std::mem::size_of_val(&one) as _,
        );
        let bufsize: libc::c_int = 4 * 1024 * 1024;
        let _ = libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            &bufsize as *const _ as *const _,
            std::mem::size_of_val(&bufsize) as _,
        );
        let _ = libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_SNDBUF,
            &bufsize as *const _ as *const _,
            std::mem::size_of_val(&bufsize) as _,
        );
    }
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let len = sockaddr_to_libc(addr, &mut storage);
    let rc = unsafe { libc::bind(fd, &storage as *const _ as *const libc::sockaddr, len) };
    if rc < 0 {
        let err = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(err);
    }
    let _ = storage_len;
    use std::os::fd::FromRawFd;
    Ok(unsafe { UdpSocket::from_raw_fd(fd) })
}

fn sockaddr_to_libc(addr: SocketAddr, storage: &mut libc::sockaddr_storage) -> libc::socklen_t {
    unsafe {
        std::ptr::write_bytes(
            storage as *mut _ as *mut u8,
            0,
            std::mem::size_of::<libc::sockaddr_storage>(),
        );
    }
    match addr {
        SocketAddr::V4(v4) => {
            let sin = storage as *mut _ as *mut libc::sockaddr_in;
            unsafe {
                (*sin).sin_family = libc::AF_INET as libc::sa_family_t;
                (*sin).sin_port = v4.port().to_be();
                (*sin).sin_addr = libc::in_addr {
                    s_addr: u32::from_ne_bytes(v4.ip().octets()),
                };
            }
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t
        }
        SocketAddr::V6(v6) => {
            let sin6 = storage as *mut _ as *mut libc::sockaddr_in6;
            unsafe {
                (*sin6).sin6_family = libc::AF_INET6 as libc::sa_family_t;
                (*sin6).sin6_port = v6.port().to_be();
                (*sin6).sin6_addr = libc::in6_addr {
                    s6_addr: v6.ip().octets(),
                };
                (*sin6).sin6_flowinfo = v6.flowinfo();
                (*sin6).sin6_scope_id = v6.scope_id();
            }
            std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t
        }
    }
}

fn libc_to_sockaddr(storage: &libc::sockaddr_storage, len: libc::socklen_t) -> Option<SocketAddr> {
    match storage.ss_family as libc::c_int {
        libc::AF_INET if len as usize >= std::mem::size_of::<libc::sockaddr_in>() => {
            let sin = storage as *const _ as *const libc::sockaddr_in;
            let bytes = unsafe { (*sin).sin_addr.s_addr }.to_ne_bytes();
            Some(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::from(bytes)),
                u16::from_be(unsafe { (*sin).sin_port }),
            ))
        }
        libc::AF_INET6 if len as usize >= std::mem::size_of::<libc::sockaddr_in6>() => {
            let sin6 = storage as *const _ as *const libc::sockaddr_in6;
            let addr = unsafe { (*sin6).sin6_addr.s6_addr };
            Some(SocketAddr::new(
                IpAddr::V6(std::net::Ipv6Addr::from(addr)),
                u16::from_be(unsafe { (*sin6).sin6_port }),
            ))
        }
        _ => None,
    }
}

fn recv_batch(udp: &UdpSocket, batch: usize) -> Vec<(SocketAddr, Vec<u8>)> {
    let mut out = Vec::new();
    if batch == 0 {
        return out;
    }
    let mut bufs: Vec<Vec<u8>> = (0..batch).map(|_| vec![0u8; 65535]).collect();
    let mut addrs: Vec<libc::sockaddr_storage> =
        (0..batch).map(|_| unsafe { std::mem::zeroed() }).collect();
    let mut iovs: Vec<libc::iovec> = bufs
        .iter_mut()
        .map(|b| libc::iovec {
            iov_base: b.as_mut_ptr() as *mut libc::c_void,
            iov_len: b.len(),
        })
        .collect();
    let mut msgs: Vec<libc::mmsghdr> = (0..batch)
        .map(|i| {
            let mut m: libc::mmsghdr = unsafe { std::mem::zeroed() };
            m.msg_hdr.msg_name = &mut addrs[i] as *mut _ as *mut libc::c_void;
            m.msg_hdr.msg_namelen =
                std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            m.msg_hdr.msg_iov = &mut iovs[i] as *mut libc::iovec;
            m.msg_hdr.msg_iovlen = 1;
            m
        })
        .collect();
    let n = unsafe {
        libc::recvmmsg(
            udp.as_raw_fd(),
            msgs.as_mut_ptr(),
            batch as u32,
            libc::MSG_DONTWAIT as _,
            std::ptr::null_mut(),
        )
    };
    if n <= 0 {
        return out;
    }
    for i in 0..n as usize {
        let len = msgs[i].msg_len as usize;
        if let Some(src) = libc_to_sockaddr(&addrs[i], msgs[i].msg_hdr.msg_namelen) {
            out.push((src, bufs[i][..len].to_vec()));
        }
    }
    out
}

fn send_batch(fd: RawFd, batch: &[(SocketAddr, Vec<u8>)]) -> usize {
    if batch.is_empty() {
        return 0;
    }
    let mut addrs: Vec<libc::sockaddr_storage> = (0..batch.len())
        .map(|_| unsafe { std::mem::zeroed() })
        .collect();
    let mut lens: Vec<libc::socklen_t> = Vec::with_capacity(batch.len());
    for (i, (dest, _)) in batch.iter().enumerate() {
        lens.push(sockaddr_to_libc(*dest, &mut addrs[i]));
    }
    let mut iovs: Vec<libc::iovec> = batch
        .iter()
        .map(|(_, d)| libc::iovec {
            iov_base: d.as_ptr() as *mut libc::c_void,
            iov_len: d.len(),
        })
        .collect();
    let mut msgs: Vec<libc::mmsghdr> = (0..batch.len())
        .map(|i| {
            let mut m: libc::mmsghdr = unsafe { std::mem::zeroed() };
            m.msg_hdr.msg_name = &mut addrs[i] as *mut _ as *mut libc::c_void;
            m.msg_hdr.msg_namelen = lens[i];
            m.msg_hdr.msg_iov = &mut iovs[i] as *mut libc::iovec;
            m.msg_hdr.msg_iovlen = 1;
            m
        })
        .collect();
    let sent = unsafe { libc::sendmmsg(fd, msgs.as_mut_ptr(), batch.len() as u32, 0) };
    if sent < 0 {
        batch.len()
    } else {
        batch.len().saturating_sub(sent as usize)
    }
}

fn udp_reader_loop(
    udp: Arc<UdpSocket>,
    shard_senders: Vec<SyncSender<ShardTask>>,
    prep_tx: SyncSender<(SocketAddr, Vec<u8>)>,
    workers: usize,
    stop: Arc<AtomicBool>,
    queue_drops: Arc<AtomicU64>,
) {
    let fd = udp.as_raw_fd();
    while !stop.load(Ordering::Relaxed) {
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let r = unsafe { libc::poll(&mut pfd, 1, 100) };
        if r <= 0 {
            continue;
        }
        loop {
            let batch = recv_batch(&udp, 64);
            if batch.is_empty() {
                break;
            }
            let got = batch.len();
            for (src, data) in batch {
                dispatch_udp_to_shard(&data, src, workers, &shard_senders, &prep_tx, &queue_drops);
            }
            if got < 64 {
                break;
            }
        }
    }
}

fn tun_reader_loop(
    tun_fd: RawFd,
    shard_senders: Vec<SyncSender<ShardTask>>,
    dynamic_state: Arc<RwLock<DynamicState>>,
    workers: usize,
    stop: Arc<AtomicBool>,
    queue_drops: Arc<AtomicU64>,
) {
    let mut buf = vec![0u8; 65536];
    while !stop.load(Ordering::Relaxed) {
        let mut pfd = libc::pollfd {
            fd: tun_fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let r = unsafe { libc::poll(&mut pfd, 1, 100) };
        if r <= 0 {
            continue;
        }
        loop {
            let n = unsafe { libc::read(tun_fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
            if n > 0 {
                let pkt = &buf[..n as usize];
                if let Some(dst) = ip_destination(pkt) {
                    let global_peer = dynamic_state
                        .read()
                        .ok()
                        .and_then(|st| st.route_table.lookup(dst));
                    if let Some(global_peer) = global_peer {
                        let shard = global_peer % workers;
                        if shard_senders[shard]
                            .try_send(ShardTask::Tun {
                                packet: pkt.to_vec(),
                            })
                            .is_err()
                        {
                            queue_drops.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            } else if n == 0 {
                break;
            } else {
                let err = io::Error::last_os_error();
                match err.kind() {
                    io::ErrorKind::WouldBlock => break,
                    io::ErrorKind::Interrupted => continue,
                    _ => break,
                }
            }
        }
    }
}

struct WorkerShared {
    udp: Arc<UdpSocket>,
    tun_fd: RawFd,
    analytics: Arc<Mutex<AnalyticsShard>>,
    stats_slots: Arc<Mutex<Vec<Stats>>>,
    peer_metrics: Arc<Mutex<HashMap<usize, UapiPeerMetrics>>>,
    queue_drops: Arc<AtomicU64>,
}

fn shard_worker(
    shard_id: usize,
    mut engine: Engine,
    mut local_to_global: Vec<usize>,
    rx: mpsc::Receiver<ShardTask>,
    shared: WorkerShared,
) {
    let mut global_to_local: HashMap<usize, usize> = local_to_global
        .iter()
        .enumerate()
        .map(|(local, &global)| (global, local))
        .collect();
    let start = Instant::now();
    let start_wall_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let log_json = std::env::var("WG_LOG_JSON")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let mut prev_handshakes = 0u64;
    let mut prev_dropped = 0u64;
    let mut actions: Vec<Action> = Vec::new();
    let mut last_stats_pub = 0u64;
    let publish_stats = |engine: &Engine, slot: usize| {
        if let Ok(mut slots) = shared.stats_slots.lock() {
            if let Some(s) = slots.get_mut(slot) {
                *s = engine.stats();
            }
        }
    };
    loop {
        let now_for_timeout = start.elapsed().as_millis() as u64;
        let timeout = match engine.next_deadline_ms() {
            Some(due) if due > now_for_timeout => (due - now_for_timeout).min(100) as u64,
            Some(_) => 1,
            None => 100,
        };
        let task = rx.recv_timeout(Duration::from_millis(timeout));
        let mut shutdown = false;
        let now_ms = start.elapsed().as_millis() as u64;
        match task {
            Ok(ShardTask::Shutdown) => {
                shutdown = true;
            }
            Ok(ShardTask::Udp { src, data }) => {
                let _ = engine.handle_datagram(now_ms, src, &data, &mut actions);
            }
            Ok(ShardTask::PreparedInit { src, data, rstate }) => {
                let _ = engine.handle_prepared_initiation(now_ms, src, &data, rstate, &mut actions);
            }
            Ok(ShardTask::Tun { packet }) => {
                if let Ok(local_peer) = engine.send_ip_packet(now_ms, &packet, &mut actions) {
                    if let Some(&global_peer) = local_to_global.get(local_peer) {
                        if let Ok(mut a) = shared.analytics.lock() {
                            a.observe(global_peer, &packet, now_ms);
                            a.record_tx(global_peer, packet.len());
                        }
                    }
                }
            }
            Ok(ShardTask::AddPeer { global_id, peer }) => {
                let res = engine.add_peer(PeerConfig {
                    public_key: peer.public_key,
                    preshared_key: peer.preshared_key,
                    endpoint: peer.endpoint,
                    allowed_ips: peer.allowed_ips,
                    persistent_keepalive_secs: peer.persistent_keepalive_secs,
                });
                if let Ok(local_idx) = res {
                    if local_idx == local_to_global.len() {
                        local_to_global.push(global_id);
                    } else if local_idx < local_to_global.len() {
                        local_to_global[local_idx] = global_id;
                    }
                    global_to_local.insert(global_id, local_idx);
                }
            }
            Ok(ShardTask::UpdatePeer { global_id, peer }) => {
                if let Some(&local_idx) = global_to_local.get(&global_id) {
                    let _ = engine.update_peer(
                        now_ms,
                        local_idx,
                        PeerConfig {
                            public_key: peer.public_key,
                            preshared_key: peer.preshared_key,
                            endpoint: peer.endpoint,
                            allowed_ips: peer.allowed_ips,
                            persistent_keepalive_secs: peer.persistent_keepalive_secs,
                        },
                    );
                }
            }
            Ok(ShardTask::RemovePeer { global_id }) => {
                if let Some(local_idx) = global_to_local.remove(&global_id) {
                    let _ = engine.remove_peer(local_idx);
                    if local_idx < local_to_global.len() {
                        local_to_global[local_idx] = usize::MAX;
                    }
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => shutdown = true,
        }

        let now_ms = start.elapsed().as_millis() as u64;
        if !shutdown {
            engine.tick(now_ms, &mut actions);
        }
        let mut udp_batch: Vec<(SocketAddr, Vec<u8>)> = Vec::new();
        for action in actions.drain(..) {
            match action {
                Action::SendDatagram { dest, data, .. } => {
                    udp_batch.push((dest, data));
                }
                Action::DeliverPacket { peer, packet } => {
                    if let Some(&global_peer) = local_to_global.get(peer) {
                        if global_peer != usize::MAX {
                            if let Ok(mut a) = shared.analytics.lock() {
                                a.observe(global_peer, &packet, now_ms);
                                a.record_rx(global_peer, packet.len());
                            }
                        }
                    }
                    match write_tun(shared.tun_fd, &packet) {
                        Ok(true) => {}
                        Ok(false) | Err(_) => {
                            shared.queue_drops.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            }
        }
        if !udp_batch.is_empty() {
            let dropped = send_batch(shared.udp.as_raw_fd(), &udp_batch);
            if dropped > 0 {
                shared
                    .queue_drops
                    .fetch_add(dropped as u64, Ordering::Relaxed);
            }
        }
        if log_json {
            let st = engine.stats();
            if st.handshakes != prev_handshakes {
                eprintln!(
                    "{{\"ts_ms\":{},\"level\":\"info\",\"event\":\"handshake_completed\",\"shard\":{},\"handshakes\":{}}}",
                    now_ms, shard_id, st.handshakes
                );
                prev_handshakes = st.handshakes;
            }
            if st.dropped != prev_dropped {
                eprintln!(
                    "{{\"ts_ms\":{},\"level\":\"warn\",\"event\":\"packets_dropped\",\"shard\":{},\"dropped\":{}}}",
                    now_ms, shard_id, st.dropped
                );
                prev_dropped = st.dropped;
            }
        }
        if now_ms.saturating_sub(last_stats_pub) >= 100 || shutdown {
            last_stats_pub = now_ms;
            publish_stats(&engine, shard_id);
            let peer_metrics = engine.peer_metrics();
            if let Ok(mut a) = shared.analytics.lock() {
                for (local_idx, &global_id) in local_to_global.iter().enumerate() {
                    if global_id == usize::MAX {
                        continue;
                    }
                    if let Some(metrics) = peer_metrics.get(local_idx) {
                        a.set_peer_handshakes(global_id, metrics.handshakes);
                    }
                }
            }
            if let Ok(mut metrics_map) = shared.peer_metrics.lock() {
                for (local_idx, &global_id) in local_to_global.iter().enumerate() {
                    if global_id == usize::MAX {
                        continue;
                    }
                    if let Some(metrics) = peer_metrics.get(local_idx) {
                        metrics_map.insert(
                            global_id,
                            UapiPeerMetrics {
                                last_handshake_unix_ms: metrics
                                    .last_handshake_ms
                                    .map(|ms| start_wall_ms.saturating_add(ms)),
                                tx_bytes: metrics.tx_bytes,
                                rx_bytes: metrics.rx_bytes,
                            },
                        );
                    }
                }
            }
        }
        if shutdown {
            break;
        }
    }
    publish_stats(&engine, shard_id);
}

fn spawn_handshake_worker(
    local_private: Key32,
    local_public: Key32,
    dynamic_state: Arc<RwLock<DynamicState>>,
    senders: Vec<SyncSender<ShardTask>>,
    workers: usize,
    queue_rx: Arc<Mutex<mpsc::Receiver<(SocketAddr, Vec<u8>)>>>,
    queue_drops: Arc<AtomicU64>,
) -> JoinHandle<()> {
    thread::spawn(move || loop {
        let task = {
            let guard = match queue_rx.lock() {
                Ok(g) => g,
                Err(_) => break,
            };
            guard.recv()
        };
        let Ok((src, data)) = task else {
            break;
        };
        if let Ok(rstate) = process_initiation(&local_private, &local_public, &data) {
            let shard = dynamic_state
                .read()
                .ok()
                .and_then(|st| st.peer_owner.get(&rstate.initiator_static).copied())
                .map(|gid| gid % workers);
            if let Some(shard) = shard {
                if let Some(tx) = senders.get(shard) {
                    if tx
                        .try_send(ShardTask::PreparedInit { src, data, rstate })
                        .is_err()
                    {
                        queue_drops.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }
    })
}

fn dispatch_udp_to_shard(
    data: &[u8],
    src: SocketAddr,
    workers: usize,
    shard_senders: &[SyncSender<ShardTask>],
    prep_tx: &SyncSender<(SocketAddr, Vec<u8>)>,
    queue_drops: &AtomicU64,
) {
    let Some(&msg_type) = data.first() else {
        return;
    };
    match msg_type {
        1 => {
            if prep_tx.try_send((src, data.to_vec())).is_err() {
                queue_drops.fetch_add(1, Ordering::Relaxed);
            }
        }
        2 if data.len() >= 12 => {
            let idx = u32::from_le_bytes(data[8..12].try_into().unwrap());
            let shard = (idx >> 24) as usize;
            if shard < workers
                && shard_senders[shard]
                    .try_send(ShardTask::Udp {
                        src,
                        data: data.to_vec(),
                    })
                    .is_err()
            {
                queue_drops.fetch_add(1, Ordering::Relaxed);
            }
        }
        3 | 4 if data.len() >= 8 => {
            let idx = u32::from_le_bytes(data[4..8].try_into().unwrap());
            let shard = (idx >> 24) as usize;
            if shard < workers
                && shard_senders[shard]
                    .try_send(ShardTask::Udp {
                        src,
                        data: data.to_vec(),
                    })
                    .is_err()
            {
                queue_drops.fetch_add(1, Ordering::Relaxed);
            }
        }
        _ => {}
    }
}

struct RuntimeThreads {
    stop: Arc<AtomicBool>,
    uapi_stop: Arc<AtomicBool>,
    prep_tx: Option<SyncSender<(SocketAddr, Vec<u8>)>>,
    shard_senders: Vec<SyncSender<ShardTask>>,
    shard_handles: Vec<JoinHandle<()>>,
    prep_handles: Vec<JoinHandle<()>>,
    udp_reader_handles: Vec<JoinHandle<()>>,
    tun_reader_handles: Vec<JoinHandle<()>>,
    uapi_handle: Option<JoinHandle<()>>,
    joined: bool,
}

impl RuntimeThreads {
    fn new(stop: Arc<AtomicBool>, uapi_stop: Arc<AtomicBool>) -> Self {
        Self {
            stop,
            uapi_stop,
            prep_tx: None,
            shard_senders: Vec::new(),
            shard_handles: Vec::new(),
            prep_handles: Vec::new(),
            udp_reader_handles: Vec::new(),
            tun_reader_handles: Vec::new(),
            uapi_handle: None,
            joined: false,
        }
    }

    fn shutdown(&mut self) {
        if self.joined {
            return;
        }
        self.joined = true;
        self.stop.store(true, Ordering::SeqCst);
        for h in self.udp_reader_handles.drain(..) {
            let _ = h.join();
        }
        for h in self.tun_reader_handles.drain(..) {
            let _ = h.join();
        }
        self.uapi_stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.uapi_handle.take() {
            let _ = h.join();
        }
        self.prep_tx.take();
        for h in self.prep_handles.drain(..) {
            let _ = h.join();
        }
        for tx in &self.shard_senders {
            let _ = tx.send(ShardTask::Shutdown);
        }
        self.shard_senders.clear();
        for h in self.shard_handles.drain(..) {
            let _ = h.join();
        }
    }
}

impl Drop for RuntimeThreads {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn event_loop(
    config: RuntimeConfig,
    stop: Arc<AtomicBool>,
    stats_shared: Arc<Mutex<Vec<Stats>>>,
    analytics: AnalyticsHandle,
    queue_drops: Arc<AtomicU64>,
    ready: mpsc::Sender<Result<(), String>>,
) -> Result<Stats, String> {
    let analytics_shards = analytics.shard_handles();
    let workers = config.workers.clamp(1, 256);
    let start = Instant::now();
    let local_private = config.private_key;
    let local_public = crate::crypto::public_key(&local_private);

    // Global routing and peer ownership tables for sharding (mutable via UAPI).
    let mut dyn_state = DynamicState {
        route_table: RouteTable::new(),
        peer_owner: HashMap::with_capacity(config.peers.len()),
        peers: Vec::with_capacity(config.peers.len()),
    };
    let mut shard_peers: Vec<Vec<RuntimePeer>> = (0..workers).map(|_| Vec::new()).collect();
    let mut shard_global_ids: Vec<Vec<usize>> = (0..workers).map(|_| Vec::new()).collect();
    for (global_idx, peer) in config.peers.iter().cloned().enumerate() {
        let shard = global_idx % workers;
        dyn_state.peer_owner.insert(peer.public_key, global_idx);
        for net in &peer.allowed_ips {
            dyn_state.route_table.insert(net, global_idx);
        }
        dyn_state.peers.push(Some(PeerEntry {
            public_key: peer.public_key,
            preshared_key: peer.preshared_key,
            endpoint: peer.endpoint,
            allowed_ips: peer.allowed_ips.clone(),
            persistent_keepalive_secs: peer.persistent_keepalive_secs,
        }));
        shard_peers[shard].push(peer);
        shard_global_ids[shard].push(global_idx);
    }
    let dynamic_state = Arc::new(RwLock::new(dyn_state));

    let setup = (|| -> Result<(Vec<Arc<UdpSocket>>, Vec<TunDevice>, NetworkGuard), String> {
        let first_udp = bind_udp_reuseport(config.listen)
            .map_err(|e| format!("bind UDP {}: {e}", config.listen))?;
        let local_port = first_udp
            .local_addr()
            .map_err(|e| format!("UDP local_addr: {e}"))?
            .port();
        let mut udps = vec![Arc::new(first_udp)];
        for _ in 1..workers {
            let mut addr = config.listen;
            addr.set_port(local_port);
            if let Ok(sock) = bind_udp_reuseport(addr) {
                udps.push(Arc::new(sock));
            } else {
                break;
            }
        }
        let mut tuns = vec![open_tun_multi(&config.tun_name)?];
        for _ in 1..workers {
            match open_tun_extra_queue(&config.tun_name) {
                Ok(t) => tuns.push(t),
                Err(_) => break,
            }
        }
        let net_guard = NetworkGuard::apply(&config, &config.tun_name)?;
        Ok((udps, tuns, net_guard))
    })();
    let (udps, tuns, mut net_guard) = match setup {
        Ok(v) => v,
        Err(e) => {
            let _ = ready.send(Err(e.clone()));
            return Err(e);
        }
    };
    let tun_fd = tuns[0].fd;
    let send_udp_socket = udps[0].clone();

    let peer_metrics: Arc<Mutex<HashMap<usize, UapiPeerMetrics>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let uapi_stop = Arc::new(AtomicBool::new(false));
    let mut threads = RuntimeThreads::new(stop.clone(), uapi_stop.clone());

    // Spawn shard workers.
    for shard in 0..workers {
        let mut engine = Engine::new_sharded(local_private, config.under_load, shard as u8);
        engine.set_auto_under_load(config.auto_under_load);
        for peer in &shard_peers[shard] {
            if let Err(e) = engine.add_peer(PeerConfig {
                public_key: peer.public_key,
                preshared_key: peer.preshared_key,
                endpoint: peer.endpoint,
                allowed_ips: peer.allowed_ips.clone(),
                persistent_keepalive_secs: peer.persistent_keepalive_secs,
            }) {
                let _ = ready.send(Err(format!("add peer: {e:?}")));
                return Err(format!("add peer: {e:?}"));
            }
        }
        let (tx, rx) = mpsc::sync_channel(SHARD_TASK_QUEUE_CAPACITY);
        let shared = WorkerShared {
            udp: send_udp_socket.clone(),
            tun_fd,
            analytics: analytics_shards[shard].clone(),
            stats_slots: stats_shared.clone(),
            peer_metrics: peer_metrics.clone(),
            queue_drops: queue_drops.clone(),
        };
        let mapping = shard_global_ids[shard].clone();
        let handle = match thread::Builder::new()
            .name(format!("wg-shard-{shard}"))
            .spawn(move || shard_worker(shard, engine, mapping, rx, shared))
        {
            Ok(h) => h,
            Err(e) => {
                let _ = ready.send(Err(format!("spawn shard worker: {e}")));
                return Err(format!("spawn shard worker: {e}"));
            }
        };
        threads.shard_senders.push(tx);
        threads.shard_handles.push(handle);
    }

    // Spawn handshake preprocessing workers.
    let (prep_tx, prep_rx) = mpsc::sync_channel::<(SocketAddr, Vec<u8>)>(HANDSHAKE_QUEUE_CAPACITY);
    threads.prep_tx = Some(prep_tx);
    let prep_rx = Arc::new(Mutex::new(prep_rx));
    for _ in 0..workers {
        let senders: Vec<SyncSender<ShardTask>> = threads.shard_senders.clone();
        let handle = spawn_handshake_worker(
            local_private,
            local_public,
            dynamic_state.clone(),
            senders,
            workers,
            prep_rx.clone(),
            queue_drops.clone(),
        );
        threads.prep_handles.push(handle);
    }

    // Spawn UDP (SO_REUSEPORT) and TUN (multiqueue) reader threads.
    for udp_socket in &udps {
        let senders: Vec<SyncSender<ShardTask>> = threads.shard_senders.clone();
        let prep = threads.prep_tx.as_ref().unwrap().clone();
        let stop_reader = stop.clone();
        let sock = udp_socket.clone();
        let queue_drops_reader = queue_drops.clone();
        let handle = thread::Builder::new()
            .name("wg-udp-reader".to_string())
            .spawn(move || {
                udp_reader_loop(
                    sock,
                    senders,
                    prep,
                    workers,
                    stop_reader,
                    queue_drops_reader,
                )
            })
            .map_err(|e| format!("spawn UDP reader: {e}"))?;
        threads.udp_reader_handles.push(handle);
    }
    for tun_dev in &tuns {
        let senders: Vec<SyncSender<ShardTask>> = threads.shard_senders.clone();
        let state = dynamic_state.clone();
        let stop_reader = stop.clone();
        let fd = tun_dev.fd;
        let queue_drops_reader = queue_drops.clone();
        let handle = thread::Builder::new()
            .name("wg-tun-reader".to_string())
            .spawn(move || {
                tun_reader_loop(fd, senders, state, workers, stop_reader, queue_drops_reader)
            })
            .map_err(|e| format!("spawn TUN reader: {e}"))?;
        threads.tun_reader_handles.push(handle);
    }

    let log_json = std::env::var("WG_LOG_JSON")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    if log_json {
        eprintln!(
            "{{\"ts_ms\":{},\"level\":\"info\",\"event\":\"runtime_start\",\"tun\":\"{}\",\"listen\":\"{}\",\"workers\":{},\"peers\":{}}}",
            start.elapsed().as_millis(),
            config.tun_name.replace('"', ""),
            config.listen,
            workers,
            config.peers.len()
        );
    }
    if let Some(path) = config.uapi_path.clone() {
        let uapi_ctx = UapiContext {
            state: dynamic_state.clone(),
            shard_senders: threads.shard_senders.clone(),
            analytics: analytics.clone(),
            metrics: peer_metrics.clone(),
            workers,
            local_private,
            listen_port: config.listen.port(),
        };
        match spawn_uapi(path, uapi_ctx, uapi_stop.clone()) {
            Ok(h) => threads.uapi_handle = Some(h),
            Err(e) => {
                let _ = ready.send(Err(e.clone()));
                return Err(e);
            }
        }
    }
    let _ = ready.send(Ok(()));

    let mut last_analytics_tick = 0u64;
    while !stop.load(Ordering::Relaxed) {
        thread::sleep(Duration::from_millis(50));
        let now_ms = start.elapsed().as_millis() as u64;
        if now_ms.saturating_sub(last_analytics_tick) >= 1000 {
            last_analytics_tick = now_ms;
            analytics.tick(now_ms);
        }
    }
    // Stop I/O readers, UAPI, handshake workers and shards before cleaning up.
    threads.shutdown();
    net_guard.cleanup();
    let mut final_stats = stats_shared
        .lock()
        .map(|slots| {
            let mut total = Stats::default();
            for s in slots.iter() {
                total.tx_packets += s.tx_packets;
                total.rx_packets += s.rx_packets;
                total.tx_bytes += s.tx_bytes;
                total.rx_bytes += s.rx_bytes;
                total.handshakes += s.handshakes;
                total.rekeys += s.rekeys;
                total.cookies_sent += s.cookies_sent;
                total.dropped += s.dropped;
                total.queued += s.queued;
            }
            total
        })
        .unwrap_or_default();
    final_stats.dropped += queue_drops.load(Ordering::Relaxed);
    if log_json {
        eprintln!(
            "{{\"ts_ms\":{},\"level\":\"info\",\"event\":\"runtime_stop\",\"workers\":{},\"handshakes\":{},\"tx_packets\":{},\"rx_packets\":{},\"dropped\":{}}}",
            start.elapsed().as_millis(),
            workers,
            final_stats.handshakes,
            final_stats.tx_packets,
            final_stats.rx_packets,
            final_stats.dropped
        );
    }
    Ok(final_stats)
}

/// Handle to a running userspace tunnel.
pub struct Runtime {
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<Result<Stats, String>>>,
    stats: Arc<Mutex<Vec<Stats>>>,
    analytics: AnalyticsHandle,
    queue_drops: Arc<AtomicU64>,
}

impl Runtime {
    /// Start the tunnel. Returns only after TUN and UDP socket are ready (or with an error).
    pub fn start(config: RuntimeConfig) -> Result<Self, String> {
        let stop = Arc::new(AtomicBool::new(false));
        Self::start_with_stop(config, stop)
    }

    pub fn start_with_stop(config: RuntimeConfig, stop: Arc<AtomicBool>) -> Result<Self, String> {
        let workers = config.workers.clamp(1, 256);
        let stats = Arc::new(Mutex::new(vec![Stats::default(); workers]));
        let peer_keys: Vec<String> = config
            .peers
            .iter()
            .map(|p| crate::encode_key_base64(&p.public_key))
            .collect();
        let analytics = AnalyticsHandle::new(workers, peer_keys);
        let analytics_thread = analytics.clone();
        let queue_drops = Arc::new(AtomicU64::new(0));
        let queue_drops_thread = queue_drops.clone();
        let (ready_tx, ready_rx) = mpsc::channel::<Result<(), String>>();
        let stop_thread = stop.clone();
        let stats_thread = stats.clone();
        let join = thread::spawn(move || {
            event_loop(
                config,
                stop_thread,
                stats_thread,
                analytics_thread,
                queue_drops_thread,
                ready_tx,
            )
        });
        match ready_rx.recv() {
            Ok(Ok(())) => Ok(Self {
                stop,
                join: Some(join),
                stats,
                analytics,
                queue_drops,
            }),
            Ok(Err(e)) => {
                let _ = join.join();
                Err(e)
            }
            Err(_) => match join.join() {
                Ok(Err(e)) => Err(e),
                Ok(Ok(_)) => Err("runtime thread exited during startup".to_string()),
                Err(_) => Err("runtime thread panicked during startup".to_string()),
            },
        }
    }

    pub fn request_stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
    }

    pub fn is_finished(&self) -> bool {
        self.join.as_ref().map(|j| j.is_finished()).unwrap_or(true)
    }

    pub fn stats(&self) -> Stats {
        let mut total = self
            .stats
            .lock()
            .map(|slots| {
                let mut total = Stats::default();
                for s in slots.iter() {
                    total.tx_packets += s.tx_packets;
                    total.rx_packets += s.rx_packets;
                    total.tx_bytes += s.tx_bytes;
                    total.rx_bytes += s.rx_bytes;
                    total.handshakes += s.handshakes;
                    total.rekeys += s.rekeys;
                    total.cookies_sent += s.cookies_sent;
                    total.dropped += s.dropped;
                    total.queued += s.queued;
                }
                total
            })
            .unwrap_or_default();
        total.dropped += self.queue_drops.load(Ordering::Relaxed);
        total
    }

    pub fn analytics(&self) -> AnalyticsSnapshot {
        self.analytics.snapshot()
    }

    pub fn analytics_handle(&self) -> AnalyticsHandle {
        self.analytics.clone()
    }

    pub fn join(mut self) -> Result<Stats, String> {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(j) = self.join.take() {
            match j.join() {
                Ok(r) => r,
                Err(_) => Err("runtime thread panicked".to_string()),
            }
        } else {
            Ok(Stats::default())
        }
    }

    pub fn stop(&mut self) -> Result<Stats, String> {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(j) = self.join.take() {
            match j.join() {
                Ok(r) => r,
                Err(_) => Err("runtime thread panicked".to_string()),
            }
        } else {
            Ok(Stats::default())
        }
    }
}

impl Drop for Runtime {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

/// Wait for a signal flag and stop the runtime cleanly.
pub fn wait_until_stopped(runtime: &mut Runtime, external_stop: &AtomicBool) {
    while !external_stop.load(Ordering::Relaxed) && !runtime.is_finished() {
        thread::sleep(std::time::Duration::from_millis(20));
    }
    let _ = runtime.stop();
}

// Helper used by tests / diagnostics to build a peer from strings.
pub fn parse_runtime_peer(
    public_key: Key32,
    preshared_key: Option<Key32>,
    endpoint: Option<SocketAddr>,
    allowed_ips: &[String],
    persistent_keepalive_secs: Option<u16>,
) -> Result<RuntimePeer, String> {
    if allowed_ips.is_empty() {
        return Err("at least one allowed IP is required".to_string());
    }
    let mut nets = Vec::new();
    for s in allowed_ips {
        nets.push(AllowedIp::parse(s)?);
    }
    Ok(RuntimePeer {
        public_key,
        preshared_key,
        endpoint,
        allowed_ips: nets,
        persistent_keepalive_secs,
    })
}

pub fn default_keepalive(_: Option<u16>) -> Option<u16> {
    None
}

pub const _KEEPALIVE_MS: u64 = KEEPALIVE_MS;

#[cfg(test)]
mod batch_io_tests {
    use super::*;

    #[test]
    fn reuseport_sockets_and_batch_udp_roundtrip() {
        let recv_sock = bind_udp_reuseport("127.0.0.1:0".parse().unwrap()).unwrap();
        let port = recv_sock.local_addr().unwrap().port();
        let second = bind_udp_reuseport(format!("127.0.0.1:{port}").parse().unwrap()).unwrap();
        assert_eq!(second.local_addr().unwrap().port(), port);

        let sender = bind_udp_reuseport("127.0.0.1:0".parse().unwrap()).unwrap();
        let dest: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let batch = vec![
            (dest, b"one".to_vec()),
            (dest, b"two".to_vec()),
            (dest, b"three".to_vec()),
        ];
        let _ = send_batch(sender.as_raw_fd(), &batch);
        std::thread::sleep(Duration::from_millis(20));

        // The packet is hashed by SO_REUSEPORT to either socket bound to the port.
        let mut got: Vec<Vec<u8>> = Vec::new();
        for _ in 0..5 {
            let a = recv_batch(&recv_sock, 8);
            let b = recv_batch(&second, 8);
            for (_, data) in a.into_iter().chain(b.into_iter()) {
                got.push(data);
            }
            if got.len() >= 3 {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        got.sort();
        assert_eq!(
            got,
            vec![b"one".to_vec(), b"three".to_vec(), b"two".to_vec()]
        );
    }
}

#[cfg(test)]
mod uapi_tests {
    use super::*;

    fn key_hex(byte: u8) -> String {
        hex_encode(&[byte; 32])
    }

    fn test_uapi_context() -> UapiContext {
        let state = Arc::new(RwLock::new(DynamicState {
            route_table: RouteTable::new(),
            peer_owner: HashMap::new(),
            peers: Vec::new(),
        }));
        let (tx, _rx) = mpsc::sync_channel(SHARD_TASK_QUEUE_CAPACITY);
        UapiContext {
            state,
            shard_senders: vec![tx],
            analytics: AnalyticsHandle::new(1, Vec::new()),
            metrics: Arc::new(Mutex::new(HashMap::new())),
            workers: 1,
            local_private: [7u8; 32],
            listen_port: 51820,
        }
    }

    fn lines(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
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
        ctx.metrics.lock().unwrap().insert(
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
    fn sanitize_ifname_namespaces_network_state() {
        assert_eq!(sanitize_ifname("wg0"), "wg0");
        assert_eq!(sanitize_ifname("wg-1.2"), "wg_1_2");
    }
}

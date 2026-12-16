//! Network redirection, gateway NAT and DNS/route cleanup with crash reconciliation.

mod commands;
mod state;

use super::paths::{ensure_runtime_dir, runtime_dir, state_lock_path, tun_lock_path};
use super::RuntimeConfig;
use crate::ipnet::AllowedIp;
use commands::{
    ip, network_cidr, route_dev, route_dev_exists, run_cmd, run_nft_stdin, validate_ifname,
};
use state::{current_starttime, NetworkState, ResourceOwners};
use std::fs::{File, OpenOptions};
use std::io::Write as _;
use std::net::IpAddr;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

pub(super) use super::paths::helper_socket_path;
pub(crate) use commands::sanitize_ifname;

/// Network redirection/gateway setup with RAII cleanup on drop.
pub(super) struct NetworkGuard {
    tun: String,
    redirect_default: bool,
    original_default: Option<String>,
    fallback_default: Option<String>,
    endpoint_routes: Vec<String>,
    redirect_default_v6: bool,
    original_default_v6: Option<String>,
    fallback_default_v6: Option<String>,
    endpoint_routes_v6: Vec<String>,
    nft_table: bool,
    nft_table_v6: bool,
    forwarding_old: Option<String>,
    forwarding_v6_old: Option<String>,
    dns_replaced: bool,
    dns_systemd: bool,
    dns_server: Option<String>,
    order: u64,
    state_file: Option<String>,
    tun_lock: Option<File>,
}

fn acquire_lock_io(path: &str, nonblocking: bool) -> std::io::Result<File> {
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    let flags = libc::LOCK_EX | if nonblocking { libc::LOCK_NB } else { 0 };
    let rc = unsafe { libc::flock(file.as_raw_fd(), flags) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(file)
}

fn acquire_lock(path: &str, nonblocking: bool) -> Result<File, String> {
    acquire_lock_io(path, nonblocking).map_err(|e| format!("lock {path}: {e}"))
}

fn route_exists(prefix: &str, v6: bool) -> bool {
    let args: Vec<&str> = if v6 {
        vec!["-6", "route", "list", "exact", prefix]
    } else {
        vec!["route", "list", "exact", prefix]
    };
    ip(&args).map(|out| !out.trim().is_empty()).unwrap_or(false)
}

pub(super) enum TunRole {
    Primary(File),
    Secondary,
}

/// Decide whether this process owns the TUN network/protocol state or attaches
/// as an additional TUN-queue helper to the live primary instance.
pub(super) fn acquire_tun_role(tun: &str) -> Result<TunRole, String> {
    ensure_runtime_dir()?;
    let path = tun_lock_path(tun);
    match acquire_lock_io(&path, true) {
        Ok(file) => Ok(TunRole::Primary(file)),
        Err(e)
            if e.kind() == std::io::ErrorKind::WouldBlock
                || e.raw_os_error() == Some(libc::EWOULDBLOCK) =>
        {
            Ok(TunRole::Secondary)
        }
        Err(e) => Err(format!("lock {path}: {e}")),
    }
}

impl NetworkGuard {
    fn new(tun: &str) -> Self {
        Self {
            tun: tun.to_string(),
            redirect_default: false,
            original_default: None,
            fallback_default: None,
            endpoint_routes: Vec::new(),
            redirect_default_v6: false,
            original_default_v6: None,
            fallback_default_v6: None,
            endpoint_routes_v6: Vec::new(),
            nft_table: false,
            nft_table_v6: false,
            forwarding_old: None,
            forwarding_v6_old: None,
            dns_replaced: false,
            dns_systemd: false,
            dns_server: None,
            order: 0,
            state_file: None,
            tun_lock: None,
        }
    }

    fn state_path(&self) -> String {
        format!(
            "{}/wg-rs-net-state-{}",
            runtime_dir(),
            sanitize_ifname(&self.tun)
        )
    }

    fn resolv_backup_path(&self) -> String {
        format!(
            "{}/wg-rs-resolv-backup-{}",
            runtime_dir(),
            sanitize_ifname(&self.tun)
        )
    }

    fn nft_table_v4(&self) -> String {
        format!("wg_rs_nat_{}", sanitize_ifname(&self.tun))
    }

    fn nft_table_v6(&self) -> String {
        format!("wg_rs_nat6_{}", sanitize_ifname(&self.tun))
    }

    pub(super) fn apply(config: &RuntimeConfig, tun: &str, tun_lock: File) -> Result<Self, String> {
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

        ensure_runtime_dir()?;
        // Serialize global state mutations. The per-TUN lock was acquired by
        // the caller before selecting primary vs secondary-helper role.
        let _state_lock = acquire_lock(&state_lock_path(), false)?;
        guard.tun_lock = Some(tun_lock);
        // Reconcile stale state from a previous crashed run (SIGKILL) before touching routes.
        guard.reconcile_stale_state()?;
        guard.order = guard.next_order();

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
                let inherited_backup = guard
                    .newest_other_state(|st| st.dns == "resolv", Some(guard.order))
                    .map(|st| {
                        format!(
                            "{}/wg-rs-resolv-backup-{}",
                            runtime_dir(),
                            sanitize_ifname(&st.tun)
                        )
                    })
                    .filter(|p| Path::new(p).exists());
                if let Some(src) = inherited_backup {
                    std::fs::copy(&src, &backup)
                        .map_err(|e| format!("backup /etc/resolv.conf: {e}"))?;
                } else if std::path::Path::new("/etc/resolv.conf").exists() {
                    std::fs::copy("/etc/resolv.conf", &backup)
                        .map_err(|e| format!("backup /etc/resolv.conf: {e}"))?;
                }
                std::fs::write("/etc/resolv.conf", format!("nameserver {dns}\n"))
                    .map_err(|e| format!("write /etc/resolv.conf: {e}"))?;
                guard.dns_replaced = true;
                guard.dns_server = Some(dns.to_string());
            }
            guard.write_state();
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
            let original_base = original_line
                .as_deref()
                .map(|line| guard.resolve_default_base(line, false, 0));
            guard.fallback_default = original_base.clone();

            let mut endpoint_v4: Vec<std::net::Ipv4Addr> = Vec::new();
            for peer in &config.peers {
                if let Some(ep) = peer.endpoint {
                    if let IpAddr::V4(v4) = ep.ip() {
                        if !endpoint_v4.contains(&v4) {
                            endpoint_v4.push(v4);
                        }
                    }
                }
            }
            if let Some(orig) = original_base.as_deref() {
                let toks: Vec<&str> = orig.split_whitespace().collect();
                let via = toks
                    .iter()
                    .position(|t| *t == "via")
                    .and_then(|i| toks.get(i + 1).copied());
                let dev = route_dev(orig);
                if via.is_some() || dev.is_some() {
                    for ep in endpoint_v4 {
                        let route = format!("{ep}/32");
                        if route_exists(&route, false) {
                            // Share ownership if another managed instance added
                            // this exact route; otherwise leave a pre-existing
                            // host route untouched.
                            if guard.other_active_uses_route(&route, false) {
                                guard.endpoint_routes.push(route);
                                guard.write_state();
                            }
                            continue;
                        }
                        let mut args: Vec<&str> = vec!["route", "add", &route];
                        if let Some(gw) = via {
                            args.extend(["via", gw]);
                        }
                        if let Some(d) = dev {
                            args.extend(["dev", d]);
                        }
                        ip(&args)?;
                        guard.endpoint_routes.push(route);
                        guard.write_state();
                    }
                }
            }

            let tun_arg = tun.to_string();
            ip(&["route", "replace", "default", "dev", &tun_arg])?;
            guard.redirect_default = true;
            guard.write_state();

            if config.address6.is_some() {
                let out6 = ip(&["-6", "route", "show", "default"])?;
                let orig6 = out6
                    .lines()
                    .map(str::trim)
                    .find(|l| !l.is_empty())
                    .map(|s| s.to_string());
                guard.original_default_v6 = orig6.clone();
                let orig6_base = orig6
                    .as_deref()
                    .map(|line| guard.resolve_default_base(line, true, 0));
                guard.fallback_default_v6 = orig6_base.clone();
                let mut endpoint_v6: Vec<std::net::Ipv6Addr> = Vec::new();
                for peer in &config.peers {
                    if let Some(ep) = peer.endpoint {
                        if let IpAddr::V6(v6) = ep.ip() {
                            if !endpoint_v6.contains(&v6) {
                                endpoint_v6.push(v6);
                            }
                        }
                    }
                }
                if let Some(orig) = orig6_base.as_deref() {
                    let toks: Vec<&str> = orig.split_whitespace().collect();
                    let via = toks
                        .iter()
                        .position(|t| *t == "via")
                        .and_then(|i| toks.get(i + 1).copied());
                    let dev = route_dev(orig);
                    if via.is_some() || dev.is_some() {
                        for ep in endpoint_v6 {
                            let route = format!("{ep}/128");
                            if route_exists(&route, true) {
                                if guard.other_active_uses_route(&route, true) {
                                    guard.endpoint_routes_v6.push(route);
                                    guard.write_state();
                                }
                                continue;
                            }
                            let mut args: Vec<&str> = vec!["-6", "route", "add", &route];
                            if let Some(gw) = via {
                                args.extend(["via", gw]);
                            }
                            if let Some(d) = dev {
                                args.extend(["dev", d]);
                            }
                            ip(&args)?;
                            guard.endpoint_routes_v6.push(route);
                            guard.write_state();
                        }
                    }
                }
                ip(&["-6", "route", "replace", "default", "dev", &tun_arg])?;
                guard.redirect_default_v6 = true;
                guard.write_state();
            }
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
                guard.write_state();
            } else if let Some(orig) = guard.inherited_forwarding(false) {
                // Another gateway enabled forwarding before us; inherit its
                // original value so the last gateway can restore it.
                guard.forwarding_old = Some(orig);
                guard.write_state();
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
            validate_ifname(&egress_iface)?;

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
                    guard.write_state();
                } else if let Some(orig) = guard.inherited_forwarding(true) {
                    guard.forwarding_v6_old = Some(orig);
                    guard.write_state();
                }
                let out6 = ip(&["-6", "route", "show", "default"])?;
                if let Some(egress6) = out6
                    .lines()
                    .filter_map(route_dev)
                    .find(|d| *d != tun && !d.starts_with("wg"))
                {
                    validate_ifname(egress6)?;
                    script.push_str(&format!(
                        "table ip6 {table6} {{\n  chain postrouting {{\n    type nat hook postrouting priority srcnat; policy accept;\n    ip6 saddr {overlay_v6} oifname \"{egress6}\" masquerade\n  }}\n}}\n"
                    ));
                }
            }
            let _ = run_cmd("nft", &["delete", "table", "ip6", &table6]);
            let has_v6_table = script.contains(&format!("table ip6 {table6}"));
            run_nft_stdin(&script)?;
            guard.nft_table = true;
            guard.nft_table_v6 = has_v6_table;
            guard.write_state();
        }

        Ok(guard)
    }

    fn write_state(&mut self) {
        let path = self.state_path();
        let dns_mode = if self.dns_systemd {
            "systemd"
        } else if self.dns_replaced {
            "resolv"
        } else {
            ""
        };
        let state = NetworkState {
            pid: std::process::id(),
            starttime: current_starttime(),
            tun: self.tun.clone(),
            orig4: self.original_default.clone().unwrap_or_default(),
            fallback4: self.fallback_default.clone().unwrap_or_default(),
            route4: self.endpoint_routes.join(","),
            orig6: self.original_default_v6.clone().unwrap_or_default(),
            fallback6: self.fallback_default_v6.clone().unwrap_or_default(),
            route6: self.endpoint_routes_v6.join(","),
            dns: dns_mode.to_string(),
            dns_server: self.dns_server.clone().unwrap_or_default(),
            fwd4: self.forwarding_old.clone().unwrap_or_default(),
            fwd6: self.forwarding_v6_old.clone().unwrap_or_default(),
            nft4: self.nft_table,
            nft6: self.nft_table_v6,
            redirect4: self.redirect_default,
            redirect6: self.redirect_default_v6,
            order: self.order,
        };
        let tmp = format!("{path}.tmp.{}", std::process::id());
        let write_result = (|| -> std::io::Result<()> {
            let mut f = OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .mode(0o600)
                .open(&tmp)?;
            f.write_all(state.format().as_bytes())?;
            f.sync_all()?;
            std::fs::rename(&tmp, &path)?;
            Ok(())
        })();
        match write_result {
            Ok(()) => self.state_file = Some(path),
            Err(_) => {
                let _ = std::fs::remove_file(&tmp);
            }
        }
    }

    fn reconcile_stale_state(&mut self) -> Result<(), String> {
        let path = self.state_path();
        let Ok(text) = std::fs::read_to_string(&path) else {
            return Ok(());
        };
        let state = NetworkState::parse(&text);
        if state.owner_is_live() {
            return Err(format!(
                "network state {path} belongs to live process {}; refusing to reconcile",
                state.pid
            ));
        }
        if state.nft4 {
            let table = self.nft_table_v4();
            let _ = run_cmd("nft", &["delete", "table", "ip", &table]);
        }
        if state.nft6 {
            let table = self.nft_table_v6();
            let _ = run_cmd("nft", &["delete", "table", "ip6", &table]);
        }
        let owners = self.other_resource_owners();
        if !owners.gateway {
            if !state.fwd4.is_empty() {
                let _ = std::fs::write("/proc/sys/net/ipv4/ip_forward", &state.fwd4);
            }
            if !state.fwd6.is_empty() {
                let _ = std::fs::write("/proc/sys/net/ipv6/conf/all/forwarding", &state.fwd6);
            }
        }
        let max_order = if state.order > 0 {
            Some(state.order)
        } else {
            None
        };
        if !state.orig4.is_empty() {
            let current = self.current_default_dev(false);
            let should_restore =
                current.is_none() || current.as_deref() == Some(state.tun.as_str());
            if should_restore {
                if let Some(next) = self.newest_other_state(|st| st.redirect4, max_order) {
                    self.restore_default_to_tun(false, &next.tun);
                } else {
                    self.restore_saved_default(false, &state.orig4, &state.fallback4);
                }
            }
        }
        if !state.orig6.is_empty() {
            let current = self.current_default_dev(true);
            let should_restore =
                current.is_none() || current.as_deref() == Some(state.tun.as_str());
            if should_restore {
                if let Some(next) = self.newest_other_state(|st| st.redirect6, max_order) {
                    self.restore_default_to_tun(true, &next.tun);
                } else {
                    self.restore_saved_default(true, &state.orig6, &state.fallback6);
                }
            }
        }
        if state.dns == "resolv" {
            let backup = self.resolv_backup_path();
            let current = std::fs::read_to_string("/etc/resolv.conf").ok();
            let is_current = if state.dns_server.is_empty() {
                true
            } else {
                current.as_deref() == Some(format!("nameserver {}\n", state.dns_server).as_str())
            };
            if is_current {
                if let Some(next) = self.newest_other_state(|st| st.dns == "resolv", max_order) {
                    if !next.dns_server.is_empty() {
                        let _ = std::fs::write(
                            "/etc/resolv.conf",
                            format!("nameserver {}\n", next.dns_server),
                        );
                    } else if Path::new(&backup).exists() {
                        let _ = std::fs::copy(&backup, "/etc/resolv.conf");
                    }
                } else if Path::new(&backup).exists() {
                    let _ = std::fs::copy(&backup, "/etc/resolv.conf");
                }
            }
            let _ = std::fs::remove_file(&backup);
        }
        // Endpoint host routes are only removed when no other live instance
        // shares the same route.
        for route in state.routes4() {
            if !self.other_active_uses_route(route, false) {
                let _ = ip(&["route", "del", route]);
            }
        }
        for route in state.routes6() {
            if !self.other_active_uses_route(route, true) {
                let _ = ip(&["-6", "route", "del", route]);
            }
        }
        if state.dns == "systemd" {
            let _ = run_cmd("resolvectl", &["revert", &self.tun]);
        }
        let _ = std::fs::remove_file(&path);
        Ok(())
    }

    fn next_order(&self) -> u64 {
        self.active_other_states_in(&PathBuf::from(runtime_dir()), Path::new("/sys/class/net"))
            .iter()
            .map(|st| st.order)
            .max()
            .unwrap_or(0)
            + 1
    }

    fn newest_other_state<F>(&self, pred: F, max_order: Option<u64>) -> Option<NetworkState>
    where
        F: Fn(&NetworkState) -> bool,
    {
        self.newest_other_state_in(
            pred,
            max_order,
            &PathBuf::from(runtime_dir()),
            Path::new("/sys/class/net"),
        )
    }

    fn newest_other_state_in<F>(
        &self,
        pred: F,
        max_order: Option<u64>,
        run_dir: &Path,
        sysfs_net: &Path,
    ) -> Option<NetworkState>
    where
        F: Fn(&NetworkState) -> bool,
    {
        self.active_other_states_in(run_dir, sysfs_net)
            .into_iter()
            .filter(|st| pred(st) && max_order.is_none_or(|max| st.order < max))
            .max_by_key(|st| st.order)
    }

    fn inherited_forwarding(&self, v6: bool) -> Option<String> {
        self.newest_other_state(
            |st| {
                if v6 {
                    !st.fwd6.is_empty()
                } else {
                    !st.fwd4.is_empty()
                }
            },
            Some(self.order),
        )
        .map(|st| if v6 { st.fwd6 } else { st.fwd4 })
    }

    fn current_default_dev(&self, v6: bool) -> Option<String> {
        let args: &[&str] = if v6 {
            &["-6", "route", "show", "default"]
        } else {
            &["-4", "route", "show", "default"]
        };
        let out = ip(args).ok()?;
        out.lines().find_map(route_dev).map(str::to_string)
    }

    fn restore_default_line(&self, v6: bool, line: &str) {
        if line.is_empty() {
            return;
        }
        let toks: Vec<&str> = line.split_whitespace().collect();
        let mut args: Vec<&str> = if v6 {
            vec!["-6", "route", "replace"]
        } else {
            vec!["route", "replace"]
        };
        args.extend(toks);
        let _ = ip(&args);
    }

    fn restore_default_to_tun(&self, v6: bool, tun: &str) {
        if v6 {
            let _ = ip(&["-6", "route", "replace", "default", "dev", tun]);
        } else {
            let _ = ip(&["route", "replace", "default", "dev", tun]);
        }
    }

    fn restore_saved_default(&self, v6: bool, orig: &str, fallback: &str) {
        let line = self.select_restore_default(orig, fallback, v6);
        self.restore_default_line(v6, &line);
    }

    fn other_resource_owners(&self) -> ResourceOwners {
        self.other_resource_owners_in(&PathBuf::from(runtime_dir()), Path::new("/sys/class/net"))
    }

    fn other_resource_owners_in(&self, run_dir: &Path, sysfs_net: &Path) -> ResourceOwners {
        let mut owners = ResourceOwners::default();
        for st in self.active_other_states_in(run_dir, sysfs_net) {
            owners.gateway |= st.nft4 || st.nft6;
            owners.redirect4 |= st.redirect4;
            owners.redirect6 |= st.redirect6;
            owners.resolv_dns |= st.dns == "resolv";
        }
        owners
    }

    fn select_restore_default(&self, orig: &str, fallback: &str, v6: bool) -> String {
        if route_dev_exists(orig) {
            orig.to_string()
        } else if !fallback.is_empty() {
            fallback.to_string()
        } else {
            self.resolve_default_base(orig, v6, 0)
        }
    }

    #[cfg(test)]
    fn other_active_state_present_in(&self, run_dir: &Path, sysfs_net: &Path) -> bool {
        !self.active_other_states_in(run_dir, sysfs_net).is_empty()
    }

    fn active_other_states_in(&self, run_dir: &Path, sysfs_net: &Path) -> Vec<NetworkState> {
        let own_name = format!("wg-rs-net-state-{}", sanitize_ifname(&self.tun));
        let mut out = Vec::new();
        let Ok(entries) = std::fs::read_dir(run_dir) else {
            return out;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if !name.starts_with("wg-rs-net-state-") || name == own_name {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            let state = NetworkState::parse(&text);
            let tun = if state.tun.is_empty() {
                name.trim_start_matches("wg-rs-net-state-").to_string()
            } else {
                state.tun.clone()
            };
            if sysfs_net.join(&tun).exists() {
                out.push(state);
            }
        }
        out
    }

    fn resolve_default_base(&self, line: &str, v6: bool, depth: usize) -> String {
        if depth > 8 {
            return line.to_string();
        }
        let Some(dev) = route_dev(line) else {
            return line.to_string();
        };
        let states =
            self.active_other_states_in(&PathBuf::from(runtime_dir()), Path::new("/sys/class/net"));
        for state in states {
            if state.tun == dev {
                let prev = if v6 { &state.orig6 } else { &state.orig4 };
                if !prev.is_empty() {
                    return self.resolve_default_base(prev, v6, depth + 1);
                }
            }
        }
        line.to_string()
    }

    fn other_active_uses_route(&self, route: &str, v6: bool) -> bool {
        self.other_active_uses_route_in(
            route,
            v6,
            &PathBuf::from(runtime_dir()),
            Path::new("/sys/class/net"),
        )
    }

    fn other_active_uses_route_in(
        &self,
        route: &str,
        v6: bool,
        run_dir: &Path,
        sysfs_net: &Path,
    ) -> bool {
        self.active_other_states_in(run_dir, sysfs_net)
            .iter()
            .any(|st| {
                let routes = if v6 { st.routes6() } else { st.routes4() };
                routes.iter().any(|other| *other == route)
            })
    }

    fn cleanup_nft(&mut self) {
        if std::mem::take(&mut self.nft_table) {
            let table = self.nft_table_v4();
            let _ = run_cmd("nft", &["delete", "table", "ip", &table]);
        }
        if std::mem::take(&mut self.nft_table_v6) {
            let table = self.nft_table_v6();
            let _ = run_cmd("nft", &["delete", "table", "ip6", &table]);
        }
    }

    fn cleanup_forwarding(&mut self, owners: &ResourceOwners) {
        if let Some(old) = self.forwarding_old.take() {
            if !owners.gateway {
                let _ = std::fs::write("/proc/sys/net/ipv4/ip_forward", old);
            }
        }
        if let Some(old) = self.forwarding_v6_old.take() {
            if !owners.gateway {
                let _ = std::fs::write("/proc/sys/net/ipv6/conf/all/forwarding", old);
            }
        }
    }

    fn cleanup_redirect(&mut self, v6: bool, owners: &ResourceOwners) {
        let active = if v6 {
            std::mem::take(&mut self.redirect_default_v6)
        } else {
            std::mem::take(&mut self.redirect_default)
        };
        if !active {
            return;
        }
        let orig = if v6 {
            self.original_default_v6.take()
        } else {
            self.original_default.take()
        };
        let fallback = if v6 {
            self.fallback_default_v6.take()
        } else {
            self.fallback_default.take()
        };
        let current = self.current_default_dev(v6);
        let is_current_or_missing =
            current.is_none() || current.as_deref() == Some(self.tun.as_str());
        if !is_current_or_missing {
            return;
        }
        let pred = |st: &NetworkState| if v6 { st.redirect6 } else { st.redirect4 };
        if let Some(next) = self.newest_other_state(pred, Some(self.order)) {
            self.restore_default_to_tun(v6, &next.tun);
        } else if current.is_none() {
            if let Some(next) = self.newest_other_state(pred, None) {
                self.restore_default_to_tun(v6, &next.tun);
            } else if let Some(orig) = orig {
                let fallback = fallback.unwrap_or_default();
                self.restore_saved_default(v6, &orig, &fallback);
            }
        } else if let Some(orig) = orig {
            let fallback = fallback.unwrap_or_default();
            self.restore_saved_default(v6, &orig, &fallback);
        } else {
            let owner_redirect = if v6 {
                owners.redirect6
            } else {
                owners.redirect4
            };
            if !owner_redirect {
                let tun = self.tun.clone();
                if v6 {
                    let _ = ip(&["-6", "route", "del", "default", "dev", &tun]);
                } else {
                    let _ = ip(&["route", "del", "default", "dev", &tun]);
                }
            }
        }
    }

    fn cleanup_endpoint_route(&mut self, v6: bool) {
        let routes = if v6 {
            std::mem::take(&mut self.endpoint_routes_v6)
        } else {
            std::mem::take(&mut self.endpoint_routes)
        };
        for route in routes {
            if !self.other_active_uses_route(&route, v6) {
                if v6 {
                    let _ = ip(&["-6", "route", "del", &route]);
                } else {
                    let _ = ip(&["route", "del", &route]);
                }
            }
        }
    }

    fn cleanup_dns(&mut self) {
        if std::mem::take(&mut self.dns_systemd) {
            let _ = run_cmd("resolvectl", &["revert", &self.tun]);
        }
        if std::mem::take(&mut self.dns_replaced) {
            let backup = self.resolv_backup_path();
            let current = std::fs::read_to_string("/etc/resolv.conf").ok();
            let is_current = self.dns_server.as_deref().is_none_or(|server| {
                current.as_deref() == Some(format!("nameserver {server}\n").as_str())
            });
            if is_current {
                if let Some(next) =
                    self.newest_other_state(|st| st.dns == "resolv", Some(self.order))
                {
                    if !next.dns_server.is_empty() {
                        let _ = std::fs::write(
                            "/etc/resolv.conf",
                            format!("nameserver {}\n", next.dns_server),
                        );
                    } else if Path::new(&backup).exists() {
                        let _ = std::fs::copy(&backup, "/etc/resolv.conf");
                    }
                } else if Path::new(&backup).exists() {
                    let _ = std::fs::copy(&backup, "/etc/resolv.conf");
                }
            }
            let _ = std::fs::remove_file(&backup);
        }
    }

    pub(super) fn cleanup(&mut self) {
        let _state_lock = acquire_lock(&state_lock_path(), false).ok();
        self.cleanup_nft();
        let owners = self.other_resource_owners();
        self.cleanup_forwarding(&owners);
        self.cleanup_redirect(false, &owners);
        self.cleanup_endpoint_route(false);
        self.cleanup_redirect(true, &owners);
        self.cleanup_endpoint_route(true);
        self.cleanup_dns();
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

#[cfg(test)]
mod tests {
    use super::*;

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
                route4: "198.51.100.1/32".into(),
                ..Default::default()
            }
            .format(),
        )
        .unwrap();
        assert!(guard.other_active_uses_route_in("198.51.100.1/32", false, &run, &sys));
        assert!(!guard.other_active_uses_route_in("198.51.100.2/32", false, &run, &sys));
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
}

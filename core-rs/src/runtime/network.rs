//! Network redirection, gateway NAT and DNS/route cleanup with crash reconciliation.

use super::RuntimeConfig;
use crate::ipnet::AllowedIp;
use std::net::{IpAddr, Ipv4Addr};
use std::process::Command;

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

pub(crate) fn sanitize_ifname(tun: &str) -> String {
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
pub(super) struct NetworkGuard {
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

    pub(super) fn apply(config: &RuntimeConfig, tun: &str) -> Result<Self, String> {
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
                    guard.write_state();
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
                        guard.write_state();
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
                    guard.write_state();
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
        let dns_mode = if self.dns_systemd {
            "systemd"
        } else if self.dns_replaced {
            "resolv"
        } else {
            ""
        };
        s.push_str(&format!("dns={dns_mode}\n"));
        s.push_str(&format!(
            "fwd4={}\n",
            self.forwarding_old.clone().unwrap_or_default()
        ));
        s.push_str(&format!(
            "fwd6={}\n",
            self.forwarding_v6_old.clone().unwrap_or_default()
        ));
        s.push_str(&format!("nft4={}\n", self.nft_table as u8));
        s.push_str(&format!("nft6={}\n", self.nft_table_v6 as u8));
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
        let mut dns_mode = String::new();
        let mut fwd4 = String::new();
        let mut fwd6 = String::new();
        let mut nft4 = false;
        let mut nft6 = false;
        for line in text.lines() {
            if let Some((k, v)) = line.split_once('=') {
                match k {
                    "orig4" => orig4 = v.to_string(),
                    "route4" => route4 = v.to_string(),
                    "orig6" => orig6 = v.to_string(),
                    "route6" => route6 = v.to_string(),
                    "dns" => dns_mode = v.to_string(),
                    "fwd4" => fwd4 = v.to_string(),
                    "fwd6" => fwd6 = v.to_string(),
                    "nft4" => nft4 = v == "1",
                    "nft6" => nft6 = v == "1",
                    _ => {}
                }
            }
        }
        if nft4 {
            let table = self.nft_table_v4();
            let _ = run_cmd("nft", &["delete", "table", "ip", &table]);
        }
        if nft6 {
            let table = self.nft_table_v6();
            let _ = run_cmd("nft", &["delete", "table", "ip6", &table]);
        }
        let other_gateway = self.other_gateway_tables_present();
        if !fwd4.is_empty() && !other_gateway {
            let _ = std::fs::write("/proc/sys/net/ipv4/ip_forward", fwd4);
        }
        if !fwd6.is_empty() && !other_gateway {
            let _ = std::fs::write("/proc/sys/net/ipv6/conf/all/forwarding", fwd6);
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
        match dns_mode.as_str() {
            "systemd" => {
                let _ = run_cmd("resolvectl", &["revert", &self.tun]);
            }
            "resolv" => {
                let backup = self.resolv_backup_path();
                if std::path::Path::new(&backup).exists() {
                    let _ = std::fs::copy(&backup, "/etc/resolv.conf");
                    let _ = std::fs::remove_file(&backup);
                }
            }
            _ => {}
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

    pub(super) fn cleanup(&mut self) {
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

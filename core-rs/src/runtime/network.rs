//! Network redirection, gateway NAT and DNS/route cleanup with crash reconciliation.

mod backend;
mod commands;
mod state;

use super::paths::{ensure_runtime_dir, runtime_dir, tun_lock_path};
use super::RuntimeConfig;
use crate::ipnet::AllowedIp;
use backend::{NetworkBackend, SystemBackend};
use commands::{network_cidr, route_dev, validate_ifname};
use state::{current_starttime, NetworkState, ResourceOwners};
use std::fs::{File, OpenOptions};
use std::io::Write as _;
use std::net::IpAddr;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub(super) use super::paths::helper_socket_path;
pub(crate) use commands::sanitize_ifname;

#[derive(Debug, Clone, PartialEq, Eq)]
enum RollbackStep {
    EndpointRoute {
        v6: bool,
        route: String,
    },
    DefaultRoute {
        v6: bool,
        original: Option<String>,
        fallback: Option<String>,
    },
    NftTables {
        v4: bool,
        v6: bool,
    },
    Forwarding {
        v6: bool,
        old: String,
    },
    DnsResolv {
        backup: String,
        server: String,
        had_backup: bool,
    },
    DnsSystemd,
}

impl RollbackStep {
    fn op_name(&self) -> &'static str {
        match self {
            RollbackStep::EndpointRoute { v6, .. } => {
                if *v6 {
                    "rollback_endpoint_route_v6"
                } else {
                    "rollback_endpoint_route_v4"
                }
            }
            RollbackStep::DefaultRoute { v6, .. } => {
                if *v6 {
                    "rollback_default_route_v6"
                } else {
                    "rollback_default_route_v4"
                }
            }
            RollbackStep::NftTables { .. } => "rollback_nft",
            RollbackStep::Forwarding { .. } => "rollback_forwarding",
            RollbackStep::DnsResolv { .. } => "rollback_resolv_dns",
            RollbackStep::DnsSystemd => "rollback_systemd_dns",
        }
    }
}

/// Network redirection/gateway setup with RAII cleanup on drop.
pub(super) struct NetworkGuard {
    tun: String,
    backend: Arc<dyn NetworkBackend>,
    run_dir: String,
    sysfs_net: PathBuf,
    resolv_conf: String,
    ipv4_forward_path: String,
    ipv6_forward_path: String,
    journal: Vec<RollbackStep>,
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
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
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

fn write_state_file_at(path: &str, contents: &str) -> Result<(), String> {
    use std::sync::atomic::{AtomicU64, Ordering};
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "write network state {path}: refusing to replace a symlink"
            ));
        }
    }
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = format!("{path}.tmp.{}.{}", std::process::id(), seq);
    let write_result = (|| -> std::io::Result<()> {
        let mut f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&tmp)?;
        f.write_all(contents.as_bytes())?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)?;
        // Best-effort parent directory fsync so the rename is durable across
        // a power loss, matching persisted peer-state writes.
        if let Some(parent) = Path::new(path).parent() {
            if let Ok(dir) = std::fs::File::open(parent) {
                let _ = dir.sync_all();
            }
        }
        Ok(())
    })();
    if let Err(e) = write_result {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("write network state {path}: {e}"));
    }
    Ok(())
}

fn nft_delete_table_at(
    backend: &dyn NetworkBackend,
    family: &str,
    table: &str,
) -> Result<(), String> {
    match backend.run_cmd("nft", &["delete", "table", family, table]) {
        Ok(_) => Ok(()),
        // Retrying reconciliation after a partial failure must be idempotent:
        // a table that is already gone counts as success.
        Err(e)
            if e.contains("No such file or directory")
                || e.contains("does not exist")
                || e.contains("No such file") =>
        {
            Ok(())
        }
        Err(e) => Err(e),
    }
}

fn log_cleanup_failure(op: &str, err: &str) {
    super::log::event(
        "warn",
        "network_cleanup_failed",
        &format!(
            "\"op\":\"{}\",\"error\":\"{}\"",
            super::log::json_escape(op),
            super::log::json_escape(err)
        ),
    );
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
        Self::new_with_env(
            tun,
            Arc::new(SystemBackend),
            runtime_dir(),
            PathBuf::from("/sys/class/net"),
            "/etc/resolv.conf".to_string(),
            "/proc/sys/net/ipv4/ip_forward".to_string(),
            "/proc/sys/net/ipv6/conf/all/forwarding".to_string(),
        )
    }

    fn new_with_env(
        tun: &str,
        backend: Arc<dyn NetworkBackend>,
        run_dir: String,
        sysfs_net: PathBuf,
        resolv_conf: String,
        ipv4_forward_path: String,
        ipv6_forward_path: String,
    ) -> Self {
        Self {
            tun: tun.to_string(),
            backend,
            run_dir,
            sysfs_net,
            resolv_conf,
            ipv4_forward_path,
            ipv6_forward_path,
            journal: Vec::new(),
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
            self.run_dir,
            sanitize_ifname(&self.tun)
        )
    }

    fn state_lock_path(&self) -> String {
        format!("{}/wg-rs-net-state.lock", self.run_dir)
    }

    fn resolv_backup_path(&self) -> String {
        format!(
            "{}/wg-rs-resolv-backup-{}",
            self.run_dir,
            sanitize_ifname(&self.tun)
        )
    }

    fn route_exists_checked(&self, prefix: &str, v6: bool) -> Result<bool, String> {
        let args: Vec<&str> = if v6 {
            vec!["-6", "route", "list", "exact", prefix]
        } else {
            vec!["route", "list", "exact", prefix]
        };
        self.backend.ip(&args).map(|out| !out.trim().is_empty())
    }

    fn route_exists(&self, prefix: &str, v6: bool) -> bool {
        self.route_exists_checked(prefix, v6).unwrap_or(false)
    }

    fn nft_table_v4(&self) -> String {
        format!("wg_rs_nat_{}", sanitize_ifname(&self.tun))
    }

    fn nft_table_v6(&self) -> String {
        format!("wg_rs_nat6_{}", sanitize_ifname(&self.tun))
    }

    fn validate_config(config: &RuntimeConfig) -> Result<(), String> {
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
        Ok(())
    }

    pub(super) fn apply(config: &RuntimeConfig, tun: &str, tun_lock: File) -> Result<Self, String> {
        Self::validate_config(config)?;
        let mut guard = Self::new(tun);
        ensure_runtime_dir()?;
        // Serialize global state mutations. The per-TUN lock was acquired by
        // the caller before selecting primary vs secondary-helper role.
        let _state_lock = acquire_lock(&guard.state_lock_path(), false)?;
        guard.tun_lock = Some(tun_lock);
        // Reconcile stale state from a previous crashed run (SIGKILL) before touching routes.
        guard.reconcile_stale_state()?;
        guard.order = guard.next_order();
        guard.apply_mutations(config, tun)?;
        Ok(guard)
    }

    #[cfg(test)]
    fn apply_fake(
        config: &RuntimeConfig,
        tun: &str,
        backend: Arc<dyn NetworkBackend>,
        run_dir: &str,
    ) -> Result<Self, String> {
        Self::validate_config(config)?;
        let mut guard = Self::new_with_env(
            tun,
            backend,
            run_dir.to_string(),
            PathBuf::from(run_dir).join("sys"),
            "/etc/resolv.conf".to_string(),
            "/proc/sys/net/ipv4/ip_forward".to_string(),
            "/proc/sys/net/ipv6/conf/all/forwarding".to_string(),
        );
        guard.order = guard.next_order();
        guard.apply_mutations(config, tun)?;
        Ok(guard)
    }

    #[cfg(test)]
    fn reconcile_fake(
        tun: &str,
        backend: Arc<dyn NetworkBackend>,
        run_dir: &str,
    ) -> Result<Self, String> {
        let mut guard = Self::new_with_env(
            tun,
            backend,
            run_dir.to_string(),
            PathBuf::from(run_dir).join("sys"),
            "/etc/resolv.conf".to_string(),
            "/proc/sys/net/ipv4/ip_forward".to_string(),
            "/proc/sys/net/ipv6/conf/all/forwarding".to_string(),
        );
        guard.order = guard.next_order();
        guard.reconcile_stale_state()?;
        Ok(guard)
    }

    fn apply_mutations(&mut self, config: &RuntimeConfig, tun: &str) -> Result<(), String> {
        let result = (|| -> Result<(), String> {
            if config.address.is_some() || config.address6.is_some() {
                if let Some(addr) = &config.address {
                    let addr = addr.trim();
                    if addr.is_empty() {
                        return Err("empty --address".to_string());
                    }
                    AllowedIp::parse(addr)
                        .map_err(|e| format!("invalid --address {addr:?}: {e}"))?;
                    self.backend.ip(&["addr", "add", addr, "dev", tun])?;
                }
                if let Some(addr6) = &config.address6 {
                    let addr6 = addr6.trim();
                    if addr6.is_empty() {
                        return Err("empty --address6".to_string());
                    }
                    AllowedIp::parse(addr6)
                        .map_err(|e| format!("invalid --address6 {addr6:?}: {e}"))?;
                    self.backend.ip(&["-6", "addr", "add", addr6, "dev", tun])?;
                }
                let mtu = config.mtu.unwrap_or(1420).to_string();
                self.backend.ip(&["link", "set", "dev", tun, "mtu", &mtu])?;
                self.backend.ip(&["link", "set", "dev", tun, "up"])?;
            }

            if let Some(dns) = config.dns {
                let systemd_resolved = self.backend.is_dir("/run/systemd/resolve")
                    && self
                        .backend
                        .run_cmd("resolvectl", &["dns", tun, &dns.to_string()])
                        .is_ok();
                if systemd_resolved {
                    if let Err(e) = self.backend.run_cmd("resolvectl", &["domain", tun, "~."]) {
                        log_cleanup_failure("resolvectl_domain", &e);
                    }
                    self.dns_systemd = true;
                    self.journal.push(RollbackStep::DnsSystemd);
                } else {
                    let backup = self.resolv_backup_path();
                    let inherited_backup = self
                        .newest_other_state(|st| st.dns == "resolv", Some(self.order))
                        .map(|st| {
                            format!(
                                "{}/wg-rs-resolv-backup-{}",
                                self.run_dir,
                                sanitize_ifname(&st.tun)
                            )
                        })
                        .filter(|p| self.backend.path_exists(p));
                    if let Some(src) = inherited_backup {
                        self.backend.copy_file(&src, &backup)?;
                    } else if self.backend.path_exists(&self.resolv_conf) {
                        self.backend.copy_file(&self.resolv_conf, &backup)?;
                    }
                    let contents = format!("nameserver {dns}\n");
                    if let Err(e) = self.backend.write_file(&self.resolv_conf, &contents) {
                        let _ = self.backend.remove_file(&backup);
                        return Err(format!("write /etc/resolv.conf: {e}"));
                    }
                    let had_backup = self.backend.path_exists(&backup);
                    self.dns_replaced = true;
                    self.dns_server = Some(dns.to_string());
                    self.journal.push(RollbackStep::DnsResolv {
                        backup,
                        server: dns.to_string(),
                        had_backup,
                    });
                }
                self.write_state()?;
            }

            if config.redirect_gateway {
                // Preserve an endpoint route through the original uplink before replacing default.
                let default_out = self.backend.ip(&["-4", "route", "show", "default"])?;
                let original_line = default_out
                    .lines()
                    .map(str::trim)
                    .find(|l| !l.is_empty())
                    .map(|s| s.to_string());
                self.original_default = original_line.clone();
                let original_base = original_line
                    .as_deref()
                    .map(|line| self.resolve_default_base(line, false, 0));
                self.fallback_default = original_base.clone();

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
                            if self.route_exists(&route, false) {
                                // Share ownership if another managed instance added
                                // this exact route; otherwise leave a pre-existing
                                // host route untouched.
                                if self.other_active_uses_route(&route, false) {
                                    self.endpoint_routes.push(route.clone());
                                    self.journal
                                        .push(RollbackStep::EndpointRoute { v6: false, route });
                                    self.write_state()?;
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
                            self.backend.ip(&args)?;
                            self.endpoint_routes.push(route.clone());
                            self.journal
                                .push(RollbackStep::EndpointRoute { v6: false, route });
                            self.write_state()?;
                        }
                    }
                }

                let tun_arg = tun.to_string();
                self.backend
                    .ip(&["route", "replace", "default", "dev", &tun_arg])?;
                self.redirect_default = true;
                self.journal.push(RollbackStep::DefaultRoute {
                    v6: false,
                    original: self.original_default.clone(),
                    fallback: self.fallback_default.clone(),
                });
                self.write_state()?;

                if config.address6.is_some() {
                    let out6 = self.backend.ip(&["-6", "route", "show", "default"])?;
                    let orig6 = out6
                        .lines()
                        .map(str::trim)
                        .find(|l| !l.is_empty())
                        .map(|s| s.to_string());
                    self.original_default_v6 = orig6.clone();
                    let orig6_base = orig6
                        .as_deref()
                        .map(|line| self.resolve_default_base(line, true, 0));
                    self.fallback_default_v6 = orig6_base.clone();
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
                                if self.route_exists(&route, true) {
                                    if self.other_active_uses_route(&route, true) {
                                        self.endpoint_routes_v6.push(route.clone());
                                        self.journal
                                            .push(RollbackStep::EndpointRoute { v6: true, route });
                                        self.write_state()?;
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
                                self.backend.ip(&args)?;
                                self.endpoint_routes_v6.push(route.clone());
                                self.journal
                                    .push(RollbackStep::EndpointRoute { v6: true, route });
                                self.write_state()?;
                            }
                        }
                    }
                    self.backend
                        .ip(&["-6", "route", "replace", "default", "dev", &tun_arg])?;
                    self.redirect_default_v6 = true;
                    self.journal.push(RollbackStep::DefaultRoute {
                        v6: true,
                        original: self.original_default_v6.clone(),
                        fallback: self.fallback_default_v6.clone(),
                    });
                    self.write_state()?;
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
                let old_fwd = self
                    .backend
                    .read_file(&self.ipv4_forward_path)
                    .unwrap_or_else(|_| "0".to_string())
                    .trim()
                    .to_string();
                if old_fwd != "1" {
                    self.backend.write_file(&self.ipv4_forward_path, "1")?;
                    self.forwarding_old = Some(old_fwd.clone());
                    self.journal.push(RollbackStep::Forwarding {
                        v6: false,
                        old: old_fwd,
                    });
                    self.write_state()?;
                } else if let Some(orig) = self.inherited_forwarding(false) {
                    // Another gateway enabled forwarding before us; inherit its
                    // original value so the last gateway can restore it.
                    self.forwarding_old = Some(orig.clone());
                    self.journal.push(RollbackStep::Forwarding {
                        v6: false,
                        old: orig,
                    });
                    self.write_state()?;
                }

                let defaults = self.backend.ip(&["-4", "route", "show", "default"])?;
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
                let table4 = self.nft_table_v4();
                let table6 = self.nft_table_v6();
                let _ = self
                    .backend
                    .run_cmd("nft", &["delete", "table", "ip", &table4]);
                let mut script = format!(
                    "table ip {table4} {{\n  chain postrouting {{\n    type nat hook postrouting priority srcnat; policy accept;\n    ip saddr {overlay_network} oifname \"{egress_iface}\" masquerade\n  }}\n}}\n"
                );
                let mut has_v6_table = false;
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
                    let old_fwd6 = self
                        .backend
                        .read_file(&self.ipv6_forward_path)
                        .unwrap_or_else(|_| "0".to_string())
                        .trim()
                        .to_string();
                    if old_fwd6 != "1" {
                        self.backend.write_file(&self.ipv6_forward_path, "1")?;
                        self.forwarding_v6_old = Some(old_fwd6.clone());
                        self.journal.push(RollbackStep::Forwarding {
                            v6: true,
                            old: old_fwd6,
                        });
                        self.write_state()?;
                    } else if let Some(orig) = self.inherited_forwarding(true) {
                        self.forwarding_v6_old = Some(orig.clone());
                        self.journal.push(RollbackStep::Forwarding {
                            v6: true,
                            old: orig,
                        });
                        self.write_state()?;
                    }
                    let out6 = self.backend.ip(&["-6", "route", "show", "default"])?;
                    if let Some(egress6) = out6
                        .lines()
                        .filter_map(route_dev)
                        .find(|d| *d != tun && !d.starts_with("wg"))
                    {
                        validate_ifname(egress6)?;
                        script.push_str(&format!(
                            "table ip6 {table6} {{\n  chain postrouting {{\n    type nat hook postrouting priority srcnat; policy accept;\n    ip6 saddr {overlay_v6} oifname \"{egress6}\" masquerade\n  }}\n}}\n"
                        ));
                        has_v6_table = true;
                    }
                }
                let _ = self
                    .backend
                    .run_cmd("nft", &["delete", "table", "ip6", &table6]);
                self.backend.nft_stdin(&script)?;
                self.nft_table = true;
                self.nft_table_v6 = has_v6_table;
                self.journal.push(RollbackStep::NftTables {
                    v4: true,
                    v6: has_v6_table,
                });
                self.write_state()?;
            }

            Ok(())
        })();
        if let Err(e) = result {
            return Err(match self.rollback_all() {
                Ok(()) => e,
                Err(rollback_err) => format!("{e}; rollback failed: {rollback_err}"),
            });
        }
        Ok(())
    }

    fn write_state(&mut self) -> Result<(), String> {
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
        write_state_file_at(&path, &state.format())?;
        self.state_file = Some(path);
        Ok(())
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
        let mut errors: Vec<String> = Vec::new();
        let mut record = |op: &str, res: Result<(), String>| {
            if let Err(e) = res {
                log_cleanup_failure(op, &e);
                errors.push(format!("{op}: {e}"));
            }
        };

        if state.nft4 {
            let table = self.nft_table_v4();
            record(
                "reconcile_nft_v4",
                nft_delete_table_at(&*self.backend, "ip", &table),
            );
        }
        if state.nft6 {
            let table = self.nft_table_v6();
            record(
                "reconcile_nft_v6",
                nft_delete_table_at(&*self.backend, "ip6", &table),
            );
        }
        let owners = self.other_resource_owners();
        if !owners.gateway {
            if !state.fwd4.is_empty() {
                record(
                    "reconcile_ip_forward",
                    self.backend
                        .write_file(&self.ipv4_forward_path, &state.fwd4),
                );
            }
            if !state.fwd6.is_empty() {
                record(
                    "reconcile_ipv6_forwarding",
                    self.backend
                        .write_file(&self.ipv6_forward_path, &state.fwd6),
                );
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
                let restored =
                    if let Some(next) = self.newest_other_state(|st| st.redirect4, max_order) {
                        self.restore_default_to_tun(false, &next.tun)
                    } else {
                        self.restore_saved_default(false, &state.orig4, &state.fallback4)
                    };
                record("reconcile_default_v4", restored);
            }
        }
        if !state.orig6.is_empty() {
            let current = self.current_default_dev(true);
            let should_restore =
                current.is_none() || current.as_deref() == Some(state.tun.as_str());
            if should_restore {
                let restored =
                    if let Some(next) = self.newest_other_state(|st| st.redirect6, max_order) {
                        self.restore_default_to_tun(true, &next.tun)
                    } else {
                        self.restore_saved_default(true, &state.orig6, &state.fallback6)
                    };
                record("reconcile_default_v6", restored);
            }
        }
        if state.dns == "resolv" {
            let backup = self.resolv_backup_path();
            let current = self.backend.read_file(&self.resolv_conf).ok();
            let is_current = if state.dns_server.is_empty() {
                true
            } else {
                current.as_deref() == Some(format!("nameserver {}\n", state.dns_server).as_str())
            };
            let mut restore_ok = true;
            if is_current {
                let result = if let Some(next) =
                    self.newest_other_state(|st| st.dns == "resolv", max_order)
                {
                    if !next.dns_server.is_empty() {
                        self.backend.write_file(
                            &self.resolv_conf,
                            &format!("nameserver {}\n", next.dns_server),
                        )
                    } else if self.backend.path_exists(&backup) {
                        self.backend.copy_file(&backup, &self.resolv_conf)
                    } else {
                        Ok(())
                    }
                } else if self.backend.path_exists(&backup) {
                    self.backend.copy_file(&backup, &self.resolv_conf)
                } else {
                    Ok(())
                };
                if let Err(e) = result {
                    restore_ok = false;
                    record("reconcile_dns", Err(e));
                }
            }
            // Keep the backup for a retry when the restore itself failed.
            if restore_ok {
                record("reconcile_dns_backup", self.backend.remove_file(&backup));
            }
        }
        // Endpoint host routes are only removed when they still exist and no
        // other live instance shares them. Checking first makes retries
        // idempotent after a partial failure.
        for route in state.routes4() {
            match self.route_exists_checked(route, false) {
                Ok(true) => {
                    if !self.other_active_uses_route(route, false) {
                        record(
                            "reconcile_endpoint_route_v4",
                            self.backend.ip(&["route", "del", route]).map(|_| ()),
                        );
                    }
                }
                Ok(false) => {}
                Err(e) => record("reconcile_endpoint_route_v4", Err(e)),
            }
        }
        for route in state.routes6() {
            match self.route_exists_checked(route, true) {
                Ok(true) => {
                    if !self.other_active_uses_route(route, true) {
                        record(
                            "reconcile_endpoint_route_v6",
                            self.backend.ip(&["-6", "route", "del", route]).map(|_| ()),
                        );
                    }
                }
                Ok(false) => {}
                Err(e) => record("reconcile_endpoint_route_v6", Err(e)),
            }
        }
        if state.dns == "systemd" {
            record(
                "reconcile_resolvectl",
                self.backend
                    .run_cmd("resolvectl", &["revert", &self.tun])
                    .map(|_| ()),
            );
        }
        if !errors.is_empty() {
            return Err(format!(
                "reconcile stale state {path} incomplete (state preserved): {}",
                errors.join("; ")
            ));
        }
        if let Err(e) = std::fs::remove_file(&path) {
            if e.kind() != std::io::ErrorKind::NotFound {
                let msg = format!("remove reconciled state {path}: {e}");
                log_cleanup_failure("reconcile_state_remove", &msg);
                return Err(msg);
            }
        }
        Ok(())
    }

    fn next_order(&self) -> u64 {
        self.active_other_states_in(&PathBuf::from(&self.run_dir), &self.sysfs_net)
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
            &PathBuf::from(&self.run_dir),
            &self.sysfs_net,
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
        let out = self.backend.ip(args).ok()?;
        out.lines().find_map(route_dev).map(str::to_string)
    }

    fn restore_default_line(&self, v6: bool, line: &str) -> Result<(), String> {
        if line.is_empty() {
            return Ok(());
        }
        let toks: Vec<&str> = line.split_whitespace().collect();
        let mut args: Vec<&str> = if v6 {
            vec!["-6", "route", "replace"]
        } else {
            vec!["route", "replace"]
        };
        args.extend(toks);
        self.backend.ip(&args).map(|_| ())
    }

    fn restore_default_to_tun(&self, v6: bool, tun: &str) -> Result<(), String> {
        if v6 {
            self.backend
                .ip(&["-6", "route", "replace", "default", "dev", tun])
                .map(|_| ())
        } else {
            self.backend
                .ip(&["route", "replace", "default", "dev", tun])
                .map(|_| ())
        }
    }

    fn restore_saved_default(&self, v6: bool, orig: &str, fallback: &str) -> Result<(), String> {
        let line = self.select_restore_default(orig, fallback, v6);
        self.restore_default_line(v6, &line)
    }

    fn other_resource_owners(&self) -> ResourceOwners {
        self.other_resource_owners_in(&PathBuf::from(&self.run_dir), &self.sysfs_net)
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
        let dev_exists = route_dev(orig)
            .map(|dev| self.sysfs_net.join(dev).exists())
            .unwrap_or(false);
        if dev_exists {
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
        let states = self.active_other_states_in(&PathBuf::from(&self.run_dir), &self.sysfs_net);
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
        self.other_active_uses_route_in(route, v6, &PathBuf::from(&self.run_dir), &self.sysfs_net)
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

    fn rollback_default_route(
        &self,
        v6: bool,
        orig: Option<&str>,
        fallback: Option<&str>,
        owners: &ResourceOwners,
    ) -> Result<(), String> {
        let current = self.current_default_dev(v6);
        let is_current_or_missing =
            current.is_none() || current.as_deref() == Some(self.tun.as_str());
        if !is_current_or_missing {
            return Ok(());
        }
        let pred = |st: &NetworkState| if v6 { st.redirect6 } else { st.redirect4 };
        if let Some(next) = self.newest_other_state(pred, Some(self.order)) {
            self.restore_default_to_tun(v6, &next.tun)
        } else if current.is_none() {
            if let Some(next) = self.newest_other_state(pred, None) {
                self.restore_default_to_tun(v6, &next.tun)
            } else if let Some(orig) = orig {
                self.restore_saved_default(v6, orig, fallback.unwrap_or_default())
            } else {
                Ok(())
            }
        } else if let Some(orig) = orig {
            self.restore_saved_default(v6, orig, fallback.unwrap_or_default())
        } else {
            let owner_redirect = if v6 {
                owners.redirect6
            } else {
                owners.redirect4
            };
            if owner_redirect {
                Ok(())
            } else if v6 {
                self.backend
                    .ip(&["-6", "route", "del", "default", "dev", &self.tun])
                    .map(|_| ())
            } else {
                self.backend
                    .ip(&["route", "del", "default", "dev", &self.tun])
                    .map(|_| ())
            }
        }
    }

    fn rollback_dns_resolv(
        &self,
        backup: &str,
        server: &str,
        had_backup: bool,
    ) -> Result<(), String> {
        let current = self.backend.read_file(&self.resolv_conf).ok();
        let is_current = current.as_deref() == Some(format!("nameserver {server}\n").as_str());
        if is_current {
            if let Some(next) = self.newest_other_state(|st| st.dns == "resolv", Some(self.order)) {
                if !next.dns_server.is_empty() {
                    self.backend.write_file(
                        &self.resolv_conf,
                        &format!("nameserver {}\n", next.dns_server),
                    )?;
                } else if had_backup && self.backend.path_exists(backup) {
                    self.backend.copy_file(backup, &self.resolv_conf)?;
                }
            } else if had_backup && self.backend.path_exists(backup) {
                self.backend.copy_file(backup, &self.resolv_conf)?;
            } else if !had_backup {
                self.backend.remove_file(&self.resolv_conf)?;
            }
        }
        self.backend.remove_file(backup)
    }

    fn rollback_one(&self, step: &RollbackStep, owners: &ResourceOwners) -> Result<(), String> {
        match step {
            RollbackStep::EndpointRoute { v6, route } => {
                if self.other_active_uses_route(route, *v6) {
                    return Ok(());
                }
                if *v6 {
                    self.backend.ip(&["-6", "route", "del", route]).map(|_| ())
                } else {
                    self.backend.ip(&["route", "del", route]).map(|_| ())
                }
            }
            RollbackStep::DefaultRoute {
                v6,
                original,
                fallback,
            } => self.rollback_default_route(*v6, original.as_deref(), fallback.as_deref(), owners),
            RollbackStep::NftTables { v4, v6 } => {
                let mut errors: Vec<String> = Vec::new();
                if *v4 {
                    let table = self.nft_table_v4();
                    if let Err(e) = nft_delete_table_at(&*self.backend, "ip", &table) {
                        errors.push(e);
                    }
                }
                if *v6 {
                    let table = self.nft_table_v6();
                    if let Err(e) = nft_delete_table_at(&*self.backend, "ip6", &table) {
                        errors.push(e);
                    }
                }
                if errors.is_empty() {
                    Ok(())
                } else {
                    Err(errors.join("; "))
                }
            }
            RollbackStep::Forwarding { v6, old } => {
                if owners.gateway {
                    return Ok(());
                }
                let path = if *v6 {
                    &self.ipv6_forward_path
                } else {
                    &self.ipv4_forward_path
                };
                self.backend.write_file(path, old)
            }
            RollbackStep::DnsResolv {
                backup,
                server,
                had_backup,
            } => self.rollback_dns_resolv(backup, server, *had_backup),
            RollbackStep::DnsSystemd => self
                .backend
                .run_cmd("resolvectl", &["revert", &self.tun])
                .map(|_| ()),
        }
    }

    fn rollback_all(&mut self) -> Result<(), String> {
        let steps = std::mem::take(&mut self.journal);
        if steps.is_empty() {
            if let Some(state) = self.state_file.take() {
                if let Err(e) = std::fs::remove_file(&state) {
                    if e.kind() != std::io::ErrorKind::NotFound {
                        log_cleanup_failure("state_remove", &e.to_string());
                    }
                }
            }
            return Ok(());
        }
        let owners = self.other_resource_owners();
        let mut failed = Vec::new();
        let mut errors = Vec::new();
        for step in steps.into_iter().rev() {
            if let Err(e) = self.rollback_one(&step, &owners) {
                log_cleanup_failure(step.op_name(), &e);
                errors.push(format!("{}: {e}", step.op_name()));
                failed.push(step);
            }
        }
        if failed.is_empty() {
            if let Some(state) = self.state_file.take() {
                if let Err(e) = std::fs::remove_file(&state) {
                    if e.kind() != std::io::ErrorKind::NotFound {
                        let msg = format!("remove network state {state}: {e}");
                        log_cleanup_failure("state_remove", &msg);
                        return Err(msg);
                    }
                }
            }
            Ok(())
        } else {
            failed.reverse();
            self.journal = failed;
            Err(errors.join("; "))
        }
    }

    pub(super) fn cleanup(&mut self) {
        let _state_lock = acquire_lock(&self.state_lock_path(), false).ok();
        if let Err(e) = self.rollback_all() {
            log_cleanup_failure("rollback_incomplete", &e);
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
    use std::os::unix::fs::PermissionsExt;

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

    #[test]
    fn lock_and_state_writes_refuse_symlinks() {
        use std::os::unix::fs::symlink;
        let base = std::env::temp_dir().join(format!("wg-net-symlink-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir(&base).unwrap();
        let target = base.join("target");
        std::fs::write(&target, b"do-not-touch").unwrap();
        let lock_link = base.join("lock-link");
        symlink(&target, &lock_link).unwrap();
        let err = acquire_lock_io(lock_link.to_str().unwrap(), false).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ELOOP));
        let state_link = base.join("state-link");
        symlink(&target, &state_link).unwrap();
        let err = write_state_file_at(state_link.to_str().unwrap(), "pid=1\n").unwrap_err();
        assert!(err.contains("network state"), "unexpected error: {err}");
        assert_eq!(std::fs::read(&target).unwrap(), b"do-not-touch");
        // Regular write succeeds with mode 0600.
        let state_path = base.join("state");
        write_state_file_at(state_path.to_str().unwrap(), "pid=1\n").unwrap();
        let meta = std::fs::metadata(&state_path).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::read_to_string(&state_path).unwrap(), "pid=1\n");
        let _ = std::fs::remove_dir_all(&base);
    }

    static FAKE_RUN_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    fn fake_run_dir(label: &str) -> String {
        let seq = FAKE_RUN_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("wg-net-txn-{label}-{}-{seq}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.to_string_lossy().to_string()
    }

    fn fake_config(
        redirect: bool,
        gateway: bool,
        dns: Option<IpAddr>,
        endpoint: Option<std::net::SocketAddr>,
    ) -> RuntimeConfig {
        RuntimeConfig {
            private_key: [1u8; 32],
            listen: "127.0.0.1:0".parse().unwrap(),
            tun_name: "wgtest".to_string(),
            peers: vec![crate::runtime::RuntimePeer {
                public_key: [2u8; 32],
                preshared_key: None,
                endpoint,
                allowed_ips: vec![AllowedIp::parse("10.99.0.0/24").unwrap()],
                persistent_keepalive_secs: None,
            }],
            under_load: false,
            address: Some("10.99.0.1/24".to_string()),
            address6: None,
            mtu: None,
            dns,
            redirect_gateway: redirect,
            gateway,
            workers: 1,
            auto_under_load: true,
            uapi_path: None,
        }
    }

    #[test]
    fn transactional_redirect_failure_rolls_back_endpoint_route_and_state() {
        use backend::FakeBackend;
        let run = fake_run_dir("redirect");
        let fake = Arc::new(FakeBackend::new());
        let cfg = fake_config(
            true,
            false,
            None,
            Some("198.51.100.1:51820".parse().unwrap()),
        );
        fake.set_failure("ip route replace default", true);
        let err = NetworkGuard::apply_fake(&cfg, "wgT1", fake.clone(), &run)
            .err()
            .expect("apply must fail");
        assert!(err.contains("injected failure"), "unexpected err: {err}");
        assert!(!err.contains("rollback failed"), "unexpected err: {err}");
        let cmds = fake.commands();
        let add = cmds
            .iter()
            .position(|c| c == "ip route add 198.51.100.1/32 via 192.0.2.1 dev eth0")
            .expect("endpoint route add missing");
        let del = cmds
            .iter()
            .position(|c| c == "ip route del 198.51.100.1/32")
            .expect("rollback endpoint route delete missing");
        assert!(del > add, "rollback must delete route after adding it");
        assert!(
            !Path::new(&run).join("wg-rs-net-state-wgT1").exists(),
            "state file must be removed after successful rollback"
        );
        let _ = std::fs::remove_dir_all(&run);
    }

    #[test]
    fn failed_rollback_preserves_state_file_for_reconciliation() {
        use backend::FakeBackend;
        let run = fake_run_dir("rollback-fail");
        let fake = Arc::new(FakeBackend::new());
        let cfg = fake_config(
            true,
            false,
            None,
            Some("198.51.100.1:51820".parse().unwrap()),
        );
        fake.set_failure("ip route replace default", true);
        fake.add_failure("ip route del 198.51.100.1/32", false);
        let err = NetworkGuard::apply_fake(&cfg, "wgT2", fake.clone(), &run)
            .err()
            .expect("apply must fail");
        assert!(err.contains("rollback failed"), "unexpected err: {err}");
        let state = Path::new(&run).join("wg-rs-net-state-wgT2");
        assert!(
            state.exists(),
            "failed rollback must keep state for next-start reconciliation"
        );
        let text = std::fs::read_to_string(&state).unwrap();
        assert!(text.contains("route4=198.51.100.1/32"), "state={text}");
        fake.clear_failure();
        let _ = std::fs::remove_dir_all(&run);
    }

    #[test]
    fn gateway_failure_rolls_back_forwarding_and_removes_state() {
        use backend::FakeBackend;
        let run = fake_run_dir("gateway");
        let fake = Arc::new(FakeBackend::new());
        fake.files
            .lock()
            .unwrap()
            .insert("/proc/sys/net/ipv4/ip_forward".to_string(), "0".to_string());
        let cfg = fake_config(false, true, None, None);
        fake.set_failure("nft -f -", true);
        let err = NetworkGuard::apply_fake(&cfg, "wgT3", fake.clone(), &run)
            .err()
            .expect("apply must fail");
        assert!(err.contains("injected failure"), "unexpected err: {err}");
        assert_eq!(
            fake.files
                .lock()
                .unwrap()
                .get("/proc/sys/net/ipv4/ip_forward")
                .map(String::as_str),
            Some("0"),
            "forwarding sysctl must be restored"
        );
        let cmds = fake.commands();
        let writes = cmds
            .iter()
            .filter(|c| *c == "write /proc/sys/net/ipv4/ip_forward")
            .count();
        assert!(
            writes >= 2,
            "expected enable + restore writes, got {cmds:?}"
        );
        assert!(!Path::new(&run).join("wg-rs-net-state-wgT3").exists());
        let _ = std::fs::remove_dir_all(&run);
    }

    #[test]
    fn dns_failure_after_apply_restores_resolv_conf_and_removes_backup() {
        use backend::FakeBackend;
        let run = fake_run_dir("dns-rollback");
        let fake = Arc::new(FakeBackend::new());
        fake.files.lock().unwrap().insert(
            "/etc/resolv.conf".to_string(),
            "nameserver 192.0.2.1\n".to_string(),
        );
        let cfg = fake_config(true, false, Some("1.1.1.1".parse().unwrap()), None);
        fake.set_failure("ip route replace default", true);
        let err = NetworkGuard::apply_fake(&cfg, "wgT4", fake.clone(), &run)
            .err()
            .expect("apply must fail");
        assert!(err.contains("injected failure"), "unexpected err: {err}");
        let files = fake.files.lock().unwrap();
        assert_eq!(
            files.get("/etc/resolv.conf").map(String::as_str),
            Some("nameserver 192.0.2.1\n")
        );
        assert!(
            !files.keys().any(|k| k.contains("wg-rs-resolv-backup-wgT4")),
            "backup file must be removed after rollback"
        );
        assert!(!Path::new(&run).join("wg-rs-net-state-wgT4").exists());
        let _ = std::fs::remove_dir_all(&run);
    }

    #[test]
    fn resolv_conf_write_failure_cleans_backup_and_preserves_state() {
        use backend::FakeBackend;
        let run = fake_run_dir("dns-write-fail");
        let fake = Arc::new(FakeBackend::new());
        fake.files.lock().unwrap().insert(
            "/etc/resolv.conf".to_string(),
            "nameserver 192.0.2.1\n".to_string(),
        );
        let cfg = fake_config(false, false, Some("1.1.1.1".parse().unwrap()), None);
        fake.set_failure("write /etc/resolv.conf", true);
        let err = NetworkGuard::apply_fake(&cfg, "wgT5", fake.clone(), &run)
            .err()
            .expect("apply must fail");
        assert!(
            err.contains("write /etc/resolv.conf"),
            "unexpected err: {err}"
        );
        let files = fake.files.lock().unwrap();
        assert_eq!(
            files.get("/etc/resolv.conf").map(String::as_str),
            Some("nameserver 192.0.2.1\n")
        );
        assert!(!files.keys().any(|k| k.contains("wg-rs-resolv-backup-wgT5")));
        assert!(!Path::new(&run).join("wg-rs-net-state-wgT5").exists());
        let _ = std::fs::remove_dir_all(&run);
    }

    #[test]
    fn resolv_conf_absent_before_apply_is_removed_on_rollback() {
        use backend::FakeBackend;
        let run = fake_run_dir("dns-absent");
        let fake = Arc::new(FakeBackend::new());
        let cfg = fake_config(true, false, Some("1.1.1.1".parse().unwrap()), None);
        fake.set_failure("ip route replace default", true);
        let err = NetworkGuard::apply_fake(&cfg, "wgT7", fake.clone(), &run)
            .err()
            .expect("apply must fail");
        assert!(err.contains("injected failure"), "unexpected err: {err}");
        assert!(!fake.files.lock().unwrap().contains_key("/etc/resolv.conf"));
        let _ = std::fs::remove_dir_all(&run);
    }

    fn stale_state(tun: &str) -> NetworkState {
        NetworkState {
            pid: 4_000_000,
            starttime: 0,
            tun: tun.to_string(),
            orig4: "default via 192.0.2.1 dev eth0".to_string(),
            fallback4: "default via 192.0.2.1 dev eth0".to_string(),
            route4: "198.51.100.1/32".to_string(),
            orig6: "default via fe80::1 dev eth0".to_string(),
            fallback6: "default via fe80::1 dev eth0".to_string(),
            route6: "2001:db8::1/128".to_string(),
            dns: "resolv".to_string(),
            dns_server: "1.1.1.1".to_string(),
            fwd4: "0".to_string(),
            fwd6: "0".to_string(),
            nft4: true,
            nft6: true,
            redirect4: true,
            redirect6: true,
            order: 10,
        }
    }

    fn state_path_for(run: &str, tun: &str) -> std::path::PathBuf {
        Path::new(run).join(format!("wg-rs-net-state-{}", sanitize_ifname(tun)))
    }

    fn write_state_for_test(run: &str, state: &NetworkState) {
        std::fs::create_dir_all(run).unwrap();
        std::fs::write(state_path_for(run, &state.tun), state.format()).unwrap();
    }

    fn add_active_other(run: &str, state: &NetworkState) {
        std::fs::create_dir_all(Path::new(run).join("sys").join(&state.tun)).unwrap();
        write_state_for_test(run, state);
    }

    fn run_reconcile_fail_retry(label: &str, state: NetworkState, fail_template: &str) {
        use backend::FakeBackend;
        let run = fake_run_dir(&format!("reconcile-{label}"));
        std::fs::create_dir_all(Path::new(&run).join("sys")).unwrap();
        let fake = Arc::new(FakeBackend::new());
        let tun = state.tun.clone();
        let backup = format!("{}/wg-rs-resolv-backup-{}", run, sanitize_ifname(&tun));
        if state.dns == "resolv" {
            fake.files.lock().unwrap().insert(
                "/etc/resolv.conf".to_string(),
                format!("nameserver {}\n", state.dns_server),
            );
            fake.files
                .lock()
                .unwrap()
                .insert(backup.clone(), "nameserver 192.0.2.1\n".to_string());
        }
        fake.files
            .lock()
            .unwrap()
            .insert("/proc/sys/net/ipv4/ip_forward".to_string(), "1".to_string());
        fake.files.lock().unwrap().insert(
            "/proc/sys/net/ipv6/conf/all/forwarding".to_string(),
            "1".to_string(),
        );
        *fake.ip_default.lock().unwrap() = format!("default via 10.0.0.1 dev {tun}\n");
        *fake.ip_default_v6.lock().unwrap() = format!("default via fe80::1 dev {tun}\n");
        if let Some(r4) = state.route4.split(',').next() {
            if !r4.trim().is_empty() {
                fake.ip_exact
                    .lock()
                    .unwrap()
                    .insert(r4.trim().to_string(), "present".to_string());
            }
        }
        if let Some(r6) = state.route6.split(',').next() {
            if !r6.trim().is_empty() {
                fake.ip_exact
                    .lock()
                    .unwrap()
                    .insert(r6.trim().to_string(), "present".to_string());
            }
        }
        write_state_for_test(&run, &state);
        let state_path = state_path_for(&run, &tun);
        let pattern = fail_template
            .replace("@RUN@", &run)
            .replace("@BACKUP@", &backup)
            .replace("@TUN@", &tun);
        fake.set_failure(&pattern, true);
        let err = NetworkGuard::reconcile_fake(&tun, fake.clone(), &run)
            .err()
            .unwrap_or_else(|| panic!("reconcile must fail for pattern {pattern:?}"));
        assert!(
            err.contains("state preserved"),
            "unexpected reconcile error for {pattern:?}: {err}"
        );
        assert!(
            state_path.exists(),
            "state must be preserved after failed reconcile ({pattern:?})"
        );
        fake.clear_failure();
        NetworkGuard::reconcile_fake(&tun, fake.clone(), &run)
            .unwrap_or_else(|e| panic!("retry reconcile failed after {pattern:?}: {e}"));
        assert!(
            !state_path.exists(),
            "state must be removed after successful retry ({pattern:?})"
        );
        let _ = std::fs::remove_dir_all(&run);
    }

    #[test]
    fn reconcile_fails_safely_and_retries_after_any_step_failure() {
        let tun = "wgR1";
        let cases: Vec<(&str, &str)> = vec![
            ("nft-v4", "nft delete table ip wg_rs_nat_@TUN@"),
            ("nft-v6", "nft delete table ip6 wg_rs_nat6_@TUN@"),
            ("fwd-v4", "write /proc/sys/net/ipv4/ip_forward"),
            ("fwd-v6", "write /proc/sys/net/ipv6/conf/all/forwarding"),
            (
                "default-v4",
                "ip route replace default via 192.0.2.1 dev eth0",
            ),
            (
                "default-v6",
                "ip -6 route replace default via fe80::1 dev eth0",
            ),
            ("dns-restore", "copy @BACKUP@ /etc/resolv.conf"),
            ("dns-backup-remove", "remove @BACKUP@"),
            ("route-v4", "ip route del 198.51.100.1/32"),
            ("route-v6", "ip -6 route del 2001:db8::1/128"),
            ("route-check", "ip route list exact 198.51.100.1/32"),
        ];
        for (label, pattern) in cases {
            run_reconcile_fail_retry(label, stale_state(tun), pattern);
        }
        let mut systemd_state = stale_state(tun);
        systemd_state.dns = "systemd".to_string();
        systemd_state.dns_server.clear();
        run_reconcile_fail_retry("systemd-dns", systemd_state, "resolvectl revert @TUN@");
    }

    #[test]
    fn reconcile_respects_shared_routes_forwarding_and_nat_across_instances() {
        use backend::FakeBackend;
        let tun = "wgR2";
        let run = fake_run_dir("reconcile-shared");
        std::fs::create_dir_all(Path::new(&run).join("sys")).unwrap();
        let fake = Arc::new(FakeBackend::new());
        fake.files
            .lock()
            .unwrap()
            .insert("/proc/sys/net/ipv4/ip_forward".to_string(), "1".to_string());
        fake.files.lock().unwrap().insert(
            "/proc/sys/net/ipv6/conf/all/forwarding".to_string(),
            "1".to_string(),
        );
        for route in [
            "198.51.100.1/32",
            "198.51.100.2/32",
            "2001:db8::1/128",
            "2001:db8::2/128",
        ] {
            fake.ip_exact
                .lock()
                .unwrap()
                .insert(route.to_string(), "present".to_string());
        }
        add_active_other(
            &run,
            &NetworkState {
                tun: "wgO".to_string(),
                pid: 4_000_001,
                route4: "198.51.100.1/32".to_string(),
                route6: "2001:db8::1/128".to_string(),
                fwd4: "0".to_string(),
                fwd6: "0".to_string(),
                nft4: true,
                nft6: true,
                order: 5,
                ..Default::default()
            },
        );
        let mut state = stale_state(tun);
        state.orig4.clear();
        state.fallback4.clear();
        state.orig6.clear();
        state.fallback6.clear();
        state.redirect4 = false;
        state.redirect6 = false;
        state.dns.clear();
        state.dns_server.clear();
        state.route4 = "198.51.100.1/32,198.51.100.2/32".to_string();
        state.route6 = "2001:db8::1/128,2001:db8::2/128".to_string();
        write_state_for_test(&run, &state);
        NetworkGuard::reconcile_fake(tun, fake.clone(), &run).expect("reconcile should succeed");
        assert!(!state_path_for(&run, tun).exists());
        let cmds = fake.commands();
        assert!(cmds
            .iter()
            .any(|c| c == "nft delete table ip wg_rs_nat_wgR2"));
        assert!(cmds
            .iter()
            .any(|c| c == "nft delete table ip6 wg_rs_nat6_wgR2"));
        assert!(cmds.iter().any(|c| c == "ip route del 198.51.100.2/32"));
        assert!(cmds.iter().any(|c| c == "ip -6 route del 2001:db8::2/128"));
        assert!(
            !cmds.iter().any(|c| c == "ip route del 198.51.100.1/32"),
            "shared endpoint route must not be deleted: {cmds:?}"
        );
        assert!(
            !cmds.iter().any(|c| c == "ip -6 route del 2001:db8::1/128"),
            "shared IPv6 endpoint route must not be deleted: {cmds:?}"
        );
        assert!(
            !cmds
                .iter()
                .any(|c| c.starts_with("write /proc/sys/net/ipv")),
            "forwarding must not be restored while another gateway is active: {cmds:?}"
        );
        let files = fake.files.lock().unwrap();
        assert_eq!(
            files
                .get("/proc/sys/net/ipv4/ip_forward")
                .map(String::as_str),
            Some("1")
        );
        drop(files);
        let _ = std::fs::remove_dir_all(&run);
    }

    #[test]
    fn reconcile_follows_stacked_instance_for_default_and_dns_with_retry() {
        use backend::FakeBackend;
        let tun = "wgR3";
        let run = fake_run_dir("reconcile-stacked");
        std::fs::create_dir_all(Path::new(&run).join("sys")).unwrap();
        let fake = Arc::new(FakeBackend::new());
        let backup = format!("{}/wg-rs-resolv-backup-{}", run, sanitize_ifname(tun));
        fake.files.lock().unwrap().insert(
            "/etc/resolv.conf".to_string(),
            "nameserver 1.1.1.1\n".to_string(),
        );
        fake.files
            .lock()
            .unwrap()
            .insert(backup.clone(), "nameserver 192.0.2.1\n".to_string());
        *fake.ip_default.lock().unwrap() = format!("default via 10.0.0.1 dev {tun}\n");
        add_active_other(
            &run,
            &NetworkState {
                tun: "wgO".to_string(),
                pid: 4_000_002,
                redirect4: true,
                dns: "resolv".to_string(),
                dns_server: "9.9.9.9".to_string(),
                order: 5,
                ..Default::default()
            },
        );
        let state = NetworkState {
            pid: 4_000_003,
            starttime: 0,
            tun: tun.to_string(),
            orig4: "default via 192.0.2.1 dev eth0".to_string(),
            fallback4: "default via 192.0.2.1 dev eth0".to_string(),
            dns: "resolv".to_string(),
            dns_server: "1.1.1.1".to_string(),
            redirect4: true,
            order: 10,
            ..Default::default()
        };
        write_state_for_test(&run, &state);
        fake.set_failure("write /etc/resolv.conf", true);
        let err = NetworkGuard::reconcile_fake(tun, fake.clone(), &run)
            .err()
            .expect("reconcile must fail");
        assert!(err.contains("state preserved"), "{err}");
        assert!(state_path_for(&run, tun).exists());
        assert!(
            fake.files.lock().unwrap().contains_key(&backup),
            "backup must be kept when restoring DNS fails"
        );
        fake.clear_failure();
        NetworkGuard::reconcile_fake(tun, fake.clone(), &run).expect("retry should succeed");
        assert!(!state_path_for(&run, tun).exists());
        let cmds = fake.commands();
        assert!(
            cmds.iter().any(|c| c == "ip route replace default dev wgO"),
            "default route must follow the other active instance: {cmds:?}"
        );
        let files = fake.files.lock().unwrap();
        assert_eq!(
            files.get("/etc/resolv.conf").map(String::as_str),
            Some("nameserver 9.9.9.9\n")
        );
        assert!(!files.contains_key(&backup));
        drop(files);
        let _ = std::fs::remove_dir_all(&run);
    }

    #[test]
    fn successful_apply_cleanup_rolls_back_journal_and_removes_state() {
        use backend::FakeBackend;
        let run = fake_run_dir("cleanup-ok");
        let fake = Arc::new(FakeBackend::new());
        let cfg = fake_config(
            true,
            false,
            None,
            Some("198.51.100.1:51820".parse().unwrap()),
        );
        let mut guard =
            NetworkGuard::apply_fake(&cfg, "wgT6", fake.clone(), &run).expect("apply ok");
        assert!(Path::new(&run).join("wg-rs-net-state-wgT6").exists());
        let before = fake.commands();
        assert!(before
            .iter()
            .any(|c| c == "ip route add 198.51.100.1/32 via 192.0.2.1 dev eth0"));
        guard.cleanup();
        let cmds = fake.commands();
        assert!(cmds.iter().any(|c| c == "ip route del 198.51.100.1/32"));
        assert!(!Path::new(&run).join("wg-rs-net-state-wgT6").exists());
        let _ = std::fs::remove_dir_all(&run);
    }
}

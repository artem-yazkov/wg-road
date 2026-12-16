//! Network redirection, gateway NAT and DNS/route cleanup with crash reconciliation.

mod backend;
mod commands;
mod netlink;
mod reconcile;
mod rollback;
mod route;
mod state;

use super::paths::{ensure_runtime_dir, runtime_dir, tun_lock_path};
use super::{NetworkBackendKind, RuntimeConfig};
use crate::ipnet::AllowedIp;
use backend::{NetworkBackend, SystemBackend};
use commands::{network_cidr, validate_ifname};
use netlink::NetlinkBackend;
use rollback::RollbackStep;
use route::RouteSpec;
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
    original_default: Option<RouteSpec>,
    fallback_default: Option<RouteSpec>,
    endpoint_routes: Vec<RouteSpec>,
    redirect_default_v6: bool,
    original_default_v6: Option<RouteSpec>,
    fallback_default_v6: Option<RouteSpec>,
    endpoint_routes_v6: Vec<RouteSpec>,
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
        // Fsync the parent directory so the rename is durable across a power
        // loss, matching persisted peer-state writes.
        if let Some(parent) = Path::new(path).parent() {
            let dir = std::fs::File::open(parent)?;
            dir.sync_all()?;
        }
        Ok(())
    })();
    if let Err(e) = write_result {
        if let Err(rm) = std::fs::remove_file(&tmp) {
            if rm.kind() != std::io::ErrorKind::NotFound {
                log_cleanup_failure("state_temp_remove", &format!("remove {tmp}: {rm}"));
            }
        }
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

fn select_backend(
    preference: NetworkBackendKind,
) -> Result<(Arc<dyn NetworkBackend>, &'static str), String> {
    let resolved = preference.resolve()?;
    match resolved {
        NetworkBackendKind::Cli => {
            super::log::event("info", "network_backend", "\"backend\":\"cli\"");
            Ok((Arc::new(SystemBackend), "cli"))
        }
        NetworkBackendKind::Netlink => match NetlinkBackend::probe() {
            Ok(()) => {
                super::log::event("info", "network_backend", "\"backend\":\"netlink\"");
                Ok((Arc::new(NetlinkBackend::new()), "netlink"))
            }
            Err(e) => Err(format!("netlink network backend unavailable: {e}")),
        },
        NetworkBackendKind::Auto => match NetlinkBackend::probe() {
            Ok(()) => {
                super::log::event("info", "network_backend", "\"backend\":\"netlink\"");
                Ok((Arc::new(NetlinkBackend::new()), "netlink"))
            }
            Err(e) => {
                super::log::event(
                    "warn",
                    "network_backend_fallback",
                    &format!(
                        "\"from\":\"netlink\",\"to\":\"cli\",\"error\":\"{}\"",
                        super::log::json_escape(&e)
                    ),
                );
                super::log::event("info", "network_backend", "\"backend\":\"cli\"");
                Ok((Arc::new(SystemBackend), "cli"))
            }
        },
    }
}

impl NetworkGuard {
    #[cfg(test)]
    fn new(tun: &str) -> Self {
        Self::new_with_backend(tun, Arc::new(SystemBackend))
    }

    fn new_with_backend(tun: &str, backend: Arc<dyn NetworkBackend>) -> Self {
        Self::new_with_env(
            tun,
            backend,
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

    fn route_exists_checked(&self, route: &RouteSpec) -> Result<bool, String> {
        self.backend.route_exists(&route.prefix_only())
    }

    fn route_exists(&self, route: &RouteSpec) -> bool {
        self.route_exists_checked(route).unwrap_or(false)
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
        let (backend, _) = select_backend(config.network_backend)?;
        let mut guard = Self::new_with_backend(tun, backend);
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
                    let net = AllowedIp::parse(addr)
                        .map_err(|e| format!("invalid --address {addr:?}: {e}"))?;
                    self.backend.addr_add(tun, net)?;
                }
                if let Some(addr6) = &config.address6 {
                    let addr6 = addr6.trim();
                    if addr6.is_empty() {
                        return Err("empty --address6".to_string());
                    }
                    let net = AllowedIp::parse(addr6)
                        .map_err(|e| format!("invalid --address6 {addr6:?}: {e}"))?;
                    self.backend.addr_add(tun, net)?;
                }
                let mtu = config.mtu.unwrap_or(1420) as u32;
                self.backend.link_set_mtu(tun, mtu)?;
                self.backend.link_set_up(tun)?;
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
                        if let Err(rm) = self.backend.remove_file(&backup) {
                            log_cleanup_failure("dns_backup_cleanup", &rm);
                        }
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
                let defaults = self.backend.route_defaults(false)?;
                let original_line = defaults.into_iter().next();
                self.original_default = original_line.clone();
                let original_base = original_line
                    .as_ref()
                    .map(|route| self.resolve_default_base(route, false, 0));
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
                if let Some(orig) = original_base.as_ref() {
                    if orig.gateway.is_some() || orig.dev.is_some() {
                        for ep in endpoint_v4 {
                            let prefix = format!("{ep}/32");
                            let mut route = RouteSpec::from_prefix(false, &prefix)?;
                            route.gateway = orig.gateway.filter(|gw| gw.is_ipv4());
                            route.dev = orig.dev.clone();
                            if self.route_exists(&route) {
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
                            self.backend.route_add(&route, false)?;
                            self.endpoint_routes.push(route.clone());
                            self.journal
                                .push(RollbackStep::EndpointRoute { v6: false, route });
                            self.write_state()?;
                        }
                    }
                }

                self.backend
                    .route_add(&RouteSpec::with_dev(false, tun), true)?;
                self.redirect_default = true;
                self.journal.push(RollbackStep::DefaultRoute {
                    v6: false,
                    original: self.original_default.clone(),
                    fallback: self.fallback_default.clone(),
                });
                self.write_state()?;

                if config.address6.is_some() {
                    let defaults6 = self.backend.route_defaults(true)?;
                    let orig6 = defaults6.into_iter().next();
                    self.original_default_v6 = orig6.clone();
                    let orig6_base = orig6
                        .as_ref()
                        .map(|route| self.resolve_default_base(route, true, 0));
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
                    if let Some(orig) = orig6_base.as_ref() {
                        if orig.gateway.is_some() || orig.dev.is_some() {
                            for ep in endpoint_v6 {
                                let prefix = format!("{ep}/128");
                                let mut route = RouteSpec::from_prefix(true, &prefix)?;
                                route.gateway = orig.gateway.filter(|gw| gw.is_ipv6());
                                route.dev = orig.dev.clone();
                                if self.route_exists(&route) {
                                    if self.other_active_uses_route(&route, true) {
                                        self.endpoint_routes_v6.push(route.clone());
                                        self.journal
                                            .push(RollbackStep::EndpointRoute { v6: true, route });
                                        self.write_state()?;
                                    }
                                    continue;
                                }
                                self.backend.route_add(&route, false)?;
                                self.endpoint_routes_v6.push(route.clone());
                                self.journal
                                    .push(RollbackStep::EndpointRoute { v6: true, route });
                                self.write_state()?;
                            }
                        }
                    }
                    self.backend
                        .route_add(&RouteSpec::with_dev(true, tun), true)?;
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

                let defaults = self.backend.route_defaults(false)?;
                let egress_iface = defaults
                    .iter()
                    .filter_map(|r| r.dev.as_deref())
                    .find(|d| *d != tun && !d.starts_with("wg"))
                    .ok_or_else(|| format!("no default egress route found (routes: {defaults:?})"))?
                    .to_string();
                validate_ifname(&egress_iface)?;

                // Remove a stale table from a previous run, then install a clean NAT table.
                let table4 = self.nft_table_v4();
                let table6 = self.nft_table_v6();
                if let Err(e) = nft_delete_table_at(&*self.backend, "ip", &table4) {
                    log_cleanup_failure("nft_stale_delete_v4", &e);
                }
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
                    let out6 = self.backend.route_defaults(true)?;
                    if let Some(egress6) = out6
                        .iter()
                        .filter_map(|r| r.dev.as_deref())
                        .find(|d| *d != tun && !d.starts_with("wg"))
                    {
                        validate_ifname(egress6)?;
                        script.push_str(&format!(
                            "table ip6 {table6} {{\n  chain postrouting {{\n    type nat hook postrouting priority srcnat; policy accept;\n    ip6 saddr {overlay_v6} oifname \"{egress6}\" masquerade\n  }}\n}}\n"
                        ));
                        has_v6_table = true;
                    }
                }
                if let Err(e) = nft_delete_table_at(&*self.backend, "ip6", &table6) {
                    log_cleanup_failure("nft_stale_delete_v6", &e);
                }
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
            orig4: self.original_default.clone(),
            fallback4: self.fallback_default.clone(),
            routes4: self.endpoint_routes.clone(),
            orig6: self.original_default_v6.clone(),
            fallback6: self.fallback_default_v6.clone(),
            routes6: self.endpoint_routes_v6.clone(),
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
}

impl Drop for NetworkGuard {
    fn drop(&mut self) {
        self.cleanup();
    }
}

#[cfg(test)]
mod tests;

/// Fuzz entry point: parse, format and re-parse a state document.
pub(crate) fn fuzz_parse_state(text: &str) {
    let state = state::NetworkState::parse(text);
    let formatted = state.format();
    let _ = state::NetworkState::parse(&formatted);
}

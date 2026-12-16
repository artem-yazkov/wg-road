//! Network operation backend abstraction.
//!
//! `NetworkGuard` performs all host network/filesystem mutations through this
//! trait. Production has two link/address/route backends:
//!
//! - `NetlinkBackend` (`netlink.rs`) uses rtnetlink for link, address and route
//!   operations and delegates nft/resolvectl/file operations to `SystemBackend`;
//! - `SystemBackend` is the CLI fallback using the `ip` command for
//!   link/address/route operations.
//!
//! Tests inject `FakeBackend`, which records equivalent CLI commands and can
//! fail specific operations to verify transactional rollback and reconcile.

use super::commands::{ip, run_cmd, run_nft_stdin};
use super::route::RouteSpec;
use crate::ipnet::AllowedIp;
#[cfg(test)]
use std::collections::HashMap;
#[cfg(test)]
use std::sync::Mutex;

pub(super) trait NetworkBackend: Send + Sync {
    fn link_set_up(&self, dev: &str) -> Result<(), String>;
    fn link_set_mtu(&self, dev: &str, mtu: u32) -> Result<(), String>;
    fn addr_add(&self, dev: &str, addr: AllowedIp) -> Result<(), String>;
    fn route_defaults(&self, v6: bool) -> Result<Vec<RouteSpec>, String>;
    fn route_add(&self, route: &RouteSpec, replace: bool) -> Result<(), String>;
    fn route_del(&self, route: &RouteSpec) -> Result<(), String>;
    fn route_exists(&self, route: &RouteSpec) -> Result<bool, String>;
    fn run_cmd(&self, program: &str, args: &[&str]) -> Result<String, String>;
    fn nft_stdin(&self, script: &str) -> Result<String, String>;
    fn read_file(&self, path: &str) -> Result<String, String>;
    fn write_file(&self, path: &str, contents: &str) -> Result<(), String>;
    fn copy_file(&self, from: &str, to: &str) -> Result<(), String>;
    fn remove_file(&self, path: &str) -> Result<(), String>;
    fn path_exists(&self, path: &str) -> bool;
    fn is_dir(&self, path: &str) -> bool;
}

pub(super) fn cli_route_exists_args(route: &RouteSpec) -> Vec<String> {
    let mut args = Vec::new();
    if route.v6 {
        args.push("-6".to_string());
    }
    args.push("route".to_string());
    args.push("list".to_string());
    args.push("exact".to_string());
    args.push(route.destination_cidr());
    args
}

fn cli_route_defaults_args(v6: bool) -> Vec<String> {
    let mut args = Vec::new();
    if v6 {
        args.push("-6".to_string());
    }
    args.push("route".to_string());
    args.push("show".to_string());
    args.push("default".to_string());
    args
}

fn parse_route_defaults(v6: bool, out: &str) -> Result<Vec<RouteSpec>, String> {
    let mut routes = Vec::new();
    for line in out.lines().map(str::trim).filter(|l| !l.is_empty()) {
        routes.push(RouteSpec::parse_ip_route_line(v6, line)?);
    }
    Ok(routes)
}

pub(super) struct SystemBackend;

impl SystemBackend {
    fn ip_strings(&self, args: &[String]) -> Result<String, String> {
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        ip(&refs)
    }
}

impl NetworkBackend for SystemBackend {
    fn link_set_up(&self, dev: &str) -> Result<(), String> {
        self.ip_strings(&[
            "link".to_string(),
            "set".to_string(),
            "dev".to_string(),
            dev.to_string(),
            "up".to_string(),
        ])
        .map(|_| ())
    }

    fn link_set_mtu(&self, dev: &str, mtu: u32) -> Result<(), String> {
        self.ip_strings(&[
            "link".to_string(),
            "set".to_string(),
            "dev".to_string(),
            dev.to_string(),
            "mtu".to_string(),
            mtu.to_string(),
        ])
        .map(|_| ())
    }

    fn addr_add(&self, dev: &str, addr: AllowedIp) -> Result<(), String> {
        let cidr = addr.to_string();
        let mut args = Vec::new();
        if addr.addr.is_ipv6() {
            args.push("-6".to_string());
        }
        args.extend([
            "addr".to_string(),
            "add".to_string(),
            cidr,
            "dev".to_string(),
            dev.to_string(),
        ]);
        self.ip_strings(&args).map(|_| ())
    }

    fn route_defaults(&self, v6: bool) -> Result<Vec<RouteSpec>, String> {
        let out = self.ip_strings(&cli_route_defaults_args(v6))?;
        parse_route_defaults(v6, &out)
    }

    fn route_add(&self, route: &RouteSpec, replace: bool) -> Result<(), String> {
        let args = route.cli_route_args(if replace { "replace" } else { "add" });
        self.ip_strings(&args).map(|_| ())
    }

    fn route_del(&self, route: &RouteSpec) -> Result<(), String> {
        let args = route.cli_route_args("del");
        self.ip_strings(&args).map(|_| ())
    }

    fn route_exists(&self, route: &RouteSpec) -> Result<bool, String> {
        let out = self.ip_strings(&cli_route_exists_args(route))?;
        Ok(!out.trim().is_empty())
    }

    fn run_cmd(&self, program: &str, args: &[&str]) -> Result<String, String> {
        run_cmd(program, args)
    }

    fn nft_stdin(&self, script: &str) -> Result<String, String> {
        run_nft_stdin(script)
    }

    fn read_file(&self, path: &str) -> Result<String, String> {
        std::fs::read_to_string(path).map_err(|e| format!("read {path}: {e}"))
    }

    fn write_file(&self, path: &str, contents: &str) -> Result<(), String> {
        std::fs::write(path, contents).map_err(|e| format!("write {path}: {e}"))
    }

    fn copy_file(&self, from: &str, to: &str) -> Result<(), String> {
        std::fs::copy(from, to)
            .map(|_| ())
            .map_err(|e| format!("copy {from} -> {to}: {e}"))
    }

    fn remove_file(&self, path: &str) -> Result<(), String> {
        match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("remove {path}: {e}")),
        }
    }

    fn path_exists(&self, path: &str) -> bool {
        std::path::Path::new(path).exists()
    }

    fn is_dir(&self, path: &str) -> bool {
        std::path::Path::new(path).is_dir()
    }
}

/// Deterministic in-memory backend with command logging and scripted failures.
/// Used only by unit tests.
#[cfg(test)]
struct FakeFailure {
    pattern: String,
    remaining: Option<usize>,
}

#[cfg(test)]
pub(super) struct FakeBackend {
    pub(super) files: Mutex<HashMap<String, String>>,
    pub(super) commands: Mutex<Vec<String>>,
    failures: Mutex<Vec<FakeFailure>>,
    pub(super) ip_default: Mutex<String>,
    pub(super) ip_default_v6: Mutex<String>,
    pub(super) ip_exact: Mutex<HashMap<String, String>>,
    pub(super) existing_dirs: Mutex<Vec<String>>,
}

#[cfg(test)]
impl FakeBackend {
    pub(super) fn new() -> Self {
        Self {
            files: Mutex::new(HashMap::new()),
            commands: Mutex::new(Vec::new()),
            failures: Mutex::new(Vec::new()),
            ip_default: Mutex::new("default via 192.0.2.1 dev eth0\n".to_string()),
            ip_default_v6: Mutex::new(String::new()),
            ip_exact: Mutex::new(HashMap::new()),
            existing_dirs: Mutex::new(Vec::new()),
        }
    }

    pub(super) fn set_failure(&self, pattern: &str, once: bool) {
        let mut failures = self.failures.lock().unwrap();
        failures.clear();
        failures.push(FakeFailure {
            pattern: pattern.to_string(),
            remaining: if once { Some(1) } else { None },
        });
    }

    pub(super) fn add_failure(&self, pattern: &str, once: bool) {
        self.failures.lock().unwrap().push(FakeFailure {
            pattern: pattern.to_string(),
            remaining: if once { Some(1) } else { None },
        });
    }

    pub(super) fn clear_failure(&self) {
        self.failures.lock().unwrap().clear();
    }

    fn record_and_maybe_fail(&self, cmd: &str) -> Result<(), String> {
        self.commands.lock().unwrap().push(cmd.to_string());
        let mut failures = self.failures.lock().unwrap();
        let mut matched = false;
        let mut index = 0;
        while index < failures.len() {
            if cmd.contains(&failures[index].pattern) {
                matched = true;
                match failures[index].remaining.as_mut() {
                    Some(0) => {
                        failures.remove(index);
                        continue;
                    }
                    Some(remaining) => {
                        *remaining -= 1;
                        if *remaining == 0 {
                            failures.remove(index);
                            continue;
                        }
                    }
                    None => {}
                }
                break;
            }
            index += 1;
        }
        if matched {
            return Err(format!("injected failure for command: {cmd}"));
        }
        Ok(())
    }

    pub(super) fn commands(&self) -> Vec<String> {
        self.commands.lock().unwrap().clone()
    }

    fn fake_ip(&self, args: &[String]) -> Result<String, String> {
        let cmd = format!("ip {}", args.join(" "));
        self.record_and_maybe_fail(&cmd)?;
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let family = refs.first().copied();
        let base: &[&str] = match family {
            Some("-4") | Some("-6") => &refs[1..],
            _ => &refs,
        };
        if base.len() >= 3 && base[0] == "route" && base[1] == "show" && base[2] == "default" {
            return Ok(if family == Some("-6") {
                self.ip_default_v6.lock().unwrap().clone()
            } else {
                self.ip_default.lock().unwrap().clone()
            });
        }
        if base.len() >= 4 && base[0] == "route" && base[1] == "list" && base[2] == "exact" {
            let prefix = base[3];
            return Ok(self
                .ip_exact
                .lock()
                .unwrap()
                .get(prefix)
                .cloned()
                .unwrap_or_default());
        }
        Ok(String::new())
    }
}

#[cfg(test)]
impl NetworkBackend for FakeBackend {
    fn link_set_up(&self, dev: &str) -> Result<(), String> {
        self.fake_ip(&[
            "link".to_string(),
            "set".to_string(),
            "dev".to_string(),
            dev.to_string(),
            "up".to_string(),
        ])
        .map(|_| ())
    }

    fn link_set_mtu(&self, dev: &str, mtu: u32) -> Result<(), String> {
        self.fake_ip(&[
            "link".to_string(),
            "set".to_string(),
            "dev".to_string(),
            dev.to_string(),
            "mtu".to_string(),
            mtu.to_string(),
        ])
        .map(|_| ())
    }

    fn addr_add(&self, dev: &str, addr: AllowedIp) -> Result<(), String> {
        let mut args = Vec::new();
        if addr.addr.is_ipv6() {
            args.push("-6".to_string());
        }
        args.extend([
            "addr".to_string(),
            "add".to_string(),
            addr.to_string(),
            "dev".to_string(),
            dev.to_string(),
        ]);
        self.fake_ip(&args).map(|_| ())
    }

    fn route_defaults(&self, v6: bool) -> Result<Vec<RouteSpec>, String> {
        let out = self.fake_ip(&cli_route_defaults_args(v6))?;
        parse_route_defaults(v6, &out)
    }

    fn route_add(&self, route: &RouteSpec, replace: bool) -> Result<(), String> {
        self.fake_ip(&route.cli_route_args(if replace { "replace" } else { "add" }))
            .map(|_| ())
    }

    fn route_del(&self, route: &RouteSpec) -> Result<(), String> {
        self.fake_ip(&route.cli_route_args("del")).map(|_| ())
    }

    fn route_exists(&self, route: &RouteSpec) -> Result<bool, String> {
        let out = self.fake_ip(&cli_route_exists_args(route))?;
        Ok(!out.trim().is_empty())
    }

    fn run_cmd(&self, program: &str, args: &[&str]) -> Result<String, String> {
        let cmd = format!("{program} {}", args.join(" "));
        self.record_and_maybe_fail(&cmd)?;
        Ok(String::new())
    }

    fn nft_stdin(&self, script: &str) -> Result<String, String> {
        let cmd = format!("nft -f - {}", script.trim().lines().next().unwrap_or(""));
        self.record_and_maybe_fail(&cmd)?;
        Ok(String::new())
    }

    fn read_file(&self, path: &str) -> Result<String, String> {
        let cmd = format!("read {path}");
        self.record_and_maybe_fail(&cmd)?;
        self.files
            .lock()
            .unwrap()
            .get(path)
            .cloned()
            .ok_or_else(|| format!("read {path}: not found"))
    }

    fn write_file(&self, path: &str, contents: &str) -> Result<(), String> {
        let cmd = format!("write {path}");
        self.record_and_maybe_fail(&cmd)?;
        self.files
            .lock()
            .unwrap()
            .insert(path.to_string(), contents.to_string());
        Ok(())
    }

    fn copy_file(&self, from: &str, to: &str) -> Result<(), String> {
        let cmd = format!("copy {from} {to}");
        self.record_and_maybe_fail(&cmd)?;
        let contents = self
            .files
            .lock()
            .unwrap()
            .get(from)
            .cloned()
            .ok_or_else(|| format!("copy {from} -> {to}: source missing"))?;
        self.files.lock().unwrap().insert(to.to_string(), contents);
        Ok(())
    }

    fn remove_file(&self, path: &str) -> Result<(), String> {
        let cmd = format!("remove {path}");
        self.record_and_maybe_fail(&cmd)?;
        self.files.lock().unwrap().remove(path);
        Ok(())
    }

    fn path_exists(&self, path: &str) -> bool {
        self.files.lock().unwrap().contains_key(path) || self.is_dir(path)
    }

    fn is_dir(&self, path: &str) -> bool {
        self.existing_dirs.lock().unwrap().iter().any(|d| d == path)
    }
}

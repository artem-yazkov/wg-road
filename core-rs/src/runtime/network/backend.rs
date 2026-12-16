//! Network operation backend abstraction.
//!
//! `NetworkGuard` performs all host network/filesystem mutations through this
//! trait. Production uses `SystemBackend`, while tests can inject a fake
//! backend that records commands and fails at specific steps to verify
//! transactional rollback.

use super::commands::{ip, run_cmd, run_nft_stdin};
#[cfg(test)]
use std::collections::HashMap;
#[cfg(test)]
use std::sync::Mutex;

pub(super) trait NetworkBackend: Send + Sync {
    fn ip(&self, args: &[&str]) -> Result<String, String>;
    fn run_cmd(&self, program: &str, args: &[&str]) -> Result<String, String>;
    fn nft_stdin(&self, script: &str) -> Result<String, String>;
    fn read_file(&self, path: &str) -> Result<String, String>;
    fn write_file(&self, path: &str, contents: &str) -> Result<(), String>;
    fn copy_file(&self, from: &str, to: &str) -> Result<(), String>;
    fn remove_file(&self, path: &str) -> Result<(), String>;
    fn path_exists(&self, path: &str) -> bool;
    fn is_dir(&self, path: &str) -> bool;
}

pub(super) struct SystemBackend;

impl NetworkBackend for SystemBackend {
    fn ip(&self, args: &[&str]) -> Result<String, String> {
        ip(args)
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
}

#[cfg(test)]
impl NetworkBackend for FakeBackend {
    fn ip(&self, args: &[&str]) -> Result<String, String> {
        let cmd = format!("ip {}", args.join(" "));
        self.record_and_maybe_fail(&cmd)?;
        if args == ["-4", "route", "show", "default"] {
            return Ok(self.ip_default.lock().unwrap().clone());
        }
        if args == ["-6", "route", "show", "default"] {
            return Ok(self.ip_default_v6.lock().unwrap().clone());
        }
        if args.len() >= 4 && args[1] == "route" && args[2] == "list" && args[3] == "exact" {
            let prefix = args.get(4).copied().unwrap_or("");
            return Ok(self
                .ip_exact
                .lock()
                .unwrap()
                .get(prefix)
                .cloned()
                .unwrap_or_default());
        }
        if args.len() >= 4 && args[1] == "route" && args[2] == "show" {
            let key = args.get(4).copied().unwrap_or("");
            return Ok(self
                .ip_exact
                .lock()
                .unwrap()
                .get(key)
                .cloned()
                .unwrap_or_default());
        }
        Ok(String::new())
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

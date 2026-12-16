//! Linux network command helpers shared by the guard implementation.

use crate::ipnet::AllowedIp;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Upper bound for external network configuration commands. A stuck `ip`,
/// `nft` or `resolvectl` invocation must not hang startup or shutdown cleanup.
const NET_CMD_TIMEOUT: Duration = Duration::from_secs(10);

/// Resolve well-known system binaries to absolute paths so a manipulated PATH
/// cannot substitute a different executable when running as root.
///
/// Deliberately does NOT fall back to a bare program name: if none of the
/// trusted absolute directories contains the binary, fail closed instead of
/// letting execvp search an attacker-controlled PATH entry.
fn resolve_program(name: &str) -> Result<PathBuf, String> {
    if name.is_empty() || name.contains('/') {
        return Err(format!("invalid helper program name {name:?}"));
    }
    for dir in ["/usr/sbin", "/sbin", "/usr/bin", "/bin"] {
        let candidate = Path::new(dir).join(name);
        let Ok(meta) = std::fs::metadata(&candidate) else {
            continue;
        };
        if meta.is_file() && meta.permissions().mode() & 0o111 != 0 {
            return Ok(candidate);
        }
    }
    Err(format!(
        "required helper executable {name:?} not found in /usr/sbin, /sbin, /usr/bin or /bin"
    ))
}

fn run_with_timeout(
    program: &str,
    args: &[&str],
    stdin_data: Option<&[u8]>,
    timeout: Duration,
) -> Result<(std::process::ExitStatus, Vec<u8>, Vec<u8>), String> {
    let resolved = resolve_program(program)?;
    let mut cmd = Command::new(&resolved);
    cmd.args(args);
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    // Run each helper in its own process group so a timeout can terminate
    // descendants that might otherwise keep the stdout/stderr pipes open.
    cmd.process_group(0);
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to run {program}: {e}"))?;
    if let Some(data) = stdin_data {
        if let Some(mut stdin) = child.stdin.take() {
            let data = data.to_vec();
            // Write the script in a separate thread so a wedged child cannot
            // block the caller before the timeout loop below starts.
            let _ = std::thread::Builder::new()
                .name("wg-cmd-stdin".to_string())
                .spawn(move || {
                    let _ = stdin.write_all(&data);
                });
        }
    }
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let out_thread = std::thread::Builder::new()
        .name("wg-cmd-stdout".to_string())
        .spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut r) = stdout {
                let _ = r.read_to_end(&mut buf);
            }
            buf
        })
        .ok();
    let err_thread = std::thread::Builder::new()
        .name("wg-cmd-stderr".to_string())
        .spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut r) = stderr {
                let _ = r.read_to_end(&mut buf);
            }
            buf
        })
        .ok();

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let pid = child.id() as libc::pid_t;
                    // Negative pid targets the whole process group created above.
                    unsafe {
                        libc::kill(-pid, libc::SIGKILL);
                    }
                    let _ = child.kill();
                    let _ = child.wait();
                    if let Some(t) = out_thread {
                        let _ = t.join();
                    }
                    if let Some(t) = err_thread {
                        let _ = t.join();
                    }
                    return Err(format!(
                        "{program} {:?} timed out after {} ms",
                        args,
                        timeout.as_millis()
                    ));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                let pid = child.id() as libc::pid_t;
                unsafe {
                    libc::kill(-pid, libc::SIGKILL);
                }
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("wait {program}: {e}"));
            }
        }
    };
    let out = out_thread.and_then(|t| t.join().ok()).unwrap_or_default();
    let err = err_thread.and_then(|t| t.join().ok()).unwrap_or_default();
    Ok((status, out, err))
}

pub(super) fn run_cmd(program: &str, args: &[&str]) -> Result<String, String> {
    let (status, stdout, stderr) = run_with_timeout(program, args, None, NET_CMD_TIMEOUT)?;
    if !status.success() {
        return Err(format!(
            "{program} {:?} failed: {} {}",
            args,
            String::from_utf8_lossy(&stdout).trim(),
            String::from_utf8_lossy(&stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&stdout).trim().to_string())
}

pub(super) fn ip(args: &[&str]) -> Result<String, String> {
    run_cmd("ip", args)
}

pub(super) fn run_nft_stdin(script: &str) -> Result<String, String> {
    let (status, stdout, stderr) = run_with_timeout(
        "nft",
        &["-f", "-"],
        Some(script.as_bytes()),
        NET_CMD_TIMEOUT,
    )?;
    if !status.success() {
        return Err(format!(
            "nft -f - failed: {} {}",
            String::from_utf8_lossy(&stdout).trim(),
            String::from_utf8_lossy(&stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&stdout).trim().to_string())
}

pub(super) fn network_cidr(net: &AllowedIp) -> Result<String, String> {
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

pub(super) fn route_dev(line: &str) -> Option<&str> {
    let toks: Vec<&str> = line.split_whitespace().collect();
    toks.iter()
        .position(|t| *t == "dev")
        .and_then(|i| toks.get(i + 1).copied())
}

/// Validate an interface name before it is embedded into an nftables script.
/// Linux allows quotes and semicolons in interface names, so trusting route
/// output verbatim would allow nft syntax injection. Dots/dashes/underscores
/// cover normal Ethernet, VLAN and WireGuard names.
pub(super) fn validate_ifname(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() >= 16 {
        return Err(format!("invalid interface name {name:?}"));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(format!(
            "interface name {name:?} contains unsupported characters"
        ));
    }
    Ok(())
}

/// Injective, filesystem-safe encoding used for per-TUN lock, state, DNS
/// backup, helper socket and persistence paths. ASCII alphanumerics are kept
/// verbatim; every other byte is encoded as `_xx` (lowercase hex). This
/// avoids collisions between e.g. `wg-0` and `wg_0`.
pub(crate) fn sanitize_ifname(tun: &str) -> String {
    let mut out = String::with_capacity(tun.len());
    for &b in tun.as_bytes() {
        if b.is_ascii_alphanumeric() {
            out.push(b as char);
        } else {
            out.push('_');
            out.push_str(&format!("{b:02x}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_ifname_is_injective_for_distinct_valid_names() {
        assert_eq!(sanitize_ifname("wg0"), "wg0");
        assert_eq!(sanitize_ifname("wg-0"), "wg_2d0");
        assert_eq!(sanitize_ifname("wg_0"), "wg_5f0");
        assert_ne!(sanitize_ifname("wg-0"), sanitize_ifname("wg_0"));
        assert_ne!(sanitize_ifname("wg.0"), sanitize_ifname("wg-0"));
        // Encoded form only contains filesystem-safe characters.
        let enc = sanitize_ifname("a/b c\"d;e");
        assert!(enc.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'));
    }

    #[test]
    fn validate_ifname_rejects_nft_metacharacters_and_long_names() {
        assert!(validate_ifname("eth0").is_ok());
        assert!(validate_ifname("br-lan.100").is_ok());
        assert!(validate_ifname("wg0").is_ok());
        assert!(validate_ifname("").is_err());
        assert!(validate_ifname("eth0\"; flush ruleset; #").is_err());
        assert!(validate_ifname("this_name_is_too_long").is_err());
    }

    #[test]
    fn run_with_timeout_kills_stuck_command() {
        let start = Instant::now();
        let res = run_with_timeout("sh", &["-c", "sleep 5"], None, Duration::from_millis(50));
        assert!(res.is_err(), "stuck command must time out");
        assert!(start.elapsed() < Duration::from_secs(3));
    }

    #[test]
    fn resolve_program_uses_only_trusted_absolute_dirs() {
        let sh = resolve_program("sh").unwrap();
        assert!(sh.is_absolute() && sh.ends_with("sh"));
        assert!(resolve_program("/bin/sh").is_err());
        assert!(resolve_program("").is_err());
        // A unique name that cannot exist in the trusted directories must fail
        // closed even if an executable with that name exists in PATH.
        let name = format!("wg-road-path-test-{}", std::process::id());
        let base = std::env::temp_dir().join(&name);
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let fake = base.join(&name);
        std::fs::write(&fake, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        let old_path = std::env::var_os("PATH");
        std::env::set_var("PATH", format!("{}:/usr/bin:/bin", base.display()));
        let err = resolve_program(&name).unwrap_err();
        match old_path {
            Some(v) => std::env::set_var("PATH", v),
            None => std::env::remove_var("PATH"),
        }
        let _ = std::fs::remove_dir_all(&base);
        assert!(err.contains("not found"), "unexpected error: {err}");
    }
}

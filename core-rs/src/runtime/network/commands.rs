//! Linux network command helpers shared by the guard implementation.

use crate::ipnet::AllowedIp;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::process::Command;

pub(super) fn run_cmd(program: &str, args: &[&str]) -> Result<String, String> {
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

pub(super) fn ip(args: &[&str]) -> Result<String, String> {
    run_cmd("ip", args)
}

pub(super) fn run_nft_stdin(script: &str) -> Result<String, String> {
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

pub(super) fn route_dev_exists(line: &str) -> bool {
    route_dev(line)
        .map(|dev| Path::new("/sys/class/net").join(dev).exists())
        .unwrap_or(false)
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

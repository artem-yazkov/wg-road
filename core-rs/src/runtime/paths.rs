//! Network-namespace-aware runtime paths.
//!
//! Lock files, helper sockets and network state live in a per-network-namespace
//! directory keyed by the inode of `/proc/self/ns/net`. This keeps independent
//! netns/container instances that both use `wg0` from colliding or attaching to
//! each other's TUN helper socket.

use std::os::unix::fs::MetadataExt;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

pub(crate) fn netns_inode() -> u64 {
    std::fs::metadata("/proc/self/ns/net")
        .map(|m| m.ino())
        .unwrap_or(0)
}

fn runtime_dir_for_inode(inode: u64) -> String {
    format!("/run/wg-rs-netns-{inode}")
}

pub(crate) fn runtime_dir() -> String {
    runtime_dir_for_inode(netns_inode())
}

pub(crate) fn ensure_runtime_dir_for(inode: u64) -> Result<String, String> {
    let dir = runtime_dir_for_inode(inode);
    let path = Path::new(&dir);
    if !path.exists() {
        std::fs::create_dir_all(path).map_err(|e| format!("create runtime dir {dir}: {e}"))?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("chmod runtime dir {dir}: {e}"))?;
    } else {
        let meta = std::fs::metadata(path).map_err(|e| format!("stat runtime dir {dir}: {e}"))?;
        if !meta.is_dir() {
            return Err(format!("runtime path {dir} is not a directory"));
        }
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(format!(
                "runtime dir {dir} is accessible by group/other; chmod 700 it"
            ));
        }
    }
    Ok(dir)
}

pub(crate) fn ensure_runtime_dir() -> Result<String, String> {
    ensure_runtime_dir_for(netns_inode())
}

fn sanitize_ifname(tun: &str) -> String {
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

pub(crate) fn tun_lock_path_for_inode(inode: u64, tun: &str) -> String {
    format!(
        "{}/wg-rs-tun-{}.lock",
        runtime_dir_for_inode(inode),
        sanitize_ifname(tun)
    )
}

pub(crate) fn tun_lock_path(tun: &str) -> String {
    tun_lock_path_for_inode(netns_inode(), tun)
}

pub(crate) fn helper_socket_path_for_inode(inode: u64, tun: &str) -> String {
    format!(
        "{}/wg-rs-tun-{}.sock",
        runtime_dir_for_inode(inode),
        sanitize_ifname(tun)
    )
}

pub(crate) fn helper_socket_path(tun: &str) -> String {
    helper_socket_path_for_inode(netns_inode(), tun)
}

pub(crate) fn state_lock_path() -> String {
    format!("{}/wg-rs-net-state.lock", runtime_dir())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_are_scoped_by_netns_and_injective_by_tun() {
        let a_lock = tun_lock_path_for_inode(100, "wg-0");
        let b_lock = tun_lock_path_for_inode(200, "wg-0");
        assert_ne!(a_lock, b_lock);
        assert!(a_lock.contains("/run/wg-rs-netns-100/"));
        assert!(b_lock.contains("/run/wg-rs-netns-200/"));
        assert_ne!(
            helper_socket_path_for_inode(100, "wg-0"),
            helper_socket_path_for_inode(100, "wg_0")
        );
        assert_ne!(
            helper_socket_path_for_inode(100, "wg-0"),
            helper_socket_path_for_inode(200, "wg-0")
        );
    }
}

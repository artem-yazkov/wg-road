//! Network-namespace-aware runtime paths.
//!
//! Lock files, helper sockets and network state live in a per-network-namespace
//! directory keyed by the inode of `/proc/self/ns/net`. This keeps independent
//! netns/container instances that both use `wg0` from colliding or attaching to
//! each other's TUN helper socket.

use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::Path;

pub(crate) fn netns_inode() -> u64 {
    std::fs::metadata("/proc/self/ns/net")
        .map(|m| m.ino())
        .unwrap_or(0)
}

fn configured_runtime_base() -> Option<String> {
    std::env::var("WG_RUNTIME_DIR")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            std::env::var("RUNTIME_DIRECTORY")
                .ok()
                .and_then(|s| s.split(':').next().map(str::to_string))
                .filter(|s| !s.trim().is_empty())
        })
}

fn runtime_dir_for_inode_with_base(inode: u64, base: Option<&str>) -> String {
    match base {
        Some(base) if !base.trim().is_empty() => {
            format!("{}/wg-rs-netns-{inode}", base.trim_end_matches('/'))
        }
        _ => format!("/run/wg-rs-netns-{inode}"),
    }
}

fn runtime_dir_for_inode(inode: u64) -> String {
    runtime_dir_for_inode_with_base(inode, configured_runtime_base().as_deref())
}

pub(crate) fn runtime_dir() -> String {
    runtime_dir_for_inode(netns_inode())
}

/// Validate an existing runtime directory strictly: it must be a real
/// directory (not a symlink), owned by the effective user, and inaccessible
/// to group/other. `/run` is world-writable, so without these checks an
/// unprivileged local user in the same network namespace could pre-create
/// `/run/wg-rs-netns-<inode>` and get a root daemon to follow crafted symlinks
/// or process attacker-controlled state files.
fn validate_runtime_dir_at(path: &Path) -> Result<(), String> {
    let display = path.display();
    let meta =
        std::fs::symlink_metadata(path).map_err(|e| format!("stat runtime path {display}: {e}"))?;
    if meta.file_type().is_symlink() {
        return Err(format!("runtime path {display} must not be a symlink"));
    }
    if !meta.is_dir() {
        return Err(format!("runtime path {display} is not a directory"));
    }
    let euid = unsafe { libc::geteuid() };
    if meta.uid() != euid {
        return Err(format!(
            "runtime path {display} is owned by uid {} (expected {euid}); refusing to use it",
            meta.uid()
        ));
    }
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(format!(
            "runtime dir {display} is accessible by group/other; chmod 700 it"
        ));
    }
    Ok(())
}

fn ensure_runtime_dir_at(path: &Path, display: &str) -> Result<(), String> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => validate_runtime_dir_at(path),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let parent = path
                .parent()
                .ok_or_else(|| format!("runtime dir {display} has no parent"))?;
            let mut builder = std::fs::DirBuilder::new();
            builder.mode(0o700);
            match builder.create(path) {
                Ok(()) => {
                    if let Err(e) =
                        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
                    {
                        let _ = std::fs::remove_dir(path);
                        return Err(format!("chmod runtime dir {display}: {e}"));
                    }
                    // Re-validate after creation (defends against races with a
                    // pre-existing entry appearing between stat and mkdir).
                    validate_runtime_dir_at(path)
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    // Someone raced us; validate what is actually there.
                    let _ = parent;
                    validate_runtime_dir_at(path)
                }
                Err(e) => Err(format!("create runtime dir {display}: {e}")),
            }
        }
        Err(e) => Err(format!("stat runtime path {display}: {e}")),
    }
}

pub(crate) fn ensure_runtime_dir_for(inode: u64) -> Result<String, String> {
    let dir = runtime_dir_for_inode(inode);
    ensure_runtime_dir_at(Path::new(&dir), &dir)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn runtime_dir_can_be_scoped_under_configured_base() {
        assert_eq!(
            runtime_dir_for_inode_with_base(42, Some("/run/wg-road/")),
            "/run/wg-road/wg-rs-netns-42"
        );
        assert_eq!(
            runtime_dir_for_inode_with_base(42, None),
            "/run/wg-rs-netns-42"
        );
        assert_eq!(
            runtime_dir_for_inode_with_base(42, Some("")),
            "/run/wg-rs-netns-42"
        );
    }

    #[test]
    fn runtime_dir_validation_rejects_symlink_and_loose_permissions() {
        let base = std::env::temp_dir().join(format!("wg-runtime-dir-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let target = base.join("target");
        std::fs::create_dir(&target).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o700)).unwrap();
        let link = base.join("link");
        symlink(&target, &link).unwrap();
        let err = ensure_runtime_dir_at(&link, "link").unwrap_err();
        assert!(err.contains("symlink"), "unexpected error: {err}");

        let loose = base.join("loose");
        std::fs::create_dir(&loose).unwrap();
        std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o755)).unwrap();
        let err = ensure_runtime_dir_at(&loose, "loose").unwrap_err();
        assert!(err.contains("group/other"), "unexpected error: {err}");

        let file = base.join("file");
        std::fs::write(&file, b"x").unwrap();
        let err = ensure_runtime_dir_at(&file, "file").unwrap_err();
        assert!(err.contains("not a directory"), "unexpected error: {err}");

        let good = base.join("good");
        ensure_runtime_dir_at(&good, "good").unwrap();
        let meta = std::fs::symlink_metadata(&good).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o700);
        assert_eq!(meta.uid(), unsafe { libc::geteuid() });
        ensure_runtime_dir_at(&good, "good").unwrap();
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn paths_are_scoped_by_netns_and_injective_by_tun() {
        let a_lock = tun_lock_path_for_inode(100, "wg-0");
        let b_lock = tun_lock_path_for_inode(200, "wg-0");
        assert_ne!(a_lock, b_lock);
        assert!(a_lock.contains("/run/wg-rs-netns-100/"));
        assert!(b_lock.contains("/run/wg-rs-netns-200/"));
        assert_ne!(
            tun_lock_path_for_inode(100, "wg0"),
            tun_lock_path_for_inode(100, "wg1")
        );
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

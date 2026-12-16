# Changelog

## [Unreleased] - production hardening pass 2

### Fixed / hardened

- Per-TUN runtime files (locks, state, DNS backups, helper sockets, peer
  persistence) now use an injective filesystem-safe encoding, so names such as
  `wg-0` and `wg_0` can no longer collide.
- `ip` / `nft` / `resolvectl` invocations now use resolved absolute paths and
  a 10 second timeout; gateway egress interface names are validated before
  being interpolated into nftables scripts.
- Crash-state reconciliation records `/proc/<pid>/stat` start time to detect
  PID reuse.
- REST token can be loaded from a 0600 file via `--rest-token-file` /
  `WG_REST_TOKEN_FILE` (Rust and C CLIs); `--rest-token` emits a warning.
- REST gained `/ready`, C libmicrohttpd daemon has explicit connection,
  memory, timeout and per-IP limits, and Prometheus exposes `wg_ready`.
- Config files and token files must not be accessible by group/other
  (`chmod 600`); persisted peer state rejects insecure directories.
- Private keys, PSKs and REST tokens are wiped from temporary buffers/strings
  where feasible; Debug formatting redacts secrets.
- Worker panics are caught, logged and stop the runtime with an error instead
  of silently blackholing a shard.
- Worker count is capped at 64; engine drops are folded into
  `wg_packets_dropped_total`; repeated non-critical log events are rate-limited.
- C API adds `wg_ctx_is_ready()` and documents thread-safety/free contracts.
- Added Rust toolchain pin, CI `cargo audit` job, cargo-deny config and
  supply-chain check script; RPM versioning follows workspace version.
- Expanded C sanitizer checks to REST/auth/token/config paths (new
  `cli-c/test_rest.c`) and added structured fuzz seed inputs.

## [0.1.0] - 2026-12-16

- Initial userspace WireGuard v1 implementation with Rust/C CLIs, C ABI,
  Linux runtime, UAPI, gateway, REST analytics, packaging and test harnesses.

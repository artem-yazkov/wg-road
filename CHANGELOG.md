# Changelog

## [1.0.0] - 2026-12-16

### Fixed / hardened (production readiness pass)

- Fixed persistent keepalive lifecycle: initial handshake on startup for
  idle peers, rekey at `REKEY_AFTER_TIME`, and automatic reconnection after
  idle session expiry; added 400 s idle simulation tests.
- Runtime lock/state/helper/DNS paths and persisted peer state are now scoped
  by network-namespace inode, preventing cross-netns collision or helper
  attachment.
- Persisted peer state is aligned with the analytics registry after startup
  merge; corrupt/insecure state logs `peer_state_load_failed` and falls back
  to config peers instead of blocking startup; atomic write fsyncs the parent
  directory.
- Reader shutdown checks stop while draining batches; worker panics immediately
  clear readiness; UAPI worker panics clear readiness too.
- UAPI rejects unsupported fwmark/update_only/unknown keys, supports large
  requests with a 30 s deadline, and compensates failed transactions with a
  shard barrier.
- `--redirect-gateway` preserves all peer endpoint host routes, skips
  pre-existing exact routes and restores only routes it added.
- REST warns on any non-loopback bind; systemd units gained additional sandbox
  hardening; packaging metadata, release artifact script, SBOM and tag release
  workflow added; workspace version bumped to 1.0.0.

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

# Changelog

## [Unreleased] - IPv6 fragment reassembly for TCP analytics

### Added / changed

- Added bounded IPv6 fragment reassembly for TCP analytics:
  `Ipv6FragmentReassembler` tracks fragments per peer/source/destination/
  identification with hard caps (64 concurrent datagrams, 512 KiB buffered
  bytes, 256 fragments/datagram, 65,535-byte payload, 30 s timeout), supports
  out-of-order fragments, TCP/extension headers split across fragments,
  duplicate suppression without lifetime refresh, overlap/conflict
  invalidation, per-peer isolation and cleanup on peer removal/key rotation.
- Outgoing fragments are reassembled in `Engine` before attaching
  `TcpPacket` metadata to `Action::SendDatagram`; received fragments are fed
  to `AnalyticsShard::observe` from the shard worker; `Analytics` and
  `TcpTracker` expose the same reassembly behavior.
- Added unit tests covering split TCP headers, extension-header fragments,
  out-of-order and duplicate fragments, per-peer isolation, fragment-count and
  memory caps, oversized/invalid fragments, timeouts, peer removal and engine
  TX integration. Updated architecture/security/limitations documentation and
  added ADR-0005.


## [Unreleased] - fuzzing, coverage, rustdoc and module split

### Added / changed

- Modularized large modules with explicit interfaces and dedicated test files:
  `engine/`, `runtime/uapi/`, `runtime/network/` (added `reconcile.rs` and
  `rollback.rs`), and `runtime/workers/` (`readers.rs`, `shard.rs`,
  `control.rs`). Public APIs and behavior are preserved.
- Added libFuzzer targets and seed corpora for `NetworkState::parse`,
  UAPI `set=1` parsing, REST request parsing, CLI/config parsing and the C ABI
  config/key helpers (`network_state`, `uapi_set`, `rest_request`, `cli_args`,
  `ffi_config`); pure parser modules (`uapi/parser.rs`, `network/state.rs`)
  are shared between production, tests and fuzz entry points.
- Added deterministic property tests for rollback-journal cleanup invariants
  and fail-safe/idempotent reconcile transitions across generated states.
- Added `check-coverage.sh` + CI line-coverage floor (`COVERAGE_MIN_LINES=65`,
  measured baseline 69.92%) and LCOV artifact upload. CI/unit now verifies
  rustdoc with `RUSTDOCFLAGS="-D warnings"`.
- Added rustdoc for public APIs (`#![warn(missing_docs)]` in both library
  crates), architecture diagrams (`docs/ARCHITECTURE.md`) and ADRs
  (`docs/adr/0001`..`0004`).
- Audited best-effort paths: propagate/log state and peer-persistence fsync,
  temp-file, cleanup, rollback, UAPI socket I/O and FFI stop errors instead of
  silently discarding them; documented expected cleanup-only ignores.


## [Unreleased] - rtnetlink network backend

### Added

- Synchronous `NetlinkBackend` (`core-rs/src/runtime/network/netlink.rs`) using
  `netlink-packet-route`/`netlink-packet-core`/`netlink-sys` for link up/MTU,
  IPv4/IPv6 address add and route defaults/add/replace/delete/existence;
  `nft`, `resolvectl` and filesystem operations remain delegated to the CLI
  system backend. Added `--network-backend auto|netlink|cli` (Rust and C CLIs),
  config `NetworkBackend`, and `WG_NETWORK_BACKEND`; `auto` prefers netlink and
  falls back to CLI with a structured warning if netlink is unavailable.
- Structured `RouteSpec` model (`route.rs`) for route destination and
  attributes (gateway, dev, table, metric, pref-src, proto, scope) shared by
  backends and `NetworkState`; state files now include structured `*_attrs`
  fields while retaining legacy `orig4`/`fallback4`/`route4` fields and legacy
  parsing for backward compatibility.
- `harness/scripts/test-netlink.sh` + Docker Compose `netlink` service/CI step:
  compares CLI vs netlink backends in isolated netns/veth (IPv4+IPv6, state
  diff, link/address/routes, cleanup), hides all `ip` binaries for the netlink
  run to prove no `ip` dependency for link/address/route, and covers `SIGKILL`
  crash reconciliation, reconcile fault injection/retry and no-original-default
  cleanup.
- Unit tests for route parsing/serialization, netlink message decoding, state
  legacy/structured compatibility, network backend config/CLI parsing; existing
  transactional fault-injection tests now exercise the structured backend API.

### Changed / hardened

- `NetworkGuard` no longer parses `ip` output for default routes/endpoint
  routes; route state and rollback operate on structured `RouteSpec` values.
- Route/netlink operations use a 10-second poll deadline and fail closed on
  malformed responses; netlink backend probes before selection and logs the
  selected backend.
- Documentation/security/audit inventories updated for the rtnetlink backend,
  structured state and new `unsafe` poll block; dependencies/SBOM updated.


## [Unreleased] - wg-quick userspace mode and full UAPI lifecycle

### Added

- `wg-road <interface>` userspace implementation mode compatible with
  `wg-quick` / `WG_QUICK_USERSPACE_IMPLEMENTATION`: creates the TUN device and
  `/run/wireguard/<interface>.sock` UAPI socket without requiring a private key
  or peers up front, daemonizes with a synchronous readiness/error pipe
  (redirecting stdio to `/dev/null`), removes the socket and stops threads when
  the TUN is deleted or on signals, and supports `--foreground`,
  `WG_ROAD_FOREGROUND=1`, `--uapi PATH`, `WG_UAPI_DIR` and `--workers N`.
  Interface mode skips network setup and peer-state persistence so `wg-quick`
  owns Address/MTU/routes/DNS/firewall; existing `wg-client-rust` /
  `wg-server-rust` config/gateway/REST mode is preserved.
- Full dynamic UAPI updates for `wg set`/`wg setconf`/`wg-quick`:
  - `private_key` updates the shared identity and flushes sessions,
    handshakes, cookies and queued plaintext in all shard engines (zero key
    clears the identity; handshake gate drops initiations while unconfigured);
  - `listen_port` rebinds the `SO_REUSEPORT` UDP socket set and reader threads
    transactionally, preserves fwmark, supports port `0` for ephemeral bind,
    and leaves the old sockets running on bind/spawn failure;
  - `fwmark` applies `SO_MARK` to every active UDP socket;
  - global control changes are rolled back together with peer transactions on
    UAPI failures and `get=1` reports the live key/port/fwmark.
- Added `wg-road` to CMake/Docker builds, static musl release artifacts,
  `.deb`/`.rpm` packaging, clean-install checks and CLI parity tests.
- Added `harness/scripts/test-wg-quick.sh` and Docker Compose `wg-quick`
  service/CI step exercising real `wg-quick` in network namespaces with forced
  userspace fallback: split-tunnel and full-tunnel (`AllowedIPs = 0.0.0.0/0`,
  auto `fwmark`/policy routing/nft) configs, `up`/`down`, `show`/`showconf`,
  handshake + ping, dynamic listen-port rebind, private-key rotation, fwmark
  update and TUN/UAPI socket cleanup.

### Changed / hardened

- UAPI runtime updates are serialized through a runtime control channel in the
  event loop; peer transactions and global control changes are transactional.
- Security/audit/README/changelog documentation updated for wg-quick mode,
  dynamic UAPI semantics and new unsafe syscall blocks (daemonization and
  `SO_MARK`).


## [Unreleased] - data path optimization and benchmarks

### Changed / optimized

- In-place transport crypto: `Session::encrypt_into` writes header + padded
  plaintext + tag into a single reusable buffer with detached ChaCha20-Poly1305;
  `Session::decrypt_in_place` authenticates/decrypts in place and strips padding
  with `copy_within`, eliminating intermediate AEAD/strip-padding allocations.
- Runtime owned-datagram receive path (`Engine::handle_datagram_owned`) moves
  decrypted packets into `Action::DeliverPacket` without extra copies.
- UDP/TUN batching reuse: `RecvBatchScratch`/`recv_batch_into` return metadata
  into reused buffers (one owned task copy), `SendBatchScratch` reuses
  sendmmsg address/iovec/msghdr storage, and per-shard batch vectors are reused.
- Added allocation-count integration test enforcing 0 allocations per
  transport encrypt/decrypt pair with reused buffers; expanded Criterion
  transport benchmarks with reused-buffer/in-place variants.
- Added `bench-compare.sh` (Criterion baseline regression gate with default 10%
  threshold, wg-road iperf3 matrix, optional wireguard-go/boringtun reference
  comparison via `bench-reference.sh`) and `PERFORMANCE.md` with methodology,
  budget, recording requirements and local reference numbers.
- Shard workers drain up to 64 queued tasks per iteration so `send_batch` can
  batch multiple outgoing packets; per-shard batch/scratch vectors are reused.
- Verification: workspace 172 tests (core lib 119 + allocation_path 1) + stress
  7/7, conformance 32/32, gateway 4/4, kernel interop 10/10, bench-compare and
  wireguard-go reference benchmark executed locally.

## [Unreleased] - privilege separation and secure REST defaults

### Changed / hardened

- Systemd template units now run as `User=wg-road`/`Group=wg-road` with bounded
  `AmbientCapabilities`/`CapabilityBoundingSet`, `RuntimeDirectory=wg-road`,
  `RuntimeDirectoryPreserve=yes`, `StateDirectory=wg-road`,
  `Environment=WG_RUNTIME_DIR=/run/wg-road`, and `LoadCredential` delivery of
  root-owned config files; added `sysusers.d` entry and package install hooks.
- Added `WG_RUNTIME_DIR`/`RUNTIME_DIRECTORY` support for runtime state (default
  `/run` behavior unchanged); non-root service runtime/state directories are
  owned/validated by the service user.
- REST now binds to loopback only by default; non-loopback plain-HTTP binds
  require `--rest-allow-non-loopback` (Rust/C CLIs) and emit a warning. Added
  Rust per-IP connection rate limiting (100/s) plus rate-limit/auth/non-loopback
  tests; C REST enforces the same opt-in with existing MHD limits.
- Added container non-root test suite (`test-nonroot.sh`) covering permission
  denied/allowed cases for config/token/runtime/TUN and REST opt-in, wired into
  CI.
- Updated README/SECURITY/changelog deployment guidance (non-root units, token
  ownership, TLS reverse proxy, DNS capability caveat).

## [Unreleased] - crypto and audit preparation

### Changed / hardened

- Replaced the project-local BLAKE2s implementation with RustCrypto `blake2`
  (audited crate, keyed MAC and unkeyed hash); added differential tests for
  BLAKE2s/HMAC/KDF against independent `blake2s_simd` while preserving RFC 7693
  and WireGuard KATs.
- Added `SECURITY_SCOPE.md` (threat model, trust boundaries, assets, security
  invariants, out-of-scope assumptions, audit focus) and
  `AUDIT_UNSAFE_FFI.md` (complete `unsafe` block and C ABI/FFI contract
  inventory).
- Verification: workspace 166 tests (core lib 117) + stress 7/7, cargo audit/
  deny ok, conformance 32/32, gateway 4/4, kernel interop 10/10.

## [Unreleased] - CI/release hardening

### Changed / hardened

- Reworked GitHub Actions workflows with SHA-pinned actions, least-privilege
  permissions, concurrency limits and timeouts: added coverage (cargo-llvm-cov),
  supply-chain job installing pinned cargo-audit/cargo-deny, packaging checks
  with clean Debian/Fedora installation tests, nightly extended fuzz workflow
  and a release workflow that calls CI as a mandatory reusable-workflow gate,
  builds without `SKIP_TESTS`, signs checksums when GPG secrets are configured,
  attests build provenance on public repositories and publishes GitHub Releases.
- Updated `build-release.sh` to include static binaries and RPM in
  `dist/`/`SHA256SUMS`; `generate-sbom.sh` reads workspace version/commit;
  `check-supply-chain.sh` audits both root and fuzz lock files and fails closed
  when CI requires the tools; added `test-package-install.sh`.
- Fixed RPM dependency name (`iproute` for Fedora/RHEL) and upgraded
  `x25519-dalek` 2.0.1 -> 3.0.0 (`curve25519-dalek` 5.1.0) to clear
  RUSTSEC-2026-0620; cargo-deny passes advisories/bans/licenses/sources.
- GitHub-hosted CI intentionally omits mandatory kernel interop without skip,
  long soak/load/benchmarks and external security audit (self-hosted/manual).

## [Unreleased] - production hardening pass 5

### Fixed / hardened

- Stale-state reconciliation is now fail-safe and retryable: every restore step
  (nft v4/v6, forwarding v4/v6, default routes, DNS resolv/systemd, endpoint
  routes) is checked; failures return an error and preserve the state file and
  DNS backup instead of silently deleting state. Reconcile operations are
  idempotent for retry, and shared-resource ownership is honored across active
  instances.
- Network-state atomic writes now fsync the parent directory after rename.
- Added fault-injection tests covering failure + retry at every reconcile step,
  shared routes/forwarding/NAT/DNS/default-route behavior across instances, and
  stacked default/DNS restoration.
- Verification: core-rs lib 118 tests (workspace 167 + stress 7), Rust
  ASan/TSan 118/118, conformance 32/32, gateway 4/4, crash-reconcile,
  systemd checks; kernel interop 10/10 was verified locally on commit
  417826b.

## [Unreleased] - production hardening pass 4

### Fixed / hardened

- Added `NetworkBackend` abstraction (`backend.rs`) with `SystemBackend` and a
  scripted `FakeBackend`; `NetworkGuard` now records every applied network
  mutation in a rollback journal, replays it in reverse on apply failure and
  during shutdown, removes the state file only after complete rollback, and
  keeps pending steps + state file when rollback fails for next-start
  reconciliation. Restores/removes `/etc/resolv.conf` correctly when the file
  was absent before apply.
- Added fault-injection unit tests covering endpoint-route rollback, failed
  rollback state retention, gateway forwarding/nft rollback, resolver backup
  restore/cleanup, absent resolv.conf rollback and successful cleanup.
- IPv6 fragmented TCP analytics now parses the first fragment (offset 0) even
  when the more-fragments bit (`M=1`) is set; later fragments remain ignored
  without full reassembly. Added coverage for atomic, first, non-first and
  truncated fragments.
- Verification in this pass: workspace tests **164 passed** (core lib 115),
  stress 7/7, Rust ASan/TSan 115/115, C ASan/UBSan via `test-unit.sh`,
  conformance 32/32, gateway 4/4, REST auth, crash reconciliation, systemd
  checks, fuzz targets compile.

## [Unreleased] - production hardening pass 3

### Fixed / hardened

- Runtime directory `/run/wg-rs-netns-<inode>` now must be a real directory
  (not a symlink), owned by the effective uid and mode `0700`. Lock files,
  network state temp files and persisted peer-state writes use `O_NOFOLLOW` +
  `create_new` temp names (state writes also refuse symlink targets); persisted
  peer-state directories are verified by owner as well as mode.
- Network state persistence failures now abort setup instead of being silently
  ignored; cleanup command failures emit `network_cleanup_failed` warnings.
  `ip`/`nft`/`resolvectl` resolution no longer falls back to `PATH`, and helper
  programs must be executable files under `/usr/sbin`, `/sbin`, `/usr/bin` or
  `/bin`.
- Automatic under-load/cookie protection is enabled by default for Rust/C CLIs
  and config files (`--no-auto-under-load` / `AutoUnderLoad=false` disables).
  C ABI `auto_under_load`: `0` = default enabled, positive = enabled, negative
  = disabled.
- Endpoint hostnames (`HOST:PORT`) are resolved via the system resolver in
  config files, Rust/C CLIs and the C ABI (IPv4 preferred); config fuzzing uses
  a no-DNS parser variant. UAPI endpoints remain literal socket addresses.
- Rust REST server accept loop now polls up to 1024 pending/slow connections
  non-blocking and only queues complete requests for response workers,
  preventing slowloris starvation of the 8-worker pool.
- Data path no longer copies full plaintext packets into
  `Action::SendDatagram` for analytics; it carries inner length plus optional
  parsed `TcpPacket` metadata. Analytics behavior is unchanged while avoiding
  per-packet plaintext duplication.
- Added tests for runtime-directory/lock/state symlink & ownership checks,
  trusted helper resolution, CLI/config auto-under-load defaults, DNS endpoint
  resolution, wg-quick-only key rejection, REST slowloris resistance, send-side
  TCP observation, DSCP/ECN preservation and IPv6 atomic fragment tracking.
- Documentation updated with pass-3 verification results (157 workspace tests +
  stress 7/7, Rust ASan/TSan 108/108, C ASan/UBSan via unit suite, conformance
  32/32, gateway 4/4, REST auth, crash reconciliation, systemd checks).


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

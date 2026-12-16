# Verification results

Results are host-dependent and should be refreshed per release/commit.

## Local verification — 2026-12-16

Environment: Linux x86_64, Rust 1.86.0, Docker available, `/dev/net/tun`
present.

Commands and results:

- `cargo fmt --all -- --check` — clean.
- `cargo clippy --workspace --all-targets -- -D warnings` — clean.
- `bash harness/scripts/test-unit.sh` — full fast suite passed (build, fmt,
  clippy `-D warnings`, CLI parity, C ASan/UBSan, Rust ASan/TSan, core-rs
  unit/integration/edge/property tests, cli-rs tests, C API smoke test).
- `bash harness/scripts/test-stress.sh` — **7/7 passed**.
- `cargo test --workspace` — all unit/integration/edge/property/stress/cli tests
  passed.
- `bash harness/scripts/test-cli.sh` — Rust/C CLI parity checks passed.
- `bash harness/scripts/test-c-sanitizers.sh` — C CLI ASan/UBSan checks passed.
- `bash harness/scripts/test-systemd-units.sh` — unit structure checks passed.
- `cargo check --manifest-path harness/fuzz/Cargo.toml` — fuzz targets compile
  (5 targets).
- Nightly Rust sanitizers on `core-rs` unit tests: AddressSanitizer **75/75
  passed**, ThreadSanitizer (`-Zbuild-std`) **75/75 passed**.
- `bash harness/scripts/test-crash-reconcile.sh` — stale state after `SIGKILL`
  reconciled for routes, DNS backup, gateway NAT/forwarding, plus multi-instance
  redirect cleanup in both stop orders, DNS backup stacking, gateway
  forwarding inheritance and shared endpoint-route ownership; legacy state
  parsing and per-resource ownership classification covered by unit tests.
- Hardening unit coverage: route-trie node recycling on prefix churn, bounded
  global/per-IP auto-under-load rate tracking, TCP full-table flood-cleanup
  throttling, bounded UAPI line/request handling, and immediate handshake
  resume after UAPI PSK/endpoint updates with queued packets.
- `bash harness/scripts/test-rest-auth.sh` — IPv4 + IPv6 loopback binds, 401/200,
  POST-with-body 405 on Rust and C servers.
- Manual user/net namespace smoke (`unshare -Urn`) for both C and Rust servers:
  REST token auth returned 401 unauthenticated and 200 for Bearer/X-API-Key on
  `/health`, `/analytics`, `/prometheus`; UAPI `get=1` reported a non-zero
  actual ephemeral `listen_port`; SIGTERM produced final stats JSON.

- Docker image build (`docker compose -f harness/docker-compose.yml build`) —
  succeeded, including release Rust/C builds, static musl CLIs and RPM.
- `docker compose -f harness/docker-compose.yml run --rm unit` — passed inside
  the image (fmt, clippy `-D warnings`, CLI parity, C ASan/UBSan, all fast
  suites, C API smoke test).
- `docker compose -f harness/docker-compose.yml run --rm conformance` —
  **32 passed, 0 failed** (4 Rust/C client/server combinations × 8 scenarios;
  cookie scenario confirms under-load cookie replies and stats).
- `bash harness/scripts/test-gateway.sh` — **4 passed, 0 failed** (gateway,
  IPv4+IPv6 default routes, REST/analytics, UAPI add/remove, cleanup baseline).
- `bash harness/scripts/test-rest-auth.sh` — Rust and C servers returned 401
  without auth and 200 with `Authorization: Bearer` / `X-API-Key` on
  `/health`, `/analytics`, `/prometheus`.
- Packaging checks inside Docker image (`test-packaging.sh`,
  `test-systemd-units.sh`) — passed.
- `bash harness/scripts/test-interop.sh` — **10 passed, 0 failed** (Rust/C
  client/server ↔ kernel WireGuard, plain and PSK, kernel baseline, IPv6,
  high TCP/packet load, analytics and cleanup).
- Docker fuzz `FUZZ_RUNS=10000` — all 5 targets (`parse_datagram`,
  `session_decrypt`, `config_parse`, `handshake_fuzz`, `engine_datagram`)
  completed without crashes (with seed corpora).
- `LOAD_CONNECTIONS=1000` and `LOAD_CONNECTIONS=100000` load runs — **PASS** for
  both Rust↔Rust and C↔C (100k concurrent TCP connections through tunnel/NAT,
  analytics and close verification).
- `cargo bench -p core-rs --bench core` — Criterion benchmarks completed.
- `BENCH_DURATION=1 BENCH_STREAMS=2 bash harness/scripts/bench-interop.sh` —
  iperf3 matrix completed: rust-rust, rust-kernel, kernel-rust, kernel-kernel.

Kernel interop, 100k load and benchmarks are runnable via the commands in
[testing.md](testing.md). Kernel interop requires a host kernel with
`CONFIG_WIREGUARD` and is skipped with a warning on hosted runners lacking it.


## Production-hardening verification — 2026-12-16 (working tree)

Environment: Linux x86_64, Rust 1.86, Docker 29.10, `/dev/net/tun` present.

Implemented and verified in this hardening pass:

- `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings` — clean.
- `bash harness/scripts/test-unit.sh` — passed (CMake release build, fmt/clippy,
  CLI parity, C ASan/UBSan, core-rs unit/integration/edge/property tests,
  cli-rs tests, C API smoke test). New unit coverage passed for UAPI
  transaction rollback/partial multi-shard failure, concurrent `wg set`
  serialization, cookie-reply rate limiting under valid-MAC1 flood, live-PID
  state refusal, exclusive TUN lock, mandatory REST token, BLAKE2s/HMAC KATs.
- `bash harness/scripts/test-stress.sh` — **7/7 passed**.
- `bash harness/scripts/test-rest-auth.sh` — passed: missing-token startup
  rejected by both Rust and C servers; IPv4/IPv6 auth 401/200, Bearer/X-API-Key
  and POST-with-body 405 checks passed.
- `bash harness/scripts/test-crash-reconcile.sh` — passed, including new
  same-TUN live-instance rejection with live first instance left undisturbed.
- `bash harness/scripts/test-gateway.sh` — **4 passed, 0 failed** with mandatory
  REST token applied to all C/Rust client/server combinations.
- `SOAK_DURATION_SECS=10 SOAK_INTERVAL_SECS=2 SOAK_RESTART_SECS=4 bash harness/scripts/test-soak.sh`
  — passed smoke soak with tunnel ping, authenticated REST probes, memory
  sampling (client/server ~16 MiB) and client restart recovery.
- P2 hardening unit coverage passed: duplicate AllowedIPs ownership transfer +
  LPM inbound validation, handshake attempt timeout under continuous traffic,
  non-TCP analytics sparse state, and Rust/C REST invalid-query 400 parity.
- Persistence/multi-instance verification passed: UAPI dynamic peer add/remove
  survives process restarts via `WG_STATE_DIR`; a second process on the same
  TUN attaches as a TUN-queue helper, does not alter primary routes/state, and
  exits when the primary stops.
- Long soak (hours/full day), 100k-connection load, kernel interop, fuzzing and
  external security audit were not re-run in this pass; use `test-soak.sh`,
  `test-load-100k.sh`, `test-interop.sh`, `test-fuzz.sh` on the target runners.

## What to record for future runs

For each release include:

- commit hash and date;
- toolchain versions (`rustc --version`, `docker --version`);
- unit/stress/conformance/gateway/packaging/fuzz pass counts;
- kernel interop matrix results (or explicit skip reason);
- load test counts/implementations and benchmark environment (CPU, kernel,
  iperf3 duration/streams).

# Verification results

Results are host-dependent and should be refreshed per release/commit.

## Local verification — 2026-12-16

Environment: Linux x86_64, Rust 1.86.0, Docker available, `/dev/net/tun`
present.

Commands and results:

- `cargo fmt --all -- --check` — clean.
- `cargo clippy --workspace --all-targets -- -D warnings` — clean.
- `bash harness/scripts/test-unit.sh` — full fast suite passed (build, fmt,
  clippy `-D warnings`, CLI parity, C ASan/UBSan, core-rs unit/integration/
  edge/property tests, cli-rs tests, C API smoke test).
- `cargo test --workspace` — all unit/integration/edge/property/stress/cli tests
  passed.
- `bash harness/scripts/test-cli.sh` — Rust/C CLI parity checks passed.
- `bash harness/scripts/test-c-sanitizers.sh` — C CLI ASan/UBSan checks passed.
- `bash harness/scripts/test-systemd-units.sh` — unit structure checks passed.
- `cargo check --manifest-path harness/fuzz/Cargo.toml` — fuzz targets compile
  (5 targets).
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
- Docker fuzz smoke `FUZZ_RUNS=500` — all 5 targets (`parse_datagram`,
  `session_decrypt`, `config_parse`, `handshake_fuzz`, `engine_datagram`)
  completed without crashes.
- `LOAD_CONNECTIONS=1000 bash harness/scripts/test-load-100k.sh` — **PASS**
  (Rust client ↔ Rust server, 1000 concurrent TCP connections through the
  tunnel/NAT, analytics and close verification).

Kernel interop, 100k load and benchmarks are runnable via the commands in
[testing.md](testing.md). Kernel interop requires a host kernel with
`CONFIG_WIREGUARD` and is skipped with a warning on hosted runners lacking it.

## What to record for future runs

For each release include:

- commit hash and date;
- toolchain versions (`rustc --version`, `docker --version`);
- unit/stress/conformance/gateway/packaging/fuzz pass counts;
- kernel interop matrix results (or explicit skip reason);
- load test counts/implementations and benchmark environment (CPU, kernel,
  iperf3 duration/streams).

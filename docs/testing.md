# Testing and CI

## Fast local/unit suite

```sh
bash harness/scripts/test-unit.sh
```

This runs, in order:

1. unified CMake build (Rust workspace + C CLIs + C API test);
2. `cargo fmt --all -- --check`;
3. `cargo clippy --workspace --all-targets -- -D warnings`;
4. `harness/scripts/test-cli.sh` — non-privileged Rust/C CLI parity and
   argument-validation checks (all documented flags, `--genkey`, invalid
   numeric values, `--config` conflict handling);
5. `harness/scripts/test-c-sanitizers.sh` — rebuilds the C CLI with
   ASan/UBSan and runs parser/keygen paths;
6. `harness/scripts/test-rust-sanitizers.sh` — runs `core-rs` unit tests under
   nightly AddressSanitizer and, when `rust-src` is installed, ThreadSanitizer
   (`-Zbuild-std`); skipped with a message when the toolchain is unavailable;
7. `cargo test --release -p core-rs --lib` (protocol/crypto/config/tcp/runtime
   unit tests including 100k-peer routing/config/analytics, route-trie churn,
   TCP flood-cleanup throttle, bounded auto-under-load state, UAPI size limits
   and TUN/UDP helpers);
8. `core-rs` integration, edge-case and property tests;
9. `clippy`/tests for `cli-rs` (CLI parsing, REST response builder, fixed REST
   pool auth/concurrency/shutdown);
10. `./build/test-c-api` (C ABI lifecycle/error/analytics smoke test).

## Stress and protocol suites

```sh
bash harness/scripts/test-stress.sh
cargo test --workspace
```

Stress covers 500 randomized handshakes with optional PSK/cookie MAC2, 5000
shuffled transport packets with replay injection, tampered/random ciphertext,
1000-packet bidirectional engine bursts, 1000 malformed/random datagrams plus
byte mutations, cookie reply roundtrips and a 400 s simulated rekey run under
5% loss/reordering.

## Network namespace conformance

```sh
sudo bash harness/scripts/test-conformance.sh
# or in Docker:
docker compose -f harness/docker-compose.yml run --rm conformance
```

The conformance binary creates two netns + veth, starts any client binary
(Rust/C) against any server binary, configures overlay TUN routes and runs 8
scenarios × 4 combinations = 32 cases: `basic`, `psk`, `cookie`, `flood`,
`ipv6`, `mtu`, `impairment` (netem loss/reordering/delay), `combined`.
Stats JSON is collected from `--stats` and validated.

## Gateway, REST/UAPI and cleanup matrix

```sh
bash harness/scripts/test-gateway.sh
```

Docker Compose scenario with 4 Rust/C client/server combinations:

- client has only underlay connectivity and redirects IPv4 + IPv6 defaults;
- server performs forwarding + nftables NAT;
- external HTTP target is fetched through the tunnel;
- `/health`, `/analytics`, `/metrics`, `/prometheus`, 404/405 are verified;
- UAPI `wg set` add, `wg show`/`showconf` visibility and `wg set remove` are
  verified on running servers;
- stopping the client removes `wg0`, restores routes/rules/IPv6 routes to the
  pre-client baseline and makes the target unreachable again.

REST token auth (401/200 for Bearer and X-API-Key, POST-with-body 405, IPv4
and IPv6 loopback bind) is checked separately for Rust and C servers by
`bash harness/scripts/test-rest-auth.sh`.

Crash reconciliation after `SIGKILL` (routes, DNS backup, gateway NAT and
forwarding sysctls, plus multi-instance redirect cleanup and shared endpoint
route ownership) is covered by `bash harness/scripts/test-crash-reconcile.sh`.

## Kernel WireGuard interoperability

```sh
bash harness/scripts/test-interop.sh
```

Requires host kernel with `CONFIG_WIREGUARD`. Matrix of 5 pairs × 2 modes
(plain, PSK): Rust client ↔ kernel server, C client ↔ kernel server, kernel
client ↔ Rust server, kernel client ↔ C server, kernel ↔ kernel baseline.
Checks HTTP through tunnel, REST health/prometheus/analytics, 200 parallel
64 KiB curl requests, `ping -f -c 1000`, IPv6 overlay connectivity, analytics
counters (`opened/closed >= 203`, `active == 0`) and client cleanup.

CI probes kernel WireGuard first and emits an explicit warning/skip on
GitHub-hosted runners where the module is unavailable; run on a privileged
self-hosted runner for mandatory coverage.

## Load and benchmarks

```sh
LOAD_CONNECTIONS=1000 bash harness/scripts/test-load-100k.sh
LOAD_CONNECTIONS=10000 bash harness/scripts/test-load-100k.sh
LOAD_CONNECTIONS=100000 bash harness/scripts/test-load-100k.sh
# choose implementations with LOAD_CLIENT / LOAD_SERVER = rust|c
LOAD_CONNECTIONS=1000 LOAD_CLIENT=c LOAD_SERVER=c bash harness/scripts/test-load-100k.sh

cargo bench -p core-rs --bench core
bash harness/scripts/bench-interop.sh
```

`cli-c/src/loadgen.c` is an epoll TCP sink/client used for simultaneous active
connection tests (default target ports 18081..18088 to avoid 4-tuple
exhaustion). Benchmarks use Criterion for core operations and iperf3 for
end-to-end throughput.

## Soak and profiling

```sh
SOAK_DURATION_SECS=3600 bash harness/scripts/test-soak.sh
SOAK_DURATION_SECS=3600 SOAK_RESTART_SECS=120 bash harness/scripts/test-soak.sh
```

`test-soak.sh` runs the Rust client/server pair in the gateway compose stack,
samples memory/traffic/REST health periodically, optionally restarts the
client, and fails on any dead process, failed health/tunnel probe or
unexpected container exit. Long runs (hours/full day) and the 100k-connection
load (`test-load-100k.sh`) should be executed on the target environment; see
`docs/verification.md` for dated results.

## Fuzzing

```sh
bash harness/scripts/test-fuzz.sh       # requires nightly + cargo-fuzz
FUZZ_RUNS=10000 docker compose -f harness/docker-compose.fuzz.yml run --rm --build fuzz
```

Targets in `harness/fuzz/fuzz_targets/`: `parse_datagram` (all wire parsers),
`session_decrypt`, `config_parse`, `handshake_fuzz` (mutated valid
initiation/response/cookie paths), `engine_datagram` (engine datagram + tick
path). Persistent seed files live in `harness/fuzz/seeds/` and are copied into
each target corpus before a run.

## CI gating vs manual/nightly

Gating on push/PR (`.github/workflows/ci.yml`):

- Docker image build + `unit` (includes fmt/clippy/CLI parity/C sanitizers),
  `stress`, `conformance`;
- `gateway` matrix + REST auth + crash reconcile checks;
- `rust-sanitizers` nightly ASan job for `core-rs`;
- `packaging` (static/RPM/deb checks);
- `fuzz` (10,000 runs per target);
- kernel interop probe — runs when available, otherwise explicitly skipped with
  warning.

Manual / release / self-hosted checks:

- kernel interop without graceful skip;
- 100k connection load runs (both Rust/Rust and C/C);
- Criterion microbenchmarks and iperf3 interop benchmark.

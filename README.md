# wg-road

Linux userspace implementation of the WireGuard v1 protocol in Rust: a reusable
protocol core, Rust and C CLIs, a sharded TUN/UDP runtime, UAPI/`wg-quick`
integration, transparent gateway/NAT/DNS management and observability.

## Features

- WireGuard v1 protocol core: Noise_IKpsk2, PSK, MAC1/MAC2 cookies, automatic
  under-load protection, transport sessions, replay window, timers/rekey/
  keepalive, IPv4/IPv6 AllowedIPs LPM routing and source validation.
- Sharded multithreaded Linux runtime: TUN multiqueue + `TUNSETOFFLOAD`,
  UDP `SO_REUSEPORT` with GSO/GRO, `recvmmsg`/`sendmmsg`, pooled zero-copy
  buffers, session-pinned RX lanes and inline TX encryption.
- Transparent gateway: IPv4/IPv6 redirect, nftables NAT, DNS via
  systemd-resolved or `/etc/resolv.conf`, transactional rollback and stale
  state reconciliation after `SIGKILL`/crash, safe stacked-instance cleanup.
- WireGuard-compatible UAPI Unix socket: dynamic peers, runtime
  `private_key`/`listen_port`/`fwmark` updates, peer persistence and
  `wg-quick` userspace mode (`wg-road <interface>`).
- Per-peer TCP analytics, traffic counters, Prometheus metrics and REST API
  (`/health`, `/ready`, `/analytics`, `/metrics`, `/prometheus`).
- Rust API, C ABI (`libcore_rs.so`, `wg.h`), Rust/C client-server CLIs,
  multi-peer config files, systemd template units, Debian/RPM packages,
  static musl builds, Docker and fuzz/conformance/gateway test harnesses.

Userspace only: there is no kernel module.

## Performance

Local two-container `iperf3` comparison on the same host (MTU 1420, 4 streams,
5 s, glibc build, `bench-reference.sh`; results depend on CPU/kernel/host load):

| Implementation | Throughput |
|---|---:|
| `wg-road` (Rust↔Rust) | ~6.41 Gbps avg (6.24–6.80; quiet run 6.51) |
| `wireguard-go` | ~6.03 Gbps avg (quiet run 5.77) |
| `amneziawg-go` | ~5.76 Gbps |
| `boringtun` (earlier comparison pass) | ~0.75 Gbps |

Static musl builds are slower than glibc builds. The data path is designed for
zero heap allocations per transport packet with reused buffers, enforced by
`core-rs/tests/allocation_path.rs`.

Reproduce:

```sh
WIREGUARD_GO_BIN=/path/to/wireguard-go \
AMNEZIAWG_GO_BIN=/path/to/amneziawg-go \
BENCH_DURATION=5 BENCH_STREAMS=4 bash harness/scripts/bench-compare.sh
cargo bench -p core-rs --bench core
```

## Architecture at a glance

```text
                       +--------------------------------------------+
                       |              Interfaces                    |
                       |  CLI/config | UAPI socket | REST/Prometh.  |
                       |  C ABI (wg.h / libcore_rs.so)              |
                       +---------------------+----------------------+
                                             |
                       +---------------------v----------------------+
                       |            Linux runtime                   |
                       |  event loop + worker pools + supervision   |
                       |                                            |
                       |  TUN multiqueue <-> inline TX / RX lanes   |
                       |       |                    |               |
                       |  NetworkGuard         UDP SO_REUSEPORT      |
                       |  (routes/NAT/DNS/     (GSO/GRO, recvmmsg/   |
                       |   rollback/reconcile)  sendmmsg)            |
                       +---------------------+----------------------+
                                             |
                       +---------------------v----------------------+
                       |          Protocol core (core-rs)           |
                       |  Engine / shards, Noise handshake, cookies |
                       |  sessions + replay, crypto, AllowedIPs LPM |
                       |  TCP analytics + IPv6 fragment reassembly  |
                       +--------------------------------------------+
```

See [`ARCHITECTURE.md`](ARCHITECTURE.md) for the detailed data flow, buffer
ownership, locking model, UAPI transactions and network reconciliation.

## Test architecture

```text
                       +-------------------------------------+
                       |  core-rs unit/edge/property/stress  |
                       |  engine + runtime helpers, pure,    |
                       |  163 lib tests + integration suites |
                       +------------------+------------------+
                                          |
        +---------------------------------+----------------------------------+
        |                                 |                                  |
+-------v--------+              +---------v---------+              +---------v---------+
| conformance    |              | gateway matrix    |              | wg-quick + netlink|
| netns/veth or  |              | Docker client +   |              | real netns tests: |
| bridge, 4      |              | server + egress   |              | wg-quick UAPI/    |
| client×server  |              | target, 4 pairs,  |              | routes, CLI vs    |
| combos × 9     |              | REST/UAPI/crash   |              | rtnetlink backend |
| scenarios = 36 |              | reconcile         |              |                   |
+-------+--------+              +---------+---------+              +---------+---------+
        |                                 |                                  |
        +---------------------------------+----------------------------------+
                                          |
                       +------------------v------------------+
                       | CI quality gates                     |
                       | unit-stress-conformance, sanitizers  |
                       | coverage (>=65%), gateway, interop,  |
                       | packaging, supply-chain, fuzz        |
                       +-------------------------------------+
```

- **Unit/protocol**: `core-rs` lib tests (protocol, crypto, config, TCP
  analytics, runtime helpers, UAPI), integration, edge-case, property and
  allocation tests.
- **Stress**: randomized handshakes, reordered/replayed transport traffic,
  malformed/random datagrams, cookie roundtrips and simulated long rekey runs.
- **Conformance**: `harness/test-conformance` starts Rust/C client/server
  combinations in network namespaces across `basic`, `psk`, `cookie`, `flood`,
  `ipv6`, `mtu`, `impairment`, `combined` and `multi-client` (3 clients, per-peer
  UAPI stats).
- **Gateway**: Docker matrix for Rust/C client×server with redirect gateway,
  NAT, external HTTP target, REST, UAPI and cleanup; separate REST auth and
  crash-reconciliation scripts.
- **wg-quick/netlink**: real `wg-quick` lifecycle and dynamic UAPI updates;
  comparative CLI vs netlink backend test in a netns/veth environment.
- **Kernel interop**: kernel WireGuard vs Rust/C pairs (plain/PSK) on hosts with
  `CONFIG_WIREGUARD`.
- **Fuzzing**: 10 targets covering parsers, engine, crypto/session, network
  state, UAPI, REST, CLI and C ABI config.

## Build

Prerequisites: Linux, Rust 1.86+ (toolchain pin in `rust-toolchain.toml`), C
compiler, CMake >= 3.20, `libmicrohttpd-dev`, `iproute2`, `nftables`,
`iputils-ping`; `/dev/net/tun` and root/`CAP_NET_ADMIN` for network tests.
Docker is optional for the container suites.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
```

Artifacts in `build/`: `wg-client-rust`, `wg-server-rust`, `wg-road`,
`libcore_rs.so`, `wg-client-c`, `wg-server-c`, `test-conformance`,
`test-c-api`, `wg-loadgen`.

Optional builds:

```sh
bash harness/scripts/build-static.sh   # static musl CLIs in build/static/
bash harness/scripts/build-release.sh  # packages, static CLIs, SBOM, SHA256SUMS
bash harness/scripts/build-deb.sh      # dist/*.deb
bash harness/scripts/build-rpm.sh      # dist/*.rpm

docker compose -f harness/docker-compose.yml build  # test image wg-road-local
```

## Run

Generate keys:

```sh
./build/wg-server-rust --genkey   # prints "private public"
./build/wg-client-c --genkey
```

Rust server + client (gateway + REST):

```sh
./build/wg-server-rust \
  --private-key SERVER_PRIVATE --peer-public-key CLIENT_PUBLIC \
  --listen 0.0.0.0:51820 --address 10.99.0.2/24 \
  --allowed-ips 10.99.0.1/32 --gateway \
  --rest 127.0.0.1:9090 --rest-token-file /etc/wg-road/rest.token

./build/wg-client-rust \
  --private-key CLIENT_PRIVATE --peer-public-key SERVER_PUBLIC \
  --endpoint SERVER_IP:51820 --address 10.99.0.1/24 \
  --allowed-ips 0.0.0.0/0 --redirect-gateway
```

Standard `wg-quick` integration:

```sh
sudo WG_QUICK_USERSPACE_IMPLEMENTATION=/usr/bin/wg-road wg-quick up wg0
sudo wg show wg0
sudo WG_QUICK_USERSPACE_IMPLEMENTATION=/usr/bin/wg-road wg-quick down wg0
```

Multi-peer config (`--config FILE`, mode `0600`):

```ini
[Interface]
PrivateKey = BASE64_SERVER_PRIVATE_KEY
Listen = 0.0.0.0:51820
Address = 10.99.0.2/24
Gateway = true
Rest = 127.0.0.1:9090

[Peer]
PublicKey = BASE64_CLIENT_PUBLIC_KEY
AllowedIPs = 10.99.0.1/32
```

Common options: `--tun NAME`, `--address6 CIDR`, `--dns IP`, `--mtu N`,
`--workers N` (1..64), `--network-backend auto|netlink|cli`, `--uapi PATH`,
`--under-load`, `--no-auto-under-load`, `--preshared-key`, `--stats`.
`wg show/showconf/set/setconf` work through `--uapi`; REST requires a non-empty
token (prefer `--rest-token-file` or `WG_REST_TOKEN_FILE`).

## Verify

Quick manual checks:

```sh
# tunnel traffic
ip netns exec <ns> ping -c 3 10.99.0.2
# REST health / readiness / metrics
curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:9090/health
curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:9090/ready
curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:9090/prometheus
```

Automated tests:

```sh
# Host build + unit/edge/property/allocation/CLI/C-API suite
bash harness/scripts/test-unit.sh

# Containerized suites (recommended on CI)
docker compose -f harness/docker-compose.yml run --rm unit
docker compose -f harness/docker-compose.yml run --rm stress
docker compose -f harness/docker-compose.yml run --rm conformance
docker compose -f harness/docker-compose.yml run --rm wg-quick
docker compose -f harness/docker-compose.yml run --rm netlink

# Gateway matrix, REST auth and crash reconciliation
bash harness/scripts/test-gateway.sh
bash harness/scripts/test-rest-auth.sh
bash harness/scripts/test-crash-reconcile.sh

# Kernel WireGuard interop (requires host CONFIG_WIREGUARD)
bash harness/scripts/test-interop.sh

# Quality gates
COVERAGE_MIN_LINES=65 bash harness/scripts/check-coverage.sh
bash harness/scripts/test-c-sanitizers.sh
RUSTFLAGS="-Zsanitizer=address" cargo +nightly test -p core-rs --lib
FUZZ_RUNS=10000 docker compose -f harness/docker-compose.fuzz.yml run --rm --build fuzz

# Load, soak and benchmarks
LOAD_CONNECTIONS=1000 bash harness/scripts/test-load-100k.sh
SOAK_DURATION_SECS=3600 bash harness/scripts/test-soak.sh
bash harness/scripts/bench-compare.sh
```

Useful direct Cargo commands: `cargo test --workspace --release`,
`cargo clippy --workspace --all-targets -- -D warnings`,
`cargo fmt --all -- --check`, `cargo doc --workspace --no-deps`.

## Operations and security

- Config, token and persisted-state files must be mode `0600` (directories
  `0700`); group/world-accessible files are rejected.
- Prefer token files/environment over `--rest-token` (visible in `ps`); REST is
  plain HTTP and binds to loopback by default. Non-loopback binds require
  `--rest-allow-non-loopback` and should sit behind a TLS proxy.
- Runtime/state paths are namespaced by network-namespace inode under
  `/run/wg-rs-netns-<inode>/` and reject symlinks/bad ownership/modes.
- `--redirect-gateway`, `--gateway` and non-zero `fwmark` need
  `CAP_NET_ADMIN`; `/dev/net/tun` access is required. systemd units run as
  `wg-road` with bounded capabilities, `NoNewPrivileges` and protected
  filesystem paths.
- Logs go to stderr (`WG_LOG_LEVEL`, `WG_LOG_JSON=1`); let journald/logrotate
  manage files. `--stats` prints JSON counters on exit.
- Out of scope: non-Linux platforms, kernel module, kernel WireGuard netlink
  device API, RFC 6040 outer DSCP/ECN marking, multi-hour soak/100k-load
  verification and full fuzz campaigns in the default hosted CI.
- License: BSD-3-Clause (`LICENSE`). Vendored
  `cli-c/third_party/microhttpd/microhttpd.h` remains LGPL-2.1-or-later.

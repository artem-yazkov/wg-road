# wg-road

Linux userspace implementation of the WireGuard v1 protocol in Rust: a reusable
protocol core, Rust and C CLIs, a sharded TUN/UDP runtime, UAPI/`wg-quick`
integration, transparent gateway/NAT/DNS management and observability.

## Contents

- [Features](#features)
- [Performance comparison](#performance-comparison)
- [Architecture at a glance](#architecture-at-a-glance)
- [Test architecture](#test-architecture)
- [Build from source](#build-from-source)
- [Run and verify manually](#run-and-verify-manually)
- [Automated tests on a local stand](#automated-tests-on-a-local-stand)
- [Operations and security](#operations-and-security)

## Features

- WireGuard v1 protocol core: Noise_IKpsk2, PSK, MAC1/MAC2 cookies, automatic
  under-load protection, transport sessions, replay window, timers/rekey/
  keepalive, IPv4/IPv6 AllowedIPs LPM routing and source validation.
- Sharded multithreaded Linux runtime: TUN multiqueue + `TUNSETOFFLOAD`,
  UDP `SO_REUSEPORT` with GSO/GRO, `recvmmsg`/`sendmmsg`, pooled zero-copy
  buffers, flow-sharded TUN queues, batched parallel TX/RX crypto and
  session-pinned sequential replay/order.
- Transparent gateway: IPv4/IPv6 redirect, nftables NAT, DNS via
  systemd-resolved or `/etc/resolv.conf`, transactional rollback and stale
  state reconciliation after `SIGKILL`/crash, safe stacked-instance cleanup.
- WireGuard-compatible UAPI Unix socket: dynamic peers, runtime
  `private_key`/`listen_port`/`fwmark` updates, peer persistence and
  `wg-quick` userspace mode (`wg-road <interface>`).
- Per-peer TCP analytics, traffic counters, Prometheus metrics and REST API
  (`/health`, `/ready`, `/analytics`, `/metrics`, `/prometheus`).
- Rust API (`wg-road` crate), C ABI (`wg-road.so`, `wg_road.h`), Rust/C client-server CLIs,
  multi-peer config files, systemd template units, Debian/RPM packages,
  static musl builds, Docker and fuzz/conformance/gateway test harnesses.

Userspace only: there is no kernel module.

## Performance comparison

Local two-container `iperf3` comparison on the same host (Intel i7-8750H,
12 logical CPUs; MTU 1420, one peer, 5 s per run, 3 runs averaged, glibc;
direct tunnel without gateway/NAT; results depend on CPU/kernel/host load):

| Implementation | Description | 1 stream | 6 streams |
|---|---|---:|---:|
| [**`wg-road`**](https://github.com/wg-road/wg-road) | This project: Rust protocol core with flow-sharded TUN/UDP runtime, parallel TX/RX crypto, gateway/NAT/DNS, UAPI and observability | **6.24 Gbps** | **8.21 Gbps** |
| [`wireguard-go`](https://github.com/WireGuard/wireguard-go) | Official WireGuard userspace implementation in Go with TUN and UAPI (v0.0.20250522) | 6.59 Gbps | 6.25 Gbps |
| [`gotatun`](https://github.com/mullvad/gotatun) | Mullvad's Rust fork of BoringTun with library and CLI (0.11.0) | 1.89 Gbps | 1.84 Gbps |
| [`neptun`](https://github.com/NordSecurity/neptun) | NordSecurity Rust implementation based on BoringTun, library and `neptun-cli` (0.6.0) | 1.58 Gbps | 1.78 Gbps |
| [Linux kernel WireGuard](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/drivers/net/wireguard) | Upstream in-kernel WireGuard implementation; host module 7.3.7-arch1-1 in the same container pair | 1.98 Gbps | 1.95 Gbps |

The kernel-module result reflects this container/single-peer setup and did not
scale with iperf streams here; measure on bare metal or a tuned multi-queue
deployment for kernel comparisons.

Static musl builds are slower than glibc builds on the same host. The data path
is designed for zero heap allocations per transport packet with reused buffers,
enforced by `core-rs/tests/allocation_path.rs`.

Reproduce (build the image first with
`docker compose -f harness/docker-compose.yml build`):

```sh
# Repeat with BENCH_STREAMS=1 and BENCH_STREAMS=6 (3 runs per mode)
WIREGUARD_GO_BIN=/path/to/wireguard-go \
BENCH_DURATION=5 BENCH_STREAMS=1 bash harness/scripts/bench-compare.sh

# Any other implementation binary compatible with the reference runner:
BENCH_DURATION=5 BENCH_STREAMS=1 \
  bash harness/scripts/bench-reference.sh gotatun /path/to/gotatun
cargo bench -p wg-road --bench core
```

## Architecture at a glance

```mermaid
flowchart TB
    subgraph Users["Local users and control planes"]
        WG["wg / wg-quick"]
        RESTC["REST / Prometheus client"]
        CAPI["C ABI consumer"]
        CLI["Rust / C CLIs"]
    end

    subgraph Ifaces["Interfaces"]
        UAPI["UAPI Unix socket<br/>runtime/uapi"]
        REST["REST server<br/>wg-road-cli"]
        FFI["C ABI<br/>wg-road.so + wg_road.h"]
        CFG["CLI / INI config parser"]
    end

    subgraph Runtime["Linux runtime (wg_road::runtime)"]
        Event["Event loop + control channel<br/>readiness + panic supervision"]
        Planes["Worker planes<br/>shards · readers · RX lanes · writers<br/>crypto pool · handshake pool · analytics"]
        IO["TUN multiqueue + UDP SO_REUSEPORT<br/>GSO/GRO · recvmmsg/sendmmsg · PacketPool"]
        Net["NetworkGuard<br/>redirect/gateway/NAT/DNS<br/>rollback journal + stale reconcile"]
        Backends["NetworkBackend<br/>netlink (default) / CLI ip / Fake"]
        State["Runtime state<br/>/run/wg-rs-netns-inode/<br/>state files + locks + helper socket"]
    end

    subgraph Core["Protocol core (wg-road)"]
        Engine["Engine<br/>peers · sessions · timers · queues"]
        Noise["Noise_IKpsk2 handshake<br/>MAC1/MAC2 cookies · HKDF"]
        Crypto["Crypto primitives<br/>X25519 · ChaCha20-Poly1305 · BLAKE2s"]
        Route["AllowedIPs LPM RouteTable<br/>source validation · endpoint roaming"]
        Analytics["TCP analytics<br/>flow tracker · IPv6 reassembly"]
        Config["Config parser<br/>+ RuntimeConfig"]
    end

    WG --> UAPI
    RESTC --> REST
    CAPI --> FFI
    CLI --> CFG

    UAPI --> Event
    REST --> Analytics
    FFI --> Event
    CFG --> Event

    Event --> Planes
    Planes --> IO
    Planes --> Engine
    Planes --> Analytics
    Planes --> Net
    Net --> Backends
    Net --> State
    Engine --> Noise
    Noise --> Crypto
    Engine --> Route
    Analytics -. reports counters/events .-> Engine
    IO -. offloaded counters .-> Engine
```

Key ideas: protocol state lives only in shard-owned `Engine`s; the packet fast
path works on immutable session snapshots, shared atomic nonce counters and
pooled buffers; all host network mutations are journaled and reconciled after
crashes. See [`ARCHITECTURE.md`](ARCHITECTURE.md) for details.

## Test architecture

```mermaid
flowchart TB
    subgraph CoreTests["Deterministic core and unit layer"]
        Unit["wg-road unit tests<br/>protocol · crypto · config · TCP<br/>runtime helpers · UAPI (163 lib tests)"]
        Integ["Integration suites<br/>engine_tests · edge_cases<br/>properties · stress · allocation_path"]
        CliTests["CLI / C surface<br/>Rust/C argument parity · C API smoke<br/>REST server unit tests"]
        Unit --> Integ
        Unit --> CliTests
    end

    subgraph NetTests["Network / container integration layer"]
        Conf["Conformance orchestrator<br/>netns + veth or bridge<br/>4 client×server combos × 9 scenarios = 36"]
        Wgq["wg-quick lifecycle<br/>netns + real wg-quick<br/>split/full tunnel + dynamic UAPI"]
        Netlink["CLI vs netlink backend<br/>netns/veth + redirect-gateway<br/>rollback/reconcile fault injection"]
        Gateway["Gateway matrix<br/>Docker client/server/egress target<br/>redirect + NAT + REST + UAPI cleanup"]
        RestAuth["REST auth + crash reconcile<br/>401/200/405 · SIGKILL recovery<br/>DNS/NAT/forwarding/multi-instance"]
        Interop["Kernel WireGuard interop<br/>5 pairs × plain/PSK<br/>requires CONFIG_WIREGUARD"]
    end

    subgraph Gates["Quality, security and packaging gates"]
        San["Sanitizers<br/>Rust ASan/TSan · C ASan/UBSan"]
        Cov["Coverage<br/>llvm-cov line floor 65%<br/>current ~70.6%"]
        Fuzz["Fuzzing<br/>10 targets: parsers, engine, UAPI,<br/>REST, network state, CLI/FFI"]
        Pkg["Packaging<br/>systemd checks · deb/rpm · static musl<br/>SBOM · checksums · clean install"]
        Supply["Supply chain<br/>cargo audit + cargo deny"]
        Load["Load / soak / benchmarks<br/>100k TCP connections · soak · iperf3"]
    end

    CoreTests --> Conf
    CoreTests --> Wgq
    CoreTests --> Netlink
    CoreTests --> Gateway
    Gateway --> RestAuth
    CoreTests --> San
    CoreTests --> Cov
    CoreTests --> Fuzz
    CoreTests --> Pkg
    CoreTests --> Supply
    Gateway --> Load
```

- **Core tests** are fast, deterministic and mostly rootless; the allocation
  test uses a counting global allocator to require 0 allocations per transport
  encrypt/decrypt pair with reused buffers.
- **Network/container suites** exercise real TUN/UDP sockets, namespaces,
  nftables, DNS, routes and `wg`/`wg-quick` tooling inside Docker.
- **CI** runs `unit-stress-conformance`, `rust-sanitizers`, `coverage`,
  `gateway`, `kernel-interop` (probe + graceful skip when unavailable),
  `packaging`, `supply-chain` and `fuzz` (10k runs/target). Extended fuzz,
  mandatory kernel interop, soak, 100k load and benchmarks are local/self-hosted
  gates.

## Build from source

### Prerequisites

Linux host with Rust 1.86+ (`rust-toolchain.toml` pins 1.86.0), CMake >= 3.20,
Make or Ninja, C compiler, `pkg-config`/headers for libmicrohttpd, and test
tools:

```sh
# Debian / Ubuntu
sudo apt-get update
sudo apt-get install -y build-essential cmake pkg-config libmicrohttpd-dev \
  iproute2 iputils-ping nftables wireguard-tools libcap2-bin \
  musl-tools rpm python3 curl

# Fedora / RHEL-like
sudo dnf install -y gcc gcc-c++ make cmake libmicrohttpd-devel \
  iproute iputils nftables wireguard-tools libcap rpm-build musl-gcc python3 curl

# Rust toolchain pin (if rustup is not already configured)
rustup toolchain install 1.86.0 --profile minimal --component rustfmt,clippy
rustup override set 1.86.0   # or rely on the tracked rust-toolchain.toml
```

`/dev/net/tun` must exist and be accessible for runtime tests; network
namespaces / gateway / `wg-quick` tests need root or the capabilities described
below. Docker is optional for containerized suites.

### Manual build (recommended)

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
```

The unified CMake build invokes Cargo for the Rust workspace
(`wg-road`, `wg-road-cli`, `harness/test-conformance`) and builds the C CLIs/C API
test with CMake. Outputs in `build/`:

| Artifact | Purpose |
|---|---|
| `build/wg-road-srv`, `build/wg-road-cli` | all-in-one Rust server/client CLIs |
| `build/wg-road` | `wg-quick` userspace interface entrypoint |
| `build/wg-road.so`, `core-rs/include/wg_road.h` | C ABI shared library + public header |
| `build/wg-road-c-srv`, `build/wg-road-c-cli` | C server/client CLIs over `wg-road.so` |
| `build/test-conformance`, `build/test-c-api`, `build/wg-loadgen` | test/load tools |

Useful direct Cargo builds/checks without CMake:

```sh
cargo build --release --workspace --locked --offline
cargo test --workspace --release --offline
cargo clippy --workspace --all-targets --offline -- -D warnings
cargo fmt --all -- --check
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
```

Clean rebuild from scratch:

```sh
rm -rf build
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
```

### Static binaries, packages and Docker

```sh
# Static musl Rust CLIs -> build/static/
bash harness/scripts/build-static.sh

# Debian and RPM packages -> dist/
bash harness/scripts/build-deb.sh
bash harness/scripts/build-rpm.sh

# Full release bundle: tests, static CLIs, packages, SBOM, SHA256SUMS
bash harness/scripts/build-release.sh
# SKIP_TESTS=1 skips unit/stress inside build-release.sh; WG_SIGN_KEY=<gpg-id>
# additionally signs SHA256SUMS.

# Container image used by all containerized suites
docker compose -f harness/docker-compose.yml build
```

The image is `wg-road-local` built from `harness/Dockerfile`
(`rust:1.86.0-bookworm`, test tools, pre-fetched Cargo dependencies, static
CLIs and RPM built during image creation).

## Run and verify manually

### 1. Keys and simple CLI smoke checks

```sh
read -r S_PRIV S_PUB < <(./build/wg-road-srv --genkey)
read -r C_PRIV C_PUB < <(./build/wg-road-cli --genkey)
./build/wg-road-c-cli --genkey
./build/wg-road --help >/dev/null
```

### 2. Local namespace test stand (root)

This reproduces the conformance topology without Docker: two network
namespaces connected by a veth pair, server netns `wgs` (`172.31.90.2`), client
netns `wgc` (`172.31.90.1`), overlay `10.99.0.0/24`, UAPI socket exposed to the
standard `wg` tool through `/var/run/wireguard/wg0.sock`.

```bash
# Prepare a clean environment
sudo rm -rf /run/wireguard /tmp/wg-demo
sudo mkdir -p /run/wireguard /tmp/wg-demo
sudo chmod 700 /run/wireguard
printf 'demo-token\n' | sudo tee /tmp/wg-demo/rest.token >/dev/null
sudo chmod 600 /tmp/wg-demo/rest.token

# Keys
read -r S_PRIV S_PUB < <(./build/wg-road-srv --genkey)
read -r C_PRIV C_PUB < <(./build/wg-road-cli --genkey)

# Namespaces + veth underlay
sudo ip netns del wgs 2>/dev/null || true
sudo ip netns del wgc 2>/dev/null || true
sudo ip netns add wgs
sudo ip netns add wgc
sudo ip link add veth_s type veth peer name veth_c
sudo ip link set veth_s netns wgs
sudo ip link set veth_c netns wgc
sudo ip netns exec wgs ip addr add 172.31.90.2/24 dev veth_s
sudo ip netns exec wgc ip addr add 172.31.90.1/24 dev veth_c
sudo ip netns exec wgs ip link set lo up
sudo ip netns exec wgc ip link set lo up
sudo ip netns exec wgs ip link set veth_s up
sudo ip netns exec wgc ip link set veth_c up

# Start server inside wgs (foreground process; logs to file)
sudo ip netns exec wgs env WG_LOG_LEVEL=info ./build/wg-road-srv \
  --private-key "$S_PRIV" --peer-public-key "$C_PUB" \
  --listen 172.31.90.2:51820 --tun wg0 \
  --address 10.99.0.2/24 --allowed-ips 10.99.0.1/32 \
  --uapi /var/run/wireguard/wg0.sock \
  --rest 127.0.0.1:9090 --rest-token-file /tmp/wg-demo/rest.token \
  --stats >/tmp/wg-demo/server.log 2>&1 &
SERVER_PID=$!

# Start client inside wgc
sudo ip netns exec wgc env WG_LOG_LEVEL=info ./build/wg-road-cli \
  --private-key "$C_PRIV" --peer-public-key "$S_PUB" \
  --endpoint 172.31.90.2:51820 --tun wg0 \
  --address 10.99.0.1/24 --allowed-ips 0.0.0.0/0 \
  --stats >/tmp/wg-demo/client.log 2>&1 &
CLIENT_PID=$!

# Wait for both TUN devices
for _ in $(seq 1 100); do
  sudo ip netns exec wgc ip link show dev wg0 >/dev/null 2>&1 && break
  sleep 0.05
done
```

Verify connectivity, UAPI and REST:

```bash
# Overlay ping in both directions (first packet triggers handshake)
sudo ip netns exec wgc ping -c 3 -W 2 10.99.0.2
sudo ip netns exec wgs ping -c 3 -W 2 10.99.0.1

# UAPI using standard wg tooling
sudo ip netns exec wgs wg show wg0
sudo ip netns exec wgs wg showconf wg0
sudo ip netns exec wgs wg set wg0 peer "$C_PUB" persistent-keepalive 25
sudo ip netns exec wgs wg show wg0 persistent-keepalive

# REST: health / readiness / analytics / Prometheus (inside server netns)
sudo ip netns exec wgs curl -fsS -H 'Authorization: Bearer demo-token' \
  http://127.0.0.1:9090/health
sudo ip netns exec wgs curl -fsS -H 'Authorization: Bearer demo-token' \
  http://127.0.0.1:9090/ready
sudo ip netns exec wgs curl -fsS -H 'Authorization: Bearer demo-token' \
  http://127.0.0.1:9090/analytics
sudo ip netns exec wgs curl -fsS -H 'Authorization: Bearer demo-token' \
  http://127.0.0.1:9090/prometheus | head
```

Clean up:

```bash
sudo kill -TERM "$CLIENT_PID" "$SERVER_PID" 2>/dev/null || true
wait "$CLIENT_PID" "$SERVER_PID" 2>/dev/null || true
sudo ip netns del wgc 2>/dev/null || true
sudo ip netns del wgs 2>/dev/null || true
sudo rm -rf /run/wireguard /tmp/wg-demo
```

Logs should contain `runtime_start` / `handshake_completed`; `--stats` prints
final JSON counters on exit.

### 3. `wg-quick` manual check

`wg-quick` only falls back to the userspace implementation when
`ip link add ... type wireguard` fails and `/sys/module/wireguard` is absent.
On a host with kernel WireGuard loaded, use the test script/container below to
force the fallback path deterministically. On a host without kernel WireGuard:

```bash
sudo WG_QUICK_USERSPACE_IMPLEMENTATION="$PWD/build/wg-road" \
  wg-quick up wg0
sudo wg show wg0
sudo wg set wg0 listen-port 51821
sudo WG_QUICK_USERSPACE_IMPLEMENTATION="$PWD/build/wg-road" \
  wg-quick down wg0
```

`wg-quick` owns addresses/MTU/routes/DNS/hooks; `wg-road <interface>` only
creates the TUN + UAPI socket (`/run/wireguard/<iface>.sock`, override with
`WG_UAPI_DIR` or `--uapi`), daemonizes after a readiness handshake and supports
dynamic `private_key`/`listen_port`/`fwmark` UAPI updates.

### 4. Transparent gateway manual check

Client:

```bash
sudo ./build/wg-road-cli \
  --private-key "$C_PRIV" --peer-public-key "$S_PUB" \
  --endpoint 192.168.250.20:51820 \
  --address 10.99.0.1/24 --address6 fd00:99::1/64 \
  --allowed-ips 0.0.0.0/0,::/0 --redirect-gateway
```

Server:

```bash
sudo ./build/wg-road-srv \
  --private-key "$S_PRIV" --peer-public-key "$C_PUB" \
  --listen 0.0.0.0:51820 \
  --address 10.99.0.2/24 --address6 fd00:99::2/64 \
  --allowed-ips 10.99.0.1/32,fd00:99::1/128 --gateway
```

`--redirect-gateway` preserves an endpoint host route through the original
uplink and restores default routes on cleanup; `--gateway` enables forwarding
and installs nftables masquerade rules (`wg_rs_nat_<tun>` /
`wg_rs_nat6_<tun>`). State files and backups live under
`/run/wg-rs-netns-<netns-inode>/`; after `SIGKILL`, the next start reconciles
stale routes/NAT/DNS/forwarding before applying new state.

## Automated tests on a local stand

General preparation:

```sh
# Build binaries/image once; most scripts assume these exist
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build --parallel
docker compose -f harness/docker-compose.yml build
# Verify TUN + Docker; network tests need root / privileged or explicit caps
ls -l /dev/net/tun
docker info >/dev/null
```

### Fast unit, protocol, CLI and C API suite

```sh
# Dockerized (recommended; matches CI)
docker compose -f harness/docker-compose.yml run --rm unit

# Or directly on the host (requires the full local toolchain)
bash harness/scripts/test-unit.sh
```

Runs in order: CMake build; `cargo fmt --check`; `cargo clippy
--workspace --all-targets -D warnings`; `cargo doc`; Rust/C CLI parity
(`test-cli.sh`); C ASan/UBSan CLI checks (`test-c-sanitizers.sh`); Rust
ASan/TSan when nightly is installed (`test-rust-sanitizers.sh`); `wg-road` lib
tests (163 tests: protocol, crypto, config, TCP analytics, runtime helpers,
UAPI); integration/edge-case/property/allocation tests (`engine_tests`,
`edge_cases`, `properties`, `allocation_path`); `wg-road-cli` tests; `test-c-api`
C ABI smoke test.

### Stress suite

```sh
docker compose -f harness/docker-compose.yml run --rm stress
# or: bash harness/scripts/test-stress.sh
# or: cargo test --release -p wg-road --test stress -- --nocapture
```

Covers 500 randomized handshakes (PSK/cookie variants), 5000 shuffled
transport packets with replay injection, tampered/random ciphertext, 1000-
packet bidirectional bursts, malformed/random datagrams, cookie reply
roundtrips and simulated long rekey with loss/reordering.

### Network namespace conformance (36 cases)

```sh
# Containerized (needs /dev/net/tun + privileged)
docker compose -f harness/docker-compose.yml run --rm conformance

# Directly (root, iproute2, /dev/net/tun)
sudo bash harness/scripts/test-conformance.sh
```

Creates two netns + veth for single-client scenarios or a Linux bridge with one
server + three client netns for `multi-client`, starts any Rust/C client/server
pair, configures overlay TUN addresses and validates traffic/stats across 9
scenarios `basic, psk, cookie, flood, ipv6, mtu, impairment, combined,
multi-client` × 4 impl combinations (`c-c,c-rust,rust-c,rust-rust`).

Useful filters and diagnostics:

```sh
./build/test-conformance --list
sudo ./build/test-conformance --combos rust-rust --scenarios basic,multi-client
sudo ./build/test-conformance --combos c-rust --scenarios impairment
# Logs and generated configs stay in /tmp/wgconf/
```

`impairment` uses `tc netem` (kernel `sch_netem`); `multi-client` verifies
per-peer UAPI traffic/handshake stats.

### `wg-quick` lifecycle test

```sh
docker compose -f harness/docker-compose.yml run --rm wg-quick
# direct host execution requires root, /dev/net/tun, CAP_SYS_ADMIN, wg/wg-quick,
# nft, ip, ping (or use the container above with explicit caps)
sudo bash harness/scripts/test-wg-quick.sh
```

The container/service runs with `NET_ADMIN`, `SYS_ADMIN`, `/dev/net/tun`,
`seccomp=unconfined`, `apparmor=unconfined` (not full `--privileged`). The test
hides kernel WireGuard via a private mount namespace and an `ip` wrapper,
forces userspace fallback, then checks split/full tunnel `up/down`,
`wg show/showconf`, overlay ping, `listen-port` rebind, `private_key` rotation
and `fwmark` updates, UAPI/TUN cleanup.

### CLI vs netlink backend test

```sh
docker compose -f harness/docker-compose.yml run --rm netlink
# or directly as root:
sudo bash harness/scripts/test-netlink.sh
```

Runs a netns/veth stand with IPv4+IPv6 default routes and
`--redirect-gateway` using both `--network-backend cli` and `netlink` (the
netlink run hides `ip` binaries in a private mount namespace). Verifies state
files, address/route/link observations, clean shutdown, SIGKILL reconciliation,
injected reconcile failure/retry, no-original-default cleanup and diffs CLI vs
netlink observations.

### Gateway matrix, REST auth and crash reconciliation

Requires Docker and an `wg-road-local` image (built above); the gateway matrix
uses host port `18080` and private Docker networks.

```sh
bash harness/scripts/test-gateway.sh       # 4 client×server pairs + egress HTTP target
bash harness/scripts/test-rest-auth.sh     # Bearer/X-API-Key, 401/200/405, IPv4/IPv6, token file
bash harness/scripts/test-crash-reconcile.sh
```

- `test-gateway.sh`: client redirects IPv4+IPv6 defaults, server does
  forwarding+nftables NAT, external HTTP target is reached through the tunnel,
  REST health/404/405/ready/prometheus and UAPI `wg set/show/showconf/remove`
  are checked, and client stop restores routes/rules/interfaces.
- `test-rest-auth.sh`: token required/valid/invalid, POST body 405, loopback
  binding, IPv6 loopback `[::1]`, token-file delivery.
- `test-crash-reconcile.sh`: SIGKILL recovery for redirect-gateway routes,
  endpoint host route, DNS backup, gateway NAT/ip_forward (skipped with
  `[SKIP]` if `/proc/sys` is not writable in the container), multi-instance
  redirect/DNS/gateway stacks, same-TUN secondary helper and UAPI peer
  persistence across restart/removal.

### Kernel WireGuard interoperability

```sh
sudo modprobe wireguard || true
sudo ip link add wg-probe type wireguard && sudo ip link del wg-probe
bash harness/scripts/test-interop.sh
```

The matrix covers 5 pairs (Rust/C client ↔ kernel server, kernel client ↔
Rust/C server, kernel ↔ kernel baseline) in plain and PSK modes: HTTP through
tunnel, REST health/analytics/prometheus, 200 parallel 64 KiB requests,
`ping -f -c 1000`, IPv6 overlay, TCP analytics counters (`opened/closed >=
203`, `active == 0`) and cleanup. If the module is unavailable, skip this
suite or use GitHub `workflow_dispatch`-style probe semantics (hosted CI skips
explicitly).

### Coverage, sanitizers and fuzzing

```sh
# Install once if missing: cargo install cargo-llvm-cov --locked
rustup component add llvm-tools-preview
COVERAGE_MIN_LINES=65 bash harness/scripts/check-coverage.sh
# emits lcov.info and enforces the line floor (current ~70.6%)

# C ASan/UBSan CLI/parser checks (needs build/wg-road.so)
bash harness/scripts/test-c-sanitizers.sh

# Rust nightly ASan + TSan (needs nightly + rust-src)
rustup toolchain install nightly --profile minimal
rustup component add rust-src --toolchain nightly
bash harness/scripts/test-rust-sanitizers.sh
# TSan on high-ASLR Linux kernels may need: sudo sysctl -w vm.mmap_rnd_bits=28

# Fuzzing (install: cargo install cargo-fuzz --locked)
FUZZ_RUNS=2000 bash harness/scripts/test-fuzz.sh
# Containerized 10k/target:
FUZZ_RUNS=10000 docker compose -f harness/docker-compose.fuzz.yml run --rm --build fuzz
```

Targets: `parse_datagram`, `session_decrypt`, `config_parse`,
`handshake_fuzz`, `engine_datagram`, `network_state`, `uapi_set`,
`rest_request`, `cli_args`, `ffi_config`.

### Packaging, systemd and privilege checks

```sh
bash harness/scripts/test-systemd-units.sh
bash harness/scripts/build-release.sh
# with SKIP_TESTS=1 to skip unit/stress, WG_SIGN_KEY=<key> to sign sums
bash harness/scripts/test-packaging.sh
bash harness/scripts/test-package-install.sh   # installs .deb in Debian + .rpm in Fedora

# Supply chain (install cargo-audit and cargo-deny; REQUIRE=1 to fail if missing)
REQUIRE_SUPPLY_CHAIN_TOOLS=1 bash harness/scripts/check-supply-chain.sh

# Non-root/capability separation checks (privileged container + TUN)
docker run --rm --privileged --device /dev/net/tun wg-road-local \
  bash harness/scripts/test-nonroot.sh
```

### Load, soak and benchmarks

```sh
# 100k simultaneous TCP connections through the gateway stack
LOAD_CONNECTIONS=1000 bash harness/scripts/test-load-100k.sh
LOAD_CONNECTIONS=100000 bash harness/scripts/test-load-100k.sh
# choose Rust/C implementations (rust|c)
LOAD_CONNECTIONS=1000 LOAD_CLIENT=c LOAD_SERVER=rust \
  bash harness/scripts/test-load-100k.sh

# Bounded soak (optionally restart client periodically)
SOAK_DURATION_SECS=3600 bash harness/scripts/test-soak.sh
SOAK_DURATION_SECS=3600 SOAK_RESTART_SECS=120 bash harness/scripts/test-soak.sh

# Criterion + baseline regression + iperf3 matrix + optional references
BENCH_TIME=2 BENCH_DURATION=5 BENCH_STREAMS=4 \
  bash harness/scripts/bench-compare.sh
BENCH_SAVE_BASELINE=1 bash harness/scripts/bench-compare.sh
BENCH_MAX_REGRESSION_PCT=10 bash harness/scripts/bench-compare.sh
WIREGUARD_GO_BIN=/path/to/wireguard-go \
BORINGTUN_BIN=/path/to/boringtun-cli \
  bash harness/scripts/bench-compare.sh
```

Outputs go to `bench-results/` (`criterion.txt`, `criterion.json`,
`iperf3-wg-road.csv`, optional `iperf3-reference*.csv`). `test-load-100k.sh`
uses an epoll load generator on ports `18081..18088`; `test-soak.sh` checks
periodic ping, `/prometheus` 200 and container memory/health; soak/100k-load
runs are intentionally not part of hosted CI.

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

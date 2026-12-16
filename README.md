# wg-road

A Linux userspace implementation of the WireGuard protocol in Rust, with:

- a reusable protocol core crate (`core-rs`) that also builds as a C shared
  library (`libcore_rs.so`) with a versioned C ABI;
- Rust and C client/server CLIs;
- a sharded, multi-threaded runtime with TUN multiqueue, `SO_REUSEPORT`,
  `recvmmsg`/`sendmmsg`, bounded queues and cookie/mac2 pre-check gate;
- transparent gateway support (IPv4, IPv6 with `--address6`, NAT, DNS,
  cleanup and crash-state reconciliation);
- WireGuard-compatible UAPI Unix socket with dynamic peers;
- per-peer TCP analytics, traffic counters and Prometheus metrics over REST;
- conformance, gateway, kernel interop, stress, fuzz, load and benchmark
  suites, Debian/RPM packaging, static musl builds, systemd units and Docker.

This is a userspace implementation only; it does not contain a kernel module.

## Documentation

- [Architecture](docs/architecture.md) — protocol core, runtime sharding,
  handshake gate, UAPI, analytics and C API.
- [Configuration and interfaces](docs/configuration.md) — CLI options, config
  file format, C API, UAPI, REST endpoints, metrics, logging.
- [Operations](docs/operations.md) — gateway redirect/NAT/DNS, crash
  reconciliation, systemd, packaging and Docker.
- [Testing and CI](docs/testing.md) — unit/quality gates, conformance, gateway,
  interop, load, fuzz, benchmarks and which checks are gating vs manual.
- [Limitations](docs/limitations.md) — supported scope and known gaps.
- [Verification](docs/verification.md) — dated local/CI verification results.

## Project layout

```text
wg-road/
├── core-rs/                 # protocol core crate (rlib + cdylib)
│   ├── include/wg.h         # public C API header
│   ├── benches/core.rs      # Criterion microbenchmarks
│   ├── src/
│   │   ├── crypto/          # BLAKE2s, HMAC/KDF, X25519, AEAD, TAI64N
│   │   ├── messages.rs      # WireGuard v1 wire message formats
│   │   ├── handshake.rs     # Noise_IKpsk2, MAC1/MAC2, cookie replies
│   │   ├── session.rs       # transport encryption, padding, replay window
│   │   ├── ipnet.rs         # AllowedIPs CIDR matching + LPM RouteTable
│   │   ├── tcp.rs           # per-peer TCP tracker and analytics serialization
│   │   ├── config.rs        # multi-peer INI configuration parser
│   │   ├── engine.rs        # peer/session/timer state machine
│   │   ├── runtime.rs       # runtime facade, config types, analytics handle
│   │   ├── runtime/         # Linux I/O, network guard, UAPI, workers/event loop
│   │   └── ffi.rs           # C ABI wrapper exported from libcore_rs.so
│   └── tests/               # integration, edge-case, property, stress tests
├── cli-rs/                  # Rust CLIs and fixed-pool REST server
├── cli-c/                   # C CLIs, C API smoke test, epoll load generator
├── docs/                    # architecture, configuration, operations, testing
├── harness/                 # Docker, fuzz, conformance, scripts, packaging
├── Cargo.toml               # standalone workspace (core-rs, cli-rs, harness/test-conformance)
├── CMakeLists.txt           # unified CMake build for Rust (Cargo) + C
├── LICENSE
└── README.md
```

## Building locally

Prerequisites: Linux with `/dev/net/tun`, Rust stable (tested with 1.86),
C compiler, CMake >= 3.20 with Make or Ninja, `libmicrohttpd-dev`, `iproute2`,
`nftables`, `iputils-ping`; root/`CAP_NET_ADMIN` for conformance/gateway tests.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
```

Artifacts: `build/libcore_rs.so`, `build/wg-client-rust`,
`build/wg-server-rust`, `build/wg-client-c`, `build/wg-server-c`,
`build/wg-loadgen`, `build/test-conformance`, `build/test-c-api`.

## Quick usage

Generate keys:

```sh
./build/wg-server-rust --genkey   # prints "private public"
./build/wg-client-c --genkey
```

Server:

```sh
./build/wg-server-rust \
  --private-key SERVER_PRIVATE --peer-public-key CLIENT_PUBLIC \
  --listen 0.0.0.0:51820 --address 10.99.0.2/24 \
  --allowed-ips 10.99.0.1/32 --gateway --rest 0.0.0.0:9090 --rest-token CHANGE_ME
```

Client:

```sh
./build/wg-client-rust \
  --private-key CLIENT_PRIVATE --peer-public-key SERVER_PUBLIC \
  --endpoint SERVER_IP:51820 --address 10.99.0.1/24 \
  --allowed-ips 0.0.0.0/0 --redirect-gateway
```

Multi-peer config (`--config FILE`) supports `[Interface]` and repeated
`[Peer]` sections; see [configuration docs](docs/configuration.md). Standard
`wg show/showconf/set/setconf/remove` work through `--uapi PATH`.

## Tests and checks

Fast local checks (formatting, clippy, CLI parity, C sanitizers, unit,
integration, property, edge and C API tests):

```sh
bash harness/scripts/test-unit.sh
bash harness/scripts/test-stress.sh
```

Network/Docker suites:

```sh
sudo bash harness/scripts/test-conformance.sh
bash harness/scripts/test-gateway.sh
bash harness/scripts/test-rest-auth.sh     # needs Docker image built
bash harness/scripts/test-interop.sh       # needs host kernel CONFIG_WIREGUARD
bash harness/scripts/test-fuzz.sh          # needs nightly + cargo-fuzz
bash harness/scripts/test-load-100k.sh     # LOAD_CONNECTIONS=1000/10000/100000
cargo bench -p core-rs --bench core
```

See [testing docs](docs/testing.md) for details and CI gating/manual split, and
[verification](docs/verification.md) for dated results.

## License

BSD 3-Clause; see [LICENSE](LICENSE). The vendored IDE header
`cli-c/third_party/microhttpd/microhttpd.h` is part of GNU libmicrohttpd and
remains under LGPL-2.1-or-later as stated in that file.

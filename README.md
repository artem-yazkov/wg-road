# wg-road

A Linux userspace implementation of the WireGuard protocol in Rust, with:

- a reusable protocol core crate (`core-rs`) that also builds as a C shared
  library (`libcore_rs.so`) with a versioned C ABI;
- Rust and C client/server CLIs;
- a sharded, multi-threaded runtime with TUN multiqueue, `SO_REUSEPORT`,
  `recvmmsg`/`sendmmsg`, bounded queues and cookie/mac2 pre-check gate;
- transparent gateway support (IPv4, IPv6 with `--address6`, NAT, DNS,
  transactional cleanup and crash-state reconciliation) with a synchronous
  rtnetlink backend for link/address/route (CLI `ip` fallback/selection);
- WireGuard-compatible UAPI Unix socket with dynamic peers, runtime
  private-key/listen-port/fwmark updates and `wg-quick` interface mode
  (`wg-road <interface>`);
- per-peer TCP analytics, traffic counters and Prometheus metrics over REST;
- conformance, gateway, kernel interop, stress, fuzz, load and benchmark
  suites, Debian/RPM packaging, static musl builds, systemd units and Docker.

This is a userspace implementation only; it does not contain a kernel module.

## Contents

- [Project layout](#project-layout)
- [Architecture and ADRs](#architecture-and-adrs)
- [Building locally](#building-locally)
- [Quick usage](#quick-usage)
- [Configuration and interfaces](#configuration-and-interfaces)
  - [CLI utilities](#cli-utilities)
  - [wg-quick interface mode](#wg-quick-interface-mode)
  - [Multi-peer config file](#multi-peer-config-file)
  - [C API](#c-api)
  - [UAPI socket](#uapi-socket)
  - [REST API](#rest-api)
  - [Logging and telemetry](#logging-and-telemetry)
- [Architecture](#architecture)
  - [Protocol core](#protocol-core)
    - [Cryptography](#cryptography)
    - [Handshake and cookies](#handshake-and-cookies)
    - [Transport sessions](#transport-sessions)
    - [Engine](#engine)
  - [Linux runtime](#linux-runtime)
    - [Sharding and IO](#sharding-and-io)
    - [Network guard](#network-guard)
    - [UAPI implementation](#uapi-implementation)
    - [TCP analytics and REST](#tcp-analytics-and-rest)
  - [Public API surface](#public-api-surface)
- [Operations and gateway](#operations-and-gateway)
  - [Transparent gateway](#transparent-gateway)
  - [Crash reconciliation](#crash-reconciliation)
  - [Systemd template units](#systemd-template-units)
  - [Packaging and Docker](#packaging-and-docker)
  - [Observability and logging](#observability-and-logging)
- [Testing and CI](#testing-and-ci)
  - [Fast local and unit suite](#fast-local-and-unit-suite)
  - [Stress and protocol suites](#stress-and-protocol-suites)
  - [Network namespace conformance](#network-namespace-conformance)
  - [wg-quick lifecycle tests](#wg-quick-lifecycle-tests)
  - [Netlink backend tests](#netlink-backend-tests)
  - [Gateway, REST, UAPI and cleanup matrix](#gateway-rest-uapi-and-cleanup-matrix)
  - [Kernel WireGuard interoperability](#kernel-wireguard-interoperability)
  - [Load and benchmarks](#load-and-benchmarks)
  - [Soak and profiling](#soak-and-profiling)
  - [Fuzzing](#fuzzing)
  - [CI gating vs manual and nightly](#ci-gating-vs-manual-and-nightly)
- [Verification results](#verification-results)
  - [Local verification 2026-12-16](#local-verification-2026-12-16)
  - [Production hardening verification 2026-12-16](#production-hardening-verification-2026-12-16)
  - [Production hardening pass 2 verification 2026-12-16](#production-hardening-pass-2-verification-2026-12-16)
  - [Production readiness pass 1.0.0 (2026-12-16)](#production-readiness-pass-100-2026-12-16)
  - [Production hardening pass 3 verification 2026-12-16](#production-hardening-pass-3-verification-2026-12-16)
  - [Production hardening pass 4 verification 2026-12-16](#production-hardening-pass-4-verification-2026-12-16)
  - [Production hardening pass 5 verification 2026-12-16](#production-hardening-pass-5-verification-2026-12-16)
  - [Crypto and audit preparation verification 2026-12-16](#crypto-and-audit-preparation-verification-2026-12-16)
  - [Privilege separation verification 2026-12-16](#privilege-separation-verification-2026-12-16)
  - [Data-path optimization verification 2026-12-16](#data-path-optimization-verification-2026-12-16)
  - [wg-quick and dynamic UAPI verification 2026-12-17](#wg-quick-and-dynamic-uapi-verification-2026-12-17)
  - [Netlink network backend verification 2026-12-17](#netlink-network-backend-verification-2026-12-17)
  - [Fuzzing, coverage and modularity verification 2026-12-17](#fuzzing-coverage-and-modularity-verification-2026-12-17)
  - [IPv6 fragment reassembly verification 2026-12-17](#ipv6-fragment-reassembly-verification-2026-12-17)
  - [What to record for future runs](#what-to-record-for-future-runs)
- [Limitations and known gaps](#limitations-and-known-gaps)
  - [Implemented and tested](#implemented-and-tested)
  - [Not implemented and out of scope](#not-implemented-and-out-of-scope)
  - [Operational notes](#operational-notes)
- [License](#license)

## Project layout

```text
wg-road/
├── core-rs/                 # protocol core crate (rlib + cdylib, libcore_rs.so)
│   ├── include/wg.h         # public C ABI header
│   ├── benches/core.rs      # Criterion microbenchmarks
│   ├── src/
│   │   ├── crypto/          # BLAKE2s (RustCrypto), HMAC/KDF, X25519, ChaCha20/XChaCha20, TAI64N
│   │   ├── messages.rs      # WireGuard v1 wire message formats
│   │   ├── handshake.rs     # Noise_IKpsk2, MAC1/MAC2, cookie replies
│   │   ├── session.rs       # transport encryption, padding, replay window
│   │   ├── ipnet.rs         # AllowedIPs CIDR matching + LPM RouteTable
│   │   ├── tcp.rs           # per-peer TCP tracker, IPv6 fragment reassembly, analytics
│   │   ├── config.rs        # multi-peer INI configuration parser
│   │   ├── engine/          # peer/session/timer state machine (mod, protocol, cookie, peer, types)
│   │   ├── runtime.rs       # runtime facade, config types, analytics handle
│   │   ├── runtime/io.rs    # TUN / UDP helpers, multiqueue, recvmmsg/sendmmsg
│   │   ├── runtime/network/ # route/NAT/DNS guard (mod, reconcile, rollback)
│   │   │   ├── netlink.rs   # synchronous rtnetlink backend
│   │   │   ├── backend.rs   # NetworkBackend trait, CLI/fake backends
│   │   │   ├── route.rs     # structured RouteSpec attributes/serialization
│   │   │   ├── state.rs     # state/ownership model
│   │   │   └── commands.rs  # trusted ip/nft/resolvectl helpers
│   │   ├── runtime/uapi/    # UAPI socket, parser, dynamic peer state and persistence
│   │   ├── runtime/handshake.rs # handshake gate, queue and frontend
│   │   ├── runtime/workers/ # shards, readers, handshake pool, control, event loop
│   │   ├── runtime/log.rs   # structured WG_LOG_LEVEL/WG_LOG_JSON logger
│   │   └── ffi.rs           # C ABI wrapper exported from libcore_rs.so
│   └── tests/               # integration, edge-case, property, stress tests
├── cli-rs/                  # Rust CLIs and fixed-pool REST server
├── cli-c/                   # C CLIs, C API smoke test, epoll load generator
├── harness/                 # Docker, fuzz, conformance, scripts, packaging
├── Cargo.toml               # standalone workspace (core-rs, cli-rs, harness/test-conformance)
├── CMakeLists.txt           # unified CMake build for Rust (Cargo) + C
├── LICENSE
└── README.md
```

## Architecture and ADRs

High-level component and sequence diagrams live in
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md); architecture decisions are
recorded in [`docs/adr/`](docs/adr/README.md) (runtime/module boundaries,
transactional UAPI + wg-quick mode, netlink backend/state compatibility,
quality gates and bounded IPv6 fragment reassembly). Public Rust APIs are documented with `rustdoc`
(`cargo doc --workspace --no-deps`) and `missing_docs` is enabled for the
library crates.

## Building locally

Prerequisites: Linux with `/dev/net/tun`, Rust stable (tested with 1.86),
C compiler, CMake >= 3.20 with Make or Ninja, `libmicrohttpd-dev`, `iproute2`,
`nftables`, `iputils-ping`; root/`CAP_NET_ADMIN` for conformance/gateway tests.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
```

Final artifacts in `build/`: `libcore_rs.so`, `wg-client-rust`,
`wg-server-rust`, `wg-road`, `test-conformance`, `wg-client-c`, `wg-server-c`,
`wg-loadgen`, `test-c-api`. Static musl binaries go to `build/static/` and
packages to `dist/`. If Cargo is absent at CMake configure time, Rust targets
are skipped and C targets can link a prebuilt `build/libcore_rs.so`.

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
  --allowed-ips 10.99.0.1/32 --gateway --rest 127.0.0.1:9090 \
  --rest-token-file /etc/wg-road/rest.token
```

Client:

```sh
./build/wg-client-rust \
  --private-key CLIENT_PRIVATE --peer-public-key SERVER_PUBLIC \
  --endpoint SERVER_IP:51820 --address 10.99.0.1/24 \
  --allowed-ips 0.0.0.0/0 --redirect-gateway
```

Multi-peer config (`--config FILE`) supports `[Interface]` and repeated
`[Peer]` sections; see [Multi-peer config file](#multi-peer-config-file).
Standard `wg show/showconf/set/setconf/remove` work through `--uapi PATH`.

To run a standard WireGuard configuration through `wg-quick`, use the
interface-name mode of `wg-road`:

```sh
sudo WG_QUICK_USERSPACE_IMPLEMENTATION=/usr/bin/wg-road wg-quick up wg0
sudo WG_QUICK_USERSPACE_IMPLEMENTATION=/usr/bin/wg-road wg-quick down wg0
```

This creates only the TUN interface and UAPI socket; `wg-quick` handles
Address, MTU, routes, DNS and hooks itself. The all-in-one
`wg-client-rust`/`wg-server-rust` mode with gateway/REST remains available for
config-file and systemd deployments.

## Configuration and interfaces

### CLI utilities

Rust and C binaries: `wg-client-rust`, `wg-server-rust`, `wg-client-c`,
`wg-server-c`. The `wg-road` binary is the `wg-quick` userspace entrypoint
(interface-name mode, see below). The client/server binaries accept equivalent
single-peer options:

```text
--private-key BASE64            local private key (required unless --config/--genkey)
--peer-public-key BASE64        peer public key (required unless --config/--genkey)
--preshared-key BASE64          optional pre-shared key
--endpoint HOST:PORT            IP:PORT or DNS hostname:PORT; required for client, optional for server
--listen IP:PORT                default client 0.0.0.0:0, server 0.0.0.0:51820
--tun NAME                      default wg0
--allowed-ips CIDR[,CIDR...]    default 0.0.0.0/0
--persistent-keepalive SECONDS  0 disables
--under-load                    always require valid MAC2 cookie replies
--auto-under-load               enable cookies automatically above 100 handshakes/s (default)
--no-auto-under-load            disable automatic cookie/under-load protection
--workers N                     protocol shards (1..64, default CPUs clamped 1..8)
--address CIDR                  assign IPv4 address/MTU to TUN and bring it up
--address6 CIDR                 assign IPv6 address to TUN
--mtu N                         TUN MTU, >= 68 (default 1420 when address is set)
--redirect-gateway              client: redirect IPv4 default route (and IPv6 with --address6)
--gateway                       server: forwarding + NAT to egress interface
--dns IP                        configure DNS while running; restore on exit
--rest IP:PORT                  analytics/REST HTTP server (loopback IP:PORT or [::1]:PORT by default)
--rest-allow-non-loopback       allow plain-HTTP REST on a non-loopback address (use a TLS proxy)
--rest-token-file PATH          read required REST token from a 0600 file (preferred)
--rest-token TOKEN              required with --rest: Bearer/X-API-Key token (deprecated: visible in ps)
                                (or WG_REST_TOKEN_FILE / WG_REST_TOKEN env)
--uapi PATH                     WireGuard UAPI Unix socket path
--network-backend auto|netlink|cli  link/address/route backend (default auto: prefer netlink)
--config FILE                   multi-peer INI config
--stats / --print-stats         print JSON stats to stderr on exit
--genkey                        print "private public" base64 keypair
--help / -h                     print usage
```

Config-file mode cannot be combined with other tunnel options; `--rest`,
`--rest-token`, `--rest-token-file`, `--stats` and `--help` may accompany `--config`. The config file
must contain `[Interface]` and one or more `[Peer]` sections and must not be
accessible by group/other (`chmod 600`).

### wg-quick interface mode

`wg-road <interface>` implements the standard Linux userspace WireGuard
implementation contract used by `wg-quick` and `wireguard-go`/`boringtun-cli`:

```text
wg-road <interface> [--foreground] [--uapi PATH] [--workers N]
wg-road --genkey
```

- Creates the TUN device and UAPI socket `/run/wireguard/<interface>.sock`
  (override the directory with `WG_UAPI_DIR`; `--uapi PATH` overrides the full
  path) and accepts a standard WireGuard config via `wg setconf`/`wg addconf`
  with no private key or peer required on the command line.
- Daemonizes by default and returns only after the TUN device and UAPI socket
  are ready, so `wg-quick` can immediately run `wg setconf`, `ip address`,
  `ip route` and `wg set fwmark`. Startup errors are reported synchronously to
  `wg-quick` through a readiness pipe. Use `--foreground` or
  `WG_ROAD_FOREGROUND=1` for foreground execution/logs.
- Does not assign addresses, routes, MTU, DNS or firewall rules and does not
  load/persist dynamic peer deltas; `wg-quick` owns all host network state for
  standard configs (`Address`, `MTU`, `DNS`, `Table`, `FwMark`, `AllowedIPs`,
  hooks). Existing config-file/gateway/REST mode is unchanged and remains a
  separate `wg-client-rust`/`wg-server-rust` scenario.
- Supports dynamic UAPI updates from `wg set`/`wg setconf`: `private_key`
  replaces the identity and flushes sessions/handshakes/queued packets across
  all shards and the handshake gate; `listen_port` rebinds the
  `SO_REUSEPORT` UDP socket set and reader threads (preserving fwmark, with the
  old socket left active on bind failure); `fwmark` applies `SO_MARK` to all
  UDP sockets (requires `CAP_NET_ADMIN`). Changes are serialized with peer
  transactions and rolled back if the same `set=1` request fails.
- When the TUN interface is deleted (`wg-quick down` runs
  `ip link delete dev <interface>`) or the process receives `SIGTERM`/`SIGINT`,
  the runtime stops threads, removes the UAPI socket and exits; a stale socket
  from a dead process is reclaimed on the next start.

Example with the standard fallback (`/sys/module/wireguard` must be absent or
`ip link add ... type wireguard` must fail for `wg-quick` to invoke the
userspace implementation):

```sh
sudo WG_QUICK_USERSPACE_IMPLEMENTATION=/usr/bin/wg-road wg-quick up wg0
sudo wg show wg0
sudo WG_QUICK_USERSPACE_IMPLEMENTATION=/usr/bin/wg-road wg-quick down wg0
```

### Multi-peer config file

Case-insensitive keys; `#` and `;` start comments; duplicate peer keys and
unknown sections/keys are rejected. wg-quick-only keys such as `PostUp`,
`PostDown`, `SaveConfig`, `FwMark` and `Table` are rejected explicitly rather
than silently ignored. `AutoUnderLoad` defaults to `true`.

`[Interface]`:

- `PrivateKey`, `Listen`/`ListenAddr`, `ListenPort`
- `Address`, `Address6`, `Dns`
- `Tun`/`TunName`, `MTU` (>= 68)
- `UnderLoad`, `AutoUnderLoad` (default `true`), `Gateway`, `RedirectGateway`
- `Rest`, `Uapi`, `Workers` (1..64)
- `NetworkBackend` (`auto`, `netlink`, `cli`; default `auto`)

`[Peer]`:

- `PublicKey` (required), `PresharedKey`
- `Endpoint` (`IP:PORT` or `HOST:PORT`; hostnames are resolved through the system resolver, IPv4 preferred)
- `AllowedIPs` (required, comma-separated CIDRs)
- `PersistentKeepalive`

Example:

```ini
[Interface]
PrivateKey = BASE64_SERVER_PRIVATE_KEY
Listen = 0.0.0.0:51820
Address = 10.99.0.2/24
Gateway = true
Rest = 127.0.0.1:9090
## --rest-token-file / WG_REST_TOKEN is still required at runtime

[Peer]
PublicKey = BASE64_CLIENT_PUBLIC_KEY
AllowedIPs = 10.99.0.1/32
```

### C API

The C API header is `core-rs/include/wg.h`.

`core-rs` builds as `rlib` + `cdylib` (`build/libcore_rs.so`). ABI version is 1
(`WG_C_API_VERSION`, `wg_abi_version()`).

- key helpers: `wg_generate_keypair`, `wg_public_key`
- context: `wg_ctx_new`, `wg_ctx_new_from_file`, `wg_ctx_free`
- lifecycle: `wg_ctx_start`, `wg_ctx_stop`, `wg_ctx_is_finished`,
  `wg_ctx_is_secondary`
- stats: `wg_ctx_stats`
- analytics: `wg_ctx_analytics_json`, `wg_ctx_analytics_json_page`,
  `wg_ctx_prometheus`
- errors: `wg_last_error()` thread-local string; return `-1`/`NULL` on errors

`wg_config` supports single-peer options; `wg_ctx_new_from_file(path,
rest_buf, rest_buf_len)` loads multi-peer configs and copies `Rest` into the
buffer. `buf` parameters must be writable buffers of `buf_len` bytes; keypair
buffers must be at least 45 bytes.

### UAPI socket

`--uapi PATH` (config `Uapi = PATH`, C field `uapi_path`, or
`WG_UAPI_DIR/<interface>.sock` in interface mode) serves standard `wg` tooling:

- `get=1`: private key (hex), actual listen port, fwmark, peers with PSK,
  endpoint, allowed IPs, persistent keepalive, last handshake time, rx/tx
  bytes;
- `set=1`: add/update peers, `allowed_ip=...`, `replace_allowed_ips=true`,
  `endpoint=` (empty clears), `persistent_keepalive_interval=...`,
  `preshared_key=...` (zero clears), `remove=true`, `replace_peers=true`;
- runtime `private_key` (non-zero key change flushes sessions/handshakes/queued
  packets; all-zero clears identity), `listen_port` (rebinds UDP sockets and
  readers; `0` selects a fresh ephemeral port) and `fwmark` (`SO_MARK` on all
  UDP sockets; `0` clears);
- `update_only=true`, unknown keys and non-v1 `protocol_version` are rejected
  instead of being silently ignored;
- the request limit is 128 MiB / 4M lines with a 30 s connection deadline so
  large `showconf`/`setconf` operations can complete;
- socket mode `0600`; a newly created parent directory gets `0700`.

Peers are assigned to shards by `global_id % workers`; removed peer IDs and
engine slots are reused. `set=1` requests are serialized by an operation lock,
validated and staged against a cloned `DynamicState`, and only published after
all shard tasks are enqueued and acknowledged through a shard `Barrier` (with
timeouts and best-effort inverse tasks on failure). After a successful commit
the dynamic peer delta is written atomically to persistent state; analytics and
metrics slots are updated after the barrier so the UAPI reply reflects applied
engine state.

### REST API

`--rest IP:PORT` exposes:

- `GET /health` → `{"status":"ok"}` (liveness)
- `GET /ready` → `{"status":"ready"}` (200) or 503 when stopping/panicked
- `GET /analytics` (also `GET /metrics`) → paginated JSON
- `GET /prometheus` → Prometheus text
- other paths → 404; other methods → 405

`/analytics` accepts `offset`, `limit` (default 1000, capped at 10000) and
`peer=ID` (single peer). JSON shape:

```json
{
  "tcp": {"opened": 1, "closed": 1, "active": 0, "failed": 0},
  "total_peers": 1,
  "offset": 0,
  "limit": 1000,
  "peers": [
    {"peer": 0, "public_key": "BASE64_PEER_PUBLIC_KEY",
     "tcp": {"opened": 1, "closed": 1, "active": 0, "failed": 0},
     "traffic": {"tx_packets": 10, "tx_bytes": 14000,
                 "rx_packets": 10, "rx_bytes": 14000, "handshakes": 1}}
  ]
}
```

Authentication: when `--rest` is configured, a non-empty token from
`--rest-token-file PATH` (0600 file), `WG_REST_TOKEN_FILE`, `WG_REST_TOKEN`, or
`--rest-token TOKEN` is mandatory; startup fails without it. Prefer token files
or environment variables because `--rest-token` is visible in process arguments.
Clients must send `Authorization: Bearer TOKEN` or `X-API-Key: TOKEN`;
unauthenticated requests receive 401. REST binds to loopback by default; binding
to a non-loopback address over plain HTTP requires the explicit
`--rest-allow-non-loopback` flag and emits a warning. Put non-loopback REST
behind a TLS reverse proxy (see `SECURITY.md` for an nginx example). The Rust
server additionally applies a per-IP connection rate limit (100/s) and
non-blocking slow-client handling; the C server relies on libmicrohttpd
connection/memory/timeout/per-IP limits.

Prometheus metrics include global `wg_tcp_connections_{opened,closed,active,failed}_total`,
`wg_peers_total`, `wg_handshakes_total`, `wg_packets_dropped_total`,
`wg_cookies_sent_total`, `wg_ready` (0/1) and per-peer `wg_peer_tx_packets_total`,
`wg_peer_tx_bytes_total`, `wg_peer_rx_packets_total`,
`wg_peer_rx_bytes_total`, `wg_peer_handshakes_total`,
`wg_peer_tcp_opened_total`, `wg_peer_tcp_closed_total`, `wg_peer_tcp_active`
(labels `peer`, `public_key`).

### Logging and telemetry

- `WG_LOG_JSON=1` emits JSON lines on stderr; `WG_LOG_LEVEL=error|warn|info|debug`
  filters events (default `info`). Events include `runtime_start`,
  `runtime_stop`, `handshake_completed`, `packets_dropped`, and UAPI
  `uapi_set_failed` / `uapi_get_failed` errors; final drop counts include
  bounded-queue and failed-send drops.
- `/health` is the liveness endpoint; `/ready` reports whether the runtime is
  running with healthy workers. Prometheus exposes handshake/drop/cookie
  counters plus `wg_ready` in addition to TCP/traffic metrics. Repeated
  non-critical log events are rate-limited (`suppressed` counter on resume).
  Logs are written to stderr for systemd/journald or host logrotate.
- `--stats` prints aggregated JSON stats on exit to stderr.
- `WG_REST_TOKEN_FILE` / `WG_REST_TOKEN` set the REST token when CLI token
  options are omitted; token/config files must not be group/other accessible
  (`chmod 600`).
- `WG_STATE_DIR` overrides the directory for persistent UAPI peer deltas
  (default `/var/lib/wg-road`; directory must be mode 0700, file
  `<encoded-tun>.peers` mode 0600).
- `WG_RUNTIME_DIR` (or systemd `RUNTIME_DIRECTORY`) overrides the base directory
  for `/run`-style runtime state; systemd units set
  `WG_RUNTIME_DIR=/run/wg-road` with `RuntimeDirectory=wg-road` so the service
  can run as the unprivileged `wg-road` user.

Advanced data-plane tuning environment variables (optional; unset values use
the defaults below and invalid values are ignored/clamped):

| Variable | Default | Meaning |
|---|---|---|
| `WG_RX_LANES` | `1` | RX fast-path lanes (max `min(workers, 4)`); `0` disables RX lanes and uses shard fallback |
| `WG_RX_BATCH` | `256` | Target transport packets per RX lane batch (`16..=1024`) |
| `WG_TUN_QUEUES` | `workers` | TUN multiqueue fds opened (`1..=workers`) |
| `WG_WRITER_THREADS` | `workers` | TUN writer/GRO threads (`1..=workers`) |
| `WG_CRYPTO_THREADS` | `min(workers, 2)` | Fallback crypto-pool workers |
| `WG_HANDSHAKE_WORKERS` | `min(workers, 2)` | Handshake preprocessing workers |
| `WG_DISABLE_TCP_ANALYTICS` | unset | Set to `1` to disable TCP analytics/TX parsing |

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md#runtime-tuning-environment-variables)
for data-plane ownership details and tuning caveats.

## Architecture

`wg-road` is a Linux userspace implementation of WireGuard v1 in Rust. The
protocol core is platform-independent and deterministic; the Linux runtime adds
TUN, UDP, routing/NAT/DNS, UAPI and analytics.

### Protocol core

#### Cryptography

- BLAKE2s (RFC 7693, keyed MAC and unkeyed hash) via RustCrypto `blake2`;
  differential tests against independent `blake2s_simd`.
- HMAC-BLAKE2s and WireGuard `KDF1`/`KDF2`/`KDF3`.
- X25519 via `x25519-dalek`, ChaCha20-Poly1305 and XChaCha20-Poly1305 via
  `chacha20poly1305`.
- Constant-time comparisons via `subtle`; OS randomness via `getrandom`;
  key/session/PSK zeroization via `zeroize`; RNG failure is returned as an
  error instead of panicking.
- Audit scope and threat model live in `SECURITY_SCOPE.md`; every `unsafe`
  block and C ABI contract is inventoried in `AUDIT_UNSAFE_FFI.md`.
- TAI64N timestamps are strictly monotonic per engine even across clock
  rollback.

#### Handshake and cookies

`handshake.rs` implements `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`: initiation
and response creation/processing, optional PSK mixing, MAC1/MAC2 and encrypted
cookie replies. A responder session remains pending (`next`) until the first
authenticated transport packet confirms the key.

In the sharded runtime an interface-wide `HandshakeGate` performs cheap checks
before expensive DH/AEAD work:

1. parse initiation and verify MAC1;
2. decide under-load mode (`--under-load`, or automatic under-load enabled by
   default: `--auto-under-load`; disable with `--no-auto-under-load` or
   `AutoUnderLoad=false`; uses a bounded per-IP map plus a global
   handshake-rate window so distributed source-IP floods also trigger cookies);
3. when under load verify MAC2 with the current/previous cookie secret;
4. if MAC2 is missing/invalid, build and send a cookie reply immediately;
5. only accepted initiations are queued into the bounded handshake pool
   (`HandshakeQueue`, condvar-based; no receiver mutex is held while waiting);
6. the handshake pool runs the expensive `process_initiation` Noise work and
   routes prepared state to the owning shard.

These concerns live in `runtime/handshake.rs`: `HandshakeGate`, `HandshakeQueue`
and `HandshakeFrontend`. The UDP reader routes handshake initiations (type 1)
to the frontend, which performs the cheap gate, sends cookie replies and
enqueues accepted initiations; response, cookie-reply and transport datagrams
(types 2/3/4) are dispatched directly to the owning shard queue using the shard
ID embedded in the receiver index. Invalid MAC1/cookie floods therefore cannot
fill the expensive handshake queue. Cookie secrets rotate every two minutes;
the previous secret is accepted for in-flight cookies. Cookie reply generation is
rate-limited per source IP and globally by `CookieState::allow_cookie_reply`
so a valid-MAC1 flood cannot force unbounded RNG/AEAD/send work in the UDP
reader thread. The OS-independent
`Engine::handle_initiation` shares the same `CookieState` implementation for
direct/test use; runtime shards delegate under-load handling to the gate.

#### Transport sessions

- ChaCha20-Poly1305 with 64-bit little-endian counter nonce.
- Zero padding to a multiple of 16 bytes; padding removal uses inner IPv4/IPv6
  lengths with keepalive fallback.
- 2048-packet sliding anti-replay window, checked after authentication.
- Counter limits (`REKEY_AFTER_MESSAGES`, `REJECT_AFTER_MESSAGES`), session
  expiration (`REKEY_AFTER_TIME`, `REJECT_AFTER_TIME`) and zeroization on drop.

#### Engine

`Engine` is OS-independent and driven by a supplied millisecond clock. It
provides:

- dynamic peers keyed by public key; removed slots are zeroized and reused
  through a free list;
- generation-tagged timer heap entries so stale timers cannot affect a reused
  peer slot;
- O(1) public-key/session/handshake hash indexes and an LPM trie for AllowedIPs
  that recycles detached nodes on route removal/churn;
- outbound queues with bounded depth/global limits; queued packets are flushed
  after key confirmation and zeroized when dropped/cleared;
- AllowedIPs ownership is consistent between routing, UAPI state and inbound
  validation: exact-prefix duplicates transfer ownership and remove the prefix
  from the previous peer, while inbound packets must match the global LPM
  owner (enforced across shards in the runtime);
- accurate per-peer traffic counters (`tx_packets`/`tx_bytes`/`rx_packets`/
  `rx_bytes`) updated only on actual transport send/receive, published to
  analytics along with handshake counts;
- handshake retries with jitter, attempt timeout, keepalives, persistent
  keepalive, rekey triggers, TAI64N replay protection and cookie state;
- peers with persistent keepalive and an endpoint initiate the initial
  handshake on startup without waiting for application traffic, rekey at
  `REKEY_AFTER_TIME` even when idle, and automatically re-initiate after idle
  session expiry (verified over a 400 s idle simulation);
  outbound packets during an active attempt do not reset the 90-second attempt
  timer (a new attempt starts only after the previous one gave up);
- UAPI peer updates preserve sessions unless PSK changes; PSK changes or a new
  endpoint with queued packets immediately initiate a fresh handshake;
- `Action` outputs (`SendDatagram`, `DeliverPacket`) instead of performing I/O;
- sensitive peer/session/runtime state zeroized on drop (PSK, cookie secrets,
  handshake DH intermediates, private keys in runtime/config copies).

### Linux runtime

#### Sharding and IO

- One or more worker shards (`--workers N`, 1..=64), each owning an `Engine`.
- Worker threads are panic-supervised: a panic is logged, marks the runtime
  not ready, stops the tunnel and makes shutdown return an error so the
  supervisor restarts it.
- Local session/handshake indices embed the shard ID in the high byte so
  transport/response/cookie datagrams route directly to the owning shard.
- UDP sockets bound with `SO_REUSEADDR`/`SO_REUSEPORT` share the configured port
  (including an ephemeral `:0` port); dedicated reader threads reuse packet
  buffers and `RecvBatchScratch` across `recvmmsg` batches. The fast path moves
  pooled buffers between reader, RX lane and TUN writer without packet copies:
  transport datagrams are decrypted in place in session-pinned RX lanes using
  immutable `RxSnapshot` epochs, and written through flow-hashed writer threads
  with TCP/UDP GRO when `vnet_hdr` is available.
- TUN readers encrypt directly in place from the `TxSnapshot` (atomic shared
  send counters), split GSO super-packets with fused copy+checksum, and send
  UDP GSO directly via `OutPacket` slices; missing/unconfirmed sessions fall
  back to the owning shard. See
  [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the thread, snapshot and
  buffer-ownership diagrams.
- TUN opens with `IFF_MULTI_QUEUE` and per-queue reader threads, applying
  `TUNSETOFFLOAD` to every queue fd and falling back to fewer queues or plain
  TUN I/O when offload/extra queues are unavailable.
- The allocation budget (0 allocations per transport encrypt/decrypt pair with
  reused buffers) is enforced by `core-rs/tests/allocation_path.rs`.
- Bounded shard task queues (`4096`) and handshake queue (`1024`) drop on
  overflow and count drops.
- `Runtime::local_addr()` exposes the actual bound UDP address;
- same-TUN multi-instance: the first process owns the per-TUN flock, network
  state, UDP socket, UAPI and peer engines and exposes a Unix helper socket
  `/run/wg-rs-netns-<netns-inode>/wg-rs-tun-<tun>.sock`; later processes detect the live lock, open an
  extra TUN multiqueue fd and forward raw IP packets to the primary over a
  length-prefixed Unix stream. Secondary helpers do not modify routes/DNS/NAT,
  skip UDP/UAPI/REST and exit when the primary disconnects;
- dynamic UAPI peer deltas (overrides/additions/removals relative to startup
  config) are persisted after successful commits to
  `/var/lib/wg-road/<sanitized-tun>.<netns-inode>.peers` (or `WG_STATE_DIR`) via atomic
  temp+fsync+rename mode 0600, and merged over config peers on startup;
- structured stderr logging controlled by `WG_LOG_LEVEL` (`error|warn|info|debug`)
  and `WG_LOG_JSON=1`; Prometheus exposes handshake, drop, cookie, TCP and
  per-peer traffic counters.

#### Network guard

`runtime/network/` manages per-TUN state with RAII cleanup. All host
mutations go through the `NetworkBackend` trait. Production has two backends:

- `NetlinkBackend` uses a synchronous rtnetlink socket (`netlink-sys` +
  `netlink-packet-route`/`netlink-packet-core`) for link up/MTU, address add and
  route defaults/add/replace/delete/existence checks. It does not spawn `ip`
  for these operations; `nft`/`resolvectl`/file operations are delegated to the
  CLI backend.
- `SystemBackend` is the CLI fallback using the trusted absolute-path `ip`
  binary for link/address/route operations.

Selection is controlled by `--network-backend auto|netlink|cli`, config
`NetworkBackend = ...`, or `WG_NETWORK_BACKEND`; `auto` (default) probes
rtnetlink and falls back to the CLI backend with a
`network_backend_fallback` warning if netlink is unavailable. Explicit
`netlink` fails closed when netlink cannot be used. The selected backend is
logged as `network_backend` (`backend=netlink|cli`). `FakeBackend` with
scripted failures covers unit fault injection.

Routes are represented structurally as `RouteSpec` (family, destination/prefix,
gateway, dev, table, metric, pref-src, proto, scope). State files keep the
legacy text fields (`orig4`, `fallback4`, `route4`, ...) for compatibility and
add structured `*_attrs` fields; parsers prefer structured fields and fall back
to parsing legacy fields, while malformed structured fields fall back to legacy
route strings.

Every applied mutation is recorded as an inverse `RollbackStep` in a
transaction journal; on any apply error the journal is replayed in reverse
order, and if rollback itself fails the incomplete steps remain in the journal
and the crash-reconciliation state file is retained for the next start. Normal
shutdown replays the same journal. Stale-state reconciliation uses the same
fail-safe principle: every step is executed with checked results, operations
are idempotent for retry (route existence check, nft table-already-absent
handling, backup retained until DNS restore succeeds), and the state file is
removed only when every step succeeded; any failure returns an error and
preserves the state for the next run.

- IPv4 TUN address/MTU/up; optional IPv6 address;
- `--redirect-gateway`: IPv4 default route always, IPv6 default route when
  `--address6` is set; preserves a host route for every configured peer
  endpoint (IPv4 and IPv6), does not overwrite pre-existing exact routes, and
  restores all added routes on exit;
- `--gateway`: IPv4/IPv6 forwarding and nftables masquerade tables named
  `wg_rs_nat_<tun>` / `wg_rs_nat6_<tun>`;
- `--dns`: `resolvectl` when systemd-resolved is active, otherwise backs up
  and replaces `/etc/resolv.conf` and restores it on cleanup (including
  removing a file that did not exist before apply);
- `/run/wg-rs-netns-<netns-inode>/wg-rs-net-state-<tun>` records routes, resolved fallback default routes,
  DNS mode, previous forwarding sysctls, NAT table ownership and explicit
  `redirect4`/`redirect6` flags after each mutation so a stale state from a
  crashed (`SIGKILL`) run is reconciled on the next start. Legacy state files
  without fallback/redirect fields are parsed with inferred redirect flags.
  State writes use `create_new`+`O_NOFOLLOW` temp files, fsync both the file
  and parent directory, and fail startup if persistence fails (previously
  errors were silently ignored); rollback command failures emit
  `network_cleanup_failed` warnings and keep the state file when reconciliation
  is still needed. In the default netlink backend link/address/route operations
  do not depend on `ip`; the CLI fallback and `nft`/`resolvectl` helpers are
  resolved only from trusted absolute directories and fail closed if absent (no
  `PATH` fallback).
- Resource ownership is computed by kind (`ResourceOwners`: gateway NAT/
  forwarding, IPv4/IPv6 redirect, resolv DNS) from active TUN state files, not
  from parsing `nft list tables`; each cleanup/reconcile step only skips the
  resources owned by another live instance. Shared endpoint host routes are
  removed only when no other active state uses them.
- Multi-instance stacking is ordered (`order=`) and handles both stop orders:
  redirect cleanup restores the previous active tunnel route when one exists,
  DNS backup chains preserve the original resolver file, and gateways inherit
  the original forwarding sysctl from an earlier active gateway. A stale owner
  with no fallback information is still handled best-effort.

#### UAPI implementation

`runtime/uapi/` serves a WireGuard-compatible Unix socket (`0600`, parent
directory `0700`). It handles `get=1` and `set=1` for `wg show`, `showconf`,
`set`, `setconf`, `remove` and `replace_peers`. Connections are accepted via
`poll` and handled by up to 16 worker threads (finished handlers are joined
before checking the limit); each connection has bounded line/total request
size and an overall deadline so slow or oversized clients cannot pin handlers
or delay shutdown. Dynamic `private_key`, `listen_port` and `fwmark` updates are
applied through a runtime control channel in the event loop: private-key
changes are broadcast to every shard engine and followed by a barrier, port
changes bind a new socket set (applying the current fwmark), start replacement
readers and only then stop the old set, and fwmark changes apply `SO_MARK` to
all active sockets. `get=1` reports the actual bound UDP port. Dynamic peer IDs are reused from a
free list so repeated add/remove/replace cycles do not grow state unboundedly.
`set=1` operations are serialized by an operation lock, staged in a cloned
`DynamicState`, enqueued to the owning shards and acknowledged via a shard
`Barrier` before the published state, metrics and analytics slots are updated;
failures send best-effort inverse tasks and leave UAPI state unchanged. After a
successful commit, the dynamic peer delta (removed config peers and overrides)
is persisted atomically and merged over configured peers on startup.

#### TCP analytics and REST

The runtime observes TCP/TX packets only after `sendmmsg` reports them sent
(`Action::SendDatagram` carries `plaintext_len` and optional parsed/reassembled
`TcpPacket` metadata, including queued packets flushed later; the full
plaintext packet is no longer copied into the action) and observes RX only
after a successful TUN write; traffic counters are maintained from those
successful sends/writes and published periodically. `TcpTracker` counts a
connection on the three-way handshake (`SYN -> SYN-ACK -> ACK`), closes it on
both FINs, RST, or 120 s idle timeout, caps tracked flows per peer
(`MAX_TRACKED_FLOWS_PER_PEER = 262_144`) and per shard
(`MAX_TRACKED_FLOWS_PER_SHARD = 524_288`, dropping new SYN tracking beyond the
cap; full-table idle sweeps triggered by SYN floods are throttled while the
periodic tick sweep still runs), handles IPv4 and IPv6 (including IPv6
extension headers) and tracks traffic and handshake counters. IPv6 fragments
are reassembled for both RX and TX analytics (TCP header or extension header
split across fragments, out-of-order fragments, duplicates, overlaps and
conflicts) with bounded state per shard/engine: at most 64 concurrent
datagrams, 512 KiB buffered bytes, 256 fragments per datagram, 64 KiB
reassembled payload and a 30 s incomplete-datagram timeout; duplicates are
ignored without refreshing lifetime, overlaps/conflicting lengths invalidate
the datagram, and fragmented non-TCP datagrams are rejected once their next
header is known. Analytics use a sparse
per-shard map and shared peer-key registry; removed peer keys/slots are reused,
cumulative opened/closed/failed counters stay monotonic for Prometheus while
only the active gauge decreases on peer removal.

Rust CLIs expose REST with a fixed pool of 8 worker threads and a bounded
connection queue (1024), request header limit 16 KiB, per-request deadline,
graceful shutdown that drops unstarted queued clients, and constant-time token
comparison. The accept thread drives up to 1024 pending connections
non-blocking (poll + partial request buffers); slow/trickling clients never
occupy the 8 response workers, mitigating slowloris starvation. C CLIs use GNU
libmicrohttpd with the same endpoints, token checks, pagination and IPv4/IPv6
host binding. Both REST servers speak plain HTTP; bind to loopback or put them
behind a TLS reverse proxy.

### Public API surface

- `core-rs` Rust API: `config`, `crypto`, `engine`, `handshake`, `messages`,
  `session`, `ipnet`, `tcp`, `runtime`, `ffi`.
- C API (`include/wg.h`, ABI version 1): key helpers, context lifecycle
  (including `wg_ctx_is_secondary`), stats, analytics JSON/page and Prometheus
  snapshots; multi-peer config via `wg_ctx_new_from_file`.

## Operations and gateway

### Transparent gateway

A typical client/server deployment:

Client:

```sh
wg-client-rust \
  --private-key CLIENT_PRIVATE \
  --peer-public-key SERVER_PUBLIC \
  --endpoint 192.168.250.20:51820 \
  --address 10.99.0.1/24 --address6 fd00:99::1/64 \
  --allowed-ips 0.0.0.0/0,::/0 \
  --redirect-gateway
```

Server:

```sh
wg-server-rust \
  --private-key SERVER_PRIVATE \
  --peer-public-key CLIENT_PUBLIC \
  --listen 0.0.0.0:51820 \
  --address 10.99.0.2/24 --address6 fd00:99::2/64 \
  --allowed-ips 10.99.0.1/32,fd00:99::1/128 \
  --gateway
```

Behavior:

- `--redirect-gateway` replaces the IPv4 default route with `dev <tun>`,
  preserving a host route to the UDP endpoint through the original default
  gateway/device. With `--address6`, the IPv6 default route and endpoint `/128`
  route are handled the same way. Routes (and `ip rule`) are restored on
  `SIGTERM`/`SIGINT` or runtime error.
- `--gateway` enables IPv4 forwarding (and IPv6 forwarding with `--address6`),
  computes the overlay subnet from `--address`, finds an egress interface from
  the default route (excluding the TUN/`wg*` devices) and installs nftables
  masquerade rules in per-TUN tables `wg_rs_nat_<tun>` and
  `wg_rs_nat6_<tun>`.
- Multiple gateway/client instances with different TUN names keep separate
  state and NAT tables; shared default routes, `/etc/resolv.conf`, forwarding
  sysctls and shared endpoint host routes are restored/removed only when no
  other active instance (live TUN state file or `wg_rs_nat_*` table) needs them.
  Stacked redirect/DNS/gateway instances are ordered so either stop order
  unwinds correctly: redirect cleanup restores the newest remaining active
  tunnel route or host fallback, DNS backup chains preserve the original
  resolv.conf, and gateways inherit/restore the original forwarding sysctl.
  Legacy state files without fallback fields remain readable; redirect flags
  are inferred from legacy route fields.
- `--dns IP` uses `resolvectl dns <tun> <ip>` / `resolvectl domain` when
  `/run/systemd/resolve` exists and `resolvectl` succeeds; otherwise it backs
  up `/etc/resolv.conf` to `/run/wg-rs-netns-<netns-inode>/wg-rs-resolv-backup-<tun>` and replaces it,
  restoring on cleanup.

#### Crash reconciliation

Network mutations are recorded after each step in
`/run/wg-rs-netns-<netns-inode>/wg-rs-net-state-<tun>`: original default routes, endpoint host routes,
DNS mode, previous forwarding sysctls, and owned NAT tables. On startup the
runtime reconciles a stale state file left by `SIGKILL`/crash:

1. delete owned nft tables (`nft4`/`nft6`);
2. restore forwarding sysctls unless another gateway table is present;
3. restore IPv4/IPv6 default and remove endpoint routes;
4. revert `resolvectl` or restore `/etc/resolv.conf` from the backup;
5. remove the state file.

### Systemd template units

Installed units: `wg-road-client@.service`, `wg-road-server@.service`; the
package installs a `sysusers.d` entry (`u wg-road`) so the dedicated service
user/group `wg-road` is created on supported distributions.

```sh
sudo install -m 0644 harness/packaging/wg-road-client@.service /etc/systemd/system/
sudo install -m 0600 client.conf /etc/wg-road/client.conf
sudo systemctl daemon-reload
sudo systemctl enable --now wg-road-client@client
```

- Runs as `User=wg-road` / `Group=wg-road`, not root.
- Config is read via `LoadCredential=%i.conf:/etc/wg-road/%i.conf` and passed
  as `ExecStart=/usr/bin/wg-client-rust --config %d/%i.conf` (server analog);
  optional `EnvironmentFile=-/etc/wg-road/%i.env`, `Restart=on-failure`,
  `TimeoutStopSec=10s`, `KillSignal=SIGTERM`.
- Capabilities are bounded to `CAP_NET_ADMIN`, `CAP_NET_RAW`,
  `CAP_NET_BIND_SERVICE` (for configured ports below 1024) via both
  `AmbientCapabilities` and `CapabilityBoundingSet`; `NoNewPrivileges=true`.
- `RuntimeDirectory=wg-road` (`0700`, `RuntimeDirectoryPreserve=yes`) and
  `StateDirectory=wg-road` (`0700`) provide service-user-owned runtime/state
  directories; `Environment=WG_RUNTIME_DIR=/run/wg-road` directs runtime files
  there. `ProtectSystem=full` with `ReadWritePaths=-/etc/resolv.conf` allows the
  `--dns` fallback only when the service user can write it; systemd-resolved
  deployments should use `resolvectl`/D-Bus policy that permits the `wg-road`
  user.
- Non-root network commands (`ip`/`nft`) rely on the ambient
  `CAP_NET_ADMIN`/`CAP_NET_RAW` capabilities. If DNS fallback to
  `/etc/resolv.conf` is needed without write permission, run a privileged DNS
  helper or grant that capability deliberately; startup fails safely and rolls
  back when permission is denied.
- If REST is enabled, the token file must be readable by `wg-road` (owned by
  `wg-road`, mode `0600`) or supplied via `WG_REST_TOKEN`/`WG_REST_TOKEN_FILE`
  in the root-readable EnvironmentFile; REST binds to loopback by default.
- `test-systemd-units.sh` validates unit structure and runs
  `systemd-analyze verify` when available; `test-nonroot.sh` runs container
  checks for permission denial/allowed CAP_NET_ADMIN startup.

### Packaging and Docker

- `build-deb.sh` builds `dist/wg-road_<version>_<arch>.deb` with Rust/C CLIs
  (including `wg-road`), `libcore_rs.so`, `wg.h`, units and `/etc/wg-road`.
- `wg-road.spec` + `build-rpm.sh` run `rpmbuild` into `dist/`.
- C binaries embed `$ORIGIN` and `$ORIGIN/../lib/wg-road` RPATH entries.
- `build-static.sh` builds static-pie `x86_64-unknown-linux-musl` Rust CLIs.
- `build-release.sh` builds static CLIs (copied into `dist/` as
  `wg-client-rust-linux-musl` / `wg-server-rust-linux-musl` /
  `wg-road-linux-musl`), packages,
  `dist/sbom.json` (CycloneDX Rust dependency SBOM with commit metadata) and
  `dist/SHA256SUMS` covering all release files, optionally signing checksums
  when `WG_SIGN_KEY` is set.
- `test-packaging.sh` verifies package/static/RPATH artifacts;
  `test-package-install.sh` installs the `.deb` in clean Debian bookworm and
  the `.rpm` in Fedora 41 containers and runs CLI/package smoke checks.
- `harness/Dockerfile` (rust:1.86-bookworm) installs build/test/rpm/musl
  dependencies, builds the unified CMake project, static CLIs and RPM during
  image build.
- `docker compose -f harness/docker-compose.yml run --rm
  unit|stress|conformance|wg-quick` runs the respective suites; `conformance`
  and `wg-quick` need `privileged: true` and `/dev/net/tun`.
- `harness/docker-compose.gateway.yml` defines Rust/C clients and servers and
  kernel WireGuard reference peers on underlay/egress networks;
  `test-gateway.sh`, `test-interop.sh`, `test-load-100k.sh` and
  `bench-interop.sh` drive them.

### Observability and logging

- Runtime events are written to stderr as structured JSON with `WG_LOG_JSON=1`
  or as key=value text lines; `WG_LOG_LEVEL=error|warn|info|debug` filters them
  (default `info`). Events include `runtime_start`, `runtime_stop`,
  `handshake_completed`, `packets_dropped` and UAPI errors.
- `/health` returns `{"status":"ok"}`; `/analytics`, `/metrics` and
  `/prometheus` expose TCP connection state, per-peer traffic/handshakes,
  `wg_handshakes_total`, `wg_packets_dropped_total` and
  `wg_cookies_sent_total`. REST requires a non-empty token whenever `--rest`
  is enabled.
- Logs go to stderr so systemd/journald captures and rotates them
  (`journalctl -u wg-road-client@...`); if redirected to a file, rotate it
  with the host logrotate policy (e.g. daily, compress, keep 7). The daemon
  itself does not reopen log files; prefer journald or supervise stderr with
  a rotating logger.
- Per-TUN runtime file names use an injective encoding (`[A-Za-z0-9]` kept,
  every other byte as `_xx`) so names like `wg-0` and `wg_0` remain distinct.
- Network state uses `/run/wg-rs-netns-<netns-inode>/wg-rs-net-state-<tun>` (PID + process start time
  included to detect PID reuse), a global
  `/run/wg-rs-netns-<netns-inode>/wg-rs-net-state.lock` and per-TUN `/run/wg-rs-netns-<netns-inode>/wg-rs-tun-<tun>.lock`.
  The runtime directory must be a real directory (not a symlink), owned by the
  effective uid, mode `0700`; lock/state files are opened with `O_NOFOLLOW`.
  The
  first live instance on a TUN becomes the primary, while additional processes
  with the same TUN (and same listen/network args) automatically become
  secondary TUN-queue helpers connected via `/run/wg-rs-netns-<netns-inode>/wg-rs-tun-<tun>.sock`.
  Helpers never touch routes/NAT/DNS/UAPI/REST and exit when the primary stops
  (including after SIGKILL). Independent tunnels in the same netns must use
  different TUN names; runtime files are scoped by network-namespace inode, so
  the same TUN name (for example `wg0`) in separate netns/containers no longer
  collides or attaches across namespaces.
- Dynamic UAPI peer changes persist across restarts in
  `/var/lib/wg-road/<sanitized-tun>.<netns-inode>.peers` (set `WG_STATE_DIR` to override the
  directory; files are mode 0600 in a 0700 directory owned by the effective
  uid, written with `create_new`+`O_NOFOLLOW`, refusing symlink targets). On startup persisted
  overrides/additions/removals are merged over configured peers and the
  analytics peer registry is re-initialized to match the merged list; untouched
  config peers continue to follow the config file/CLI. Persistence errors are
  logged as structured events and do not block the live UAPI update; corrupt or
  insecure state files are logged and ignored at startup with fallback to the
  configured peers.

## Testing and CI

### Fast local and unit suite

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
6. `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps` — verifies public
   API rustdoc (crates enable `missing_docs`);
7. `harness/scripts/test-rust-sanitizers.sh` — runs `core-rs` unit tests under
   nightly AddressSanitizer and, when `rust-src` is installed, ThreadSanitizer
   (`-Zbuild-std`); skipped with a message when the toolchain is unavailable;
8. `cargo test --release -p core-rs --lib` (protocol/crypto/config/tcp/runtime
   unit tests including 100k-peer routing/config/analytics, route-trie churn,
   TCP flood-cleanup throttle, bounded auto-under-load state, UAPI size limits
   and TUN/UDP helpers);
9. `core-rs` integration, edge-case and property tests (including rollback
   journal and reconcile-transition property matrices);
10. `clippy`/tests for `cli-rs` (CLI parsing including wg-quick interface
   mode, REST response builder, fixed REST pool auth/concurrency/shutdown);
11. `./build/test-c-api` (C ABI lifecycle/error/analytics smoke test).

The wg-quick userspace lifecycle test requires a privileged container with
`/dev/net/tun`, `wireguard-tools`, `nftables` and `iproute2`; it is run by
`docker compose -f harness/docker-compose.yml run --rm wg-quick`.

### Stress and protocol suites

```sh
bash harness/scripts/test-stress.sh
cargo test --workspace
```

Stress covers 500 randomized handshakes with optional PSK/cookie MAC2, 5000
shuffled transport packets with replay injection, tampered/random ciphertext,
1000-packet bidirectional engine bursts, 1000 malformed/random datagrams plus
byte mutations, cookie reply roundtrips and a 400 s simulated rekey run under
5% loss/reordering.

### Network namespace conformance

```sh
sudo bash harness/scripts/test-conformance.sh
## or in Docker:
docker compose -f harness/docker-compose.yml run --rm conformance
```

The conformance binary creates either two netns + veth (single client) or a
Linux bridge with one server + three client netns for `multi-client`, starts
any client binary (Rust/C) against any server binary, configures overlay TUN
routes and runs 9 scenarios × 4 combinations = 36 cases: `basic`, `psk`,
`cookie`, `flood`, `ipv6`, `mtu`, `impairment` (netem loss/reordering/delay),
`combined`, `multi-client` (three clients with distinct underlay/overlay IPs,
parallel bidirectional traffic and per-peer UAPI stats verification).
Stats JSON is collected from `--stats` and validated.

### wg-quick lifecycle tests

`harness/scripts/test-wg-quick.sh` exercises the real `wg-quick` binary from
`wireguard-tools` inside two network namespaces (client + server veth) with
`WG_QUICK_USERSPACE_IMPLEMENTATION` pointing at `build/wg-road`. Because the
test host may have the kernel WireGuard module loaded, the script uses a
controlled `ip` wrapper that makes `ip link add ... type wireguard` fail and
hides `/sys/module/wireguard` in a private mount namespace, forcing
`wg-quick`'s standard userspace fallback path. It verifies:

- `wg-quick up`/`down` with a split-tunnel standard config, `wg show`,
  `wg showconf`, handshake and overlay ping; UAPI socket and TUN cleanup;
- dynamic UAPI `listen_port` rebind, `private_key` rotation (with peer
  replacement on the server) and `fwmark`/`SO_MARK` updates, each followed by
  traffic;
- a full-tunnel config (`AllowedIPs = 0.0.0.0/0`) where `wg-quick` itself calls
  `wg set <if> fwmark <table>`, adds policy routing/nft rules, and tears them
  down on `down`.

Run locally in the privileged test container:

```sh
docker compose -f harness/docker-compose.yml run --rm wg-quick
```

CI runs the same service in the `unit-stress-conformance` job.

### Netlink backend tests

`harness/scripts/test-netlink.sh` runs the runtime in an isolated netns/veth
with IPv4 and IPv6 default routes and `--redirect-gateway`, exercising both
`--network-backend cli` and `--network-backend netlink`. The netlink run hides
all `ip` binaries behind `/dev/null` in a private mount namespace for the
runtime process, proving link/address/route setup and cleanup work without
`ip`. It verifies and compares:

- IPv4/IPv6 TUN link up/MTU/address setup, endpoint host route, default route
  override, state file contents (including structured `*_attrs` fields) and
  clean shutdown restoration for both backends;
- crash reconciliation after `SIGKILL` and reconcile fault injection (invalid
  device in stale state) with state preservation, non-zero startup failure and
  successful retry after restoring the state;
- cleanup with no pre-existing default route (default route deletion);
- strict diff of normalized state files, address/link output and routes between
  CLI and netlink backends.

Run locally:

```sh
docker compose -f harness/docker-compose.yml run --rm netlink
```

The existing gateway/conformance suites use the default `auto` backend, which
selects rtnetlink when available while still delegating nft/resolvectl to CLI.

### Gateway, REST, UAPI and cleanup matrix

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

### Kernel WireGuard interoperability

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

### Load and benchmarks

```sh
LOAD_CONNECTIONS=1000 bash harness/scripts/test-load-100k.sh
LOAD_CONNECTIONS=10000 bash harness/scripts/test-load-100k.sh
LOAD_CONNECTIONS=100000 bash harness/scripts/test-load-100k.sh
## choose implementations with LOAD_CLIENT / LOAD_SERVER = rust|c
LOAD_CONNECTIONS=1000 LOAD_CLIENT=c LOAD_SERVER=c bash harness/scripts/test-load-100k.sh

cargo bench -p core-rs --bench core
bash harness/scripts/bench-interop.sh
bash harness/scripts/bench-compare.sh           # Criterion + baseline gate + iperf3 matrix
WIREGUARD_GO_BIN=/path/to/wireguard-go BORINGTUN_BIN=/path/to/boringtun-cli   bash harness/scripts/bench-compare.sh         # optional reference comparison
```

See [PERFORMANCE.md](PERFORMANCE.md) for the data-path allocation budget,
regression threshold, benchmark environment record and reference-comparison
methodology. `bench-reference.sh` runs wireguard-go/boringtun in a two-container
iperf3 setup with the same MTU/stream count for apples-to-apples comparisons.

`cli-c/src/loadgen.c` is an epoll TCP sink/client used for simultaneous active
connection tests (default target ports 18081..18088 to avoid 4-tuple
exhaustion). Benchmarks use Criterion for core operations and iperf3 for
end-to-end throughput.

### Soak and profiling

```sh
SOAK_DURATION_SECS=3600 bash harness/scripts/test-soak.sh
SOAK_DURATION_SECS=3600 SOAK_RESTART_SECS=120 bash harness/scripts/test-soak.sh
```

`test-soak.sh` runs the Rust client/server pair in the gateway compose stack,
samples memory/traffic/REST health periodically, optionally restarts the
client, and fails on any dead process, failed health/tunnel probe or
unexpected container exit. Long runs (hours/full day) and the 100k-connection
load (`test-load-100k.sh`) should be executed on the target environment; see
[Verification results](#verification-results) for dated results.

### Fuzzing

```sh
bash harness/scripts/test-fuzz.sh       # requires nightly + cargo-fuzz
FUZZ_RUNS=10000 docker compose -f harness/docker-compose.fuzz.yml run --rm --build fuzz
```

Targets in `harness/fuzz/fuzz_targets/`: `parse_datagram` (all wire parsers),
`session_decrypt`, `config_parse`, `handshake_fuzz` (mutated valid
initiation/response/cookie paths), `engine_datagram` (engine datagram + tick
path), `network_state` (`NetworkState::parse` + format/re-parse),
`uapi_set` (UAPI `set=1` request line parser), `rest_request` (REST request
line/query/auth parser), `cli_args` (Rust CLI/config parser) and `ffi_config`
(C ABI config/key helpers). Persistent seed files live in
`harness/fuzz/seeds/` and are copied into each target corpus before a run.
Deterministic property tests cover rollback-journal invariants and
reconcile-transition retry/idempotency in addition to fuzzing.

### CI gating vs manual and nightly

All GitHub-hosted gates live in `.github/workflows/` and use SHA-pinned actions:

Gating on push/PR and reusable `workflow_call` (`.github/workflows/ci.yml`):

- `unit-stress-conformance`: Docker image build + `unit` (fmt/clippy/CLI
  parity/C sanitizers), `stress`, `conformance`, `wg-quick` real-`wg-quick`
  lifecycle test, `netlink` CLI-vs-netlink netns tests, and non-root privilege
  checks;
- `rust-sanitizers`: nightly ASan/TSan for `core-rs`;
- `coverage`: `check-coverage.sh` runs `cargo-llvm-cov --workspace --release`,
  enforces `COVERAGE_MIN_LINES=65` line coverage (current measured ~70.8%)
  and uploads the LCOV report;
- `gateway`: gateway matrix, REST auth and crash reconciliation checks;
- `kernel-interop`: probe — runs when the hosted kernel exposes WireGuard,
  otherwise explicitly skips with a warning (mandatory coverage intentionally
  requires a self-hosted runner and is not part of GitHub-hosted CI);
- `packaging`: systemd checks, release artifact build, checksum/SBOM/metadata
  validation, clean Debian + Fedora package installation smoke tests, artifact
  upload;
- `supply-chain`: `cargo audit` for root and fuzz locks + `cargo deny`;
- `fuzz`: 10,000 runs per fuzz target (10 targets, including network state, UAPI, REST, CLI/config and FFI parsers).

Nightly (`.github/workflows/nightly.yml`):

- extended fuzz campaign (default 50,000 runs per target, overridable via
  `workflow_dispatch` input).

Release (`.github/workflows/release.yml`):

- calls `ci.yml` as a mandatory reusable-workflow gate;
- builds release artifacts without `SKIP_TESTS` (full tests run both in the CI
  gate and inside `build-release.sh`);
- verifies tag ↔ workspace version, checksums, SBOM;
- optionally signs `SHA256SUMS` with GPG secrets
  (`GPG_PRIVATE_KEY`/`GPG_PASSPHRASE`);
- attests build provenance for public repositories via
  `actions/attest-build-provenance`;
- uploads artifacts and publishes a GitHub Release for `v*` tags.

Consciously out of scope for GitHub-hosted CI (requires self-hosted runners /
dedicated hardware or external audit): mandatory kernel interop without skip,
multi-hour soak, 100k-connection load, reproducible performance benchmarks and
independent security audit.

## Verification results

Results are host-dependent and should be refreshed per release/commit.

### Local verification 2026-12-16

Environment: Linux x86_64, Rust 1.86.0, Docker available, `/dev/net/tun`
present. This baseline run predates the hardening pass below; counts reflect the
earlier revision.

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
- Nightly Rust sanitizers on `core-rs` unit tests at that time: AddressSanitizer
  **75/75 passed**, ThreadSanitizer (`-Zbuild-std`) **75/75 passed** (the later
  hardening pass covers 89 unit tests under both sanitizers).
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
[Testing and CI](#testing-and-ci). Kernel interop requires a host kernel with
`CONFIG_WIREGUARD` and is skipped with a warning on hosted runners lacking it.


### Production hardening verification 2026-12-16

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
- `bash harness/scripts/test-crash-reconcile.sh` — passed, including crash
  reconciliation, same-TUN primary/secondary TUN-queue helper attach/cleanup
  without disturbing primary state, and UAPI peer add/remove persistence across
  restarts.
- `bash harness/scripts/test-gateway.sh` — **4 passed, 0 failed** with mandatory
  REST token applied to all C/Rust client/server combinations.
- `SOAK_DURATION_SECS=10 SOAK_INTERVAL_SECS=2 SOAK_RESTART_SECS=4 bash harness/scripts/test-soak.sh`
  — passed smoke soak with tunnel ping, authenticated REST probes, memory
  sampling (client/server ~16 MiB) and client restart recovery.
- P2 hardening unit coverage passed: duplicate AllowedIPs ownership transfer +
  LPM inbound validation, handshake attempt timeout under continuous traffic,
  non-TCP analytics sparse state, and Rust/C REST invalid-query 400 parity.
- Long soak (hours/full day), 100k-connection load, kernel interop, fuzzing and
  external security audit were not re-run in this pass; use `test-soak.sh`,
  `test-load-100k.sh`, `test-interop.sh`, `test-fuzz.sh` on the target runners.

### Production hardening pass 2 verification 2026-12-16

Implemented in this repository pass (code review + local tests):

- injective per-TUN path encoding; config/token/state-dir permission checks;
  `/proc` start-time PID-reuse protection; timeout+absolute-path network
  commands and egress ifname validation; nft interpolation hardening;
- REST token-file support (Rust/C), `/ready`, C MHD connection/memory/timeout
  limits, Prometheus `wg_ready`, empty-token rejection defense-in-depth;
- secret zeroization/Debug redaction across config, UAPI, persistence, FFI,
  CLI options and worker copies;
- panic supervision for shard/handshake/UDP/TUN/helper workers, workers cap 64,
  engine-drop metric aggregation, readiness tracking, log rate limiting;
- C API `wg_ctx_is_ready`, ABI/thread-safety documentation, expanded C
  sanitizer checks, toolchain pin, supply-chain audit script/CI job, RPM
  versioning.
- Local verification in this pass: `cargo test --workspace` passed (all
  workspace unit/integration/edge/property/cli tests, 9 new guard/security
  tests included); C sanitizer script and privileged Docker suites were not
  re-run in every environment in this pass — run `harness/scripts/test-unit.sh`
  and the Docker matrices on the target runners.

### Production readiness pass 1.0.0 (2026-12-16)

Implemented and verified in this pass:

- idle persistent keepalive/rekey lifecycle fixes with 400 s idle simulation
  and reconnection-after-expiry tests;
- network-namespace-scoped runtime paths and peer state; conformance matrix
  re-run inside Docker: **32 passed, 0 failed** (all 4 C/Rust combinations ×
  8 scenarios), confirming two netns instances with `wg0` no longer collide;
- startup merge of persisted peers now reinitializes the analytics peer
  registry; corrupt/insecure state files are logged and ignored instead of
  blocking startup; persistence writes fsync the parent directory;
- reader shutdown stop-checks and immediate readiness clearing on worker panics;
- UAPI rejects unsupported/malformed keys, supports large requests (30 s
  deadline / 128 MiB) and waits on a shard barrier during rollback;
- multi-peer `--redirect-gateway` preserves every endpoint host route and
  shares ownership between stacked instances;
- systemd sandbox hardening, packaging metadata fixes, `build-release.sh`,
  SBOM (`dist/sbom.json`), checksums and tag-triggered release workflow;
- verification run: host `cargo test --workspace --release`, clippy, C
  sanitizers, CLI parity, C API smoke test, Docker `unit` suite, `conformance`
  32/32, `gateway` 4/4, `test-rest-auth.sh`, `test-crash-reconcile.sh`,
  in-container `build-release.sh` (deb + rpm + SBOM + SHA256SUMS).

Still required on target infrastructure before a security-sensitive production
deployment: independent cryptographic/runtime security audit, multi-hour/day
soak, 100k-connection load, kernel WireGuard interop matrix, long fuzz runs and
PPS/CPU/memory profiling on the intended hardware.

### Production hardening pass 3 verification 2026-12-16

Environment: Linux x86_64, Rust 1.86, nightly available for sanitizers, Docker
29.10.1, `/dev/net/tun` present.

Implemented and covered by tests in this pass:

- Runtime directory hardening: `/run/wg-rs-netns-<inode>` is validated as a
  real directory (not symlink), owned by the effective uid, mode `0700`;
  lock/state/persisted-peer files use `O_NOFOLLOW` and `create_new` temp files;
  network state write failures abort setup and cleanup command failures are
  logged. Unit tests cover symlink/loose-permission refusal, lock/state symlink
  refusal, and trusted-only absolute helper resolution (no PATH fallback).
- Automatic cookie/under-load protection is enabled by default for CLIs and
  config files (`--no-auto-under-load` / `AutoUnderLoad=false` disables);
  C ABI treats `auto_under_load=0` as default enabled and negative as disabled.
  Tests cover CLI/config defaults, explicit disable, config-mode conflict
  detection and existing auto-under-load flood tests.
- Endpoint hostnames resolve via the system resolver in config, Rust/C CLIs and
  the C ABI (`HOST:PORT`, IPv4 preferred); config parser has a no-DNS variant
  for fuzzing. Tests cover `localhost:PORT` resolution in config/CLI/C API and
  invalid endpoint rejection.
- wg-quick-only keys (`PostUp`, `PostDown`, `SaveConfig`, `FwMark`, `Table`)
  are rejected explicitly; unit test covers each key.
- Rust REST server accept loop now drives pending connections non-blocking and
  workers only send responses; slowloris test opens 64 partial-header clients
  and verifies an authenticated request still succeeds in <600 ms. Plain HTTP
  remains documented as loopback/TLS-proxy-only.
- Data path no longer copies full plaintext packets into `Action::SendDatagram`
  for analytics; it carries inner length + optional parsed `TcpPacket` metadata.
  Tests cover TCP observation on send actions and UDP actions without metadata.
- Inner DSCP/ECN preservation and IPv6 atomic fragment analytics behavior are
  covered by tests; outer UDP DSCP/ECN marking remains documented out of scope.

Verification commands and results in this pass:

- `cargo fmt --all -- --check` — clean.
- `cargo clippy --workspace --all-targets -- -D warnings` — clean.
- `cargo test --workspace --release` — passed: **core-rs lib 108**, engine
  integration 10, edge cases 23, properties 4, cli-rs 12 (**157 tests**), plus
  `test-stress.sh` **7/7**.
- `bash harness/scripts/test-unit.sh` — passed: CMake release build, fmt,
  clippy, CLI parity (including `--no-auto-under-load`), C ASan/UBSan, Rust
  ASan/TSan (108/108 tests under both), core integration/edge/property tests,
  cli-rs tests and C API smoke test.
- `bash harness/scripts/test-rust-sanitizers.sh` — AddressSanitizer and
  ThreadSanitizer **108/108 passed**.
- `bash harness/scripts/test-stress.sh` — **7/7 passed**.
- Docker `conformance` — **32 passed, 0 failed** (4 combinations × 8 scenarios).
- `bash harness/scripts/test-gateway.sh` — **4 passed, 0 failed**.
- `bash harness/scripts/test-rest-auth.sh` — passed (Rust/C, IPv4/IPv6,
  Bearer/X-API-Key, token file, 401/200/400/404/405 checks).
- `bash harness/scripts/test-crash-reconcile.sh` — passed.
- `bash harness/scripts/test-systemd-units.sh` — passed.
- `cargo check --manifest-path harness/fuzz/Cargo.toml` — all fuzz targets
  compile (fuzz runs themselves were not executed in this pass).

Long soak, 100k-connection load, kernel WireGuard interop matrix and long fuzz
campaigns were not re-run in this pass; the independent security audit remains
a prerequisite for security-sensitive production deployment (see `SECURITY.md`).

### Production hardening pass 4 verification 2026-12-16

Environment: Linux x86_64, Rust 1.86, nightly available for sanitizers, Docker
29.10.1, `/dev/net/tun` present.

Implemented in this pass:

- **Transactional network cleanup via `NetworkBackend`:** added
  `runtime/network/backend.rs` with `NetworkBackend`/`SystemBackend` and a
  test-only scripted `FakeBackend`; `NetworkGuard` now records every applied
  mutation (`EndpointRoute`, `DefaultRoute`, `NftTables`, `Forwarding`,
  `DnsResolv`, `DnsSystemd`) in a rollback journal. Apply errors replay the
  journal in reverse; successful rollback removes the state file, while a failed
  rollback retains the pending steps and state file for next-start
  reconciliation. The same journal drives normal cleanup/shutdown.
- **Fault-injection tests:** 7 new network tests cover redirect rollback of
  endpoint routes + state removal, failed rollback preserving state, gateway
  forwarding rollback on nft failure, `/etc/resolv.conf` restore and backup
  removal, write-failure backup cleanup, absent-original resolv.conf removal,
  and successful apply cleanup.
- **IPv6 first-fragment TCP analytics:** `parse_tcp` now accepts a Fragment
  header with offset 0 even when `M=1` (the first fragment carries the TCP
  header), while non-first fragments (offset != 0) remain ignored. Tested with
  atomic fragments, first fragments with M=1, non-first fragments with offset 1,
  truncated first fragments too short for a TCP header, and parsed observation.
  (Superseded by bounded full IPv6 fragment reassembly in the 2026-12-17
  verification below.)

Verification commands and results in this pass:

- `cargo fmt --all -- --check` — clean.
- `cargo clippy --workspace --all-targets -- -D warnings` — clean.
- `cargo test --workspace --release` — passed: **core-rs lib 115**, engine
  integration 10, edge cases 23, properties 4, cli-rs 12 (**164 tests**), plus
  `test-stress.sh` **7/7**.
- `bash harness/scripts/test-unit.sh` — passed (CMake release build, fmt,
  clippy, CLI parity, C ASan/UBSan, Rust ASan/TSan, core integration/edge/
  property tests, cli-rs tests, C API smoke test).
- `bash harness/scripts/test-rust-sanitizers.sh` — ASan and TSan **115/115
  passed**.
- `bash harness/scripts/test-stress.sh` — **7/7 passed**.
- Docker `conformance` — **32 passed, 0 failed**.
- `bash harness/scripts/test-gateway.sh` — **4 passed, 0 failed**.
- `bash harness/scripts/test-rest-auth.sh` — passed.
- `bash harness/scripts/test-crash-reconcile.sh` — passed.
- `bash harness/scripts/test-systemd-units.sh` — passed.
- `cargo check --manifest-path harness/fuzz/Cargo.toml` — all fuzz targets
  compile.

Long soak, 100k load, kernel interop matrix and long fuzz campaigns were not
re-run in this pass; the independent security audit remains a prerequisite for
security-sensitive production deployment.

### Production hardening pass 5 verification 2026-12-16

Environment: Linux x86_64, Rust 1.86, nightly sanitizers available, Docker
29.10.1, `/dev/net/tun` present; host kernel `7.3.7-arch1-1` with loaded
`wireguard` module.

Implemented in this pass:

- **Transactional stale-state reconciliation:** `reconcile_stale_state` now
  checks every restoration step (nft v4/v6, forwarding v4/v6, default routes
  v4/v6, resolv.conf DNS, systemd-resolved DNS, endpoint routes v4/v6) and
  returns an error without deleting the state file if any step fails. Failed
  DNS restore keeps the resolver backup; retries are idempotent (nft
  table-absent is treated as success, endpoint route deletion checks route
  existence first, DNS restore only overwrites while our nameserver is
  current). Multi-instance ownership is honored during reconcile (shared
  endpoint routes/forwarding/NAT/DNS/default-route stacking).
- **Durability:** network-state temp file rename now fsyncs the parent
  directory after rename (in addition to file fsync).
- **Fault-injection tests:** added coverage for a failure and successful retry
  at each reconcile step (nft v4/v6, forwarding v4/v6, default route v4/v6,
  DNS copy/backup removal, endpoint route v4/v6, route-existence query,
  systemd-resolved revert), shared-resource reconciliation across two active
  instances, and stacked-instance default/DNS restoration with failure and
  retry.

Verification results in this pass:

- `cargo fmt --all -- --check` and `cargo clippy --workspace --all-targets --
  -D warnings` — clean.
- `bash harness/scripts/test-unit.sh` — passed; core-rs lib **118 passed**
  (was 115; +3 reconcile test groups covering all fault-injection cases).
- `cargo test --workspace --release` — **167 tests** (core lib 118, engine 10,
  edge 23, property 4, cli-rs 12) plus stress **7/7** = **174 tests**.
- `bash harness/scripts/test-rust-sanitizers.sh` — ASan and TSan **118/118
  passed**.
- `bash harness/scripts/test-stress.sh` — **7/7 passed**.
- `bash harness/scripts/test-systemd-units.sh` — passed.
- Docker `conformance` — **32/32 passed**; `test-gateway.sh` — **4/4 passed**;
  `test-crash-reconcile.sh` — passed.
- `cargo check --manifest-path harness/fuzz/Cargo.toml` — fuzz targets compile.

Kernel interop was also re-run locally on commit `417826b` before this pass:
**10/10 passed** (plain/PSK, Rust/C/kernel pairs). Long soak, 100k load and
long fuzz campaigns were not re-run in this pass; independent audit remains a
production gate.

### Crypto and audit preparation verification 2026-12-16

Environment: Linux x86_64, Rust 1.86, nightly sanitizers available, Docker
29.10.1, `/dev/net/tun` and host kernel WireGuard module present.

- Replaced custom BLAKE2s with RustCrypto `blake2` 0.10.6; no project-local
  cryptographic primitive implementations remain.
- Added RFC 7693 KATs plus differential tests for BLAKE2s hash, keyed MAC,
  HMAC-BLAKE2s and KDF1/KDF2/KDF3 against independent `blake2s_simd` 1.0.5.
- Added `SECURITY_SCOPE.md` (threat model/trust boundaries/assets/invariants/
  audit focus) and `AUDIT_UNSAFE_FFI.md` (all production `unsafe` blocks and
  C ABI/FFI contracts).
- Verification results:
  - `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings` — clean;
  - `test-unit.sh` — passed; core-rs lib **117 passed**; workspace **166 tests**
    (core 117, engine 10, edge 23, property 4, cli 12) + stress **7/7** = **173**;
  - `test-supply-chain` (`cargo audit` root+fuzz, `cargo deny`) — advisories,
    bans, licenses and sources ok;
  - Docker `conformance` — **32/32**, `gateway` — **4/4**, kernel interop —
    **10/10** on the updated BLAKE2s/crypto dependency graph;
  - fuzz targets compile; `test-systemd-units.sh` — ok.

### Privilege separation verification 2026-12-16

Environment: Linux x86_64, Rust 1.86, Docker 29.10.1, privileged test container
with `/dev/net/tun`.

- Systemd units now run as `wg-road`/`wg-road` with bounded ambient
  capabilities, `RuntimeDirectory=wg-road` + `WG_RUNTIME_DIR`, state directory,
  `LoadCredential` config delivery, and `RuntimeDirectoryPreserve=yes`; package
  installs a `sysusers.d` entry.
- REST binds are loopback-only by default; non-loopback plain-HTTP binds require
  `--rest-allow-non-loopback` and emit a warning. Rust REST has per-IP connection
  rate limiting (100/s) and existing slowloris/auth tests; C REST validates the
  same opt-in and retains libmicrohttpd limits.
- Container tests (`harness/scripts/test-nonroot.sh`, wired into CI) verify:
  root-only config denied to non-root; group/world-readable config and token
  rejection; non-loopback REST rejection for Rust and C CLIs; root-owned
  runtime directory rejection; non-root TUN creation denied without
  CAP_NET_ADMIN; successful start/stop as non-root with ambient CAP_NET_ADMIN.
- `test-unit.sh` (including CLI parity + C sanitizers), `test-stress.sh`,
  Rust ASan/TSan, Docker conformance, gateway, kernel interop, packaging
  install (Debian/Fedora), systemd unit checks and supply-chain checks passed
  after these changes.

### Data-path optimization verification 2026-12-16

Environment: Linux x86_64, Rust 1.86, Docker 29.10.1, `/dev/net/tun`, host
kernel WireGuard module; Criterion quick local settings.

Implemented and verified:

- `Session::encrypt_into` writes header + padded plaintext + tag into a single
  reusable buffer using detached ChaCha20-Poly1305 in-place encryption;
  `Session::decrypt_in_place` authenticates/decrypts in place and strips
  padding with `copy_within`. Allocating APIs remain as thin wrappers for
  compatibility/tests.
- Runtime shard workers consume `ShardTask::Udp` through
  `Engine::handle_datagram_owned`, moving decrypted packets into
  `Action::DeliverPacket` without extra copies.
- UDP receive/batch path uses `RecvBatchScratch` + `recv_batch_into` with
  reusable packet buffers; `SendBatchScratch` reuses `sendmmsg` address/iovec
  storage; shard batch vectors are reused and shard loops drain up to 64 queued
  tasks per iteration for batched send paths.
- `core-rs/tests/allocation_path.rs` enforces **0 heap allocations** per
  transport encrypt/decrypt pair with reused buffers.
- Criterion benchmarks add reused-buffer encrypt and in-place decrypt variants;
  `bench-compare.sh` adds baseline regression checking (default 10%),
  `bench-interop.sh` iperf3 matrix and optional `wireguard-go`/`boringtun`
  comparison via `bench-reference.sh`; `PERFORMANCE.md` documents methodology,
  budget and local reference numbers.

Verification results:

- `cargo fmt`, clippy `-D warnings` — clean.
- `test-unit.sh` — passed; workspace **172 tests** (core lib 119, allocation_path
  1, engine 10, edge 23, property 4, cli-rs 15) + stress **7/7** = **179**.
- Docker `conformance` — **32/32**, `gateway` — **4/4** (traffic/TCP analytics
  and counters unchanged), kernel interop — **10/10**.
- `bench-compare.sh` local run passed (Criterion + iperf3 matrix); reference
  comparison run against a locally built wireguard-go binary passed
  (`bench-reference.sh`).
- Existing tests cover counters/analytics; no counter changes were introduced.

### wg-quick and dynamic UAPI verification 2026-12-17

Environment: Linux x86_64, Rust 1.86, Docker 29.10.1, `/dev/net/tun`;
`wireguard-tools` inside the test image (real `/usr/bin/wg-quick` and
`/usr/bin/wg`).

Implemented and verified:

- `wg-road <interface>` interface mode with readiness-pipe daemonization,
  `/run/wireguard/<interface>.sock` UAPI lifecycle, stale-socket cleanup and
  TUN-deletion shutdown; package/static/CMake builds now ship `wg-road`.
- Dynamic UAPI `private_key`/`listen_port`/`fwmark` control-channel updates
  with transactional rollback; private-key rotation flushes sessions and
  handshakes across shards; port changes rebind `SO_REUSEPORT` sockets and
  readers; fwmark applies `SO_MARK` to all UDP sockets.
- Real `wg-quick` test (`harness/scripts/test-wg-quick.sh`) in isolated
  netns/veth with controlled userspace fallback: split-tunnel config
  (`up`/`down`, `wg show`, `wg showconf`, handshake, ping), dynamic listen-port
  rebind, private-key rotation with peer replacement, fwmark update, full
  tunnel `AllowedIPs = 0.0.0.0/0` config where `wg-quick` sets `fwmark` and
  installs/removes policy routing + nft rules, and TUN/UAPI socket cleanup.

Verification results:

- `cargo fmt --all -- --check` and `cargo clippy --workspace --all-targets --
  -D warnings` — clean.
- `cargo test --release --workspace` — **181 tests** passed: core lib 120,
  allocation_path 1, engine 10, edge 23, property 4, stress 7, cli-rs 16.
- `docker compose -f harness/docker-compose.yml run --rm unit` —
  `test-unit.sh` passed (including C/Rust sanitizer stages, CLI parity and C
  API smoke test).
- `docker compose -f harness/docker-compose.yml run --rm wg-quick` —
  **passed** (split + full tunnel wg-quick lifecycle as above).
- Docker `conformance` — **32/32**, `gateway` — **4/4**, kernel interop —
  **10/10**, `test-nonroot.sh` — passed.
- Packaging: `build-release.sh` produced static `wg-road-linux-musl`, `.deb`
  and `.rpm` including `/usr/bin/wg-road`; `test-packaging.sh` passed and
  `test-package-install.sh` passed in clean Debian bookworm and Fedora 41
  containers.
- Deliberately not rerun for this change: long soak/load, performance
  benchmarks and independent audit (unchanged protocol/data path; existing
  results above remain reference).

### Netlink network backend verification 2026-12-17

Environment: Linux x86_64, Rust 1.86, Docker 29.10.1, `/dev/net/tun`, host
kernel WireGuard module; privileged container with `iproute2`, `nftables`,
`iputils-ping` and `wireguard-tools`.

Implemented and verified:

- Synchronous `NetlinkBackend` for link up/MTU, address add and route
  defaults/add/replace/delete/existence using `netlink-packet-route`/
  `netlink-packet-core`/`netlink-sys`; `nft`/`resolvectl`/file operations stay
  on the CLI/system backend. `SystemBackend` remains the `ip` CLI fallback,
  selectable with `--network-backend cli|netlink|auto`, config
  `NetworkBackend`, or `WG_NETWORK_BACKEND`; `auto` prefers netlink and logs a
  fallback warning if netlink is unavailable.
- Structured `RouteSpec` model and `NetworkState` `*_attrs` serialization while
  retaining legacy state fields and legacy parsing (old state files parse;
  new files still include old fields; malformed structured fields fall back to
  legacy).
- `harness/scripts/test-netlink.sh` runs CLI and netlink backends in isolated
  netns/veth with IPv4/IPv6 defaults and compares normalized state, address/link
  and route output; the netlink runtime runs with all `ip` binaries hidden via
  mount namespace. Includes SIGKILL crash reconciliation, reconcile fault
  injection (state preserved, startup fails, retry succeeds), no-original-default
  cleanup and state equality between backends.
- Unit coverage extended for `RouteSpec` parsing/serialization, netlink route
  attribute decoding, state legacy/structured compatibility and `NetworkBackend`
  config/CLI parsing; existing `FakeBackend` fault-injection rollback/reconcile
  tests continue to pass through the structured backend API.

Verification results:

- `cargo fmt --all -- --check` and `cargo clippy --workspace --all-targets --
  -D warnings` — clean.
- `cargo test --release --workspace` — all tests passed (including new route/
  netlink/state/config unit tests; workspace 190 tests).
- `test-unit.sh` in Docker — passed (including C/Rust sanitizers, CLI parity
  for Rust/C including `--network-backend`, C API smoke test).
- `docker compose -f harness/docker-compose.yml run --rm netlink` — **passed**
  (CLI vs netlink apply/state/cleanup, IPv6, crash reconciliation, reconcile
  fault injection, no-default cleanup).
- `conformance` — **32/32**, `gateway` — **4/4**, kernel interop — **10/10**,
  `wg-quick` — passed, `test-nonroot.sh` — passed.
- Packaging/build-release/clean Debian+Fedora install — passed with new
  crates included in the SBOM/checksums.

### Fuzzing, coverage and modularity verification 2026-12-17

Environment: Linux x86_64, Rust 1.86, nightly toolchain + cargo-fuzz 0.13.2,
cargo-llvm-cov 0.6.21, Docker 29.10.1.

Implemented and verified:

- Split large modules into explicit submodules while keeping public APIs
  unchanged: `engine/{mod,protocol,cookie,peer,types,tests}.rs`,
  `runtime/uapi/{mod,parser,persist,tests}.rs`,
  `runtime/network/{mod,backend,netlink,route,state,reconcile,rollback,commands,tests}.rs`,
  `runtime/workers/{mod,readers,shard,control,tests}.rs`.
- New libFuzzer targets: `network_state`, `uapi_set`, `rest_request`,
  `cli_args`, `ffi_config` plus seeds and `test-fuzz.sh` wiring; smoke runs
  (100 runs each) and `cargo +nightly check --manifest-path
  harness/fuzz/Cargo.toml --bins` passed. Existing five targets retained.
- Deterministic property tests for rollback-journal invariants across
  redirect/DNS/gateway failure matrices and for reconcile-transition
  fail-safe/retry/idempotency across generated state combinations.
- Coverage gate: `harness/scripts/check-coverage.sh` enforces
  `COVERAGE_MIN_LINES=65` with `cargo-llvm-cov --workspace --release` and
  writes `lcov.info`; measured local baseline is **69.92%** line coverage
  (9,585 regions / 60.58%; 17,085 lines). CI coverage job uses the script.
- Public API rustdoc: `#![warn(missing_docs)]` in `core-rs` and `cli-rs`, doc
  comments on public items/fields, and `RUSTDOCFLAGS="-D warnings" cargo doc
  --workspace --no-deps` passes. Architecture diagrams and ADRs are in
  `docs/ARCHITECTURE.md` and `docs/adr/`.
- Best-effort audit: state/persist directory fsync and temp-file failures are
  now propagated or logged; DNS backup/NFT stale-table cleanup, rollback
  field errors, UAPI timeout/write failures, state-lock failures and FFI stop
  errors are logged/returned; only expected cleanup paths remain best-effort.

Verification results:

- `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`,
  `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps` — clean.
- `cargo test --release --workspace` — **192 tests** passed (core lib 131,
  allocation_path 1, engine 10, edge 23, property 4, stress 7, cli-rs 16).
- `check-coverage.sh` — **69.92%** line coverage >= 65% floor.
- New fuzz targets smoke-run 100 iterations each with no crashes; fuzz crate
  compiles under nightly.
- Docker `unit`, `netlink`, `wg-quick`, conformance **32/32**, gateway
  **4/4**, kernel interop **10/10**, `test-nonroot.sh` and packaging/build
  checks re-run after the refactor.

### IPv6 fragment reassembly verification 2026-12-17

Environment: Linux x86_64, Rust 1.86, Docker 29.10.1.

Implemented and verified:

- Added `Ipv6FragmentReassembler` in `core-rs/src/tcp.rs`, used by:
  - `Engine` for outgoing plaintext transport packets (per shard, keyed by
    local peer); reassembled `TcpPacket` metadata is attached to the action
    that completes the datagram so TX analytics still observe only successful
    `sendmmsg` sends;
  - `AnalyticsShard::observe` for received fragmented packets, wired through
    `ShardTask`/`Action::DeliverPacket` analytics events;
  - `Analytics::observe` and `TcpTracker::observe` for library/test callers.
- Reassembly supports IPv6 Fragment headers anywhere in the extension-header
  chain, out-of-order fragments, TCP headers split across fragments and
  extension headers split across fragments, per-peer isolation, and exact
  duplicate suppression. Overlaps, conflicting final lengths, non-8-byte
  non-last fragments, non-TCP fragments and fragments past the IPv6 payload
  limit invalidate the partial datagram.
- Bounded memory/CPU DoS controls: 64 concurrent datagrams, 512 KiB buffered
  bytes, 256 fragments/datagram, 65,535-byte reassembled payload, 30 s
  incomplete-datagram timeout (swept on new fragments and via `Engine::tick`,
  `Analytics::tick`, `AnalyticsShard::tick`); duplicates do not extend entry
  lifetime; peer removal/key rotation drops partial state.
- Tests: `tcp::tests::ipv6_fragments_are_reassembled_for_tcp_analytics`,
  `ipv6_fragment_reassembler_enforces_limits_and_isolation`,
  `ipv6_fragment_reassembler_caps_fragment_count_and_payload_size`,
  `tracker_and_analytics_wrappers_reassemble_fragments`, and engine unit test
  `outgoing_ipv6_fragments_are_reassembled_before_tcp_analytics`.

Verification results:

- `cargo fmt --all -- --check` — clean.
- `cargo clippy --workspace --all-targets -- -D warnings` — clean.
- `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps` — clean.
- `cargo test --release --workspace` — **196 tests** passed (core lib 135,
  allocation_path 1, edge 23, engine integration 10, property 4, stress 7,
  cli-rs 16).
- Fuzz crate compile (`cargo +nightly check --manifest-path
  harness/fuzz/Cargo.toml --bins`) and full fuzz run (`FUZZ_RUNS=10000`, all
  10 targets incl. new parser targets) — passed with no crashes.
- Coverage gate (`check-coverage.sh`, `COVERAGE_MIN_LINES=65`) — passed;
  current measured line coverage **70.80%** (12,560/17,740 lines).
- Docker `unit` (fmt, clippy, rustdoc, CLI parity, C/Rust ASan/UBSan,
  workspace tests, allocation test, C API smoke) and Docker `stress` —
  passed.
- Docker `conformance` — **32/32**; gateway — **4/4**; kernel interop —
  **10/10**.
- Docker `netlink`, Docker `wg-quick`, `test-nonroot.sh`, REST auth checks,
  crash-reconciliation checks — passed.
- `test-systemd-units.sh`, `cargo audit`/`cargo deny` supply-chain checks,
  release build, checksums/SBOM/package metadata validation and clean
  Debian/Fedora package installation (`test-package-install.sh`) — passed.

### What to record for future runs

For each release include:

- commit hash and date;
- toolchain versions (`rustc --version`, `docker --version`);
- unit/stress/conformance/gateway/packaging/fuzz pass counts;
- kernel interop matrix results (or explicit skip reason);
- load test counts/implementations and benchmark environment (CPU, kernel,
  iperf3 duration/streams).

## Limitations and known gaps

### Implemented and tested

- WireGuard v1 Noise_IKpsk2 handshake, PSK, TAI64N replay protection;
- MAC1/MAC2 and cookie replies (`--under-load`, automatic under-load enabled by
  default, `--no-auto-under-load` to disable) with cheap pre-check before
  expensive handshake processing and bounded per-IP/global rate tracking;
- endpoint hostnames resolved from config/CLI/C ABI endpoints (`HOST:PORT`,
  IPv4 preferred); UAPI endpoints remain literal socket addresses;
- transport encryption/decryption, padding, 2048-packet anti-replay window,
  counters, rekeying, keepalives, handshake retries/timeouts;
- AllowedIPs routing and incoming source validation (IPv4/IPv6), LPM trie;
- endpoint roaming/learning, bounded queueing while handshaking;
- sharded Linux TUN multiqueue + `SO_REUSEPORT` + `recvmmsg`/`sendmmsg`
  runtime with bounded task queues;
- transparent gateway: IPv4 redirect (IPv6 with `--address6`), NAT, DNS,
  route/NAT/DNS/forwarding cleanup with transactional rollback journal and
  startup reconcile of stale state;
- WireGuard-compatible UAPI socket with dynamic peers
  (`show`, `showconf`, `set`, `setconf`, `remove`, `replace_peers`), bounded
  request sizes and connection deadline;
- TCP analytics REST `/analytics`, `/metrics`, `/prometheus`, `/health`,
  pagination, token auth, per-peer traffic/TCP counters; IPv4 and IPv6 TCP
  including extension headers and bounded full IPv6 fragment reassembly for
  fragmented TCP/TX/RX analytics (memory/lifetime caps and overlap/duplicate
  handling); Rust REST accept loop is non-blocking for pending/slow clients;
- inner IPv4/IPv6 DSCP/ECN bits are preserved end-to-end as part of the
  encrypted payload (outer UDP DSCP marking/copying per RFC 6040 is out of
  scope);
- conformance, gateway, kernel interop, stress, fuzz, load, Criterion and
  iperf3 benchmark suites;
- Debian/RPM packages, static musl builds, systemd template units, Docker build;
- persistent UAPI peer state (overrides/additions/removals relative to the
  startup config) stored per TUN as `/var/lib/wg-road/<sanitized-tun>.<netns-inode>.peers` (override
  directory with `WG_STATE_DIR`), written atomically with mode 0600 and merged
  over configured peers on startup; persistence failures are logged and do not
  abort the live runtime; disabled in `wg-quick` interface mode;
- `wg-road <interface>` userspace mode for `wg-quick`
  (`WG_QUICK_USERSPACE_IMPLEMENTATION`), with daemonized readiness, TUN + UAPI
  lifecycle and dynamic `private_key`/`listen_port`/`fwmark` UAPI updates;
- same-TUN multi-instance in primary plus secondary TUN-queue helper mode: the
  primary owns UDP/UAPI/network/peer state, additional processes attach extra
  TUN queues and forward packets to the primary, and exit when it stops.

### Not implemented and out of scope

- other operating systems (macOS, BSD, Windows);
- kernel module mode (userspace TUN/UDP runtime only);
- WireGuard kernel netlink API (WireGuard device management; standard `wg`
  tooling works through the UAPI socket and `wg-quick` through
  `wg-road <interface>` interface mode; rtnetlink is used only for host
  link/address/route configuration);
- wire-level DSCP/ECN marking/copying behavior (RFC 6040);
- log file output/rotation is delegated to journald or host logrotate;
  structured stderr events support `WG_LOG_JSON=1` and `WG_LOG_LEVEL`;
- full systemd PID 1 boot testing in CI (units are statically verified and
  gateway/conformance behavior is exercised in containers);
- fallback when OS randomness fails: crypto/engine/handshake APIs return
  errors (or runtime drops/counts the operation) instead of degrading to weak
  randomness; the void C helper `wg_generate_keypair` writes empty strings and
  sets `wg_last_error()` because its ABI has no return code;
- Miri is not used for the Linux-syscall runtime (covered by nightly Rust
  ASan/TSan plus C ASan/UBSan for the C surface instead);
- independent protocol engines with separate peer sets on one TUN (one TUN
  represents one peer/routing namespace; use different TUN names for
  independent tunnels);
- link/address/route setup uses rtnetlink by default (`--network-backend
  netlink` fails closed if unavailable; `cli` provides the `ip` fallback), while
  NAT (`nft`) and DNS (`resolvectl`/`/etc/resolv.conf`) remain CLI/filesystem
  based via trusted absolute paths (fails closed if missing; 10 s timeout).
  Resource ownership and state are tracked in
  `/run/wg-rs-netns-<netns-inode>/wg-rs-net-state-*` instead of parsing
  `nft list tables`;
- a legacy state file that has lost both its original device and fallback
  information cannot reconstruct an unknown host default route, but the parser
  remains backward compatible for valid legacy state files;
- `--stats` engine counters are incremented when transport encryption succeeds,
  before the UDP batch send; per-peer REST/UAPI traffic counters are updated
  only after successful `sendmmsg`/TUN write operations;
- `Action::SendDatagram` carries only inner length and optional
  parsed/reassembled TCP metadata for analytics; the data path does not
  allocate/copy the full plaintext packet for TCP observation. IPv6 fragment
  reassembly buffers fragments under the bounded caps described above and is
  analytics-only (it never alters packet forwarding/delivery).
- kernel WireGuard interop, 100k-connection load, long soak/day-long runs and
  long fuzz campaigns are not part of the default CI gate; run them on target
  infrastructure before a security-sensitive deployment.

### Operational notes

- Automatic under-load/cookie protection is enabled by default; disable it
  only for controlled benchmarks with `--no-auto-under-load` or
  `AutoUnderLoad=false` in config files. The C ABI field `auto_under_load`
  treats `0` as default (enabled), positive as enabled and negative as disabled.
- `/run/wg-rs-netns-<inode>` must be owned by the daemon's effective uid, mode
  `0700`, and must not be a symlink; the daemon refuses an unsafe runtime
  directory instead of following attacker-controlled paths.
- UAPI `private_key`, `listen_port` and `fwmark` are mutable at runtime (used
  by `wg set`/`wg setconf`/`wg-quick`); `get=1` reports the actual bound port
  and current fwmark, and failed multi-field updates roll back applied control
  changes. Port rebinding and `SO_MARK` require permission to bind the port and
  `CAP_NET_ADMIN` for non-zero fwmark.
- In `wg-quick` interface mode `wg-road` runs as a daemon with stdio redirected
  to `/dev/null`; use `--foreground`/`WG_ROAD_FOREGROUND=1` for logs and
  debugging. The daemon only owns TUN + UAPI and does not touch addresses,
  routes, DNS or firewall rules; `wg-quick` (normally root) owns those. The
  UAPI socket directory defaults to `/run/wireguard` (override with
  `WG_UAPI_DIR`) and must be writable by the user running `wg-road`.
- Crash reconciliation skips restoring shared default routes, `/etc/resolv.conf`
  and forwarding sysctls when another active instance (its TUN interface exists)
  is detected; per-TUN state/NAT and endpoint routes are still cleaned up.
- Multiple instances on the same TUN are allowed only in primary/secondary
  helper mode; a secondary process ignores network/UAPI/REST setup and stops
  when the primary disconnects. Different TUN names remain fully independent
  stacked instances.
- Config-file mode cannot be mixed with other tunnel options except `--rest`,
  `--rest-token`, `--rest-token-file`, `--stats` and `--help`.
- Kernel interop requires a host kernel with `CONFIG_WIREGUARD`; GitHub-hosted
  CI runners may skip it with an explicit warning.
- Load/benchmark figures are host-dependent; see [Verification results](#verification-results) for dated
  results rather than treating sample numbers as guarantees.

## License

BSD 3-Clause; see [LICENSE](LICENSE). The vendored IDE header
`cli-c/third_party/microhttpd/microhttpd.h` is part of GNU libmicrohttpd and
remains under LGPL-2.1-or-later as stated in that file.

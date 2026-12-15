# wg-road

A Linux userspace implementation of the WireGuard protocol in Rust, with:

- a reusable protocol core crate (`core-rs`) that also builds as a C shared library (`.so`),
- Rust client/server CLI binaries that use `core-rs` directly as a crate,
- C client/server CLI binaries that link `libcore_rs.so` and use its C API,
- a sharded, multi-threaded runtime with TUN multiqueue, `SO_REUSEPORT`, `recvmmsg`/`sendmmsg`,
- transparent gateway support (IPv4/IPv6 routing, NAT, DNS, cleanup/reconcile) and a WireGuard-compatible UAPI Unix socket with dynamic peers,
- per-peer TCP analytics, payload/traffic counters and Prometheus metrics over REST in all Rust and C CLIs,
- kernel WireGuard interoperability, conformance, stress, load, fuzz and benchmark suites,
- Debian/RPM packaging, static musl builds and systemd template units,
- a Docker / Docker Compose setup for building and running all of the above.

This is a userspace implementation only; it does not contain a kernel module.

## Current status at a glance

- Protocol conformance: **32/32** cases (4 client/server combinations × 8 scenarios).
- Transparent gateway matrix (Rust/C client × Rust/C server, REST, UAPI, Prometheus, cleanup): **4/4**.
- Kernel WireGuard interop (our Rust/C client/server ↔ kernel, plain + PSK, kernel baseline, IPv6, high load, cleanup): **10/10**.
- Docker fuzz run (`parse_datagram`, `session_decrypt`, `config_parse`): passes without crashes.
- Packaging: `.deb` and `.rpm` build in Docker; statically linked musl CLI binaries build and run.
- Load test: **1,000**, **10,000** and **100,000** simultaneous active TCP connections through the tunnel/NAT pass (both Rust↔Rust and C↔C).

## Project layout

```text
wg-road/
├── core-rs/                     # protocol core crate (`core-rs`), rlib + cdylib
│   ├── Cargo.toml
│   ├── include/wg.h             # public C API header
│   ├── benches/core.rs          # Criterion microbenchmarks
│   ├── src/
│   │   ├── lib.rs               # crate exports, base64 key helpers
│   │   ├── constants.rs         # protocol timers and limits
│   │   ├── crypto/
│   │   │   ├── mod.rs           # hashes, HMAC, KDF, X25519, AEAD, XAEAD, TAI64N
│   │   │   └── blake2s.rs       # self-contained BLAKE2s (RFC 7693), keyed + unkeyed
│   │   ├── messages.rs          # WireGuard v1 wire message formats
│   │   ├── handshake.rs         # Noise_IKpsk2 handshake, MAC1/MAC2, cookie replies
│   │   ├── session.rs           # transport encryption, padding, replay window
│   │   ├── ipnet.rs             # AllowedIPs CIDR matching + LPM RouteTable
│   │   ├── tcp.rs               # per-peer TCP tracker and traffic/handshake counters
│   │   ├── config.rs            # multi-peer INI configuration parser
│   │   ├── engine.rs            # peer/session/timer state machine
│   │   ├── runtime.rs           # Linux TUN/UDP sharded runtime, gateway, UAPI, analytics
│   │   └── ffi.rs               # C ABI wrapper exported from libcore_rs.so
│   └── tests/
│       ├── engine_tests.rs
│       ├── edge_cases.rs
│       ├── properties.rs
│       └── stress.rs
├── cli-rs/                      # Rust CLIs (`cli-rs` crate)
│   └── src/
│       ├── lib.rs               # shared CLI parsing/startup, REST server, token auth
│       └── bin/
│           ├── wg-client-rust.rs
│           └── wg-server-rust.rs
├── cli-c/                       # C CLIs and C API smoke test
│   ├── src/
│   │   ├── common.[ch]          # argument parsing, lifecycle, libmicrohttpd REST server
│   │   ├── client.c
│   │   ├── server.c
│   │   └── loadgen.c            # epoll load generator
│   ├── third_party/microhttpd/  # vendored microhttpd.h for IDE indexing + license note
│   └── test_api.c
├── harness/
│   ├── Dockerfile, Dockerfile.fuzz
│   ├── Dockerfile.dockerignore, Dockerfile.fuzz.dockerignore
│   ├── docker-compose.yml
│   ├── docker-compose.gateway.yml
│   ├── docker-compose.fuzz.yml
│   ├── docker-workspace.toml    # standalone workspace used by Docker builds
│   ├── fuzz/                    # cargo-fuzz targets (parse_datagram, session_decrypt, config_parse)
│   ├── test-conformance/        # netns/veth conformance orchestrator (`test-conformance` crate)
│   ├── packaging/               # systemd template units, RPM spec, packaging notes
│   └── scripts/                 # test, gateway, interop, load, fuzz, packaging, benchmark scripts
├── .github/workflows/ci.yml
├── .cargo/config.toml
├── CMakeLists.txt               # unified CMake build for Rust (Cargo) + C
├── LICENSE
├── README.md
```

## Architecture

### 1. Protocol core (`core-rs`)

The core is split into layers that can be tested independently and together.

#### Cryptography (`crypto`)

| Primitive | Implementation |
|---|---|
| BLAKE2s / keyed BLAKE2s | Own RFC 7693 implementation in `crypto/blake2s.rs` (supports output lengths and keys used by WireGuard) |
| HMAC-BLAKE2s, MAC (16-byte keyed BLAKE2s) | Built on `blake2s` |
| HKDF-style `KDF1`/`KDF2`/`KDF3` | Implemented exactly as in the WireGuard whitepaper |
| X25519 ECDH / public keys | `x25519-dalek` |
| ChaCha20-Poly1305 (transport, handshake AEAD) | `chacha20poly1305` |
| XChaCha20-Poly1305 (cookie replies) | `chacha20poly1305` |
| Constant-time comparison | `subtle` |
| Randomness | `getrandom` (OS CSPRNG) |
| Key erasure | `zeroize` for private keys, ephemeral keys and session keys |
| TAI64N timestamps | 12-byte big-endian WireGuard-compatible timestamps, enforced strictly monotonic per engine |

#### Wire messages (`messages.rs`)

Exact WireGuard v1 packet layouts are parsed and serialized:

- `handshake_initiation`: 148 bytes
- `handshake_response`: 92 bytes
- `cookie_reply`: 64 bytes
- `transport_data`: 16-byte header + AEAD ciphertext (at least 16 bytes)

All little-endian fields, fixed offsets of `mac1`/`mac2`, reserved-zero fields, and minimum lengths are validated in unit tests.

#### Handshake (`handshake.rs`)

Implements Noise_IKpsk2 with `CONSTRUCTION = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"`:

- initiator initiation creation and responder processing,
- responder response creation and initiator processing,
- optional 32-byte pre-shared key mixing (all-zero PSK when disabled),
- `mac1` generation/verification keyed with `HASH("mac1----" || receiver_static_public)`,
- `mac2` generation/verification with cookies and `XAEAD` cookie replies,
- encrypted static identity and TAI64N timestamp inside the initiation,
- responder session keys held as a *pending* session until the first authenticated transport packet (key confirmation),
- initiator sends an empty transport packet if no queued data exists after completing the handshake.

#### Transport sessions (`session.rs`)

- ChaCha20-Poly1305 transport packets with 64-bit little-endian counters in the nonce,
- zero padding of plaintext to a multiple of 16 bytes,
- padding removal on receive using the inner IPv4/IPv6 length (with safe fallback for keepalives/test payloads),
- 2048-packet sliding anti-replay window; replay checking happens only after successful authentication,
- counter limits (`REJECT_AFTER_MESSAGES`, `REKEY_AFTER_MESSAGES`),
- session expiration (`REJECT_AFTER_TIME`) and key zeroization on drop.

#### Protocol engine (`engine.rs`)

`Engine` is OS-independent and deterministic with respect to a supplied millisecond clock:

- multiple peers per device; peers are identified by static public key, dynamic add/remove supported,
- AllowedIPs longest-prefix routing for outgoing packets and source IP validation on incoming packets (IPv4 and IPv6),
- endpoint discovery/roaming from authenticated packets; server learns the client's endpoint,
- per-peer outbound packet queue while no confirmed session exists, plus global limits (`MAX_TOTAL_QUEUED_PACKETS`, `MAX_HANDSHAKE_STATES`),
- handshake initiation, retry with jitter (`REKEY_TIMEOUT + 0..333 ms`), attempt timeout (`REKEY_ATTEMPT_TIME`),
- cookie state per peer with 2-minute expiration; server-side cookie generation with rotating 2-minute secret and cookie reply on load, plus automatic per-source under-load detection,
- TAI64N replay protection for received handshakes,
- keepalive after receiving without sending (`KEEPALIVE_TIMEOUT`), persistent keepalive, handshake timeout when sending without receiving,
- rekey triggers, message limits, and key confirmation,
- `current` / `previous` / `next` session slots to support rekeying and in-flight old packets,
- O(1) hash indexes for public keys, session receiver indexes and handshake sender indexes; per-peer timers in a binary heap,
- statistics counters (packets/bytes, handshakes, rekeys, cookies, drops, queued packets) and per-peer handshake counts.

`Engine::handle_datagram()` returns `Action`s (`SendDatagram`, `DeliverPacket`) instead of doing I/O, so tests drive two engines against each other directly. `Engine::send_ip_packet()` and `Engine::tick()` produce the same actions.

#### Linux runtime (`runtime.rs`)

- Opens `/dev/net/tun` with `TUNSETIFF` (`IFF_TUN | IFF_NO_PI`), non-blocking; with `IFF_MULTI_QUEUE` and one queue fd per worker when supported, falling back to fewer queues.
- Binds one UDP socket per worker with `SO_REUSEADDR`/`SO_REUSEPORT` on the same configured port (ephemeral port for `:0` is reused by all sockets).
- Dedicated UDP reader threads use `recvmmsg` batches (up to 64 datagrams per syscall); worker sends are batched with `sendmmsg`.
- Dedicated TUN reader threads per queue route packets via the global LPM table to the owning shard.
- Sharded workers each own an `Engine`; session/handshake indices embed a shard id so transport/response/cookie datagrams reach their shard without a shared lock.
- A parallel handshake preprocessing pool runs `process_initiation` before applying state in the owning shard.
- The main runtime thread handles lifecycle, timers/analytics ticks and graceful shutdown.
- Supports transparent gateway operation: `--address`, `--address6`, `--mtu`, `--redirect-gateway` (IPv4 + IPv6 default routes), `--gateway` (IPv4/IPv6 forwarding + nftables NAT), `--dns` (systemd-resolved `resolvectl` or `/etc/resolv.conf` backup/restore), and startup reconcile from `/run/wg-rs-net-state-<tun>`.
- Supports a WireGuard-compatible UAPI Unix socket (`--uapi PATH`) for `wg show`/`showconf`/`set`/`setconf`/`remove`/`replace_peers`.

### 2. C shared library and C API (`core-rs` cdylib + `include/wg.h`)

`core-rs` is built with `crate-type = ["rlib", "cdylib"]`, producing `build/libcore_rs.so`.

The C API is a thin wrapper around the same runtime used by the Rust CLIs:

- `wg_abi_version`, `wg_version`, `wg_last_error`
- `wg_generate_keypair`, `wg_public_key`
- `wg_ctx_new`, `wg_ctx_new_from_file`, `wg_ctx_free`
- `wg_ctx_start`, `wg_ctx_stop`, `wg_ctx_is_finished`
- `wg_ctx_stats`
- `wg_ctx_analytics_json`, `wg_ctx_analytics_json_page`, `wg_ctx_prometheus`

`wg_config` supports the single-peer CLI options (keys, listen address, TUN name, endpoint, AllowedIPs, keepalive, under-load/auto-under-load, workers, address/address6, MTU, redirect-gateway, gateway, DNS, UAPI path). Multi-peer `[Interface]`/`[Peer]` configurations are loaded via `wg_ctx_new_from_file(path, rest_buf, rest_buf_len)`. Errors are reported via return codes and `wg_last_error()` (thread-local). `WG_C_API_VERSION` is 1. `cli-c/test_api.c` verifies key handling, context creation, error paths and ABI basics.

### 3. CLI utilities and configuration

All four CLIs accept equivalent options:

```text
--config FILE                   multi-peer INI config ([Interface] + repeated [Peer])
--private-key BASE64            single-peer mode
--peer-public-key BASE64
--preshared-key BASE64          optional
--endpoint IP:PORT              required for client; optional for server
--listen IP:PORT                default client: 0.0.0.0:0, server: 0.0.0.0:51820
--tun NAME                      default wg0
--allowed-ips CIDR[,CIDR...]    default 0.0.0.0/0
--persistent-keepalive SECONDS
--under-load                    enable cookie replies
--auto-under-load               automatically reply with cookies under handshake flood
--workers N                     protocol worker shards (1..256, default available CPUs clamped 1..8)

--address CIDR                  assign IPv4 address/MTU to TUN and bring it up
--address6 CIDR                 assign IPv6 address to TUN
--mtu N                         TUN MTU (default 1420 when an address is set)
--redirect-gateway              client: redirect IPv4+IPv6 default routes; restore on exit
--gateway                       server: forwarding + NAT to egress interface
--dns IP                        configure DNS while running; restore on exit

--rest IP:PORT                  expose analytics/REST HTTP server
--rest-token TOKEN              require Bearer/X-API-Key token (or WG_REST_TOKEN env)
--uapi PATH                     UAPI Unix socket path for standard wg tooling
--stats                         print JSON stats to stderr on exit
```

- **Rust CLIs** (`build/wg-client-rust`, `build/wg-server-rust`) use `core_rs::runtime` directly as a crate. They install SIGINT/SIGTERM handlers, run `Runtime`, and stop cleanly on signal. `--genkey` generates a keypair.
- **C CLIs** (`build/wg-client-c`, `build/wg-server-c`) are ordinary C programs built by the unified `CMakeLists.txt`, linked with `-lcore_rs` and `-lmicrohttpd`. They parse arguments, fill `wg_config` or load a config file, start the runtime, wait for a signal, then stop and collect stats.
- Both implementations use the exact same protocol engine and runtime through different entry points (native crate vs. C ABI).

Config file keys (case-insensitive):

- `[Interface]`: `PrivateKey`, `Listen`/`ListenAddr`/`ListenPort`, `Address`, `Address6`, `Dns`, `Tun`/`TunName`, `MTU`, `UnderLoad`, `AutoUnderLoad`, `Gateway`, `RedirectGateway`, `Rest`, `Uapi`, `Workers`.
- `[Peer]`: `PublicKey`, `PresharedKey`, `Endpoint`, `AllowedIPs`, `PersistentKeepalive`.

### 4. Multi-threaded runtime

The Linux runtime is sharded across worker threads:

- session/handshake indices embed an 8-bit shard id in their high bits (`Engine::new_sharded`), so incoming transport/response/cookie datagrams are dispatched to the owning shard without a shared lock;
- each shard owns an independent `Engine` (peers, sessions, timer heap) and processes crypto/state in its own thread;
- handshake initiation preprocessing (`process_initiation`) runs in a parallel worker pool, then the prepared state is applied by the owning shard;
- UDP packets arrive through per-socket reader threads (`SO_REUSEPORT` + `recvmmsg`) and TUN packets through per-queue reader threads; workers batch outgoing UDP sends with `sendmmsg`;
- TUN packets are routed through the global LPM table (protected by `RwLock` for dynamic peers) to the owning shard;
- workers publish stats into per-shard slots (aggregated by `Runtime::stats`) and update the sparse shared analytics store;
- data-path queues are bounded (`SHARD_TASK_QUEUE_CAPACITY = 4096`, `HANDSHAKE_QUEUE_CAPACITY = 1024`); drops from full queues, partial `sendmmsg` and TUN `WouldBlock` are included in `Stats.dropped`;
- graceful shutdown closes the handshake pool, joins readers and shards, then restores routes/NAT/DNS and closes TUN.

Worker count is configurable with `--workers N` (`1..=256`) in Rust/C CLIs, `Workers = N` in the config file, `workers` in C `wg_config`, and defaults to `available_parallelism()` clamped to `1..=8`.

### 5. Conformance tests (`test-conformance`)

The conformance binary is an orchestrator that requires root, `iproute2`, `iputils-ping`, and `/dev/net/tun` (the Docker Compose `conformance` service runs privileged with `/dev/net/tun` passed through).

For each test it:

1. creates two network namespaces (`wgconf_c`, `wgconf_s`),
2. connects them with a veth pair (`172.31.70.1/24` ↔ `172.31.70.2/24`),
3. generates fresh client/server keys with `core-rs`,
4. launches the selected server binary in the server namespace and the selected client binary in the client namespace,
5. waits for both `wg0` TUN devices, assigns overlay addresses (`10.99.0.1/24` and `10.99.0.2/24`), MTU 1420 and brings the links up,
6. runs the scenario's traffic checks with `ping`,
7. stops both processes with SIGTERM, collects their `--stats` JSON from stderr, validates handshake/traffic counters (and cookie counters for the cookie scenario),
8. tears down both namespaces.

Combinations tested by default (any can be selected with `--combos`):

- `c-c` — C client + C server
- `c-rust` — C client + Rust server
- `rust-c` — Rust client + C server
- `rust-rust` — Rust client + Rust server

Scenarios (32 cases total by default):

| Scenario | What it exercises |
|---|---|
| `basic` | Handshake, client→server ping, server→client ping (server using learned endpoint), 1300-byte payload pings |
| `psk` | Same connectivity with a pre-shared key configured on both sides |
| `cookie` | Server started with `--under-load`: first initiation is answered with a cookie reply, client retries with MAC2 after `REKEY_TIMEOUT`, then traffic flows; asserts `cookies_sent > 0` |
| `flood` | Establishes tunnel, then `ping -f -c 200` in both directions; asserts substantial packet counts on both sides |
| `ipv6` | Configures IPv6 overlay addresses (`fd00:99::/64`) and pings in both directions, including 1300-byte IPv6 payloads |
| `mtu` | Sends payloads at the exact tunnel MTU (1420 bytes) and oversized fragmented pings (`-s 2000 -M dont`) in both directions |
| `impairment` | Applies `tc netem` (5% loss, 25% reordering, 2 ms delay) on both veth ends and verifies traffic still passes |
| `combined` | PSK + `under_load` cookie flow + persistent keepalive (1 s) configured together |

The same harness works unchanged with Rust and C CLIs on either side. Logs from the latest run are kept in `/tmp/wgconf/`.

### 6. Test suites

`core-rs` tests:

- **Unit tests** (`cargo test -p core-rs --lib`):
  BLAKE2s RFC 7693 vectors and streaming equivalence, keyed MACs, KDFs, DH/AEAD/XAEAD, TAI64N, message parsing/serialization, Noise_IKpsk2 handshake success/failure/tampering/PSK/cookies, replay window boundaries/shifts, session roundtrips, padding and IP length preservation, replay/tamper rejection, keepalives, CIDR matching, config parsing (including 100k peers), TCP analytics/pagination, 100k-peer routing/session lookup and runtime batch I/O (`SO_REUSEPORT`/`sendmmsg`/`recvmmsg`).
- **Engine integration tests** (`core-rs/tests/engine_tests.rs`):
  full engine-to-engine handshake and bidirectional data, PSK mismatch rejection, server-queued packets awaiting key confirmation, cookie under-load retry, handshake initiation replay rejection, AllowedIPs routing failure, persistent keepalive, rekey after time.
- **Edge-case tests** (`core-rs/tests/edge_cases.rs`):
  handshake retry/timeout/give-up and queue cleanup, keepalive-after-receive and send-without-receive timers, session expiry in `tick`, cookie rotation/previous-secret acceptance/expiration, stale/equal TAI64N, wrong/replayed responses, simultaneous handshake, duplicate initiation replacement, incoming AllowedIPs source validation, IPv6 routing/padding, longest-prefix and multi-peer routing, endpoint roaming, previous-session decryption, queue overflow, counter/payload limits, combined PSK+cookie+keepalive, dynamic peer removal/readd, runtime startup error paths.
- **Property/randomized tests** (`core-rs/tests/properties.rs`):
  deterministic randomized roundtrip/tamper/rejection properties for message parsers, session transport/replay, handshake/cookie, and IPv4/IPv6 AllowedIPs.
- **Stress tests** (`core-rs/tests/stress.rs`):
  500 randomized handshakes with optional PSK/cookie MAC2, 5000 transport packets in shuffled batches of 1000 with replay injection, tampered/random ciphertext rejection, 1000-packet bidirectional engine burst, 1000 malformed/random datagrams plus byte-by-byte mutated handshake initiation (no panics), 100 cookie reply roundtrips, and a 400-second simulated rekey run under 5% packet loss and reordering.
- **`cli-rs` tests**: option parsing, config integration, REST/token behavior.
- **C API smoke test** (`cli-c/test_api.c`): key generation, context lifecycle, error paths, analytics/prometheus/ABI.

## Building and running

### Local prerequisites

- Linux with `/dev/net/tun`
- Rust stable (tested with 1.86)
- C compiler, CMake >= 3.20 and a CMake generator backend (Make or Ninja)
- `libmicrohttpd-dev` for the C REST server/clients (the public `microhttpd.h` is also vendored under `cli-c/third_party/microhttpd/` for IDE indexing)
- `iproute2`, `nftables`, `iputils-ping` for gateway/conformance tests
- root/`CAP_NET_ADMIN` (and `CAP_NET_RAW` for `ping -f`) for conformance/gateway tests

### Build

```sh
cd wg-road
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
```

The unified `wg-road/CMakeLists.txt` drives Cargo for `core-rs`, `cli-rs` and
`test-conformance`, then compiles and links the C CLIs against the produced
`libcore_rs.so`. The repository root `CMakeLists.txt` includes the same
CMakeLists via `add_subdirectory(wg-road)`, so the targets are also available
from the root CLion CMake project.

Cargo is located at configure time (with hints for `CARGO_HOME`, `~/.cargo/bin`,
`/usr/local/cargo/bin` and `/usr/bin`). If `cargo` is available, the `wg_road`
target builds all Rust components automatically. If CMake runs in an IDE
container without a Rust toolchain, configuration still succeeds and the C
targets remain available for indexing/building (they expect a prebuilt
`build/libcore_rs.so`).

All final Rust and C artifacts are placed in the common `wg-road/build/`
directory (Cargo intermediates live in `build/cargo/`, static binaries in
`build/static/`, package artifacts in `dist/`).

From the repository root, the same build (including the reference model targets)
is available through the root `CMakeLists.txt`:

```sh
cmake -S . -B cmake-build-debug -DCMAKE_BUILD_TYPE=Debug
cmake --build cmake-build-debug --parallel
```

Artifacts:

```text
build/libcore_rs.so
build/wg-client-rust
build/wg-server-rust
build/test-conformance
build/wg-client-c
build/wg-server-c
build/wg-loadgen
build/test-c-api
build/static/wg-client-rust
build/static/wg-server-rust
```

### Tests

```sh
bash harness/scripts/test-unit.sh          # CMake build + unit/integration/property/CLI tests + C API smoke test
bash harness/scripts/test-stress.sh        # stress tests
sudo bash harness/scripts/test-conformance.sh # all 32 combo × scenario cases (needs root + iproute2 + ping)
bash harness/scripts/test-gateway.sh       # transparent gateway + REST/Prometheus + UAPI + cleanup matrix
bash harness/scripts/test-interop.sh       # kernel WireGuard interop matrix (plain + PSK + kernel baseline)
bash harness/scripts/test-fuzz.sh          # cargo-fuzz targets (requires nightly toolchain)
cargo bench -p core-rs --bench core        # Criterion microbenchmarks
bash harness/scripts/bench-interop.sh      # iperf3 end-to-end benchmark vs kernel WireGuard
bash harness/scripts/test-load-100k.sh     # TCP load test (LOAD_CONNECTIONS=1000/10000/100000)
```

Or directly:

```sh
./build/test-conformance --list
./build/test-conformance --combos c-rust,rust-rust --scenarios basic,psk
LOAD_CONNECTIONS=1000 bash harness/scripts/test-load-100k.sh
```

### Docker

The `harness/Dockerfile` uses `rust:1.86-bookworm` and installs `iproute2`, `iputils-ping`, `nftables`, `curl`, `tini`, `libmicrohttpd-dev`, `wireguard-tools`, `iperf3`, `python3`, `rpm`, `musl-tools`, `cmake`, `make`, `gcc` and `libc6-dev`. At image build time it runs the unified CMake build for the Rust workspace and C CLIs, adds the `x86_64-unknown-linux-musl` Rust target, builds static CLI binaries (`build/static/`) and builds an RPM (`dist/`). Sources stay in the image so tests can run inside it.

`harness/docker-compose.yml` defines three services sharing the built image:

```sh
cd wg-road
docker compose -f harness/docker-compose.yml build
docker compose -f harness/docker-compose.yml run --rm unit          # build + unit/integration/property/CLI tests + C API smoke test
docker compose -f harness/docker-compose.yml run --rm stress        # stress tests
docker compose -f harness/docker-compose.yml run --rm conformance   # all 4 combinations × 8 scenarios = 32 cases in netns
```

`conformance` is configured with `privileged: true` and `/dev/net/tun` passed into the container so it can create network namespaces, veth pairs and TUN devices. Pass custom arguments after the service name:

```sh
docker compose -f harness/docker-compose.yml run --rm conformance --scenarios basic --combos c-c
```

Gateway and kernel interop tests use `harness/docker-compose.gateway.yml` (see below); fuzzing uses `harness/docker-compose.fuzz.yml`.

## Transparent gateway scenario (client container -> tunnel -> server -> external network)

The dedicated Docker Compose scenario in `harness/docker-compose.gateway.yml` defines four WireGuard containers plus two kernel WireGuard reference containers:

- `wg-client-rust`, `wg-client-c` — the two client CLI implementations,
- `wg-server-rust`, `wg-server-c` — the two server CLI implementations,
- `wg-kernel-client`, `wg-kernel-server` — kernel WireGuard reference peers (used by interop tests).

The gateway test runner (`harness/scripts/test-gateway.sh`) starts one client and one server per combination (`c-c`, `c-rust`, `rust-c`, `rust-rust`) and checks that:

1. the client container has only an internal underlay network to reach the server; it has no direct external connectivity;
2. the client assigns IPv4/IPv6 overlay addresses to `wg0` and redirects the default route through the tunnel (`--address 10.99.0.1/24 --address6 fd00:99::1/64 --redirect-gateway`), preserving a host route to the UDP endpoint via the underlay;
3. the server (`--address 10.99.0.2/24 --address6 fd00:99::2/64 --gateway`) enables IPv4/IPv6 forwarding and installs nftables masquerade rules from the overlay network to its egress interface;
4. a third-party process in the client container (`curl`) transparently fetches `http://192.168.251.1:18080/` from a host-side HTTP target through the tunnel and server NAT;
5. both Rust and C servers expose `/health`, `/analytics`, `/metrics` and `/prometheus` on `--rest 0.0.0.0:9090`; the test verifies endpoint status codes (404/405), client totals, server per-peer analytics and Prometheus output;
6. standard `wg` tooling talks to the running servers through the UAPI socket (`/var/run/wireguard/wg0.sock`): `wg show`, `wg showconf`, dynamic `wg set ... allowed-ips`, and `wg set ... remove` are verified;
7. stopping the client process (container stays alive for inspection) removes `wg0`, restores default routes, and leaves `ip route` / `ip rule` / `ip -6 route` identical to the pre-client baseline, and the external target becomes unreachable again.

Network rules are managed by the runtime itself (`core-rs/src/runtime.rs`) and cleaned up via RAII on `SIGTERM`/`SIGINT`/runtime errors. Per-interface state is namespaced by the TUN name: state files are `/run/wg-rs-net-state-<tun>` and `/run/wg-rs-resolv-backup-<tun>`, and NAT tables are `wg_rs_nat_<tun>` / `wg_rs_nat6_<tun>`, so multiple gateway instances on one host do not share single-instance state. Relevant CLI/C API options:

- `--address CIDR` / `--address6 CIDR` — assign IPv4/IPv6 addresses to the TUN interface (and set MTU, default 1420, bring link up);
- `--mtu N` — optional TUN MTU;
- `--redirect-gateway` — client: redirect IPv4 and IPv6 default routes through the tunnel and restore them on exit;
- `--gateway` — server: enable forwarding and NAT to the default-route egress interface; remove NAT and restore sysctls on exit;
- `--dns IP` — configure resolver via `resolvectl` (systemd-resolved) or backup/replace `/etc/resolv.conf`, restored on stop;
- `--auto-under-load` — automatic cookie replies when a source exceeds the handshake rate threshold;
- `--uapi PATH` — WireGuard-compatible UAPI Unix socket;
- `--rest IP:PORT`, `--rest-token TOKEN`.

Run it (requires Docker, `python3` on the host for the test target, and `/dev/net/tun`):

```sh
cd wg-road
bash harness/scripts/test-gateway.sh
```

## UAPI and dynamic peers

Setting `--uapi PATH` (config `Uapi = PATH`, C API field `uapi_path`) starts a WireGuard-compatible UAPI Unix socket. The gateway compose services enable it at `/var/run/wireguard/wg0.sock`, so standard `wg` tools work against the running userspace server/client:

- `wg show wg0`, `wg showconf wg0` (`get=1`) — read private key, listen port and all active peers (public key, PSK, endpoint, allowed IPs, keepalive, last handshake time and real rx/tx byte counters);
- `wg set wg0 peer <pub> allowed-ips <cidr>` / `wg setconf` (`set=1`) — add/update peers dynamically without restarting the process; partial updates preserve unspecified fields and sessions, and `replace_allowed_ips=true` replaces only the AllowedIPs list;
- `wg set wg0 peer <pub> remove` — remove a peer, its sessions/handshake state, timer entries and AllowedIPs routes from the LPM trie;
- `replace_peers=true` — atomically swap the shared peer/routing state, then converge shard engines.

Peers are dynamically assigned to shard workers (`global_id % workers`), `AddPeer`/`UpdatePeer`/`RemovePeer` tasks update the owning shard `Engine`, routing tables are protected by a shared `RwLock`, handshake preprocessing sees new peers immediately, and analytics uses a sparse per-shard store over a shared peer registry. The UAPI socket is created with mode `0600` (and a newly created parent directory with `0700`). `private_key` and `listen_port` changes at runtime are rejected/ignored (the latter returns the current value).

The gateway test suite verifies dynamic `wg set` add, `wg show`/`wg showconf` visibility and `wg set ... remove` for both Rust and C server implementations.

## Scalable multi-peer server and batched I/O

The server is designed to hold large peer pools (tested with 100,000 configured peers in unit tests):

- **O(1) peer/session lookups**: `Engine` keeps hash maps for `public_key -> peer`, `receiver_index -> (peer, session slot)` and `handshake sender_index -> peer`, plus an O(1) random session-index allocator with collision checks.
- **LPM routing trie**: `AllowedIPs` routing uses a binary prefix trie (`ipnet::RouteTable`) for IPv4 and IPv6 instead of scanning all peers on every packet; incoming source validation remains a small per-peer check.
- **Timer heap instead of O(N) ticks**: per-peer deadlines are kept in a binary min-heap (`BinaryHeap`) and `Engine::tick()` only processes peers whose timers are due.
- **Sparse analytics**: a shared peer-key registry holds each peer key once; each shard stores only peers with observations/traffic in sparse maps, so runtime analytics memory is O(active observed peers), not O(peers × workers); TCP flow maps exist only for active connections, totals are incremental and REST analytics is paginated.
- **Multi-peer configuration**: `--config FILE` is supported by `wg-client-rust`, `wg-server-rust`, `wg-client-c` and `wg-server-c`. The INI-style file supports `[Interface]` and repeated `[Peer]` sections; see the key list above. Example:

  ```ini
  [Interface]
  PrivateKey = BASE64_SERVER_PRIVATE_KEY
  Listen = 0.0.0.0:51820
  Address = 10.99.0.2/24
  Gateway = true
  Rest = 0.0.0.0:9090

  [Peer]
  PublicKey = BASE64_CLIENT_1_PUBLIC_KEY
  AllowedIPs = 10.99.0.1/32

  [Peer]
  PublicKey = BASE64_CLIENT_2_PUBLIC_KEY
  AllowedIPs = 10.99.0.2/32
  ```

  Server gateway NAT is installed for the whole interface overlay subnet, so all configured clients can share it.
- **Scalability tests**: `scales_to_100k_peers_with_o1_routing_and_session_lookup` builds 100k peers, verifies routing and handshake/session lookup for the last peer; `parse_100k_peers_config` parses 100k `[Peer]` sections; `analytics_100k_peers_paginated_queries_are_fast` verifies paginated analytics over 100k peers.
- **Batched I/O and multiqueue**: UDP uses multiple `SO_REUSEPORT` sockets (one per shard/worker) with `recvmmsg` receive batches (64 datagrams) and `sendmmsg` send batches; TUN opens with `IFF_MULTI_QUEUE` (falling back to fewer queues) with one reader thread per queue; unit test `reuseport_sockets_and_batch_udp_roundtrip` covers socket binding and batch roundtrip. Data-path queues are bounded (`4096` tasks per shard, `1024` handshake preprocessing tasks) and drop on overflow instead of growing without limit; control tasks are delivered reliably.

## TCP connection analytics and REST API

The runtime inspects plaintext inner IP packets (outgoing packets read from TUN before encryption and incoming packets decrypted by the engine before writing to TUN) and tracks TCP connections in `core-rs/src/tcp.rs`.

Counting semantics:

- a connection is **opened** when the TCP 3-way handshake is observed (`SYN -> SYN-ACK -> ACK`), not on every SYN;
- it is **closed** when both sides have sent `FIN`, or on `RST`, or after `TCP_IDLE_TIMEOUT_MS` (120 s) of inactivity;
- `failed` counts handshake attempts terminated by `RST`/timeout before establishment;
- `active` is the current number of established connections;
- retransmissions and duplicate packets do not double-count; after a connection is closed the same 5-tuple can be reused for a new connection;
- IPv4 and IPv6 TCP packets are supported; fragmented IPv4 packets, non-TCP traffic and malformed/truncated packets are ignored;
- tracking is done per WireGuard peer: the client reports its single peer, the server groups connections by peer index and remote public key. In the gateway server the tracker sees the inner overlay packets before NAT, preserving per-client attribution.

Both Rust and C client/server CLIs accept `--rest IP:PORT` (for example `--rest 0.0.0.0:9090`) and expose:

- `GET /analytics` (also `GET /metrics`) — JSON analytics snapshot;
- `GET /prometheus` — Prometheus text metrics;
- `GET /health` — `{"status":"ok"}`;
- other paths return 404; other methods return 405.

JSON shape:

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

For large peer pools the endpoint is paginated: `GET /analytics?offset=0&limit=100` returns at most 1000 peers by default (limit capped at 10000), and `GET /analytics?peer=42` selects a single peer. Peer keys live once in a shared registry; each shard stores only observed peers in sparse maps, TCP flow state is allocated lazily only for peers with active connections, and totals are updated incrementally, so querying a page does not clone or scan all peers. The C API exposes the same pagination through `wg_ctx_analytics_json_page(ctx, offset, limit, peer_filter, buf, len)`.

- Rust CLIs implement the small HTTP server directly with `std::net::TcpListener` and read `Runtime::analytics_handle()`; requests are handled concurrently by a bounded pool of up to 64 worker threads.
- C CLIs use the third-party **GNU libmicrohttpd** (`libmicrohttpd-dev`, linked with `-lmicrohttpd`) and obtain JSON snapshots through `wg_ctx_analytics_json` / `wg_ctx_analytics_json_page` declared in `core-rs/include/wg.h`; query parameters `offset`, `limit` and `peer` are parsed by the HTTP handler. Response buffers grow dynamically for large peer pages. For IDE indexing, `microhttpd.h` is vendored at `cli-c/third_party/microhttpd/microhttpd.h` (the build still links the system library).
- REST authentication: `--rest-token TOKEN` (or `WG_REST_TOKEN` env) enables `Authorization: Bearer TOKEN` / `X-API-Key: TOKEN` checks in both Rust and C servers; unauthorized requests get 401. Token comparisons use constant-time comparison.
- Prometheus `GET /prometheus` returns global TCP totals and per-peer labels:
  `wg_peer_tx_packets_total`, `wg_peer_tx_bytes_total`, `wg_peer_rx_packets_total`, `wg_peer_rx_bytes_total`, `wg_peer_handshakes_total`, `wg_peer_tcp_opened_total`, `wg_peer_tcp_closed_total`, `wg_peer_tcp_active` (labels `peer`, `public_key`). C API: `wg_ctx_prometheus(ctx, buf, len)`.
- C ABI version: `WG_C_API_VERSION` / `wg_abi_version()` returns the current ABI version (1). The C API also stores the last analytics snapshot so it can be queried after the runtime stops.
- The Docker image installs `libmicrohttpd-dev`; `harness/docker-compose.gateway.yml` enables `--rest 0.0.0.0:9090` on all four WireGuard containers, and `harness/scripts/test-gateway.sh` verifies client totals, server per-peer analytics and `/prometheus` for every C/Rust combination.

## Kernel WireGuard interoperability tests

`harness/docker-compose.gateway.yml` also defines two reference containers that use the host's in-kernel WireGuard module (`CONFIG_WIREGUARD`, `wireguard-tools` / `wg`):

- `wg-kernel-server` — kernel WireGuard server with forwarding + nftables NAT;
- `wg-kernel-client` — kernel WireGuard client with transparent IPv4/IPv6 default-route redirect and cleanup.

They are used by `harness/scripts/test-interop.sh` (`bash harness/scripts/test-interop.sh`). The script verifies that kernel WireGuard is available (`ip link add ... type wireguard` in a privileged container), starts a host-side HTTP target, and runs a matrix of 5 peer pairs × 2 modes (`plain`, `psk`):

| client | server | what is tested |
|---|---|---|
| `wg-client-rust` | `wg-kernel-server` | Rust client ↔ kernel server |
| `wg-client-c` | `wg-kernel-server` | C client ↔ kernel server |
| `wg-kernel-client` | `wg-server-rust` | kernel client ↔ Rust server |
| `wg-kernel-client` | `wg-server-c` | kernel client ↔ C server |
| `wg-kernel-client` | `wg-kernel-server` | kernel ↔ kernel baseline |

Each combination runs:

1. basic transparent HTTP requests through the tunnel (`wg-external-ok`);
2. REST `/health`, 404/405 checks, `/prometheus` and paginated analytics on the non-kernel side;
3. high TCP load: 200 parallel `curl` requests of 64 KiB each (concurrent connections through the tunnel/NAT);
4. high packet-rate load: `ping -f -c 1000` through the tunnel;
5. IPv6 overlay connectivity (`ping -6 fd00:99::2`) through the tunnel for every pair;
6. analytics verification on our client/server: `opened >= 203`, `closed >= 203`, `active == 0`, correct peer public key;
7. client-side cleanup: stop the client process inside the live container, verify `wg0` and both IPv4/IPv6 routes through `wg0` are gone, `ip route` / `ip rule` / `ip -6 route` match the pre-client baseline and the external target is unreachable.

The kernel client script is supervised so it stays alive after its setup process is stopped, allowing the same cleanup inspection as for our clients. This suite provides real wire-level interop coverage against independent implementations, including PSK mixing and kernel↔kernel reference numbers.

## Load testing

`cli-c/src/loadgen.c` provides a standalone C `epoll` load generator (target HTTP-like TCP sink and client) used by `harness/scripts/test-load-100k.sh`:

- target listens on host ports from `LOAD_TARGET_PORTS` (default `18081..18088`, 8 ports so 100k connections can use distinct ephemeral 4-tuples);
- client opens `LOAD_CONNECTIONS` (default `100000`) TCP connections through the gateway tunnel to the target, holds them while analytics are verified (`active >= COUNT`, `opened >= COUNT` on both client and server), then closes them and verifies `closed >= COUNT` and `active == 0`.

Verified combinations:
- `LOAD_CONNECTIONS=1000` — **PASS**;
- `LOAD_CONNECTIONS=10000` — **PASS**;
- `LOAD_CONNECTIONS=100000` — **PASS** for Rust↔Rust and C↔C; active analytics reaches 100,000 on both sides and returns to 0 after close. Initial connections are distributed across all target ports by the load generator; the default `LOAD_TARGET_PORTS` uses 8 ports (`18081..18088`) to avoid ephemeral-port 4-tuple exhaustion at 100k connections.

## Benchmarks

- Core microbenchmarks use **Criterion** (`core-rs/benches/core.rs`):
  - 100k-peer AllowedIPs route lookup;
  - handshake initiation and full Noise_IKpsk2 roundtrip;
  - transport encrypt/decrypt of a 1420-byte packet;
  - paginated analytics query over 100k peers.
  Run with `cargo bench -p core-rs --bench core`.
- End-to-end throughput benchmark uses **iperf3** through real tunnels and compares our userspace implementation with kernel WireGuard (`harness/scripts/bench-interop.sh`). It starts each pair (our client/server, our client ↔ kernel server, kernel client ↔ our server, kernel ↔ kernel), runs `iperf3 -P <streams> -t <seconds>` over overlay addresses and prints CSV `combo,gbps`. Configurable via `BENCH_DURATION` and `BENCH_STREAMS`. Sample 1s/2-stream run on this host:
  `rust-rust ~0.49 Gbps`, `rust-kernel ~0.62 Gbps`, `kernel-rust ~0.61 Gbps`, `kernel-kernel ~1.81 Gbps`.

## Packaging, systemd and CI

- Systemd template units: `harness/packaging/wg-road-client@.service` and `harness/packaging/wg-road-server@.service` (run `/usr/bin/wg-client-rust` / `/usr/bin/wg-server-rust --config /etc/wg-road/%i.conf`, read optional `/etc/wg-road/%i.env`, restart on failure, capabilities `CAP_NET_ADMIN CAP_NET_RAW`, clean stop on `SIGTERM`). `harness/scripts/test-systemd-units.sh` checks unit structure and runs `systemd-analyze verify` when available.
- Debian package: `harness/scripts/build-deb.sh` builds `dist/wg-road_<version>_<arch>.deb` containing Rust/C CLIs in `/usr/bin`, `libcore_rs.so` in `/usr/lib/wg-road`, `wg.h`, systemd units and `/etc/wg-road`.
- RPM package: `harness/packaging/wg-road.spec` + `harness/scripts/build-rpm.sh` run real `rpmbuild` and produce an `.rpm` in `dist/`. C binaries carry `$ORIGIN` and `$ORIGIN/../lib/wg-road` RPATH entries so they work both from the build tree and after installation.
- Static binaries: `harness/scripts/build-static.sh` builds `x86_64-unknown-linux-musl` static PIE `wg-client-rust` and `wg-server-rust` into `build/static/`; `harness/scripts/test-packaging.sh` verifies artifacts.
- Docker image build (`harness/Dockerfile`) performs the static musl build and RPM build during image creation; `docker compose -f harness/docker-compose.yml build` verifies both.
- CI (`.github/workflows/ci.yml`) runs unit/stress/conformance, gateway, kernel interop, packaging checks and Docker-based fuzzing.

## Logging and telemetry

- Per-peer telemetry: TCP counters (`opened`/`closed`/`active`/`failed`) and traffic counters (`tx_packets`, `tx_bytes`, `rx_packets`, `rx_bytes`, `handshakes`) exposed in `/analytics` JSON and `/prometheus`.
- Structured JSON runtime logs via `WG_LOG_JSON=1` on stderr for `runtime_start`, `runtime_stop`, `handshake_completed` (per shard handshake count) and `packets_dropped` events; final packet drop counts include bounded-queue drops and failed sends.
- UAPI/state visibility through `wg show` / `wg showconf`.
- Fuzzing targets in `harness/fuzz/` (`parse_datagram`, `session_decrypt`, `config_parse`), plus `harness/Dockerfile.fuzz`, `harness/docker-compose.fuzz.yml` and `harness/scripts/test-fuzz.sh` for Docker-based fuzz runs (CI runs 10,000 iterations per target).

## Protocol coverage and limitations

Implemented and tested:

- WireGuard v1 Noise_IKpsk2 handshake, PSK, TAI64N replay protection
- MAC1/MAC2 and cookie reply DoS mitigation (`under_load` and automatic `auto_under_load`)
- transport encryption/decryption, padding, anti-replay window, counters
- session key confirmation for responders, rekeying, keepalives, persistent keepalive, handshake retries/timeouts
- AllowedIPs routing and incoming source validation (IPv4/IPv6), LPM trie
- endpoint roaming/learning, queueing while handshaking, global queue/state limits
- sharded Linux TUN multiqueue + `SO_REUSEPORT` + `recvmmsg`/`sendmmsg` runtime
- transparent gateway: IPv4/IPv6 redirect, NAT, DNS, route/NAT cleanup and startup reconcile
- WireGuard-compatible UAPI socket with dynamic peers (`show`, `showconf`, `set`, `setconf`, `remove`, `replace_peers`)
- analytics REST `/analytics`, `/metrics`, `/prometheus`, `/health`, pagination, token auth, per-peer metrics
- conformance, gateway, kernel interop, stress, fuzz, load, Criterion and iperf3 benchmark suites
- Debian/RPM packaging, static musl builds, systemd template units

Not implemented / out of scope / known gaps:

- other operating systems (macOS, BSD, Windows)
- kernel module mode (only userspace TUN/UDP runtime)
- netlink kernel API and `wg-quick` integration (configuration is via CLI options, config file or C API; standard `wg` works via the UAPI socket)
- wire-level DSCP/ECN marking/copying behavior (RFC 6040)
- persistent storage of peer state across restarts
- structured logging levels, log file output and log rotation (only `WG_LOG_JSON=1` stderr events)
- systemd unit files are validated statically/in containers, not exercised under a full systemd PID 1 boot in CI

## License

This project is licensed under the BSD 3-Clause License; see [LICENSE](LICENSE).

The vendored IDE header `cli-c/third_party/microhttpd/microhttpd.h` is part of GNU
libmicrohttpd and remains under the LGPL-2.1-or-later license notice contained
in that file.

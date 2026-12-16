# Architecture

`wg-road` is a Linux userspace implementation of WireGuard v1 in Rust. The
protocol core is platform-independent and deterministic; the Linux runtime adds
TUN, UDP, routing/NAT/DNS, UAPI and analytics.

## Crates and modules

```text
wg-road/
├── core-rs/                 # `core-rs` library: rlib + cdylib (`libcore_rs.so`)
│   ├── include/wg.h         # C ABI header
│   ├── benches/core.rs      # Criterion microbenchmarks
│   └── src/
│       ├── crypto/          # BLAKE2s, HMAC/KDF, X25519, ChaCha20/XChaCha20, TAI64N
│       ├── messages.rs      # WireGuard v1 wire formats
│       ├── handshake.rs     # Noise_IKpsk2, MAC1/MAC2, cookie replies
│       ├── session.rs       # transport encryption, padding, replay window
│       ├── ipnet.rs         # AllowedIPs matching and LPM route trie
│       ├── engine.rs        # peers, sessions, timers, queues, state machine
│       ├── config.rs        # multi-peer INI configuration parser
│       ├── tcp.rs           # per-peer TCP tracker and analytics serialization
│       ├── runtime.rs       # runtime facade, config types, analytics handle
│       ├── runtime/io.rs    # TUN / UDP helpers, multiqueue, recvmmsg/sendmmsg
│       ├── runtime/network.rs # routes, NAT, DNS, crash-state reconcile
│       ├── runtime/uapi.rs  # UAPI socket and dynamic peer state
│       ├── runtime/workers.rs # shards, handshake gate/pool, event loop
│       └── ffi.rs           # C ABI exported from `libcore_rs.so`
├── cli-rs/                  # Rust client/server CLIs and REST server
├── cli-c/                   # C client/server CLIs, C API smoke test, loadgen
└── harness/                 # tests, Docker, fuzz, packaging, scripts
```

## Protocol core

### Cryptography

- BLAKE2s (RFC 7693, keyed and unkeyed) in `crypto/blake2s.rs`.
- HMAC-BLAKE2s and WireGuard `KDF1`/`KDF2`/`KDF3`.
- X25519 via `x25519-dalek`, ChaCha20-Poly1305 and XChaCha20-Poly1305 via
  `chacha20poly1305`.
- Constant-time comparisons via `subtle`; OS randomness via `getrandom`;
  key/session/PSK zeroization via `zeroize`.
- TAI64N timestamps are strictly monotonic per engine even across clock
  rollback.

### Handshake and cookies

`handshake.rs` implements `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`: initiation
and response creation/processing, optional PSK mixing, MAC1/MAC2 and encrypted
cookie replies. A responder session remains pending (`next`) until the first
authenticated transport packet confirms the key.

In the sharded runtime an interface-wide `HandshakeGate` performs cheap checks
before expensive DH/AEAD work:

1. parse initiation and verify MAC1;
2. decide under-load mode (`--under-load` or per-source `--auto-under-load`);
3. when under load verify MAC2 with the current/previous cookie secret;
4. if MAC2 is missing/invalid, build and send a cookie reply immediately;
5. only accepted initiations trigger the expensive `process_initiation`
   Noise preprocessing (queued in the bounded handshake pool).

Cookie secrets rotate every two minutes; the previous secret is accepted for
in-flight cookies. The OS-independent `Engine::handle_initiation` keeps the
same cookie logic for direct/test use.

### Transport sessions

- ChaCha20-Poly1305 with 64-bit little-endian counter nonce.
- Zero padding to a multiple of 16 bytes; padding removal uses inner IPv4/IPv6
  lengths with keepalive fallback.
- 2048-packet sliding anti-replay window, checked after authentication.
- Counter limits (`REKEY_AFTER_MESSAGES`, `REJECT_AFTER_MESSAGES`), session
  expiration (`REKEY_AFTER_TIME`, `REJECT_AFTER_TIME`) and zeroization on drop.

### Engine

`Engine` is OS-independent and driven by a supplied millisecond clock. It
provides:

- dynamic peers keyed by public key; removed slots are zeroized and reused
  through a free list;
- generation-tagged timer heap entries so stale timers cannot affect a reused
  peer slot;
- O(1) public-key/session/handshake hash indexes and an LPM trie for AllowedIPs;
- outbound queues with bounded depth/global limits; queued packets are flushed
  after key confirmation;
- handshake retries with jitter, attempt timeout, keepalives, persistent
  keepalive, rekey triggers, TAI64N replay protection and cookie state;
- `Action` outputs (`SendDatagram`, `DeliverPacket`) instead of performing I/O.

## Linux runtime

### Sharding and I/O

- One or more worker shards (`--workers N`, 1..=256), each owning an `Engine`.
- Local session/handshake indices embed the shard ID in the high byte so
  transport/response/cookie datagrams route directly to the owning shard.
- UDP sockets bound with `SO_REUSEADDR`/`SO_REUSEPORT` share the configured port
  (including an ephemeral `:0` port); dedicated reader threads use `recvmmsg`
  batches and workers send with `sendmmsg`.
- TUN opens with `IFF_MULTI_QUEUE` and per-queue reader threads, falling back
  to fewer queues if extra queues cannot be opened.
- Bounded shard task queues (`4096`) and handshake queue (`1024`) drop on
  overflow and count drops.
- `Runtime::local_addr()` exposes the actual bound UDP address.

### Network guard

`runtime/network.rs` manages per-TUN state with RAII cleanup:

- IPv4 TUN address/MTU/up; optional IPv6 address;
- `--redirect-gateway`: IPv4 default route always, IPv6 default route when
  `--address6` is set; preserves an endpoint host route and restores routes on
  exit;
- `--gateway`: IPv4/IPv6 forwarding and nftables masquerade tables named
  `wg_rs_nat_<tun>` / `wg_rs_nat6_<tun>`;
- `--dns`: `resolvectl` when systemd-resolved is active, otherwise backs up
  and replaces `/etc/resolv.conf` and restores it on cleanup;
- `/run/wg-rs-net-state-<tun>` records routes, DNS mode, previous forwarding
  sysctls and NAT table ownership after each mutation so a stale state from a
  crashed (`SIGKILL`) run is reconciled on the next start.

### UAPI

`runtime/uapi.rs` serves a WireGuard-compatible Unix socket (`0600`, parent
directory `0700`). It handles `get=1` and `set=1` for `wg show`, `showconf`,
`set`, `setconf`, `remove` and `replace_peers`. Connections are accepted via
`poll` and handled by up to 16 short-timeout worker threads. `private_key` and
`listen_port` changes are rejected; `get=1` reports the actual bound UDP port.
Dynamic peer IDs are reused from a free list so repeated add/remove/replace
cycles do not grow state unboundedly.

### TCP analytics and REST

The runtime observes plaintext inner packets per peer. `TcpTracker` counts a
connection on the three-way handshake (`SYN -> SYN-ACK -> ACK`), closes it on
both FINs, RST, or 120 s idle timeout, handles IPv4 and IPv6 (including IPv6
extension headers, ignoring non-atomic fragments), and tracks traffic and
handshake counters. Analytics use a sparse per-shard map and shared peer-key
registry; removed peer keys/slots are reused.

Rust CLIs expose REST with a fixed pool of 8 worker threads and a bounded
connection queue (1024), request header limit 16 KiB, graceful shutdown and
constant-time token comparison. C CLIs use GNU libmicrohttpd with the same
endpoints, token checks, pagination and IPv4/IPv6 host binding.

## Public API surface

- `core-rs` Rust API: `config`, `crypto`, `engine`, `handshake`, `messages`,
  `session`, `ipnet`, `tcp`, `runtime`, `ffi`.
- C API (`include/wg.h`, ABI version 1): key helpers, context lifecycle,
  stats, analytics JSON/page and Prometheus snapshots; multi-peer config via
  `wg_ctx_new_from_file`.

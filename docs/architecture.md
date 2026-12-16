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
│       ├── runtime/network.rs # route/NAT/DNS guard and reconciliation
│       ├── runtime/network/state.rs # state/ownership model
│       ├── runtime/network/commands.rs # ip/nft command helpers
│       ├── runtime/uapi.rs  # UAPI socket and dynamic peer state
│       ├── runtime/handshake.rs # handshake gate, queue and frontend
│       ├── runtime/workers.rs # shards, handshake pool, event loop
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
  key/session/PSK zeroization via `zeroize`; RNG failure is returned as an
  error instead of panicking.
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
2. decide under-load mode (`--under-load`, or `--auto-under-load` using a
   bounded per-IP map plus a global handshake-rate window so distributed
   source-IP floods also trigger cookies);
3. when under load verify MAC2 with the current/previous cookie secret;
4. if MAC2 is missing/invalid, build and send a cookie reply immediately;
5. only accepted initiations are queued into the bounded handshake pool
   (`HandshakeQueue`, condvar-based; no receiver mutex is held while waiting);
6. the handshake pool runs the expensive `process_initiation` Noise work and
   routes prepared state to the owning shard.

These concerns live in `runtime/handshake.rs`: `HandshakeGate`, `HandshakeQueue`
and `HandshakeFrontend`. The UDP reader only dispatches datagrams to the
frontend; the frontend performs the cheap gate, sends cookie replies and
enqueues accepted initiations, so invalid MAC1/cookie floods cannot fill the
expensive handshake queue. Cookie secrets rotate every two minutes; the
previous secret is accepted for in-flight cookies. Cookie reply generation is
rate-limited per source IP and globally by `CookieState::allow_cookie_reply`
so a valid-MAC1 flood cannot force unbounded RNG/AEAD/send work in the UDP
reader thread. The OS-independent
`Engine::handle_initiation` shares the same `CookieState` implementation for
direct/test use; runtime shards delegate under-load handling to the gate.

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
  outbound packets during an active attempt do not reset the 90-second attempt
  timer (a new attempt starts only after the previous one gave up);
- UAPI peer updates preserve sessions unless PSK changes; PSK changes or a new
  endpoint with queued packets immediately initiate a fresh handshake;
- `Action` outputs (`SendDatagram`, `DeliverPacket`) instead of performing I/O;
- sensitive peer/session/runtime state zeroized on drop (PSK, cookie secrets,
  handshake DH intermediates, private keys in runtime/config copies).

## Linux runtime

### Sharding and I/O

- One or more worker shards (`--workers N`, 1..=256), each owning an `Engine`.
- Local session/handshake indices embed the shard ID in the high byte so
  transport/response/cookie datagrams route directly to the owning shard.
- UDP sockets bound with `SO_REUSEADDR`/`SO_REUSEPORT` share the configured port
  (including an ephemeral `:0` port); dedicated reader threads reuse large
  packet buffers across `recvmmsg` batches and workers send with `sendmmsg`.
- TUN opens with `IFF_MULTI_QUEUE` and per-queue reader threads, falling back
  to fewer queues if extra queues cannot be opened.
- Bounded shard task queues (`4096`) and handshake queue (`1024`) drop on
  overflow and count drops.
- `Runtime::local_addr()` exposes the actual bound UDP address;
- same-TUN multi-instance: the first process owns the per-TUN flock, network
  state, UDP socket, UAPI and peer engines and exposes a Unix helper socket
  `/run/wg-rs-tun-<tun>.sock`; later processes detect the live lock, open an
  extra TUN multiqueue fd and forward raw IP packets to the primary over a
  length-prefixed Unix stream. Secondary helpers do not modify routes/DNS/NAT,
  skip UDP/UAPI/REST and exit when the primary disconnects;
- dynamic UAPI peer deltas (overrides/additions/removals relative to startup
  config) are persisted after successful commits to
  `/var/lib/wg-road/<sanitized-tun>.peers` (or `WG_STATE_DIR`) via atomic
  temp+fsync+rename mode 0600, and merged over config peers on startup;
- structured stderr logging controlled by `WG_LOG_LEVEL` (`error|warn|info|debug`)
  and `WG_LOG_JSON=1`; Prometheus exposes handshake, drop, cookie, TCP and
  per-peer traffic counters.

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
- `/run/wg-rs-net-state-<tun>` records routes, resolved fallback default routes,
  DNS mode, previous forwarding sysctls, NAT table ownership and explicit
  `redirect4`/`redirect6` flags after each mutation so a stale state from a
  crashed (`SIGKILL`) run is reconciled on the next start. Legacy state files
  without fallback/redirect fields are parsed with inferred redirect flags.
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

### UAPI

`runtime/uapi.rs` serves a WireGuard-compatible Unix socket (`0600`, parent
directory `0700`). It handles `get=1` and `set=1` for `wg show`, `showconf`,
`set`, `setconf`, `remove` and `replace_peers`. Connections are accepted via
`poll` and handled by up to 16 worker threads (finished handlers are joined
before checking the limit); each connection has bounded line/total request
size and an overall deadline so slow or oversized clients cannot pin handlers
or delay shutdown. `private_key` and `listen_port` changes
are rejected; `get=1` reports the actual bound UDP port. Dynamic peer IDs are
reused from a free list so repeated add/remove/replace cycles do not grow state
unboundedly. `replace_peers` and individual peer updates wait on a shard
`Barrier` ack (with timeout on both enqueue and ack) so the UAPI response is
only returned after all shard engines have applied the prior tasks; analytics
slot updates happen after the barrier.

### TCP analytics and REST

The runtime observes TCP/TX packets only after `sendmmsg` reports them sent
(`Action::SendDatagram.plaintext`, including queued packets flushed later) and
observes RX only after a successful TUN write; traffic counters are maintained
from those successful sends/writes and published periodically. `TcpTracker` counts a
connection on the three-way handshake (`SYN -> SYN-ACK -> ACK`), closes it on
both FINs, RST, or 120 s idle timeout, caps tracked flows per peer
(`MAX_TRACKED_FLOWS_PER_PEER = 262_144`) and per shard
(`MAX_TRACKED_FLOWS_PER_SHARD = 524_288`, dropping new SYN tracking beyond the
cap; full-table idle sweeps triggered by SYN floods are throttled while the
periodic tick sweep still runs), handles IPv4 and IPv6 (including IPv6
extension headers, ignoring non-atomic fragments), and tracks traffic and
handshake counters. Analytics use a sparse per-shard map and shared peer-key
registry; removed peer keys/slots are reused, cumulative opened/closed/failed
counters stay monotonic for Prometheus while only the active gauge decreases on
peer removal.

Rust CLIs expose REST with a fixed pool of 8 worker threads and a bounded
connection queue (1024), request header limit 16 KiB, per-request deadline,
graceful shutdown that drops unstarted queued clients, and constant-time token
comparison. C CLIs use GNU libmicrohttpd with the same
endpoints, token checks, pagination and IPv4/IPv6 host binding.

## Public API surface

- `core-rs` Rust API: `config`, `crypto`, `engine`, `handshake`, `messages`,
  `session`, `ipnet`, `tcp`, `runtime`, `ffi`.
- C API (`include/wg.h`, ABI version 1): key helpers, context lifecycle,
  stats, analytics JSON/page and Prometheus snapshots; multi-peer config via
  `wg_ctx_new_from_file`.

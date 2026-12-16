# Security scope and threat model

This document defines the audit scope, trust boundaries, assets and security
invariants for `wg-road` (version 1.0.x, Linux userspace runtime, C ABI v1).
It is intended for an independent cryptographic/protocol and Linux-runtime
security review and for maintainers preparing such a review.

## System overview

`wg-road` is a Linux userspace implementation of the WireGuard v1 protocol:

- `core-rs` — platform-independent protocol core: BLAKE2s/HMAC/KDF helpers,
  Noise_IKpsk2 handshake, cookies, transport sessions, replay protection,
  AllowedIPs LPM routing, peer/session/timer engine, TCP analytics, config
  parser, C ABI (`ffi.rs`).
- Linux runtime (`core-rs/src/runtime/`) — TUN multiqueue and UDP
  `SO_REUSEPORT` I/O, shard/worker/handshake threads, UAPI Unix socket,
  network guard (routes, NAT, DNS, forwarding, rollback/reconcile), logging.
- `cli-rs` — Rust CLIs (including the daemonizing `wg-road <interface>`
  wg-quick userspace entrypoint), REST metrics server, config/CLI parsing.
- `cli-c` — thin C CLIs and C REST wrapper (libmicrohttpd) over the Rust C ABI.
- `harness/` — tests, conformance/gateway/interop scripts, fuzzing, packaging.

## Trust boundaries

| Boundary | Untrusted input / actor | Entry points | Expected controls |
|---|---|---|---|
| WireGuard network | Anyone able to send UDP packets | UDP socket datagrams | MAC1/MAC2/cookie gate, bounded queues, rate limits, Noise authentication, replay window, AllowedIPs source validation |
| Local unprivileged user | Same host/netns unprivileged process | UAPI socket, helper socket, REST socket, runtime files | Unix socket/file permissions, owner/symlink checks, REST token auth, bounded request handling |
| Local operator/config | Misconfiguration or attacker-controlled config file | CLI args, config file, env vars, token file, `WG_UAPI_DIR`/`WG_QUICK_USERSPACE_IMPLEMENTATION` | Mode `0600` checks, strict parser, validation before TUN/network setup, secret redaction/zeroization, UAPI socket `0600` in user-controlled directory |
| Host network | Malicious local route/nft/DNS state or stale crash state | `NetworkGuard` backend, state files | rtnetlink response bounds checks and deadlines, trusted absolute CLI helper paths, transactional rollback/reconcile, ownership checks, fail-safe state retention |
| C ABI consumer | Native code loading `libcore_rs.so` | `wg.h` functions/structs | Documented pointer/buffer/lifetime/threading contracts, Rust-side validation, no panics across FFI |
| REST client | Local or proxied HTTP client | REST listener | Non-empty token required, constant-time comparison, method/route/size limits, non-blocking slow-client handling |

## Protected assets

- Curve25519 private keys, pre-shared keys, ephemeral keys and DH shared
  secrets; Noise chaining keys, session send/recv keys and cookies.
- Handshake transcript/timestamp state and anti-replay/session state.
- Plaintext inner IP packets and traffic/TCP analytics metadata.
- Peer configuration, persisted peer state (including PSKs), network state
  (routes/NAT/DNS/forwarding ownership) and REST token.
- Host routing/NAT/DNS/forwarding configuration touched by the gateway/network
  guard.

## Security invariants in scope

1. **Cryptography:** only standard primitives from maintained crates
   (`blake2`/RustCrypto, `x25519-dalek`, `chacha20poly1305`, `subtle`,
   `getrandom`, `zeroize`); no project-local cryptographic primitive
   implementations. Secrets are zeroized where feasible and redacted from
   Debug output.
2. **Handshake/cookies:** Noise_IKpsk2 transcript and PSK mixing match
   WireGuard v1; MAC1 verified before expensive DH; under-load mode checks
   MAC2/cookies and rate-limits cookie replies; responder sessions stay
   unconfirmed until an authenticated transport packet arrives.
3. **Sessions:** 16-byte alignment padding, 2048-packet replay window checked
   after authentication, counter/time limits, rekey/keepalive timers,
   zeroization on drop.
4. **Routing:** incoming source addresses must match the global LPM owner of
   the peer's AllowedIPs; UAPI duplicate prefix ownership stays consistent
   across shards/analytics.
5. **Runtime bounds:** bounded shard/handshake/UAPI/REST queues, worker count
   cap, panic supervision and readiness clearing, no unbounded request lines;
   TCP analytics IPv6 fragment reassembly is bounded per shard/engine (entry,
   byte, fragment-count, payload-size and lifetime caps) and never modifies
   forwarding/delivery.
6. **Filesystem/state:** config/token/peer-state/runtime directories require
   safe modes/ownership and reject symlinks or `O_NOFOLLOW` violations;
   network apply and stale-state reconciliation do not drop state when rollback
   or restoration fails.
7. **FFI:** `wg_config`/`wg_stats` ABI layout, NULL checks, pointer lifetimes,
   buffer length checks and thread-safety contracts in `core-rs/include/wg.h`.
8. **Network management:** link/address/route operations use bounded,
   synchronous rtnetlink requests by default (validated message lengths and a
   10 s deadline) or an explicit CLI fallback; CLI helper binaries are resolved
   only from trusted absolute directories (no PATH fallback), commands have
   timeouts, interface names are validated before nftables interpolation, and
   network state preserves legacy text compatibility while storing structured
   route attributes.

## Secret handling

- Private keys/PSKs/tokens are parsed into zeroizing or explicitly zeroized
  buffers; `Debug` implementations redact secrets; peer/session/runtime drops
  zeroize keys, cookies, queued plaintext where feasible.
- Secrets are not written to logs. Persisted peer state is written atomically
  to mode `0600` files in mode `0700` directories owned by the effective uid.
- CLI `--rest-token` is deprecated in favor of token files/env due to process
  argument exposure; config/token files reject group/world permissions.
- In wg-quick interface mode the UAPI socket carries the private key (hex)
  to local clients and is created mode `0600` inside `/run/wireguard` (or
  `WG_UAPI_DIR`); only the root/operator running `wg-quick` should have access.
  The daemon redirects stdio to `/dev/null` and reports startup errors over a
  private readiness pipe; dynamic UAPI key changes zeroize the replaced key and
  flush sessions/queued plaintext across shards.
- Limits: secret copies made by external libraries or the C caller's own
  buffers are outside this project's control; the C ABI cannot guarantee
  caller-side memory wiping.

## Known out of scope / assumptions

- Kernel WireGuard module, kernel crypto API and host kernel correctness.
- Upstream crates (`blake2`, `x25519-dalek`, `chacha20poly1305`, `libc`,
  `getrandom`, `zeroize`, `subtle`, `netlink-packet-route`,
  `netlink-packet-core`, `netlink-sys`), systemd, libmicrohttpd, `iproute2`,
  `nftables`, systemd-resolved, Linux rtnetlink kernel behavior and OS resolver
  behavior.
- Local privileged root attacker, kernel compromise, physical attacks,
  side-channel attacks beyond constant-time comparisons in Rust code.
- Non-Linux platforms, WireGuard kernel netlink device API (rtnetlink is used
  only for host link/address/route configuration), outer UDP DSCP/ECN (RFC
  6040, not implemented). IPv6 fragment reassembly is implemented for TCP
  analytics only (not forwarding/IPsec); IPv4 fragment reassembly is out of
  scope. `wg-quick` interface/TUN/UAPI lifecycle is supported and tested,
  but execution of `wg-quick` shell hooks (PreUp/PostUp/PreDown/PostDown),
  address/route/DNS/Table handling and firewall rules remains delegated to
  `wg-quick` itself and is outside this codebase.
- Independent verification on self-hosted hardware: mandatory kernel interop
  without graceful skip, multi-hour soak, 100k-connection load, performance
  benchmarks and external audit execution itself.

## Suggested audit focus

- `core-rs/src/crypto/mod.rs`, `handshake.rs`, `session.rs`, `engine/`,
  `tcp.rs`: WireGuard transcript/KDF correctness, key/cookie lifetime, TAI64N
  monotonicity, replay and timer edge cases, bounded IPv6 fragment reassembly
  and flow-tracking limits.
- `core-rs/src/runtime/uapi/`, `network/mod.rs`, `network/backend.rs`,
  `network/netlink.rs`, `network/route.rs`, `network/state.rs`,
  `network/reconcile.rs`, `network/rollback.rs`, `network/commands.rs`: UAPI
  transaction/rollback, peer persistence, netlink message bounds/timeouts,
  structured/legacy state parsing, command injection/PATH handling, reconcile
  idempotency, symlink/ownership races.
- `core-rs/src/ffi.rs`, `core-rs/include/wg.h`, `cli-c/src/common.c`: C ABI
  memory safety, pointer/UTF-8/NUL/buffer boundaries, thread-lifetime of
  contexts and MHD callback context.
- `core-rs/src/runtime/io.rs`, `runtime/workers/`, `runtime.rs`: raw
  fd/socket/buffer lifetimes, batching, panic/shutdown paths, worker task
  routing.
- `cli-rs/src/lib.rs`: REST parser/auth/slowloris handling, config/endpoint/DNS
  resolution, CLI conflict validation, daemonization/fork/readiness-pipe
  lifecycle.
- `SECURITY_SCOPE.md` companions: `AUDIT_UNSAFE_FFI.md` lists every `unsafe`
  block and FFI contract location.

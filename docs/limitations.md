# Limitations and known gaps

Implemented and tested:

- WireGuard v1 Noise_IKpsk2 handshake, PSK, TAI64N replay protection;
- MAC1/MAC2 and cookie replies (`--under-load`, `--auto-under-load`) with
  cheap pre-check before expensive handshake processing and bounded
  per-IP/global auto-under-load rate tracking;
- transport encryption/decryption, padding, 2048-packet anti-replay window,
  counters, rekeying, keepalives, handshake retries/timeouts;
- AllowedIPs routing and incoming source validation (IPv4/IPv6), LPM trie;
- endpoint roaming/learning, bounded queueing while handshaking;
- sharded Linux TUN multiqueue + `SO_REUSEPORT` + `recvmmsg`/`sendmmsg`
  runtime with bounded task queues;
- transparent gateway: IPv4 redirect (IPv6 with `--address6`), NAT, DNS,
  route/NAT/DNS/forwarding cleanup and startup reconcile of stale state;
- WireGuard-compatible UAPI socket with dynamic peers
  (`show`, `showconf`, `set`, `setconf`, `remove`, `replace_peers`), bounded
  request sizes and connection deadline;
- TCP analytics REST `/analytics`, `/metrics`, `/prometheus`, `/health`,
  pagination, token auth, per-peer traffic/TCP counters; IPv4 and IPv6 TCP
  including extension headers (non-atomic fragments ignored);
- conformance, gateway, kernel interop, stress, fuzz, load, Criterion and
  iperf3 benchmark suites;
- Debian/RPM packages, static musl builds, systemd template units, Docker build.

Not implemented / out of scope:

- other operating systems (macOS, BSD, Windows);
- kernel module mode (userspace TUN/UDP runtime only);
- netlink kernel API and `wg-quick` integration (use CLI/config/C API; standard
  `wg` works through the UAPI socket);
- wire-level DSCP/ECN marking/copying behavior (RFC 6040);
- log file output/rotation is delegated to journald or host logrotate;
  structured stderr events support `WG_LOG_JSON=1` and `WG_LOG_LEVEL`;
- full systemd PID 1 boot testing in CI (units are statically verified and
  gateway/conformance behavior is exercised in containers);
- IPv6 fragmented TCP analytics (fragments are ignored rather than reassembled);
- fallback when OS randomness fails: crypto/engine/handshake APIs return
  errors (or runtime drops/counts the operation) instead of degrading to weak
  randomness; the void C helper `wg_generate_keypair` writes empty strings and
  sets `wg_last_error()` because its ABI has no return code;
- Miri is not used for the Linux-syscall runtime (covered by nightly Rust
  ASan/TSan plus C ASan/UBSan for the C surface instead);
- persistent UAPI peer state (overrides/additions/removals relative to the
  startup config) is stored per TUN as `/var/lib/wg-road/<tun>.peers`
  (override directory with `WG_STATE_DIR`), atomically with mode 0600;
  persistence failures are logged and do not abort the live runtime;
- same-TUN multi-instance runs in primary + secondary TUN-queue helper mode:
  the primary owns UDP/UAPI/network/peer state; additional processes attach as
  extra TUN queues and forward packets to the primary, exiting when it stops.
  Independent protocol engines with separate peer sets on one TUN are not
  supported (one TUN represents one peer/routing namespace);
- route/NAT/DNS setup still invokes `ip`/`nft`/`resolvectl`; resource ownership
  and state are tracked in `/run/wg-rs-net-state-*` instead of parsing
  `nft list tables`, but route setup itself remains CLI-based (no netlink);
- a legacy state file that has lost both its original device and fallback
  information cannot reconstruct an unknown host default route, but the parser
  remains backward compatible for valid legacy state files;
- `--stats` engine counters are incremented when transport encryption succeeds,
  before the UDP batch send; per-peer REST/UAPI traffic counters are updated
  only after successful `sendmmsg`/TUN write operations;
- `Action::SendDatagram` carries an optional plaintext copy for accurate TCP
  observation; this is a deliberate tradeoff of a data-path allocation/bandwidth
  copy for analytics precision.

Operational notes:

- UAPI `private_key` and `listen_port` are read-only at runtime; report an
  error on attempted change and `get=1` returns the actual bound port.
- Crash reconciliation skips restoring shared default routes, `/etc/resolv.conf`
  and forwarding sysctls when another active instance (its TUN interface exists)
  is detected; per-TUN state/NAT and endpoint routes are still cleaned up.
- Multiple instances on the same TUN are allowed only in primary/secondary
  helper mode; a secondary process ignores network/UAPI/REST setup and stops
  when the primary disconnects. Different TUN names remain fully independent
  stacked instances.
- Config-file mode cannot be mixed with other tunnel options except `--rest`,
  `--rest-token`, `--stats` and `--help`.
- Kernel interop requires a host kernel with `CONFIG_WIREGUARD`; GitHub-hosted
  CI runners may skip it with an explicit warning.
- Load/benchmark figures are host-dependent; see `verification.md` for dated
  results rather than treating sample numbers as guarantees.

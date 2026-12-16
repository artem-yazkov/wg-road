# Limitations and known gaps

Implemented and tested:

- WireGuard v1 Noise_IKpsk2 handshake, PSK, TAI64N replay protection;
- MAC1/MAC2 and cookie replies (`--under-load`, `--auto-under-load`) with
  cheap pre-check before expensive handshake processing;
- transport encryption/decryption, padding, 2048-packet anti-replay window,
  counters, rekeying, keepalives, handshake retries/timeouts;
- AllowedIPs routing and incoming source validation (IPv4/IPv6), LPM trie;
- endpoint roaming/learning, bounded queueing while handshaking;
- sharded Linux TUN multiqueue + `SO_REUSEPORT` + `recvmmsg`/`sendmmsg`
  runtime with bounded task queues;
- transparent gateway: IPv4 redirect (IPv6 with `--address6`), NAT, DNS,
  route/NAT/DNS/forwarding cleanup and startup reconcile of stale state;
- WireGuard-compatible UAPI socket with dynamic peers
  (`show`, `showconf`, `set`, `setconf`, `remove`, `replace_peers`);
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
- persistent storage of peer state across restarts;
- structured logging levels, log file output and log rotation (only
  `WG_LOG_JSON=1` stderr events);
- full systemd PID 1 boot testing in CI (units are statically verified and
  gateway/conformance behavior is exercised in containers);
- IPv6 fragmented TCP analytics (fragments are ignored rather than reassembled);
- automatic fallback if `getrandom` fails (OS CSPRNG failure aborts rather than
  degrading security).

Operational notes:

- UAPI `private_key` and `listen_port` are read-only at runtime; report an
  error on attempted change and `get=1` returns the actual bound port.
- Config-file mode cannot be mixed with other tunnel options except `--rest`,
  `--rest-token`, `--stats` and `--help`.
- Kernel interop requires a host kernel with `CONFIG_WIREGUARD`; GitHub-hosted
  CI runners may skip it with an explicit warning.
- Load/benchmark figures are host-dependent; see `verification.md` for dated
  results rather than treating sample numbers as guarantees.

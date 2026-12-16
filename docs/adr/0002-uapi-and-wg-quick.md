# ADR-0002: Transactional UAPI and wg-quick interface mode

## Status
Accepted.

## Context
`wg-quick` needs a userspace implementation invoked as `wg-road <iface>` that
creates TUN + `/run/wireguard/<iface>.sock`, daemonizes, and accepts standard
`wg setconf`/`wg addconf`/`wg set` operations. `private_key`, `listen_port` and
`fwmark` must be mutable at runtime without racing peer updates.

## Decision
- Parse UAPI `set=1` requests in a pure parser (`uapi/parser.rs`) and apply
  global controls through a single event-loop control channel.
- Serialize peer transactions: clone state, validate, send shard tasks, wait on
  barriers, commit state/metrics/persistence, or roll back both shard and
  control changes on failure.
- `private_key` updates flush sessions/handshakes/queues across all shards;
  `listen_port` transactionally rebinds UDP sockets/readers; `fwmark` applies
  `SO_MARK` to all active sockets.
- `wg-road <iface>` skips route/address/DNS management and peer persistence;
  `wg-quick` remains the owner of host network configuration.

## Consequences
Interface mode is compatible with standard `wg-quick` and `WG_QUICK_USERSPACE_IMPLEMENTATION`;
all-in-one `wg-client-rust`/`wg-server-rust` mode remains a separate scenario.

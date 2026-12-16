# ADR-0001: Linux userspace runtime and module boundaries

## Status
Accepted.

## Context
The runtime combines TUN/UDP I/O, protocol shards, handshake preprocessing,
UAPI, network setup/rollback and observability. Keeping all of this in single
large source files made review and ownership difficult.

## Decision
- Keep the platform-independent protocol state machine in `core-rs/src/engine/`
  split into `mod`, `protocol`, `cookie`, `peer`, `types` and `tests`.
- Split the Linux runtime into explicit interfaces:
  `workers/{mod,readers,shard,control}.rs`, `uapi/{mod,parser,persist}.rs` and
  `network/{mod,backend,commands,netlink,route,state,reconcile,rollback}.rs`.
- Use `core-rs::runtime::Runtime` as the public lifecycle facade; worker
  internals remain crate-private. The protocol core remains independent of
  Linux syscalls except for the explicit `runtime` and `ffi` modules.
- Prefer structured data (`RouteSpec`, typed UAPI request) over ad-hoc string
  parsing at internal boundaries; string parsing is confined to legacy
  compatibility and CLI fallback adapters.

## Consequences
Modules are easier to test and review independently; tests live in dedicated
submodules (`tests.rs`) and fuzz entry points exercise pure parsers.

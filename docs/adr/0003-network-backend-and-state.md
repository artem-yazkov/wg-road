# ADR-0003: Network backend selection and structured state compatibility

## Status
Accepted.

## Context
Link/address/route setup previously relied on parsing `ip` command output.
A native backend reduces external dependencies and failure modes, but existing
deployments may lack usable rtnetlink and existing state files use text fields.

## Decision
- Define `NetworkBackend` trait and implement `NetlinkBackend` using
  `netlink-packet-route`/`netlink-packet-core`/`netlink-sys` for link/address/route;
  keep `SystemBackend` as the `ip` CLI fallback and delegate `nft`/`resolvectl`.
- Select with `--network-backend auto|netlink|cli`, config `NetworkBackend`, or
  `WG_NETWORK_BACKEND`; `auto` probes netlink and logs a fallback warning.
- Represent routes as structured `RouteSpec` values. State files keep legacy
  fields and add `*_attrs`; parser prefers structured fields and falls back to
  legacy strings when absent/malformed.
- All netlink requests use bounded lengths and a 10-second deadline; malformed
  responses fail closed.

## Consequences
Default deployments no longer need `ip` for link/address/route; CLI fallback
and old state files remain supported. `nft`/`resolvectl` still require their
CLI helpers.

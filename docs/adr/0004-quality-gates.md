# ADR-0004: Fuzzing, coverage and documentation quality gates

## Status
Accepted.

## Context
New parsers (network state, UAPI, REST, CLI/config and FFI surface) and
transaction/reconcile state machines need continuous fuzz/property coverage;
large modules need documented public interfaces.

## Decision
- Add libFuzzer targets for `NetworkState::parse`, UAPI `set=1` parsing, REST
  request parsing, CLI/config parsing and the C ABI config surface.
- Add deterministic property tests for rollback-journal and reconcile
  transitions, including failure injection and retry/idempotency invariants.
- Enforce a line-coverage floor with `cargo-llvm-cov` in CI
  (`COVERAGE_MIN_LINES`, currently 65%, based on the measured baseline around
  70% lines) and publish `lcov.info`.
- Document public Rust API items (crate-level `missing_docs` warning enabled)
  and maintain architecture diagrams/ADRs under `docs/`.
- Treat ignored errors as exceptional: propagate or log failures for state
  persistence, rollback, cleanup and socket setup; only expected cleanup paths
  (already-failed operations, disconnected clients, channel receiver gone)
  remain explicitly best-effort.

## Consequences
CI catches parser regressions and coverage drops; public API docs and module
boundaries stay reviewable.

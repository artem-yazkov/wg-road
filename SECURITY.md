# Security policy

## Reporting a vulnerability

Please report suspected vulnerabilities privately to the project maintainers
rather than opening a public issue. Include the affected version/commit,
reproduction steps and any relevant logs or packet traces.

## Production release gate

Before deploying a build in a security-sensitive environment:

- the release has been built from a tagged commit with `--locked` dependencies
  and the `cargo audit`/`cargo deny` checks passed;
- an independent cryptographic/protocol and Linux-runtime security review has
  been completed for the protocol, UAPI, REST and network-management code;
- the full conformance, gateway, kernel-interop, long soak, load and fuzz
  matrices have been run on the target kernel/environment (not only the fast
  unit suite). GitHub-hosted CI enforces unit/stress/conformance/gateway,
  sanitizers, coverage, packaging + clean-package install checks, supply-chain
  audit/deny, fuzz and a nightly extended fuzz job; kernel interop without
  graceful skip, long soak/load, performance benchmarks and the independent
  audit intentionally remain self-hosted/manual gates.

## Audit scope and unsafe/FFI inventory

See [`SECURITY_SCOPE.md`](SECURITY_SCOPE.md) for the threat model, trust
boundaries, protected assets, security invariants and out-of-scope items, and
[`AUDIT_UNSAFE_FFI.md`](AUDIT_UNSAFE_FFI.md) for the complete inventory of
`unsafe` blocks and C ABI/FFI contracts.

## Operational security notes

- Keep config files (private keys/PSKs) and REST token files at mode `0600`.
  The runtime rejects group/world-accessible config and token files.
- Prefer `--rest-token-file` or `WG_REST_TOKEN_FILE` over `--rest-token`
  (command-line arguments are visible to local users via `ps`).
- The REST API speaks plain HTTP and binds to loopback by default. Non-loopback
  binds are rejected unless the explicit `--rest-allow-non-loopback` flag is
  passed, and then emit a warning; use a TLS reverse proxy in front of it. It is
  not intended to be exposed directly to untrusted networks. The Rust server has
  a per-IP connection rate limit (100/s) and slow-client limits; the C server
  uses libmicrohttpd connection/memory/timeout/per-IP limits. Minimal nginx
  reverse-proxy example:

  ```nginx
  server {
      listen 443 ssl;
      server_name wg-metrics.example.internal;
      ssl_certificate     /etc/ssl/wg-road/fullchain.pem;
      ssl_certificate_key /etc/ssl/wg-road/privkey.pem;
      location / {
          proxy_pass http://127.0.0.1:9090;
          proxy_set_header Authorization $http_authorization;
          proxy_set_header X-API-Key $http_x_api_key;
      }
  }
  ```

- Restrict access to the UAPI and TUN helper Unix sockets (both are mode
  `0600`); runtime files are scoped by `/proc/self/ns/net` inode so separate
  network namespaces do not share locks, sockets or state files. In `wg-quick`
  interface mode the UAPI socket lives at `/run/wireguard/<interface>.sock`
  (or `WG_UAPI_DIR`) and carries private keys, so keep the socket directory
  writable only by the user running `wg-road`/`wg-quick`.
- Dynamic UAPI updates (`private_key`, `listen_port`, `fwmark`) are validated
  and serialized; changing the private key zeroizes the old key and flushes
  sessions, handshakes and queued packets, while `listen_port`/`fwmark` rebind
  or re-mark UDP sockets and roll back with the surrounding UAPI transaction
  if a later step fails. `fwmark`/`SO_MARK` and TUN setup require
  `CAP_NET_ADMIN` (or root). Run `wg-road` in `--foreground` mode for logs when
  troubleshooting; the daemon redirects stdio to `/dev/null`.
- Runtime directories under `/run/wg-rs-netns-<inode>` must be real
  directories (not symlinks), owned by the daemon's effective uid and mode
  `0700`; the daemon refuses unsafe directories and opens lock/state files
  with `O_NOFOLLOW`. Do not pre-create these directories with a different
  owner.
- Persisted UAPI peer state stores PSKs in a mode `0600` file inside a mode
  `0700` directory owned by the effective uid. Protect `WG_STATE_DIR`
  accordingly. Corrupt or insecure state files are logged and ignored at
  startup rather than blocking the live service.
- Automatic cookie/under-load protection is enabled by default. Disable it
  (`--no-auto-under-load` / `AutoUnderLoad=false`) only for controlled
  benchmarks; doing so on an untrusted network exposes handshake workers to
  valid-MAC1 initiation floods.
- Endpoint hostnames in config/CLI/C ABI are resolved through the system
  resolver; DNS resolution happens before TUN setup and resolution failures
  abort startup. The UAPI accepts literal socket addresses only.
- The systemd template units run as the dedicated unprivileged `wg-road`
  user/group with bounded capabilities (`CAP_NET_ADMIN`, `CAP_NET_RAW`,
  `CAP_NET_BIND_SERVICE` via `AmbientCapabilities` +
  `CapabilityBoundingSet`), `NoNewPrivileges`, `ProtectSystem=full`,
  `RestrictAddressFamilies`, `RuntimeDirectory=wg-road`/`StateDirectory=wg-road`
  and `LoadCredential` for root-owned config files. `WG_RUNTIME_DIR` scopes
  runtime state under the service-owned runtime directory. DNS fallback to
  `/etc/resolv.conf` requires service-user write permission or a
  systemd-resolved/polkit policy/privileged helper; otherwise startup fails
  safely and rolls back. The package installs a `sysusers.d` entry for
  `wg-road`. If running manually, ensure `/dev/net/tun` access and capabilities
  are granted deliberately.
- Link/address/route configuration uses the synchronous rtnetlink backend by
  default (`netlink-packet-route`/`netlink-sys`), with a `cli` fallback
  (`--network-backend cli`, config `NetworkBackend`, or `WG_NETWORK_BACKEND`)
  that invokes `ip`; `nft` and `resolvectl` remain CLI helpers resolved only
  from `/usr/sbin`, `/sbin`, `/usr/bin` or `/bin` (fails closed if absent; no
  PATH fallback). All commands/requests have a 10 second deadline and egress
  interface names are validated before nft script use. Netlink messages are
  bounds-checked and malformed responses fail closed; network state write
  failures abort setup instead of silently skipping crash-reconciliation state.
- The Rust REST server reads pending requests non-blocking in the accept thread
  (up to 1024 slow/pending connections) and keeps the 8 response workers free
  for complete requests; the C server relies on libmicrohttpd connection,
  memory, timeout and per-IP limits. Neither speaks TLS; use loopback or a TLS
  reverse proxy.

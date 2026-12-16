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
  unit suite).

## Operational security notes

- Keep config files (private keys/PSKs) and REST token files at mode `0600`.
  The runtime rejects group/world-accessible config and token files.
- Prefer `--rest-token-file` or `WG_REST_TOKEN_FILE` over `--rest-token`
  (command-line arguments are visible to local users via `ps`).
- The REST API speaks plain HTTP; bind it to loopback or place it behind a TLS
  reverse proxy. It is not intended to be exposed directly to untrusted
  networks. The CLI warns whenever the REST listener is bound to any
  non-loopback address. Minimal nginx reverse-proxy example:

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
  network namespaces do not share locks, sockets or state files.
- Persisted UAPI peer state stores PSKs in a mode `0600` file inside a mode
  `0700` directory. Protect `WG_STATE_DIR` accordingly. Corrupt or insecure
  state files are logged and ignored at startup rather than blocking the live
  service.
- The daemon requires `CAP_NET_ADMIN` to manage TUN/routes/NAT/DNS and runs as
  root under the provided systemd units (capability-bounded with
  `NoNewPrivileges`, `ProtectSystem=full`, `RestrictAddressFamilies` and
  related directives). Use a dedicated host/VM/container if stronger
  privilege separation is required.
- Network configuration uses `ip`, `nft` and `resolvectl`; commands have a
  timeout and egress interface names are validated before nft script use.

# Security policy

## Reporting a vulnerability

Please report suspected vulnerabilities privately to the project maintainers
rather than opening a public issue. Include the affected version/commit,
reproduction steps and any relevant logs or packet traces.

## Operational security notes

- Keep config files (private keys/PSKs) and REST token files at mode `0600`.
  The runtime rejects group/world-accessible config and token files.
- Prefer `--rest-token-file` or `WG_REST_TOKEN_FILE` over `--rest-token`
  (command-line arguments are visible to local users via `ps`).
- The REST API speaks plain HTTP; bind it to loopback or place it behind a TLS
  reverse proxy. It is not intended to be exposed directly to untrusted
  networks.
- Persisted UAPI peer state stores PSKs in a mode `0600` file inside a mode
  `0700` directory. Protect `WG_STATE_DIR` accordingly.
- The daemon requires `CAP_NET_ADMIN` to manage TUN/routes/NAT/DNS. Run it
  under the provided systemd units or with an equivalent privilege/capability
  bound.
- Network configuration uses `ip`, `nft` and `resolvectl`; commands have a
  timeout and egress interface names are validated before nft script use.

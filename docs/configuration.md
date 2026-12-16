# Configuration and interfaces

## CLI utilities

Rust and C binaries: `wg-client-rust`, `wg-server-rust`, `wg-client-c`,
`wg-server-c`. In single-peer mode they accept equivalent options:

```text
--private-key BASE64            local private key (required unless --config/--genkey)
--peer-public-key BASE64        peer public key (required unless --config/--genkey)
--preshared-key BASE64          optional pre-shared key
--endpoint IP:PORT              required for client; optional for server
--listen IP:PORT                default client 0.0.0.0:0, server 0.0.0.0:51820
--tun NAME                      default wg0
--allowed-ips CIDR[,CIDR...]    default 0.0.0.0/0
--persistent-keepalive SECONDS  0 disables
--under-load                    enable cookie replies
--auto-under-load               enable cookies above 100 handshakes/s per source IP
--workers N                     protocol shards (1..256, default CPUs clamped 1..8)
--address CIDR                  assign IPv4 address/MTU to TUN and bring it up
--address6 CIDR                 assign IPv6 address to TUN
--mtu N                         TUN MTU, >= 68 (default 1420 when address is set)
--redirect-gateway              client: redirect IPv4 default route (and IPv6 with --address6)
--gateway                       server: forwarding + NAT to egress interface
--dns IP                        configure DNS while running; restore on exit
--rest IP:PORT                  analytics/REST HTTP server (IPv4 or [IPv6]:PORT)
--rest-token TOKEN              required with --rest: Bearer/X-API-Key token (or WG_REST_TOKEN env)
--uapi PATH                     WireGuard UAPI Unix socket path
--config FILE                   multi-peer INI config
--stats / --print-stats         print JSON stats to stderr on exit
--genkey                        print "private public" base64 keypair
--help / -h                     print usage
```

Config-file mode cannot be combined with other tunnel options; `--rest`,
`--rest-token`, `--stats` and `--help` may accompany `--config`. The config file
must contain `[Interface]` and one or more `[Peer]` sections.

## Multi-peer config file

Case-insensitive keys; `#` and `;` start comments; duplicate peer keys and
unknown sections/keys are rejected.

`[Interface]`:

- `PrivateKey`, `Listen`/`ListenAddr`, `ListenPort`
- `Address`, `Address6`, `Dns`
- `Tun`/`TunName`, `MTU` (>= 68)
- `UnderLoad`, `AutoUnderLoad`, `Gateway`, `RedirectGateway`
- `Rest`, `Uapi`, `Workers` (1..256)

`[Peer]`:

- `PublicKey` (required), `PresharedKey`
- `Endpoint`
- `AllowedIPs` (required, comma-separated CIDRs)
- `PersistentKeepalive`

Example:

```ini
[Interface]
PrivateKey = BASE64_SERVER_PRIVATE_KEY
Listen = 0.0.0.0:51820
Address = 10.99.0.2/24
Gateway = true
Rest = 0.0.0.0:9090
# --rest-token / WG_REST_TOKEN is still required at runtime

[Peer]
PublicKey = BASE64_CLIENT_PUBLIC_KEY
AllowedIPs = 10.99.0.1/32
```

## C API (`core-rs/include/wg.h`)

`core-rs` builds as `rlib` + `cdylib` (`build/libcore_rs.so`). ABI version is 1
(`WG_C_API_VERSION`, `wg_abi_version()`).

- key helpers: `wg_generate_keypair`, `wg_public_key`
- context: `wg_ctx_new`, `wg_ctx_new_from_file`, `wg_ctx_free`
- lifecycle: `wg_ctx_start`, `wg_ctx_stop`, `wg_ctx_is_finished`
- stats: `wg_ctx_stats`
- analytics: `wg_ctx_analytics_json`, `wg_ctx_analytics_json_page`,
  `wg_ctx_prometheus`
- errors: `wg_last_error()` thread-local string; return `-1`/`NULL` on errors

`wg_config` supports single-peer options; `wg_ctx_new_from_file(path,
rest_buf, rest_buf_len)` loads multi-peer configs and copies `Rest` into the
buffer. `buf` parameters must be writable buffers of `buf_len` bytes; keypair
buffers must be at least 45 bytes.

## UAPI socket

`--uapi PATH` (config `Uapi = PATH`, C field `uapi_path`) serves standard
`wg` tooling:

- `get=1`: private key (hex), actual listen port, fwmark, peers with PSK,
  endpoint, allowed IPs, persistent keepalive, last handshake time, rx/tx
  bytes;
- `set=1`: add/update peers, `allowed_ip=...`, `replace_allowed_ips=true`,
  `endpoint=` (empty clears), `persistent_keepalive_interval=...`,
  `preshared_key=...` (zero clears), `remove=true`, `replace_peers=true`;
- `private_key` and `listen_port` changes are rejected with `errno=-1`;
- socket mode `0600`; a newly created parent directory gets `0700`.

Peers are assigned to shards by `global_id % workers`; dynamic operations update
the shared routing/analytics state and the owning shard engine asynchronously.
Removed peer IDs and engine slots are reused.

## REST API

`--rest IP:PORT` exposes:

- `GET /health` → `{"status":"ok"}`
- `GET /analytics` (also `GET /metrics`) → paginated JSON
- `GET /prometheus` → Prometheus text
- other paths → 404; other methods → 405

`/analytics` accepts `offset`, `limit` (default 1000, capped at 10000) and
`peer=ID` (single peer). JSON shape:

```json
{
  "tcp": {"opened": 1, "closed": 1, "active": 0, "failed": 0},
  "total_peers": 1,
  "offset": 0,
  "limit": 1000,
  "peers": [
    {"peer": 0, "public_key": "BASE64_PEER_PUBLIC_KEY",
     "tcp": {"opened": 1, "closed": 1, "active": 0, "failed": 0},
     "traffic": {"tx_packets": 10, "tx_bytes": 14000,
                 "rx_packets": 10, "rx_bytes": 14000, "handshakes": 1}}
  ]
}
```

Authentication: when `--rest` is configured, a non-empty `--rest-token TOKEN` or `WG_REST_TOKEN` is mandatory; startup fails without it. Clients must send `Authorization: Bearer TOKEN` or `X-API-Key: TOKEN`; unauthenticated requests receive 401.

Prometheus metrics include global `wg_tcp_connections_{opened,closed,active,failed}_total`,
`wg_peers_total`, `wg_handshakes_total`, `wg_packets_dropped_total`,
`wg_cookies_sent_total` and per-peer `wg_peer_tx_packets_total`,
`wg_peer_tx_bytes_total`, `wg_peer_rx_packets_total`,
`wg_peer_rx_bytes_total`, `wg_peer_handshakes_total`,
`wg_peer_tcp_opened_total`, `wg_peer_tcp_closed_total`, `wg_peer_tcp_active`
(labels `peer`, `public_key`).

## Logging and telemetry

- `WG_LOG_JSON=1` emits JSON lines on stderr; `WG_LOG_LEVEL=error|warn|info|debug`
  filters events (default `info`). Events include `runtime_start`,
  `runtime_stop`, `handshake_completed`, `packets_dropped`, and UAPI
  `uapi_set_failed` / `uapi_get_failed` errors; final drop counts include
  bounded-queue and failed-send drops.
- `/health` is the liveness endpoint; Prometheus exposes handshake/drop/cookie
  counters in addition to TCP/traffic metrics. Logs are written to stderr for
  systemd/journald or host logrotate.
- `--stats` prints aggregated JSON stats on exit to stderr.
- `WG_REST_TOKEN` sets the REST token when `--rest-token` is omitted.
- `WG_STATE_DIR` overrides the directory for persistent UAPI peer deltas
  (default `/var/lib/wg-road`; file `<sanitized-tun>.peers`, mode 0600).
- `WG_LOG_LEVEL` filters structured stderr events; `WG_LOG_JSON=1` selects
  JSON output.

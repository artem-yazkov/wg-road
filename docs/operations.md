# Operations, gateway and packaging

## Transparent gateway

A typical client/server deployment:

Client:

```sh
wg-client-rust \
  --private-key CLIENT_PRIVATE \
  --peer-public-key SERVER_PUBLIC \
  --endpoint 192.168.250.20:51820 \
  --address 10.99.0.1/24 --address6 fd00:99::1/64 \
  --allowed-ips 0.0.0.0/0,::/0 \
  --redirect-gateway
```

Server:

```sh
wg-server-rust \
  --private-key SERVER_PRIVATE \
  --peer-public-key CLIENT_PUBLIC \
  --listen 0.0.0.0:51820 \
  --address 10.99.0.2/24 --address6 fd00:99::2/64 \
  --allowed-ips 10.99.0.1/32,fd00:99::1/128 \
  --gateway
```

Behavior:

- `--redirect-gateway` replaces the IPv4 default route with `dev <tun>`,
  preserving a host route to the UDP endpoint through the original default
  gateway/device. With `--address6`, the IPv6 default route and endpoint `/128`
  route are handled the same way. Routes (and `ip rule`) are restored on
  `SIGTERM`/`SIGINT` or runtime error.
- `--gateway` enables IPv4 forwarding (and IPv6 forwarding with `--address6`),
  computes the overlay subnet from `--address`, finds an egress interface from
  the default route (excluding the TUN/`wg*` devices) and installs nftables
  masquerade rules in per-TUN tables `wg_rs_nat_<tun>` and
  `wg_rs_nat6_<tun>`.
- Multiple gateway/client instances with different TUN names keep separate
  state and NAT tables; shared default routes, `/etc/resolv.conf`, forwarding
  sysctls and shared endpoint host routes are restored/removed only when no
  other active instance (live TUN state file or `wg_rs_nat_*` table) needs them.
  Stacked redirect/DNS/gateway instances are ordered so either stop order
  unwinds correctly: redirect cleanup restores the newest remaining active
  tunnel route or host fallback, DNS backup chains preserve the original
  resolv.conf, and gateways inherit/restore the original forwarding sysctl.
  Legacy state files without fallback fields remain readable; redirect flags
  are inferred from legacy route fields.
- `--dns IP` uses `resolvectl dns <tun> <ip>` / `resolvectl domain` when
  `/run/systemd/resolve` exists and `resolvectl` succeeds; otherwise it backs
  up `/etc/resolv.conf` to `/run/wg-rs-resolv-backup-<tun>` and replaces it,
  restoring on cleanup.

### Crash reconciliation

Network mutations are recorded after each step in
`/run/wg-rs-net-state-<tun>`: original default routes, endpoint host routes,
DNS mode, previous forwarding sysctls, and owned NAT tables. On startup the
runtime reconciles a stale state file left by `SIGKILL`/crash:

1. delete owned nft tables (`nft4`/`nft6`);
2. restore forwarding sysctls unless another gateway table is present;
3. restore IPv4/IPv6 default and remove endpoint routes;
4. revert `resolvectl` or restore `/etc/resolv.conf` from the backup;
5. remove the state file.

## Systemd template units

Installed units: `wg-road-client@.service`, `wg-road-server@.service`.

```sh
sudo install -m 0644 harness/packaging/wg-road-client@.service /etc/systemd/system/
sudo install -m 0600 client.conf /etc/wg-road/client.conf
sudo systemctl daemon-reload
sudo systemctl enable --now wg-road-client@client
```

- `ExecStart=/usr/bin/wg-client-rust --config /etc/wg-road/%i.conf`
  (server analog), optional `EnvironmentFile=-/etc/wg-road/%i.env`,
  `Restart=on-failure`, `TimeoutStopSec=10s`, `KillSignal=SIGTERM`.
- Capabilities: `CAP_NET_ADMIN`, `CAP_NET_RAW`, `CAP_NET_BIND_SERVICE` (for
  configured ports below 1024).
- `ProtectSystem=full` with `ReadWritePaths=-/etc/resolv.conf` so the
  `--dns` fallback can write the resolver file; `/run` remains writable for
  state/backup files.
- `test-systemd-units.sh` validates unit structure and runs
  `systemd-analyze verify` when available.

## Building and artifacts

Prerequisites: Linux with `/dev/net/tun`, Rust stable (tested 1.86), C compiler,
CMake >= 3.20 and Make/Ninja, `libmicrohttpd-dev`, `iproute2`, `nftables`,
`iputils-ping`; root/`CAP_NET_ADMIN` for conformance/gateway tests.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
```

Final artifacts in `build/`: `libcore_rs.so`, `wg-client-rust`,
`wg-server-rust`, `test-conformance`, `wg-client-c`, `wg-server-c`,
`wg-loadgen`, `test-c-api`. Static musl binaries go to `build/static/` and
packages to `dist/`. If Cargo is absent at CMake configure time, Rust targets
are skipped and C targets can link a prebuilt `build/libcore_rs.so`.

## Packaging and Docker

- `build-deb.sh` builds `dist/wg-road_<version>_<arch>.deb` with Rust/C CLIs,
  `libcore_rs.so`, `wg.h`, units and `/etc/wg-road`.
- `wg-road.spec` + `build-rpm.sh` run `rpmbuild` into `dist/`.
- C binaries embed `$ORIGIN` and `$ORIGIN/../lib/wg-road` RPATH entries.
- `build-static.sh` builds static-pie `x86_64-unknown-linux-musl` Rust CLIs.
- `test-packaging.sh` verifies package/static/RPATH artifacts.
- `harness/Dockerfile` (rust:1.86-bookworm) installs build/test/rpm/musl
  dependencies, builds the unified CMake project, static CLIs and RPM during
  image build.
- `docker compose -f harness/docker-compose.yml run --rm unit|stress|conformance`
  runs the respective suites; `conformance` needs `privileged: true` and
  `/dev/net/tun`.
- `harness/docker-compose.gateway.yml` defines Rust/C clients and servers and
  kernel WireGuard reference peers on underlay/egress networks;
  `test-gateway.sh`, `test-interop.sh`, `test-load-100k.sh` and
  `bench-interop.sh` drive them.

## Observability and logging

- Runtime events are written to stderr as structured JSON with `WG_LOG_JSON=1`
  or as key=value text lines; `WG_LOG_LEVEL=error|warn|info|debug` filters them
  (default `info`). Events include `runtime_start`, `runtime_stop`,
  `handshake_completed`, `packets_dropped` and UAPI errors.
- `/health` returns `{"status":"ok"}`; `/analytics`, `/metrics` and
  `/prometheus` expose TCP connection state, per-peer traffic/handshakes,
  `wg_handshakes_total`, `wg_packets_dropped_total` and
  `wg_cookies_sent_total`. REST requires a non-empty token whenever `--rest`
  is enabled.
- Logs go to stderr so systemd/journald captures and rotates them
  (`journalctl -u wg-road-client@...`); if redirected to a file, rotate it
  with the host logrotate policy (e.g. daily, compress, keep 7). The daemon
  itself does not reopen log files; prefer journald or supervise stderr with
  a rotating logger.
- Network state uses `/run/wg-rs-net-state-<tun>` (PID included), a global
  `/run/wg-rs-net-state.lock` and per-TUN `/run/wg-rs-tun-<tun>.lock`; the
  first live instance on a TUN becomes the primary, while additional processes
  with the same TUN (and same listen/network args) automatically become
  secondary TUN-queue helpers connected via `/run/wg-rs-tun-<tun>.sock`.
  Helpers never touch routes/NAT/DNS/UAPI/REST and exit when the primary stops
  (including after SIGKILL). Independent tunnels must use different TUN names.
- Dynamic UAPI peer changes persist across restarts in
  `/var/lib/wg-road/<tun>.peers` (set `WG_STATE_DIR` to override the
  directory; files are mode 0600 in a 0700 directory). On startup persisted
  overrides/additions/removals are merged over configured peers; untouched
  config peers continue to follow the config file/CLI. Persistence errors are
  logged as structured events and do not block the live UAPI update.

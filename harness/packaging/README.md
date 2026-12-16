# systemd units

Template units for running the Rust CLIs as systemd services:

- `wg-road-client@.service`
- `wg-road-server@.service`

Example installation (the units expect the CLI binaries in `/usr/bin`, as
installed by the `.deb`/`.rpm` packages):

```sh
sudo install -m 0644 harness/packaging/wg-road-client@.service /etc/systemd/system/
sudo install -m 0600 client.conf /etc/wg-road/client.conf
# optional, preferred over --rest-token in argv:
sudo install -m 0600 rest.token /etc/wg-road/rest.token
sudo systemctl daemon-reload
sudo systemctl enable --now wg-road-client@client
```

Config files and REST token files must be mode `0600` (group/other access is
rejected). `ExecStart` uses `--config`; the runtime sets up routes/NAT/DNS and restores
them on `SIGTERM`. `Restart=on-failure` keeps the service alive after crashes;
stale network state left by `SIGKILL` (routes, DNS mode/backup, forwarding
sysctls and NAT tables) is reconciled via `/run/wg-rs-netns-<netns-inode>/wg-rs-net-state-<tun>` on the
next start.

`--dns IP` writes `/etc/resolv.conf` (with backup in `/run/wg-rs-netns-<netns-inode>/wg-rs-resolv-backup-<tun>`)
or, when systemd-resolved is active, uses `resolvectl dns <tun> <ip>` and
`resolvectl revert <tun>` on cleanup. The template units keep `ProtectSystem=full`
and explicitly allow `/etc/resolv.conf` writes via `ReadWritePaths=-/etc/resolv.conf`, and include
`CAP_NET_BIND_SERVICE` so ports below 1024 can be configured.

Structured JSON logging: set `WG_LOG_JSON=1` to emit runtime start/stop events
with worker/peer/handshake/packet counters to stderr.

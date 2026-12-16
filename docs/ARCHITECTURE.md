# Architecture

`wg-road` is a Linux userspace WireGuard v1 implementation. The protocol core
is OS-independent and deterministic; Linux networking, TUN/UDP I/O, UAPI,
network guard and observability are layered around it.

## System layers

```mermaid
flowchart TB
    subgraph Clients["Local control / clients"]
        WGTool["wg / wg-quick"]
        RESTClient["REST / Prometheus client"]
        CApi["C ABI consumer"]
        Cli["Rust / C CLIs"]
    end

    subgraph API["Interfaces"]
        UAPI["UAPI Unix socket\n(runtime/uapi)"]
        REST["REST server\n(cli-rs)"]
        FFI["C ABI\n(core-rs::ffi)"]
        Cfg["CLI/config parser"]
    end

    subgraph Runtime["Linux runtime"]
        Workers["Workers & shards\n(runtime/workers)"]
        IO["TUN multiqueue + UDP SO_REUSEPORT\n(runtime/io)"]
        Network["NetworkGuard\n(network/{mod,reconcile,rollback})"]
        Backends["Netlink / CLI / Fake backends\n(network/{netlink,backend})"]
        Analytics["TCP analytics + metrics"]
    end

    subgraph Core["Protocol core"]
        Engine["Engine\n(engine/{mod,protocol,cookie,peer,types})"]
        Crypto["Handshake / sessions / crypto"]
        Routing["AllowedIPs LPM RouteTable"]
    end

    WGTool --> UAPI
    UAPI --> Workers
    RESTClient --> REST --> Analytics
    CApi --> FFI --> Runtime
    Cli --> Cfg --> Runtime
    Workers --> Engine
    Workers --> IO
    Workers --> Network --> Backends
    Engine --> Crypto
    Engine --> Routing
    Workers --> Analytics
```

## Data path

```mermaid
sequenceDiagram
    participant TUN as TUN queue
    participant Reader as UDP/TUN reader
    participant Shard as Engine shard
    participant UDP as UDP socket set
    participant Peer as Remote peer

    TUN->>Reader: inner IP packet
    Reader->>Shard: ShardTask::Tun(packet) (hash by AllowedIP owner)
    Shard->>Shard: route/queue/encrypt in place
    Shard->>UDP: sendmmsg batch
    UDP->>Peer: WireGuard transport datagram
    Peer->>UDP: encrypted transport datagram
    UDP->>Reader: recvmmsg batch
    Reader->>Shard: ShardTask::Udp (shard from session index)
    Shard->>Shard: authenticate/replay check/decrypt in place
    Shard->>TUN: write decrypted inner packet
```

## TCP analytics and IPv6 fragment reassembly

- TX: the engine parses plaintext TCP metadata (or feeds IPv6 fragments to a
  per-shard bounded reassembler) and attaches `Option<TcpPacket>` to
  `Action::SendDatagram`; the shard records analytics only after `sendmmsg`
  succeeds.
- RX: after a successful TUN write the shard records normal TCP metadata
  directly; IPv6 fragments are forwarded as raw packets to
  `AnalyticsShard::observe`, which owns the per-shard reassembler.
- Reassembly is keyed by `(peer, src, dst, identification)` and bounded by
  64 entries, 512 KiB buffered bytes, 256 fragments/datagram, 65,535-byte
  payload and a 30 s timeout. Exact duplicates are ignored without extending
  lifetime; overlaps/conflicts invalidate the partial datagram.

## UAPI transaction lifecycle

`runtime/uapi/parser.rs` parses `set=1` lines into a pure `UapiSetRequest`.
`UapiContext::handle_set` applies global controls (private key, listen port,
fwmark) through the event-loop control channel, then stages peer changes
against a cloned `DynamicState`, enqueues shard tasks, waits on shard barriers
and commits or sends inverse tasks.

```mermaid
stateDiagram-v2
    [*] --> Parsed: parse_set_lines
    Parsed --> Staging: apply global controls
    Staging --> Planned: clone DynamicState + validate peers
    Planned --> Applying: send tasks to owning shards
    Applying --> Committed: barriers ok + commit state/metrics/persistence
    Applying --> RolledBack: task/barrier failure
    Committed --> [*]
    RolledBack --> [*]: inverse tasks + control rollback
```

## Network guard, rollback and reconciliation

`NetworkGuard` owns all host network mutations. Link/address/route operations
use the structured `RouteSpec` model and the selected backend (`netlink` by
default, `cli` fallback, `FakeBackend` in fault-injection tests). `nft` and
`resolvectl` remain CLI/system operations.

```mermaid
stateDiagram-v2
    [*] --> Reconcile: startup
    Reconcile --> Apply: stale state cleaned\n(or none)
    Reconcile --> Failed: error; state preserved for retry
    Apply --> Active: mutations recorded in rollback journal
    Apply --> Rollback: error
    Active --> Rollback: shutdown / cleanup
    Rollback --> [*]: journal replayed, state removed
    Rollback --> Retained: rollback failure
    Retained --> Reconcile: next startup retries stale state
```

State files keep legacy `orig4`/`fallback4`/`route4` text fields and add
structured `*_attrs` route attributes. Parsers prefer structured fields and
fall back to legacy fields, preserving compatibility in both directions.

## wg-quick lifecycle

`wg-road <interface>` creates a TUN device and
`/run/wireguard/<interface>.sock`, daemonizes after a readiness-pipe handshake,
and lets `wg-quick` own addresses/routes/DNS/hooks. UAPI updates (`private_key`,
`listen_port`, `fwmark`) are applied by the event-loop control channel; TUN
deletion or signals stop workers and remove the UAPI socket.

## Module map

| Area | Modules |
|---|---|
| Protocol core | `engine/{mod,protocol,cookie,peer,types}.rs`, `handshake.rs`, `session.rs`, `messages.rs`, `crypto/mod.rs`, `ipnet.rs`, `tcp.rs` |
| Runtime | `runtime.rs`, `runtime/{workers,io,handshake,paths,log}.rs` |
| UAPI | `runtime/uapi/{mod,parser,persist}.rs` |
| Network guard | `runtime/network/{mod,backend,netlink,route,state,reconcile,rollback,commands}.rs` |
| CLIs / interfaces | `cli-rs/src/lib.rs`, `cli-c/src/*`, `core-rs/src/ffi.rs`, `core-rs/include/wg.h` |
| Test / quality | `harness/fuzz`, `harness/scripts/*`, `core-rs/tests/*`, `docs/adr/*` |

See `docs/adr/` for decision records.

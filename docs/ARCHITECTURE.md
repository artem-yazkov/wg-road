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

The shard workers own the protocol `Engine` and control-plane state; the
packet fast path runs in dedicated reader/lane/writer threads and only reads
immutable snapshots published by the shard.

```mermaid
flowchart TB
    subgraph TX["TX fast path"]
        TUN["TUN multiqueue fds"]
        TR["TUN reader per queue<br/>read_tun_direct + GSO split/checksum"]
        TXC["TxContext::process_batch<br/>TxSnapshot, atomic counter, encrypt in place"]
        UDPS["UDP socket<br/>GSO sendmmsg via OutPacket slices"]
        TUN --> TR --> TXC --> UDPS
    end

    subgraph RX["RX fast path"]
        UDPS_R["UDP sockets (SO_REUSEPORT)"]
        UR["UDP reader recvmmsg<br/>recv_batch_msgs (zero-copy buffers)"]
        RXL["RX lane (session pinned by receiver_index)<br/>snapshot lookup + replay batch + decrypt"]
        WP["TUN writer pool (flow-hashed)<br/>TCP/UDP GRO + analytics parse"]
        TUN_R["TUN multiqueue fds"]
        UDPS_R --> UR --> RXL --> WP --> TUN_R
    end

    subgraph CTRL["Control plane"]
        SH["Engine shard(s)<br/>timers, handshake state, stats, UAPI"]
        HF["Handshake gate + queue"]
        AN["Analytics workers"]
    end

    UR -. type 1 initiation .-> HF
    UR -. type 2/3 or invalid index .-> SH
    RXL -. missing/Next/unconfirmed/expired .-> SH
    TXC -. missing/Next/unconfirmed/expired .-> SH
    WP -. AnalyticsInput::Parsed .-> AN
    TXC -. AnalyticsInput::Parsed .-> AN
    TXC -. TxOffloaded .-> SH
    RXL -. RxOffloaded .-> SH
    SH -. publishes Tx/RxSnapshot on session_version change .-> TXC
    SH -. publishes RxSnapshot .-> RXL
```

### TX path

- A TUN reader per opened multiqueue fd reads directly into a pooled buffer
  via `read_tun_direct` (`TX_HEADROOM` bytes before the packet and `TX_TAIL`
  bytes after it). Kernel GSO super-packets are split by `split_gso_packet`
  with fused copy+checksum; `TUNSETOFFLOAD` is applied to every queue fd.
- The TUN reader routes the packet by AllowedIPs (batch-cached per read),
  builds a `TxItem { packet, start, len }`, and calls
  `TxContext::process_batch` with a thread-local `TxScratch` (reused outgoing
  vector, event/TCP buffers, and `SendBatchScratch`).
- `process_batch` reads the latest `TxSnapshot`, verifies the session epoch is
  `Current` and confirmed, reserves a nonce from the session's shared atomic
  `send_counter`, pads/encrypts in place with the epoch key, writes the 16-byte
  transport header at `start - 16`, and appends the authentication tag.
- Transmitted packets are represented as `OutPacket { buf, start, len }`.
  `SendBatchScratch` builds `sendmmsg`/UDP GSO iovecs directly from those
  slices without copying. Buffers return to `PacketPool` after the send call.
- If the session is missing, `Next`, unconfirmed, or expired, plaintext is
  copied to the owning shard as `ShardTask::TunBatch` (slow fallback). TX
  analytics are parsed in the TUN reader and sent directly to the analytics
  worker as `AnalyticsInput::Parsed`; `TxOffloaded` metadata goes to the shard
  for peer counters and rekey scheduling.

### RX path

- UDP readers call `recv_batch_msgs` into pooled buffers (`recvmsg`/GRO
  metadata). Handshake initiations go to the handshake gate; transport
  datagrams (type 4) are routed to an RX lane using the session receiver
  index; other messages go to the owning shard.
- Sessions are pinned to RX lanes by `receiver_index`, preserving per-session
  packet ordering and ensuring replay-window updates for one session are
  batched under one lock in a single lane. RX lanes use immutable `RxSnapshot`
  entries, decrypt in place, enforce the anti-replay window (ring bitmaps with
  O(1) sequential `mark`), validate the inner source against AllowedIPs, and
  move plaintext packets to the TUN writer pool.
- Missing/`Next`/unconfirmed/expired sessions fall back by copying the
  transport segment to the owning shard as `ShardTask::UdpBatch`. Accepted
  packets produce batched `RxOffloaded` metadata so shards keep peer counters,
  endpoints, timers and rekey state current without sitting on the packet fast
  path.
- The TUN writer pool hashes inner flows to writer threads (one TUN queue per
  writer), parses TCP headers for GRO and analytics, coalesces TCP/UDP packets
  into GRO super-packets when `vnet_hdr` is available, and writes them to TUN.
  Non-GRO packets are written directly.
- Analytics workers consume parsed TCP metadata (from RX writers or TX TUN
  readers); only fragmented IPv6 packets are forwarded as raw packets for
  reassembly in `AnalyticsShard::observe`.

### Buffer ownership and invariants

`PacketPool` is a bounded shared free list of cleared `Vec<u8>` buffers whose
capacity is retained. Fast paths must move buffers, never copy them.

| Path | Owner while in flight | Slice / layout | Return to pool |
|---|---|---|---|
| UDP receive | `RecvMsg` → `RxDatagram { buf, len, gso }` | full datagram; GRO segments are offsets `0, gso, ...` | dropped/fallback buffers via `give_batch`; `RxLanes::send_batch` recycles on full/disconnected queue |
| RX lane → writer | single segment: `TunPacket` (`TunBuf::Owned`); GRO multi-segment datagram: `Arc<SharedPacket>` shared by `TunPacket::shared` | plaintext at `start..start+len` inside the original UDP buffer | writer `recycle_into`/`packet_pool.give_batch`; `SharedPacket::drop` returns the backing buffer after the last reference |
| TUN read → TX | `TxItem { packet, start, len }` | plaintext at `start..start+len`, headroom ≥ 16 bytes before it, ≥ 32 bytes tail capacity | `PacketPool::give_one` on drop/fallback; after send the `OutPacket` buffer returns via `give_batch` |
| TX send | `OutPacket { buf, start, len }` in `TxScratch::outgoing` | full WireGuard datagram at `start..start+len` (header at `start`, plaintext at `start+16`) | returned by the TUN reader after `SendBatchScratch::send_batch` |
| TUN writer GRO | `TunPacket` input buffers; writer-local `buf_pool` holds copied GRO output | writer output is `10-byte virtio header || coalesced IP packet` | input buffers recycled after write; output returned to writer-local `buf_pool` |

Invariants:

- `SessionEpoch`s are immutable except for `confirmed` and the atomic send
  counter; snapshots are rebuilt only when the engine's `session_version`
  changes.
- Nonces are only allocated through the shared atomic send counter, so TX fast
  path and shard fallback cannot reuse a counter.
- Replay is checked only after AEAD authentication; one batch lock per session
  per lane update.
- Every error/fallback/drop path in the fast path recycles owned buffers;
  shared GRO buffers are freed exactly when their last `Arc` reference drops.

## TCP analytics and IPv6 fragment reassembly

- TX: the TUN reader parses plaintext TCP metadata and sends parsed
  `TcpPacket`s directly to the analytics worker; shard fallback still attaches
  metadata to `Action::SendDatagram` and records analytics only after
  `sendmmsg` succeeds.
- RX: the TUN writer parses TCP headers while doing GRO and forwards parsed
  `TcpPacket`s to the analytics worker directly (no raw-packet copy); when the
  shard handles a fallback delivery it records normal TCP metadata and
  forwards IPv6 fragments as raw packets to `AnalyticsShard::observe`, which
  owns the per-shard reassembler.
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

## Runtime tuning environment variables

These optional environment variables tune the data-plane worker pools. They are
intended for profiling/capacity planning; defaults are used when unset, invalid
values are ignored or clamped, and none are required for normal operation.

| Variable | Default | Meaning |
|---|---|---|
| `WG_RX_LANES` | `1` | RX fast-path lanes (max `min(workers, 4)`); `0` disables RX lanes and routes type-4 traffic via shards |
| `WG_RX_BATCH` | `256` | Target transport packets per RX lane batch (`16..=1024`) |
| `WG_TUN_QUEUES` | `workers` | Number of TUN multiqueue fds opened (`1..=workers`) |
| `WG_WRITER_THREADS` | `workers` | TUN writer/GRO threads (`1..=workers`) |
| `WG_CRYPTO_THREADS` | `min(workers, 2)` | Fallback crypto-pool worker threads |
| `WG_HANDSHAKE_WORKERS` | `min(workers, 2)` | Handshake preprocessing worker threads |
| `WG_DISABLE_TCP_ANALYTICS` | unset | Set to `1` to disable TCP connection analytics/TX parsing |

The parsing/defaults live in `core-rs/src/runtime/workers/tuning.rs`.

## Module map

| Area | Modules |
|---|---|
| Protocol core | `engine/{mod,protocol,cookie,peer,types}.rs`, `handshake.rs`, `session.rs`, `messages.rs`, `crypto/mod.rs`, `ipnet.rs`, `tcp.rs` |
| Runtime | `runtime.rs`, `runtime/io.rs`, `runtime/{handshake,paths,log}.rs` |
| Data plane | `runtime/workers/{mod,readers,shard,control,crypto,rx_lanes,tx_lanes,writer,pool,tuning}.rs` |
| Engine batching/snapshots | `engine/{mod,protocol,batch,snapshot}.rs` |
| UAPI | `runtime/uapi/{mod,parser,persist}.rs` |
| Network guard | `runtime/network/{mod,backend,netlink,route,state,reconcile,rollback,commands}.rs` |
| CLIs / interfaces | `cli-rs/src/lib.rs`, `cli-c/src/*`, `core-rs/src/ffi.rs`, `core-rs/include/wg.h` |
| Test / quality | `harness/fuzz`, `harness/scripts/*`, `core-rs/tests/*`, `docs/adr/*` |

See `docs/adr/` for decision records.

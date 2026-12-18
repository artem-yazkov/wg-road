# wg-road Architecture

`wg-road` is a Linux userspace WireGuard v1 implementation. The protocol core
is deterministic and OS-independent; Linux TUN/UDP I/O, worker sharding, UAPI,
network management and observability are layered around it.

## Contents

- [System layers](#system-layers)
- [Module map](#module-map)
- [Protocol core](#protocol-core)
- [Linux runtime](#linux-runtime)
- [Data path and buffer ownership](#data-path-and-buffer-ownership)
- [TCP analytics and IPv6 reassembly](#tcp-analytics-and-ipv6-reassembly)
- [UAPI, persistence and wg-quick mode](#uapi-persistence-and-wg-quick-mode)
- [Network guard, rollback and reconciliation](#network-guard-rollback-and-reconciliation)
- [CLIs, C ABI, REST and logging](#clis-c-abi-rest-and-logging)
- [Runtime tuning](#runtime-tuning)
- [Concurrency, limits and failure handling](#concurrency-limits-and-failure-handling)

## System layers

```mermaid
flowchart TB
    subgraph Users["Local users and control planes"]
        WG["wg / wg-quick"]
        RESTC["REST / Prometheus clients"]
        CAPIC["C ABI consumers"]
        CLI["Rust / C CLIs"]
    end

    subgraph Ifaces["Interface layer"]
        UAPI["UAPI Unix socket<br/>parser · transactions · persistence<br/>runtime/uapi"]
        RESTS["REST server<br/>non-blocking accept + workers<br/>wg-road-cli"]
        FFI["C ABI v1<br/>wg-road.so + wg_road.h<br/>core-rs/ffi + include/wg_road.h"]
        CFGS["CLI / INI config parser<br/>validation · secret permissions<br/>wg-road-cli + config.rs"]
    end

    subgraph Runtime["Linux runtime (wg_road::runtime)"]
        ELOOP["Event loop<br/>readiness pipe · control channel<br/>panic supervision"]
        SHARDS["Shard workers<br/>Engine ownership · timers · stats"]
        HGATE["Handshake gate / workers<br/>MAC1/rate prefilter · cookies"]
        CPOOL["Crypto pool<br/>batched fallback AEAD"]
        RXL["RX lanes<br/>session-pinned replay/order<br/>batched parallel decrypt"]
        TUNR["TUN readers<br/>GSO split · batch prepare<br/>parallel TX encrypt"]
        UDPR["UDP readers<br/>SO_REUSEPORT · recvmmsg"]
        TUNW["TUN writer pool<br/>flow hash · GRO"]
        ANAL["Analytics workers<br/>TCP tracker · metrics"]
        NGUARD["NetworkGuard<br/>apply · rollback journal · reconcile"]
        BACK["Backends<br/>netlink / CLI ip / Fake"]
        POOL["PacketPool<br/>bounded shared buffers"]
    end

    subgraph Core["Protocol core (wg-road)"]
        ENG["Engine<br/>peers · sessions · queues<br/>timers · cookie/under-load"]
        CRYPTO["Crypto + messages + handshake<br/>BLAKE2s/HMAC/HKDF · X25519<br/>ChaCha20-Poly1305 · Noise_IKpsk2"]
        ROUTE["AllowedIPs LPM RouteTable<br/>source validation · endpoint roaming"]
        TCPA["TCP analytics<br/>flow tracker · IPv6 reassembly"]
        CFG["Config parser + RuntimeConfig"]
    end

    WG --> UAPI
    RESTC --> RESTS
    CAPIC --> FFI
    CLI --> CFGS

    UAPI --> ELOOP
    FFI --> ELOOP
    CFGS --> ELOOP
    RESTS --> ANAL
    CFGS --> CFG

    ELOOP --> SHARDS
    ELOOP --> HGATE
    ELOOP --> CPOOL
    ELOOP --> RXL
    ELOOP --> TUNR
    ELOOP --> UDPR
    ELOOP --> TUNW
    ELOOP --> NGUARD
    NGUARD --> BACK
    NGUARD -->|state files, locks, backups| RUNSTATE["/run/wg-rs-netns-&lt;inode&gt;/"]

    SHARDS --> ENG
    ENG --> CRYPTO
    ENG --> ROUTE
    ENG --> TCPA
    SHARDS --> ANAL

    UDPR -->|type 1/2/3| HGATE
    UDPR -->|type 4 by receiver_index| RXL
    UDPR -->|other/fallback| SHARDS
    HGATE -->|validated handshakes| SHARDS

    TUNR -->|UDP GSO sendmmsg| UDPNET["UDP sockets (SO_REUSEPORT)"]
    RXL -->|plaintext TunPacket| TUNW
    TUNW -->|write_tun / GRO| TUNFDS["TUN multiqueue fds"]

    SHARDS -.->|TxSnapshot / RxSnapshot| TUNR
    SHARDS -.->|RxSnapshot| RXL
    TUNR -.->|TxOffloaded| SHARDS
    RXL -.->|RxOffloaded| SHARDS
    TUNR -.->|parsed TCP metadata| ANAL
    TUNW -.->|parsed TCP metadata| ANAL

    UDPR --> POOL
    TUNR --> POOL
    TUNW --> POOL
    POOL --> RXL
    POOL --> TUNR
    POOL --> TUNW
```

Design principles:

- Pure protocol logic in `wg-road` (no OS I/O in the engine) so it is easy to
  test, fuzz and embed through the C ABI.
- Shard owners mutate protocol state; data-plane threads operate on immutable
  snapshots and shared atomic counters, then report counters/events back.
- Every fallible network/filesystem mutation records a rollback step; crash
  leftovers are reconciled from persistent state on the next start.
- Bounded queues, requests and analytics maps; no unbounded allocation from
  untrusted network/local input.

## Module map

| Area | Files / modules |
|---|---|
| Crypto and wire formats | `crypto/mod.rs`, `messages.rs`, `handshake.rs`, `session.rs` |
| Protocol engine | `engine/{mod,protocol,cookie,peer,types,batch,snapshot}.rs` |
| Routing/analytics core | `ipnet.rs`, `tcp.rs`, `config.rs` |
| Runtime facade | `runtime.rs`, `ffi.rs`, `runtime/{io,handshake,paths,log}.rs` |
| Worker/data plane | `runtime/workers/{mod,control,readers,shard,crypto,rx_lanes,tx_lanes,writer,pool,tuning}.rs` |
| UAPI | `runtime/uapi/{mod,parser,persist}.rs` |
| Network guard | `runtime/network/{mod,backend,netlink,route,state,reconcile,rollback,commands}.rs` |
| Rust CLIs/REST | `cli-rs/src/lib.rs`, `cli-rs/src/bin/*` |
| C CLIs/FFI | `core-rs/include/wg_road.h`, `core-rs/src/ffi.rs`, `cli-c/src/*` |
| Test harness | `harness/test-conformance`, `harness/fuzz`, `harness/scripts`, `harness/*.yml` |

## Protocol core

### Cryptography and wire messages

`crypto/mod.rs` implements WireGuard's primitives using maintained crates:

- BLAKE2s-256 hash/MAC/HMAC and the HKDF-style `kdf1`/`kdf2`/`kdf3` helpers;
- X25519 (`x25519-dalek`) with low-order/all-zero shared-secret rejection;
- ChaCha20-Poly1305 AEAD through `ring` (and XChaCha20-Poly1305 for cookie
  replies via `chacha20poly1305`), with constant-time comparisons (`subtle`);
- TAI64N timestamps (`tai64n_now`) plus monotonic fallback so timestamps never
  go backwards; OS randomness via `getrandom` (fail closed on error);
- `zeroize` for keys, secret temporaries and session material; key buffers are
  shared as `Arc<Zeroizing<Key32>>` by session epochs.

`messages.rs` contains bounded wire parsers/builders for handshake initiation
(type 1), response (type 2), cookie reply (type 3) and transport data (type 4).
Parsing never trusts lengths and fails closed on malformed/truncated input.
`handshake.rs` implements the Noise_IKpsk2 transcript, MAC1/MAC2 validation,
cookie generation/verification and responder/initiator message construction.
MAC1 is checked before expensive DH; MAC2/cookies gate handshake messages in
both directions when under-load is active, and responder responses carry MAC2
when a valid peer cookie is available.

### Handshake gate and engine

`runtime/handshake.rs` pre-filters incoming handshake datagrams in worker
threads (cheap MAC1/rate checks and cookie replies) before forwarding accepted
requests to the shard owning the target peer. This keeps expensive handshake
processing off the packet hot path.

Each shard owns an `Engine` (`engine/`):

- peer table (`PeerConfig`/`Peer`), public-key index, AllowedIPs route table;
- handshake state machine with retries, jitter, timeout, cookie/under-load
  state, auto-under-load switch at the configured handshake rate;
- session slots (`next`, `current`, `previous`), key confirmation, rekey/
  keepalive timers, bounded packet queue while waiting for a session;
- TAI64N replay protection and per-peer/total `Stats` counters;
- TCP analytics hooks and IPv6 fragment reassembler state (analytics only).

`engine/snapshot.rs` publishes immutable `TxSnapshot`/`RxSnapshot` session
tables whenever the engine's `session_version` changes. The snapshot entry
holds shared key epochs and session metadata plus a shared atomic send
counter, so data-plane threads can encrypt/decrypt without taking engine locks.
Nonce allocation always goes through the shared atomic counter, preventing
nonce reuse between fast path and shard fallback.

### Sessions and transport

`session.rs` implements transport nonce/padding rules, in-place encrypt/decrypt
via `ring`, key lifetime checks (`REJECT_AFTER_TIME_MS`,
`REJECT_AFTER_MESSAGES`) and the 2048-packet anti-replay window. The replay
window uses a compact bitmap/ring representation (`ReplayWindow`) with O(1)
sequential marking; batching in RX lanes keeps per-session replay updates
under one lock.

### Routing and config

`ipnet.rs` provides `AllowedIp` parsing/matching and an LPM `RouteTable` with
O(1) expected lookup at 100k peers. Incoming plaintext source addresses must
match the current LPM owner of the peer's AllowedIPs; duplicate/overlapping
prefixes transfer ownership consistently.

`config.rs` parses the multi-peer INI format (case-insensitive keys, comments,
strict unknown-section/key rejection, duplicate-peer rejection, endpoint DNS
resolution, permission checks enforced by the CLI). `RuntimeConfig` is the
single configuration object used by CLIs, the C ABI and the runtime facade.

## Linux runtime

### Startup and shutdown

`Runtime::start_with_stop` spawns an `event_loop` thread and waits on a
readiness channel. Startup order:

1. Bind the first UDP socket (`SO_REUSEPORT`) before touching locks/TUN.
2. Acquire the per-netns/per-TUN role lock: primary or secondary helper.
3. Load persisted UAPI peer delta (unless disabled), merge over config peers,
   initialize the analytics peer registry.
4. Build shard peer mapping, open TUN multiqueue fds (`open_tun_multi` plus
   `open_tun_extra_queue` with `TUNSETOFFLOAD` on every queue), and apply
   `NetworkGuard` (address/MTU/link, routes, NAT, DNS) when managed.
5. Spawn writer pool, crypto pool, shard workers, RX/TX lanes, handshake
   workers, UDP/TUN readers, helper server and optional UAPI server.
6. Report readiness only after all required spawns complete; any error sends
   an error through the readiness channel and rolls back network mutations.

```mermaid
sequenceDiagram
    participant U as user / CLI / C ABI
    participant R as Runtime::start
    participant E as event_loop thread
    participant N as NetworkGuard
    participant W as workers + I/O
    U->>R: start(RuntimeConfig)
    R->>E: spawn + wait on readiness channel
    E->>E: bind UDP SO_REUSEPORT first
    E->>N: apply links/routes/NAT/DNS (journaled)
    N-->>E: Active or error (rollback on error)
    E->>W: open TUN queues + spawn shard/reader/lane/writer/UAPI pools
    W-->>E: threads ready
    alt setup succeeded
        E-->>R: Ok(local_addr, secondary=false)
        R-->>U: Runtime ready
    else setup failed
        E->>N: cleanup / rollback
        E-->>R: Err(message)
        R-->>U: startup error
    end
```

Shutdown sets stop flags, joins readers/lanes/shard/writer/crypto/analytics/
UAPI/helper threads, runs `NetworkGuard` cleanup (journal rollback + state
removal), clears readiness and returns final aggregated stats. A supervised
worker panic sets the stop/panicked flags and clears readiness so `/ready`
reports 503 and the process exits non-zero.

### Threads and sharding

```mermaid
flowchart LR
    subgraph Control["Control plane"]
        EV["event_loop<br/>readiness · control_rx<br/>analytics tick"]
        UAPI["UAPI server<br/>get/set · persistence"]
        HS["handshake workers<br/>gate/queue · cookies"]
    end

    subgraph Shards["Protocol shards (Engine owners)"]
        S0["shard 0<br/>local peers"]
        S1["shard 1<br/>local peers"]
        SN["shard N-1<br/>local peers"]
    end

    subgraph Pools["Data-plane pools"]
        UDPR["UDP reader(s)<br/>recvmmsg / GRO"]
        RXL["RX lanes<br/>decrypt dispatch · replay · source check"]
        TXR["TUN reader(s)<br/>GSO split · TX batch prepare"]
        TUNW["TUN writers<br/>flow hash · GRO"]
        ANAL["analytics workers<br/>TCP tracker + metrics"]
        CRYPTO["TX/RX crypto pools<br/>parallel AEAD batches"]
        POOL["PacketPool"]
        HELPER["TUN helper server<br/>secondary queue clients"]
    end

    UAPI -->|RuntimeControl| EV
    UAPI -->|peer tasks + Barrier| Shards
    HS -->|validated handshake actions| Shards
    EV -->|rebind listen_port / fwmark| UDPR
    EV -->|private key rotation / shutdown| Shards
    EV -->|spawn / stop| Pools

    UDPR -->|type 4 receiver_index| RXL
    UDPR -->|type 1/2/3| HS
    UDPR -->|fallback/unknown| Shards
    RXL -->|TunPacket plaintext| TUNW
    RXL -->|RxOffloaded stats| Shards
    TUNW --> TUNOUT["TUN multiqueue"]
    TUNIN["TUN multiqueue"] --> TXR
    TXR -->|UDP GSO sendmmsg| UDPOUT["UDP sockets"]
    TXR -->|TxOffloaded stats| Shards
    TXR -->|parsed TCP| ANAL
    TUNW -->|parsed TCP| ANAL
    SHARDSNAP["Engine snapshots<br/>TxSnapshot / RxSnapshot"] -.->|immutable epochs + atomic nonce| RXL
    SHARDSNAP -.-> TXR
    S0 -.->|publish on session_version change| SHARDSNAP
    S1 -.->|publish on session_version change| SHARDSNAP
    SN -.-> SHARDSNAP
    SECCLI["secondary TUN helper clients"] --> HELPER
    HELPER -->|TunBatch via shard queue| Shards
    POOL --> RXL
    POOL --> TXR
    POOL --> TUNW
    POOL --> UDPR
```

The first live process for a TUN owns UDP/UAPI/network/peer state. Additional
processes with the same TUN become secondary helpers: they open extra TUN
queues, connect to the primary's helper Unix socket and forward packets to the
primary, then exit when the primary disappears. Independent tunnels use
different TUN names; runtime directories are scoped by `/proc/self/ns/net`
inode so identical names in different network namespaces do not collide.

## Data path and buffer ownership

### Fast-path diagram

```mermaid
flowchart TB
    subgraph TX["TX fast path (TUN -> UDP)"]
        TUNIN["TUN multiqueue fds"]
        READ["TUN reader thread<br/>read_tun_direct into pooled buffer<br/>headroom 16 B · tail 32 B"]
        GSO["split_gso_packet<br/>virtio GSO -> segments<br/>fused copy + checksum"]
        ROUTE["AllowedIPs route lookup<br/>batch-local cache"]
        PREP["TxContext::prepare_batch<br/>TxSnapshot Current + confirmed<br/>atomic nonce reserve · header at start-16"]
        TXCR["TX crypto pool<br/>parallel in-place AEAD encrypt<br/>ordered results + TCP parse"]
        SEND["SendBatchScratch<br/>zero-copy iovec sendmmsg<br/>UDP_SEGMENT GSO / plain fallback"]
        UDPOUT["UDP sockets (SO_REUSEPORT)"]
        TUNIN --> READ --> GSO --> ROUTE --> PREP --> TXCR --> SEND --> UDPOUT
    end

    subgraph RX["RX fast path (UDP -> TUN)"]
        UDPIN["UDP sockets (SO_REUSEPORT)"]
        URX["UDP reader<br/>recv_batch_msgs / GRO cmsg<br/>pooled 64 KiB buffers"]
        HDR["parse WireGuard header<br/>route by type / receiver_index"]
        RXIN["RX lane (session-pinned)<br/>RxSnapshot lookup<br/>submit batched decrypt jobs"]
        RXCR["RX crypto pool<br/>parallel in-place AEAD decrypt<br/>ordered results"]
        RXSEQ["RX lane sequential<br/>batch replay lock / O(1) mark<br/>source validation · ordering"]
        TUNW["TUN writer pool<br/>flow-hashed queues<br/>TCP/UDP GRO coalesce"]
        TUNOUT["TUN multiqueue fds"]
        UDPIN --> URX --> HDR --> RXIN --> RXCR --> RXSEQ --> TUNW --> TUNOUT
    end

    subgraph Shared["Shared ownership and offload"]
        POOL["PacketPool<br/>bounded free Vec buffers"]
        SNAP["TxSnapshot / RxSnapshot<br/>Arc epochs + shared nonce"]
        ANAL["Analytics workers<br/>parsed TcpPacket batches<br/>IPv6 fragment reassembly"]
        SH["Owning shard<br/>stats · peer counters · timers"]
    end

    subgraph Fallback["Bounded slow/fallback paths"]
        FB1["ShardTask::TunBatch<br/>missing/Next/unconfirmed/expired"]
        FB2["ShardTask::UdpBatch<br/>no snapshot/decrypt fallback"]
        FB3["Handshake gate/queue<br/>type 1/2/3 datagrams"]
    end

    HDR -->|type 1/2/3| FB3
    HDR -->|fallback/unknown| FB2
    TXCTX -->|no usable session| FB1
    RXL -->|no usable session| FB2
    FB1 --> SH
    FB2 --> SH
    FB3 --> SH
    SH --> SNAP
    SNAP -.-> TXCTX
    SNAP -.-> RXL
    READ -.->|TX parsed TCP| ANAL
    TUNW -.->|RX parsed TCP| ANAL
    TXCTX -.->|TxOffloaded| SH
    RXL -.->|RxOffloaded| SH
    URX --> POOL
    READ --> POOL
    TUNW --> POOL
    POOL --> URX
    POOL --> READ
    POOL --> RXL
```

### TX path

- One TUN reader per opened multiqueue fd reads directly into a pooled buffer
  via `read_tun_direct` (16-byte `TX_HEADROOM` before payload, 32-byte tail
  capacity). Kernel GSO super-packets are split by `split_gso_packet` with
  fused copy/checksum recalculation.
- The reader routes by AllowedIPs (batch-local cache), builds
  `TxItem { packet, start, len }` and feeds `TxContext::prepare_batch` with a
  reused `TxScratch`.
- `prepare_batch` reads the latest `TxSnapshot`, verifies the session epoch is
  `Current`, confirmed and unexpired, reserves a nonce, pads the packet, writes
  the 16-byte transport header at `start - 16` and submits a batched
  `TxEncryptJob` to the TX crypto pool. The TUN reader keeps a bounded number
  of in-flight batches (`WG_TX_PIPELINE_DEPTH`) so reading overlaps encryption.
- TX crypto workers perform in-place AEAD encryption, parse TCP metadata in
  parallel, and return results in submission order. `complete_batch` sends
  them through `SendBatchScratch` (`sendmmsg`/UDP GSO iovecs, no packet copy;
  plain `sendmmsg` fallback) and returns buffers to `PacketPool`.
- Small TX batches are encrypted inline by the submitting reader to avoid
  cross-thread overhead. `TxOffloaded` metadata updates shard peer counters/
  rekey scheduling without encrypting on the shard.
- If no usable current session exists, the shard receives a bounded `TunBatch`
  slow-path task.

### RX path

- UDP readers receive into pooled buffers with `recvmmsg` (`recv_batch_msgs`);
  GRO metadata yields segments sharing one backing buffer.
- Handshake types 1/2/3 go to the handshake gate/shards. Type-4 transport
  datagrams route to an RX lane pinned by `receiver_index`, preserving per-
  session ordering and batching replay updates under one lock.
- RX lanes look up the mutable `RxSnapshot` and submit disjoint GSO segment
  slices to the RX crypto pool for batched parallel in-place AEAD decryption
  (header 16 bytes kept as prefix; padding stripped by length). The lane then
  performs sequential replay checks, copies outer ECN into the inner IP header
  per RFC 6040 (recomputing the IPv4 header checksum), validates source against
  AllowedIPs and dispatches in order to the TUN writer pool. Missing/`Next`/
  unconfirmed/expired sessions fall back by copying the transport segment to
  the owning shard as `ShardTask::UdpBatch`.
- Accepted packets report batched `RxOffloaded` metadata to shards (traffic,
  endpoints, timers, rekey scheduling).
- TUN writers hash inner flows to queues, parse TCP headers for GRO and
  analytics, coalesce TCP/UDP packets into GRO super-packets when `vnet_hdr`
  is available (virtio header + coalesced IP packet), and write via a
  writer-local reusable buffer pool. Non-GRO packets are written directly.
- Analytics workers consume parsed metadata from TX readers and RX writers;
  only fragmented IPv6 packets are sent as raw packets to the shard's
  `AnalyticsShard::observe` reassembler.

### Buffer ownership

`PacketPool` is a bounded free list of cleared `Vec<u8>` buffers retaining
capacity. Fast paths move buffers; they never copy packet payloads.

| Path | Owner while in flight | Layout / view | Return to pool |
|---|---|---|---|
| UDP receive | `RxDatagram { buf, len, gso }` | full datagram; GRO segments are offsets `0, gso, ...` | `RxLanes::send_batch` recycles on full/disconnected queue; fallback copies buffer |
| RX lane → writer | single segment `TunPacket` (`Owned`); GRO multi-segment `Arc<SharedPacket>` | plaintext at `start..start+len` inside original UDP buffer | writer `recycle_into` / `give_batch`; `SharedPacket::drop` returns backing buffer after last reference |
| TUN read → TX | `TxItem { packet, start, len }` | plaintext at `start..start+len`, headroom ≥16, tail ≥32 | `PacketPool::give_one` on drop/fallback; `OutPacket` buffer after send |
| TX send | `OutPacket { buf, start, len }` | full WireGuard datagram at `start..start+len` (header at `start`, plaintext at `start+16`) | TUN reader returns buffers after `SendBatchScratch::send_batch` |
| TUN writer GRO | `TunPacket` inputs; writer-local `buf_pool` holds copied GRO output | writer output = 10-byte virtio header + coalesced IP packet | input buffers recycled after write; output returned to `buf_pool` |

Invariants:

- Session epochs are immutable except for `confirmed` and the atomic send
  counter; snapshots are rebuilt only when `session_version` changes.
- Nonces are allocated only through the shared atomic counter.
- Replay is checked only after successful AEAD authentication; one batch lock
  per session per lane.
- Every fast-path error/fallback/drop recycles owned buffers; shared GRO
  buffers are freed exactly when the last `Arc` drops.
- `TUNSETOFFLOAD` is applied to every TUN queue fd; each queue can deliver GSO
  super-packets. If offload is rejected, the runtime falls back to TCP-only or
  plain TUN mode.

## TCP analytics and IPv6 reassembly

- TX parses TCP metadata in the TUN reader and sends `TcpPacket`s directly to
  analytics workers; shard fallback attaches metadata to `Action::SendDatagram`
  and records analytics after `sendmmsg` succeeds.
- RX parses TCP headers during GRO in writer threads and forwards parsed
  metadata directly; shard fallback records normal TCP metadata and forwards
  IPv6 fragments to `AnalyticsShard::observe`.
- `TcpTracker` tracks handshake states (SYN/SYN-ACK/ACK, including reordered
  handshake packets), FIN/RST lifecycle, flow caps/throttling, idle timeout,
  per-peer and global `TcpStats` (`opened/closed/active/failed`) and per-peer
  traffic counters.
- IPv6 fragment reassembly is analytics-only and bounded per shard/engine:
  64 entries, 512 KiB buffered bytes, 256 fragments/datagram, 65,535-byte
  payload and 30 s timeout. Fragments are keyed by `(peer, src, dst, id)`;
  duplicates are ignored without extending lifetime; overlaps/conflicts
  invalidate the partial datagram. Forwarding/delivery is never altered.

## UAPI, persistence and wg-quick mode

### UAPI transactions

`runtime/uapi/parser.rs` parses `set=1` lines into a pure `UapiSetRequest`.
`UapiContext::handle_set` serializes operations (`op_lock`) and:

1. applies global controls (`private_key`, `listen_port`, `fwmark`) through the
   event-loop control channel, rolling back earlier controls if a later step
   fails;
2. stages peer changes against a cloned `DynamicState` (validation, route
   ownership, duplicate prefix transfers);
3. enqueues `AddPeer`/`UpdatePeer`/`RemovePeer` tasks to owning shards and
   waits on shard `Barrier`s with deadlines;
4. commits state/metrics/analytics and writes the dynamic peer delta
   atomically; on any task/barrier failure sends inverse tasks and restores
   control state.

```mermaid
sequenceDiagram
    participant W as wg / wg-quick
    participant U as UAPI connection handler
    participant P as parse_set_lines
    participant C as UapiContext::handle_set
    participant E as event_loop
    participant S as owning shard workers
    participant D as DynamicState / metrics / persistence

    W->>U: set=1 request<br/>peer/global lines
    U->>P: parse request (size + line bounds)
    alt parse error
        P-->>U: error
        U-->>W: errno=-1 + error
    else valid request
        P-->>U: UapiSetRequest
        U->>C: handle_set(request)
        C->>C: lock op_lock<br/>clone DynamicState<br/>validate peers/routes
        C->>E: RuntimeControl (private_key/listen_port/fwmark)
        E-->>C: applied or error (rollback earlier controls)
        C->>S: ShardTask Add/Update/RemovePeer
        S-->>C: Barrier ack (bounded deadline)
        alt all shard changes acknowledged
            C->>D: commit state, metrics, analytics, atomic peer delta
            C-->>U: errno=0
            U-->>W: errno=0
        else task or barrier failure
            C->>S: inverse ShardTask on changed shards
            C->>E: rollback control changes
            C-->>U: errno=-1 + error
            U-->>W: errno=-1
        end
    end
```

`get=1` returns private key (hex), actual listen port, fwmark and per-peer
fields (PSK, endpoint, allowed IPs, keepalive, handshake time, rx/tx bytes).
Requests are bounded to 128 MiB / 4M lines with a 30 s connection deadline;
unknown device keys and `protocol_version` != 1 are rejected; per-peer
`update_only=true` updates existing peers and skips missing peers. The
socket is mode `0600`; newly created parent directory mode `0700`.

### Peer persistence

When enabled, dynamic peer deltas (removals, overrides/additions relative to
startup config) are stored per TUN as
`$WG_STATE_DIR/<sanitized-tun>.<netns-inode>.peers` (default
`/var/lib/wg-road`). Files are atomic (`create_new` temp + fsync + rename +
dir fsync), mode `0600`, inside a `0700` directory owned by the daemon; symlink
targets and insecure modes are rejected. Corrupt/insecure files are logged and
ignored at startup with fallback to configured peers. Startup merges the
delta over config peers and re-initializes the analytics registry.

### wg-quick interface mode

`wg-road <interface> [--foreground] [--uapi PATH] [--workers N]` implements
the standard userspace WireGuard contract used by `wg-quick`:

- creates TUN + UAPI socket `/run/wireguard/<iface>.sock` (override dir with
  `WG_UAPI_DIR` or full path with `--uapi`), with no required CLI peers/key;
- daemonizes by default and returns only after TUN + UAPI are ready through a
  readiness pipe; startup errors are propagated synchronously; use
  `--foreground`/`WG_ROAD_FOREGROUND=1` for logs;
- leaves Address/MTU/routes/DNS/hooks to `wg-quick`;
- supports dynamic UAPI `private_key` (flushes sessions/queues/handshakes;
  all-zero clears identity), `listen_port` (rebinds `SO_REUSEPORT` sockets and
  readers, keeping old sockets on bind failure), `fwmark` (`SO_MARK` on all UDP
  sockets); changes are serialized/rolled back with the enclosing transaction;
- stops on SIGTERM/SIGINT or TUN deletion, joins workers and removes the UAPI
  socket; stale sockets from dead processes are reclaimed on next start.

## Network guard, rollback and reconciliation

`NetworkGuard` owns all host network mutations. Link/address/route operations
use structured `RouteSpec` and a `NetworkBackend` trait: `NetlinkBackend`
(default, synchronous rtnetlink with message bounds checks and 10 s
deadlines), `SystemBackend` CLI fallback (`ip`), and `FakeBackend` for
fault-injection tests. NAT (`nft`) and DNS (`resolvectl`) remain CLI/system
operations via trusted absolute helper paths (no `PATH` fallback, 10 s
timeouts, interface name validation before nft interpolation).

```mermaid
stateDiagram-v2
    [*] --> Inspect: startup NetworkGuard.apply
    Inspect --> Reconcile: stale state file exists
    Inspect --> Apply: no stale state
    Reconcile --> Apply: cleanup complete: nft, forwarding, routes, DNS, endpoint routes
    Reconcile --> Failed: restore error, state preserved for retry
    Apply --> Apply: append RollbackStep and write state file
    Apply --> Active: all mutations succeeded
    Apply --> Rollback: mutation error
    Active --> Cleanup: SIGTERM / SIGINT / error / TUN delete
    Cleanup --> Rollback
    Rollback --> Removed: journal replayed, state file removed
    Rollback --> Retained: rollback error, failed steps preserved
    Retained --> Inspect: next startup retries stale state
    Removed --> [*]
    Failed --> [*]
```

State file: `/run/wg-rs-netns-<netns-inode>/wg-rs-net-state-<tun>` with a
global state lock and per-TUN lock/helper socket in the same directory;
runtime directories must be real directories owned by the effective uid, mode
`0700`, and lock/state files open with `O_NOFOLLOW`. State records PID +
process start time (PID-reuse protection), original/fallback IPv4/IPv6 default
routes, endpoint host routes, DNS mode/backup, forwarding sysctls, owned
nftables flags and ordering. Structured `*_attrs` route fields are preferred;
legacy text fields remain readable/writable for compatibility.

Reconciliation on startup (stale owner dead) cleans:

1. owned nftables tables (`ip`/`ip6` `wg_rs_nat_<tun>`/`wg_rs_nat6_<tun>`);
2. forwarding sysctls unless another active gateway owns forwarding;
3. IPv4/IPv6 default routes (restore newest remaining redirect owner or
   original/fallback) and endpoint host routes not used by another live state;
4. `resolvectl revert` or restore `/etc/resolv.conf` backup (chaining backups
   across stacked DNS instances);
5. removes the state file only if all required restoration steps succeeded;
   on partial failure the state is preserved for retry.

Behaviors:

- `--redirect-gateway` replaces default routes with `dev <tun>` while
  preserving endpoint host routes through the original gateway/device, for v4
  and (with `--address6`) v6. `--gateway` enables forwarding and installs
  nftables masquerade rules using the overlay subnet from `--address` and an
  egress interface discovered from the default route (excluding TUN/`wg*`).
- `--dns IP` uses `resolvectl dns/domain` when systemd-resolved is active;
  otherwise backs up `/etc/resolv.conf` to the runtime dir and replaces it.
- Multiple instances with different TUN names are independent; shared
  default routes, DNS, forwarding and endpoint routes are restored/removed
  only when no other live instance uses them, in either stop order.
- Gateway/redirect cleanup runs on SIGTERM/SIGINT or runtime error, not on
  SIGKILL; crash leftovers are handled by startup reconciliation.

## CLIs, C ABI, REST and logging

### Rust and C CLIs

`wg-road-cli`/`wg-road-srv` accept single-peer options or `--config FILE`
(multi-peer INI; config cannot be mixed with other tunnel options except
REST/token/stats/help). `wg-road` is the `wg-quick` interface entrypoint.
`cli-c` provides thin C CLIs (`wg-road-c-cli`, `wg-road-c-srv`) over the C ABI and
a libmicrohttpd REST wrapper; `cli-c/src/loadgen.c` is an epoll load generator.

Key CLI behaviors: endpoint hostnames resolved via system resolver (IPv4
preferred), config/token files must be mode `0600`, non-loopback REST requires
`--rest-allow-non-loopback`, automatic under-load protection enabled by default
(`--no-auto-under-load` to disable), `--stats` prints aggregated JSON stats on
exit.

### C ABI

`core-rs/include/wg_road.h` defines ABI v1 (`WG_C_API_VERSION`):

- key helpers `wg_generate_keypair`, `wg_public_key`;
- context lifecycle `wg_ctx_new`, `wg_ctx_new_from_file`, `wg_ctx_free`,
  `wg_ctx_start`, `wg_ctx_stop`, `wg_ctx_is_finished`, `wg_ctx_is_secondary`,
  `wg_ctx_is_ready`;
- stats `wg_ctx_stats`;
- analytics `wg_ctx_analytics_json`, `wg_ctx_analytics_json_page`,
  `wg_ctx_prometheus`;
- thread-local `wg_last_error()`; pointer/buffer validation, panic catching
  across FFI and documented lifetime/threading contracts.

### REST and Prometheus

`--rest IP:PORT` (loopback by default) exposes:

- `GET /health` -> `{"status":"ok"}`;
- `GET /ready` -> 200 `{"status":"ready"}` or 503 when stopping/panicked;
- `GET /analytics` (and `/metrics`) -> paginated JSON (`offset`, `limit`
  capped at 10000, optional `peer=ID`);
- `GET /prometheus` -> Prometheus text (global TCP/traffic/handshake/drop/
  cookie counters, `wg_ready`, per-peer counters);
- other routes 404, other methods 405.

A non-empty token is mandatory whenever REST is enabled: from
`--rest-token-file PATH` (0600), `WG_REST_TOKEN_FILE`, `WG_REST_TOKEN` or
`--rest-token`; clients send `Authorization: Bearer TOKEN` or
`X-API-Key: TOKEN` (constant-time comparison). Rust REST server uses a
non-blocking accept thread with bounded pending/queue limits (up to 1024
pending slow clients), 8 response workers and per-IP rate limiting; C server
relies on libmicrohttpd limits. Neither terminates TLS.

### Logging

Structured stderr events (`runtime_start`, `runtime_stop`,
`handshake_completed`, `packets_dropped`, UAPI failures, cleanup failures,
rate-limited repeats). `WG_LOG_JSON=1` emits JSON lines;
`WG_LOG_LEVEL=error|warn|info|debug` filters (default `info`). `--stats` prints
final JSON counters to stderr. Log rotation/output destination is delegated to
journald/host logrotate.

## Runtime tuning

Optional environment variables tune data-plane worker pools. Defaults are
used when unset; invalid values are ignored/clamped; none are required.

| Variable | Default | Meaning |
|---|---|---|
| `WG_RX_LANES` | `1` | RX fast-path lanes (max `min(workers,4)`); `0` disables RX lanes and routes type-4 traffic via shards |
| `WG_RX_BATCH` | `256` | Target transport packets per RX lane batch (`16..=1024`) |
| `WG_TUN_QUEUES` | `workers` | TUN multiqueue fds opened (`1..=workers`) |
| `WG_WRITER_THREADS` | `workers` | TUN writer/GRO threads (`1..=workers`) |
| `WG_TX_CRYPTO_THREADS` | `workers` | TX fast-path crypto workers (`1..=workers`) |
| `WG_RX_CRYPTO_THREADS` | `workers` | RX fast-path crypto workers (`1..=workers`) |
| `WG_CRYPTO_MIN_BATCH` | `8` | Minimum batch size for parallel fast-path crypto; smaller batches run inline |
| `WG_TX_PIPELINE_DEPTH` | `4` | Maximum in-flight TX batches per TUN reader (`1..=16`) |
| `WG_DISABLE_PARALLEL_CRYPTO` | unset | `1` disables fast-path crypto worker pools (inline only, for diagnostics/benchmarks) |
| `WG_CRYPTO_THREADS` | `min(workers,2)` | Fallback shard crypto-pool threads |
| `WG_HANDSHAKE_WORKERS` | `min(workers,2)` | Handshake preprocessing workers |
| `WG_DISABLE_TCP_ANALYTICS` | unset | `1` disables TCP connection analytics/TX parsing |

Parsing/defaults live in `core-rs/src/runtime/workers/tuning.rs`. Systemd units
use `WG_RUNTIME_DIR=/run/wg-road` and `RUNTIME_DIRECTORY`; `WG_STATE_DIR`
overrides persistent peer-dir state; `WG_UAPI_DIR` overrides the wg-quick UAPI
socket directory.

## Concurrency, limits and failure handling

- Shard workers own mutable engine state; data-plane threads read immutable
  snapshots and use `AtomicU64` nonce/queue/drop counters; shared key epochs
  avoid per-packet locking/zeroization.
- Per-session RX pinning + batched replay updates preserve ordering without
  cross-lane replay contention; fallback paths are bounded `ShardTask` queues.
- Bounded limits: worker count 1..=64 (default CPUs clamped 1..=8), UAPI request
  size/time, REST pending/queue/rate limits, TCP tracker flow caps/throttling,
  IPv6 reassembly caps, packet pool and analytics channels with inline fallback.
- Fail-closed behavior: OS RNG failure returns errors, missing/invalid config
  or token permissions reject startup, untrusted network paths fail closed,
  network state is preserved on rollback/reconcile failure, and worker panics
  clear readiness and propagate failure.
- Threads are joined on shutdown; resources (TUN/UDP fds, locked files, UAPI
  and helper sockets, state files) have clear owners and cleanup paths.

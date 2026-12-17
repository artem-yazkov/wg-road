# Performance methodology and budget

This document defines the reproducible wg-road performance suite, the data-path
allocation budget and the regression policy. Results are hardware- and
kernel-dependent; record the environment with every run.

## Data-path design budget

After the optimization pass:

- **RX path:** `recvmmsg` fills reusable 64 KiB buffers; only `(source,
  buffer_index, length)` metadata is returned. One owned `Vec<u8>` is copied
  into the shard task, then `Session::decrypt_in_place` authenticates and
  decrypts the packet in place (header, ciphertext and tag in the same buffer),
  strips padding with `copy_within` and moves the resulting packet into
  `Action::DeliverPacket` without another full-packet copy.
- **TX path:** `Session::encrypt_into` writes header + padded plaintext + tag
  into one output buffer and encrypts in place; `Action::SendDatagram` carries
  only length + optional parsed/reassembled `TcpPacket` metadata, not a
  plaintext copy. IPv6 fragment reassembly is analytics-only and allocates
  only when fragments are actually received (bounded per shard/engine); the
  normal unfragmented packet path stays allocation-free.
- **Batching:** UDP `recvmmsg`/`sendmmsg` use reused scratch structs
  (`RecvBatchScratch`, `SendBatchScratch`) and reusable per-shard batch
  vectors; UDP receive buffers are allocated once per reader thread.
- **Allocation budget:** with preallocated/reused buffers, a transport
  encrypt/decrypt pair must perform **0 heap allocations** per packet. This is
  enforced by `core-rs/tests/allocation_path.rs` using a counting global
  allocator; IPv6 analytics fragment reassembly is outside this hot path and
  bounded separately (64 entries / 512 KiB per reassembler). The owned cross-thread task/action buffer itself is the only
  packet buffer allocation where ownership transfer is required.

## Microbenchmarks (Criterion)

```sh
cargo bench -p core-rs --bench core
```

Benchmarks include:

- `route_lookup_100k_peers` — LPM route table lookup;
- `handshake_initiation`, `handshake_full_roundtrip` — Noise_IKpsk2;
- `transport_encrypt_1420` / `transport_encrypt_1420_into_reused` — allocating
  wrapper vs single-buffer in-place path;
- `transport_decrypt_1420` / `transport_decrypt_1420_in_place` — allocating
  wrapper vs in-place decrypt;
- `analytics_page_1000_of_100k_peers` — paginated analytics JSON.

### Reference run (local development host, 2026-12-16)

Host-dependent; use only as an order-of-magnitude sanity check. Environment:
Linux x86_64, Rust 1.86, Docker 29.10.1, `--warm-up-time 0.3
--measurement-time 1 --sample-size 10`.

| Benchmark | Median |
|---|---:|
| `route_lookup_100k_peers` | ~101 ns |
| `handshake_initiation` | ~145 µs |
| `handshake_full_roundtrip` | ~561 µs |
| `transport_encrypt_1420` | ~2.72 µs |
| `transport_encrypt_1420_into_reused` | ~2.51 µs |
| `transport_decrypt_1420` | ~2.82 µs |
| `transport_decrypt_1420_in_place` | ~3.01 µs |
| `analytics_page_1000_of_100k_peers` | ~441 µs |

The in-place decrypt benchmark intentionally includes the final
`copy_within`/truncate needed to hand a packet to `write_tun`; the primary win
is eliminating per-packet plaintext allocations, enforced by the allocation
test rather than solely by wall-clock timing.

## Reproducible suite and regression gate

```sh
# Microbenchmarks + optional baseline regression check + iperf3 matrix
BENCH_TIME=2 BENCH_DURATION=3 BENCH_STREAMS=4 bash harness/scripts/bench-compare.sh

# Save the current Criterion medians as the regression baseline
BENCH_SAVE_BASELINE=1 bash harness/scripts/bench-compare.sh

# Later runs fail if any benchmark regresses >10% vs bench-results/baseline.json
BENCH_MAX_REGRESSION_PCT=10 bash harness/scripts/bench-compare.sh
```

Outputs are written under `bench-results/`:

- `criterion.txt` — raw Criterion output;
- `criterion.json` — parsed medians (ns);
- `iperf3-wg-road.csv` — Rust/C/kernel pair throughput matrix via
  `bench-interop.sh`;
- `iperf3-reference-with-header.csv` — optional reference comparison.

### Comparison with wireguard-go and boringtun

`bench-compare.sh` can run the same two-container iperf3 setup against standard
userspace implementations when their binaries are available:

```sh
WIREGUARD_GO_BIN=/path/to/wireguard-go \
BORINGTUN_BIN=/path/to/boringtun-cli \
BENCH_DURATION=3 BENCH_STREAMS=4 bash harness/scripts/bench-compare.sh
```

`bench-reference.sh` boots each implementation inside two Docker containers on
a private underlay bridge, configures TUN + UAPI with `wg setconf`, and runs
`iperf3` through the tunnel with MTU 1420. Build reference binaries from
`reference/wireguard-go` (Go) and `reference/boringtun` (Rust) or use distro
packages; keep CPU/kernel/Docker/MTU and `-P` stream count identical for valid
comparisons.

## Local end-to-end sanity check (2026-12-16)

Short Docker-hosted iperf3 run (MTU 1420, 4 streams, 3 s) with the scripts
above:

| Implementation | Throughput |
|---|---:|
| wg-road Rust↔Rust | ~0.79 Gbps |
| wg-road kernel-kernel | ~1.78 Gbps |
| wireguard-go (reference container pair) | ~5.43 Gbps |

This is a short local run on shared Docker networking, not a release claim, but
it records the remaining gap against `wireguard-go`; the allocation/copy
optimizations are in place and longer profiling on target hardware is the next
step.

## Data-path optimization pass (2026-12-17)

Implemented:

- full TUN `IFF_VNET_HDR` + `TUNSETOFFLOAD` (`CSUM|TSO4|TSO6|USO4|USO6`,
  falling back to TCP offloads or plain TUN when rejected): virtio GSO read
  splitting with per-segment checksum recalculation, inbound TCP and UDP GRO
  coalescing on TUN writes with persistent GRO tables (reused across writer
  batches);
- UDP GSO send coalescing with zero-copy multi-iovec `sendmsg` (`UDP_SEGMENT`,
  automatic fallback) and UDP GRO receive splitting (`UDP_GRO` cmsg);
- batched reader-to-shard packets, larger batching windows, and asynchronous
  shard crypto pipeline: preparation of the next batch is overlapped with
  crypto of the previous batch (`CryptoBatch` handles, RX/TX jobs combined);
- parallel AEAD crypto worker pool using shared key epochs (`Arc<Zeroizing<Key32>>`)
  — no per-packet key copy/zeroization; nonce/replay/timer state stays on the
  owning shard;
- parallel per-flow TUN writer pool across TUN multiqueue fds with batched
  writer queues, zero-copy decrypt offset delivery (`(Vec, start, len)` without
  `copy_within`) and reusable TX buffers;
- router-state read-lock caching per batch and `WG_DISABLE_TCP_ANALYTICS=1`
  to skip per-packet TCP flow tracking;
- structured `tun_offload` log event (`vnet_hdr`, queue count) and UDP GSO/GRO
  unit test verifying coalescing/splitting.

Measurements on the same host (note: host load varied significantly; compare
numbers from the same back-to-back run). Gateway matrix (`BENCH_DURATION=3
BENCH_STREAMS=4`): `wg-road` rust-rust improved from ~0.84 to ~3.0 Gbps;
`wireguard-go` reference ~5.3-6.2 Gbps; `boringtun` ~0.75-0.82 Gbps.

Fair direct-bridge comparison (`bench-reference.sh`, same two-container
topology, `BENCH_DURATION=5 BENCH_STREAMS=4`, back-to-back):

| Implementation | Gbps |
|---|---:|
| `wg-road` (glibc build) | 3.214 |
| `wireguard-go` | 5.406 |
| `boringtun` | 0.770 |
| `wg-road` (static musl build) | 1.880 |

The direct gap to `wireguard-go` is ~1.7x in this run (earlier low-load runs
measured ~4.1 vs ~6.2 Gbps, ~1.5x); `wg-road` remains ~4-5x faster than
`boringtun`. TCP analytics disablement measured 2.64 -> 3.19 Gbps in a
back-to-back gateway pair (~20% under load). The remaining gap is mainly
shard-side orchestration/allocation overhead and the musl allocator path;
static musl binaries are still noticeably slower than glibc builds.

## Follow-up allocation and shard offload pass (2026-12-17)

- writer-local reusable buffer pool for TUN plain/GRO writes (no per-packet
  `Vec` allocation in GRO/plain write path);
- per-shard analytics worker thread fed by bounded batched channels, so TCP
  flow tracking/locking no longer runs on the packet shard (inline fallback on
  queue overflow);
- deferred timer rescheduling: per-packet `schedule_peer` on the transport fast
  path replaced by dirty-peer marks flushed once per crypto batch;
- shared key-epoch (`Arc<Zeroizing<Key32>>`) and zero-copy multi-iovec UDP GSO
  from the previous pass retained.

Latest clean back-to-back direct-bridge run (`BENCH_DURATION=5
BENCH_STREAMS=4`, glibc build): `wg-road` 3.561 Gbps, `wireguard-go` 6.349 Gbps,
`boringtun` 0.746 Gbps; gateway rust-rust 3.007 Gbps. Throughput still varies
with host load; remaining known hot spots are TUN/UDP reader allocations,
per-packet session/route lookup and crypto-batch channel overhead.

## Performance budget / acceptance policy

1. **Allocations:** `allocation_path` test must report 0 allocations per
   transport encrypt/decrypt pair with reused buffers.
2. **Microbenchmark regression:** Criterion medians vs saved baseline must not
   regress more than `BENCH_MAX_REGRESSION_PCT` (default 10%).
3. **End-to-end:** on the same host, wg-road Rust↔Rust throughput should stay
   within 2× of wireguard-go/boringtun in the same iperf3 setup; any larger gap
   requires profiling and an explicit release note.
4. **Multi-shard scaling:** `--workers 1` vs `--workers N` should scale
   without unexpected degradation; record CPU/RSS alongside throughput.
5. **Correctness:** conformance/gateway/interop suites, per-peer traffic/TCP
   analytics and counters must remain unchanged after data-path changes.

Record for each benchmark release: commit hash, date, kernel, CPU model,
Rust/Docker versions, MTU, worker/stream counts and raw command output.

## Data-plane fast-path pass (2026-12-17)

- **Zero-copy I/O buffers**: UDP reader receives directly into pooled buffers
  (with shared backing for GRO segments), TUN reader reads directly into pooled
  buffers at a headroom offset, and the writer recycles buffers back into the
  shared pool.
- **Offloaded analytics**: RX writer threads parse TCP headers while doing GRO
  and forward parsed `TcpPacket`s directly to analytics workers; TX analytics
  bypasses the shard event path. Analytics maps use a small fast hasher.
- **Session-pinned RX lanes** with batched, O(1)-ring replay window updates
  (no cross-lane replay contention; `WG_RX_LANES` still allows 2-4 lanes).
- **Inline TX fast path**: TUN reader threads split GSO, encrypt in place and
  send UDP GSO directly (separate TX lane and UDP batcher threads removed);
  split GSO checksums are fused with copying.
- **TUN multiqueue offload fix**: `TUNSETOFFLOAD` is now applied to every extra
  TUN queue fd, so GSO super-packets are received on all queues.
- **RX writer**: GRO flow maps switched to a fast hasher; redundant per-packet
  TCP/UDP checksum validation removed; direct ACK/non-GRO writes skip GRO-table
  work.

Back-to-back direct-bridge comparison (`BENCH_DURATION=5 BENCH_STREAMS=4`,
glibc build, 6 reps, host load average ~3.6):

| Implementation | Mean Gbps | Range Gbps |
|---|---:|---:|
| `wg-road` | 6.509 | 6.235 - 6.803 |
| `wireguard-go` | 5.774 | 5.477 - 6.013 |

This puts `wg-road` ahead of `wireguard-go` on the same host (about 1.13x), up
from ~3.6 Gbps before the RX/TX fast-path work.

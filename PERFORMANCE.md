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

- full TUN `IFF_VNET_HDR` + `TUNSETOFFLOAD` (`CSUM|TSO4|TSO6`):
  virtio GSO read splitting with per-segment IPv4/TCP checksum recalculation
  and inbound TCP GRO coalescing on TUN writes (multi-segment checksum
  offload); automatic fallback to plain TUN mode if the kernel rejects
  `TUNSETOFFLOAD`;
- UDP GSO send coalescing (`UDP_SEGMENT`, automatic fallback when unsupported)
  and UDP GRO receive splitting (`UDP_GRO` cmsg), plus larger `recvmmsg` batches;
- batched reader-to-shard packets (TUN read batches up to 64, UDP batches) and
  shard-side batching/coalescing (64-packet window) that combines RX/TX crypto
  work into one parallel pool batch;
- parallel AEAD crypto worker pool: nonce allocation, replay and timer state stay
  on the owning shard, while encrypt/decrypt runs on a shared worker pool across
  CPUs;
- parallel per-flow TUN writer pool across TUN multiqueue fds with batched
  writer queues and GRO coalescing (preserves per-flow packet ordering);
- zero-copy decrypt offset path (WireGuard transport header remains as a prefix;
  the runtime reads/writes the plaintext slice without `copy_within`), reusable
  TX buffers and router-state read-lock caching per batch;
- runtime switch `WG_DISABLE_TCP_ANALYTICS=1` to skip per-packet TCP flow
  parsing when only traffic/handshake counters are needed;
- structured `tun_offload` log event reporting `vnet_hdr` and queue count.

Measurements on the same host (`BENCH_DURATION=3 BENCH_STREAMS=4`, quick
Criterion settings), with `wireguard-go` and `boringtun` built from `reference/`:

| Implementation / pair | Gbps |
|---|---:|
| `wg-road` rust-rust (gateway matrix) | 3.025 (0.839 before) |
| `wg-road` rust-kernel | 2.940 |
| `wg-road` kernel-rust | 2.329 |
| `wg-road` kernel-kernel | 1.959 |
| `wireguard-go` | 6.175 |
| `boringtun` | 0.820 |

Fair direct-bridge comparison (`bench-reference.sh`, same two-container
topology, `BENCH_DURATION=5 BENCH_STREAMS=4`):

| Implementation | Gbps |
|---|---:|
| `wg-road` (glibc build) | 4.112 |
| `wireguard-go` | 6.334 |
| `boringtun` | 0.806 |

The remaining gap to `wireguard-go` in the same topology is ~1.5x (down from
~7x), while `wg-road` is ~5x faster than `boringtun`. Note: the static musl
binary measured ~2.3 Gbps in the direct test (musl allocator/threading path),
so release/benchmark numbers should compare glibc builds or optimize the musl
allocator path separately. UDP GSO/GRO activation was verified by the unit test
`batch_udp_gso_gro_preserves_all_datagrams` (4 sent packets arrive as 1 GRO
message and are split back to 4 correct datagrams).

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

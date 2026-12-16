# ADR-0005: Bounded IPv6 fragment reassembly for TCP analytics

## Status
Accepted.

## Context
TCP analytics previously parsed only unfragmented IPv6 packets or atomic
fragments; a fragmented TCP header (or an extension header split between
fragments) was invisible, so connection counters could miss connections. Full
reassembly must not weaken the DoS posture or change packet forwarding.

## Decision
- Add `Ipv6FragmentReassembler` in `core-rs/src/tcp.rs`, used only for
  analytics:
  - `Engine` reassembles outgoing plaintext fragments per shard and attaches
    completed `TcpPacket` metadata to the action for the completing datagram;
  - `AnalyticsShard::observe` reassembles received fragments from the shard
    worker;
  - `Analytics` and `TcpTracker` use the same reassembler for library callers.
- Key entries by `(peer, src, dst, fragment identification)`, allow
  out-of-order fragments, validate non-last fragment alignment (multiple of 8
  bytes), reject non-TCP/non-reassemblable next headers, and require matching
  final lengths.
- Ignore exact duplicates without refreshing lifetime. Invalidate and drop the
  whole datagram on overlaps, conflicting lengths/next headers, fragment-count
  overflow or payload-size overflow.
- Enforce hard caps per reassembler: 64 concurrent datagrams, 512 KiB buffered
  bytes, 256 fragments per datagram, 65,535-byte reassembled payload and a
  30 s incomplete-datagram timeout. Evict the oldest entry when a new entry
  needs room; expire entries on fragment arrival and periodic ticks. Drop
  peer/key state on peer removal/key rotation.
- Reassembly never feeds into forwarding/delivery; forwarding continues to use
  the original inner packets.

## Consequences
TCP analytics counts connections whose TCP/extension headers are split across
IPv6 fragments, with predictable memory and CPU bounds and tests covering
limits, overlaps, duplicates, timeouts and per-peer isolation. IPv4 fragment
reassembly and forwarding-level reassembly remain out of scope.

# Audit inventory: unsafe blocks and FFI contracts

Inventory for the independent security review. It covers every `unsafe` block
in production Rust sources (`core-rs/src`, `cli-rs/src`) and the C ABI/FFI
boundary (`core-rs/include/wg.h`, `core-rs/src/ffi.rs`, `cli-c`). Line numbers
are approximate as of this commit; function names are the stable reference.
Re-generate the raw list with:

```sh
grep -rn 'unsafe' core-rs/src cli-rs/src | sort
```

## 1. C ABI (`core-rs/include/wg.h`, `core-rs/src/ffi.rs`)

ABI version is `WG_C_API_VERSION = 1`; `wg_config` and `wg_stats` layouts must
not change without bumping the ABI version. The Rust context is protected by a
`Mutex`; calls are internally synchronized, but `wg_ctx_free` must not run
concurrently with another call on the same context.

Functions requiring caller-side pointer/length contracts (all `unsafe`):

- `ffi.rs:178 wg_generate_keypair(priv_b64, pub_b64)` — optional writable
  buffers of >= 45 bytes each; on RNG failure writes empty strings and sets
  `wg_last_error()`.
- `ffi.rs:201 wg_public_key(priv_b64, pub_b64)` — `priv_b64` NUL-terminated
  string, `pub_b64` >= 45 writable bytes; returns 0/-1.
- `ffi.rs:237 wg_ctx_new(cfg)` — `cfg` valid `WgConfig` or NULL; all string
  fields NUL-terminated UTF-8 or NULL, valid during call.
- `ffi.rs:371 wg_ctx_new_from_file(path, rest_buf, rest_buf_len)` — path valid
  NUL-terminated string; `rest_buf` NULL or writable `rest_buf_len` bytes.
- `ffi.rs:413 wg_ctx_free(ctx)` — NULL or pointer from constructors, not freed
  concurrently/again.
- `ffi.rs:434 wg_ctx_start(ctx)` — NULL or live context pointer.
- `ffi.rs:469 wg_ctx_stop(ctx)` — NULL or live context pointer.
- `ffi.rs:504 wg_ctx_is_finished(ctx)` — NULL or live context pointer.
- `ffi.rs:530 wg_ctx_is_secondary(ctx)` — NULL or live context pointer.
- `ffi.rs:549 wg_ctx_is_ready(ctx)` — NULL or live context pointer.
- `ffi.rs:569 wg_ctx_stats(ctx, out)` — live context pointer; `out` writable
  `WgStats`; returns 0/-1.
- `ffi.rs:651 wg_ctx_analytics_json(ctx, buf, buf_len)` — live context; buf
  writable `buf_len` bytes; returns -1 on NULL/small buffer.
- `ffi.rs:691 wg_ctx_analytics_json_page(ctx, offset, limit, peer_filter, buf,
  buf_len)` — same buffer contract; `peer_filter < 0` means all peers.
- `ffi.rs:740 wg_ctx_prometheus(ctx, buf, buf_len)` — same buffer contract.
- `ffi.rs` also exports safe-signature symbols `wg_abi_version()`,
  `wg_version()` (static pointer) and `wg_last_error()` (thread-local pointer
  valid until next FFI call on that thread).

Internal `unsafe` helpers in `ffi.rs`:

- `ffi.rs:35 cstr_required(p, name)` — validates non-NULL C string and UTF-8.
- `ffi.rs:45 cstr_optional(p, name)` — maps NULL/empty to `None`.
- `ffi.rs:222 write_c_string(dst, s)` — writes `s` + NUL into caller buffer;
  callers must ensure capacity (`wg_*` documented 45 bytes / explicit sizes).
- `ffi.rs:590 write_analytics_buffer(json, buf, buf_len)` — bounds-checks
  `bytes.len() + 1 <= buf_len`, writes NUL terminator.

C-side callers/FFI assumptions:

- `cli-c/src/common.c` uses `wg_ctx*` only with documented lifetimes; MHD
  daemon is stopped before `wg_ctx_stop`/`wg_ctx_free`; token buffers are
  zeroized with `secure_zero`; MHD callback context (`rest_ctx`) lives until
  `MHD_stop_daemon`.
- `cli-c/test_api.c` and `cli-c/test_rest.c` exercise ABI/NULL/error contracts;
  `test_rest.c` includes `common.c` directly for sanitizer testing.

## 2. Linux raw I/O (`core-rs/src/runtime/io.rs`)

Each `unsafe` block wraps a libc syscall/FFI with raw fds, pointers or struct
layouts:

- `io.rs:26,44,60,67,70,78` (`open_tun_with_flags`, `write_tun`) — open/close
  `/dev/net/tun`, `TUNSETIFF` `IfReq` layout (40 bytes, name <= IFNAMSIZ-1),
  nonblocking `write` with checked buffer length; fd closed on error.
- `io.rs:96,107,139,141,144,149` (`bind_udp_reuseport`) — `socket`,
  `setsockopt` with `int`/`c_int` size, `sockaddr_storage` zeroing, bind
  length/pointer, raw fd closed on bind failure, ownership transferred via
  `UdpSocket::from_raw_fd`.
- `io.rs:153,163,174` (`sockaddr_to_libc`) — zeroing storage and writing
  IPv4/IPv6 sockaddr fields; returns matching `socklen_t`.
- `io.rs:192,195,200,203` (`libc_to_sockaddr`) — family/length checks before
  reading sockaddr fields; network-byte-order conversions.
- `io.rs:244,249,256` (`recv_batch_into`) — `mmsghdr`/iovec/sockaddr
  initialization and `recvmmsg` into reusable scratch/buffers; buffers/addresses
  live for call duration.
- `io.rs:292,304,318` (`SendBatchScratch::send_batch`) — sockaddr/iovec/mmsghdr
  setup and `sendmmsg` using reusable scratch storage; batch elements live for
  call duration; partial send count returned.

## 3. Runtime threads, UAPI, network guard, CLI

- `core-rs/src/runtime/workers/readers.rs:93,202,218,362,453,487`
  (`udp_reader_loop`, `tun_reader_loop`, `spawn_helper_server`,
  `run_secondary_loop`) — `poll`/`read` on raw fds with valid buffer lengths.
- `workers/control.rs:87` (`apply_fwmark_to_sockets`) — `setsockopt(SOL_SOCKET,
  SO_MARK)` on validated UDP sockets with pointer/length to a `u32`; return
  value checked and surfaced as an error.
- `core-rs/src/runtime/uapi/mod.rs:807` (`spawn_uapi`) — `poll` on UAPI
  listener fd.
- `uapi/persist.rs:186,384` (`PersistentPeers::load`, `write_atomic`) —
  `geteuid` for state-directory ownership checks.
- `core-rs/src/runtime/network/mod.rs:71` (`acquire_lock_io`) — `flock` on
  valid fd with `LOCK_EX`/`LOCK_NB`.
- `core-rs/src/runtime/network/netlink.rs:56` (`wait_readable`) — `poll` on the
  rtnetlink socket fd with a stack `pollfd`, bounded remaining timeout clamped
  to `i32::MAX` ms, deadline enforced in the caller's 10 s request loop, EINTR
  retried; netlink response lengths/offsets are bounds-checked before parsing.
- `network/commands.rs:104,125` (`run_with_timeout`) —
  `kill(-pid, SIGKILL)` targets the process group created with
  `process_group(0)` on timeout/wait error.
- `core-rs/src/runtime/paths.rs:62` (`validate_runtime_dir_at`) — `geteuid` for
  runtime-directory ownership check.
- `cli-rs/src/lib.rs:970` (`install_signal_handlers`, used by `run` and
  `run_interface`) — `signal(SIGINT/SIGTERM[/SIGHUP])` stores into an atomic
  stop flag / ignores SIGHUP in daemon child; signal handler is
  async-signal-safe.
- `cli-rs/src/lib.rs:758` (`serve_rest`) — `poll` on listener/pending socket
  fds with checked return value.
- `cli-rs/src/lib.rs:1079` (`write_all_fd`) — `write` to a valid pipe fd with
  Rust slice pointer/length, EINTR retried and short writes looped.
- `cli-rs/src/lib.rs:1097,1164` (`read_one_fd`, `run_interface_daemon`) —
  `read` from the readiness pipe into valid stack buffers, EINTR retried.
- `cli-rs/src/lib.rs:1109` (`close_fd`) — `close` on a valid fd.
- `cli-rs/src/lib.rs:1126,1131` (`redirect_stdio_to_devnull`) — `open` static
  NUL-terminated `/dev/null` and `dup2` to fds 0..=2, closing the temporary fd;
  only called in the single-threaded daemon child.
- `cli-rs/src/lib.rs:1142,1145` (`run_interface_daemon`) — `pipe2(O_CLOEXEC)`
  on a stack `[i32; 2]` and `fork`; fork happens before any runtime threads or
  async-signal handlers are started in the CLI process.
- `cli-rs/src/lib.rs:1177,1190` (`run_interface_daemon`) — `waitpid` on the
  direct child pid in the parent error path to reap the failed daemon.
- `cli-rs/src/lib.rs:1200` (`run_interface_daemon`) — `setsid` in the child
  to detach from the controlling terminal.
- `cli-rs/src/lib.rs:1214,1220` (`run_interface_daemon`) — `_exit` after
  runtime stop/startup failure in the daemon child (avoids running atexit
  handlers/duplicated stdio buffered state).

## 4. C code memory/FFI review points

- `cli-c/src/common.c`: manual allocations/string copies (`dup_str`, option
  parsing), constant-time token comparison, token-file parsing with size/mode
  checks, `secure_zero` for secrets, MHD response ownership
  (`MHD_RESPMEM_MUST_COPY`).
- `cli-c/src/loadgen.c` is test tooling only.
- C CLI calls into `libcore_rs.so`; ABI/header contract above applies.

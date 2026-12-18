//! WireGuard protocol timers and limits (seconds converted to milliseconds).

/// Rekey after this many milliseconds (120 s).
pub const REKEY_AFTER_TIME_MS: u64 = 120_000;
/// Reject transport sessions after this many milliseconds (180 s).
pub const REJECT_AFTER_TIME_MS: u64 = 180_000;
/// Handshake retry base timeout in milliseconds.
pub const REKEY_TIMEOUT_MS: u64 = 5_000;
/// Maximum jitter added to handshake retries.
pub const REKEY_TIMEOUT_JITTER_MAX_MS: u64 = 333;
/// Maximum time spent retrying a handshake before giving up.
pub const REKEY_ATTEMPT_TIME_MS: u64 = 90_000;
/// Persistent keepalive / data timeout interval.
pub const KEEPALIVE_MS: u64 = 10_000;
/// Timeout waiting for peer keepalive.
pub const KEEPALIVE_TIMEOUT_MS: u64 = 10_000;
/// Cookie validity/rotation interval.
pub const COOKIE_EXPIRATION_MS: u64 = 120_000;

/// Rekey after this many sent transport messages.
pub const REKEY_AFTER_MESSAGES: u64 = 1u64 << 60;
/// Transport replay window/counter window size.
pub const COUNTER_WINDOW_SIZE: u64 = 2048;
/// Reject sessions approaching transport counter exhaustion.
pub const REJECT_AFTER_MESSAGES: u64 = u64::MAX - COUNTER_WINDOW_SIZE - 1;

/// Maximum queued packets per peer.
pub const MAX_QUEUE_DEPTH: usize = 1024;
/// Maximum total queued packets across peers.
pub const MAX_TOTAL_QUEUED_PACKETS: usize = 65_536;
/// Maximum simultaneous pending handshake states.
pub const MAX_HANDSHAKE_STATES: usize = 65_536;

/// Upper bound on protocol worker shards. Keeps thread/buffer resource use bounded.
pub const MAX_WORKERS: usize = 64;

/// Bounded capacity for per-shard runtime task queues.
pub const SHARD_TASK_QUEUE_CAPACITY: usize = 4096;
/// Bounded capacity for the handshake preprocessing queue.
pub const HANDSHAKE_QUEUE_CAPACITY: usize = 1024;

/// DSCP AF41 / ECN 0 TOS/traffic-class byte for handshake messages.
pub(crate) const HANDSHAKE_TOS: u8 = 0x88;

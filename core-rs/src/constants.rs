//! WireGuard protocol timers and limits (seconds converted to milliseconds).

pub const REKEY_AFTER_TIME_MS: u64 = 120_000;
pub const REJECT_AFTER_TIME_MS: u64 = 180_000;
pub const REKEY_TIMEOUT_MS: u64 = 5_000;
pub const REKEY_TIMEOUT_JITTER_MAX_MS: u64 = 333;
pub const REKEY_ATTEMPT_TIME_MS: u64 = 90_000;
pub const KEEPALIVE_MS: u64 = 10_000;
pub const KEEPALIVE_TIMEOUT_MS: u64 = 10_000;
pub const COOKIE_EXPIRATION_MS: u64 = 120_000;

pub const REKEY_AFTER_MESSAGES: u64 = 1u64 << 60;
pub const COUNTER_WINDOW_SIZE: u64 = 2048;
pub const REJECT_AFTER_MESSAGES: u64 = u64::MAX - COUNTER_WINDOW_SIZE - 1;

pub const MAX_QUEUE_DEPTH: usize = 1024;
pub const MAX_TOTAL_QUEUED_PACKETS: usize = 65_536;
pub const MAX_HANDSHAKE_STATES: usize = 65_536;

/// Upper bound on protocol worker shards. Keeps thread/buffer resource use bounded.
pub const MAX_WORKERS: usize = 64;

/// Bounded capacity for per-shard runtime task queues.
pub const SHARD_TASK_QUEUE_CAPACITY: usize = 4096;
/// Bounded capacity for the handshake preprocessing queue.
pub const HANDSHAKE_QUEUE_CAPACITY: usize = 1024;

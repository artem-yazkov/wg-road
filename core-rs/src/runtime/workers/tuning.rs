//! Advanced data-plane tuning knobs shared by runtime workers.
//!
//! All knobs are optional environment overrides intended for profiling and
//! capacity tuning. Defaults are chosen for normal operation and invalid or
//! out-of-range values fall back to the default/clamped value.

const RX_LANE_MAX: usize = 4;
const RX_BATCH_DEFAULT: usize = 256;
const RX_BATCH_MIN: usize = 16;
const RX_BATCH_MAX: usize = 1024;

fn parse_env_usize(name: &str) -> Option<usize> {
    std::env::var(name).ok()?.parse::<usize>().ok()
}

fn resolve(raw: Option<usize>, default: usize, min: usize, max: usize) -> usize {
    let max = max.max(min);
    raw.unwrap_or(default).clamp(min, max)
}

/// Number of RX fast-path lanes (`WG_RX_LANES`).
///
/// Defaults to `1`; `0` disables the fast lane and routes transport packets
/// through shard queues; values are capped at `min(workers, 4)`.
pub(super) fn rx_lane_count(workers: usize) -> usize {
    resolve(
        parse_env_usize("WG_RX_LANES"),
        1,
        0,
        workers.clamp(1, RX_LANE_MAX),
    )
}

/// Target RX lane batch size in transport packets (`WG_RX_BATCH`).
pub(super) fn rx_batch() -> usize {
    resolve(
        parse_env_usize("WG_RX_BATCH"),
        RX_BATCH_DEFAULT,
        RX_BATCH_MIN,
        RX_BATCH_MAX,
    )
}

/// Number of TUN multiqueue fds opened (`WG_TUN_QUEUES`).
pub(super) fn tun_queues(workers: usize) -> usize {
    resolve(parse_env_usize("WG_TUN_QUEUES"), workers, 1, workers.max(1))
}

/// Number of TUN GRO writer threads (`WG_WRITER_THREADS`).
pub(super) fn writer_threads(workers: usize) -> usize {
    resolve(
        parse_env_usize("WG_WRITER_THREADS"),
        workers,
        1,
        workers.max(1),
    )
}

/// Number of fallback crypto pool workers (`WG_CRYPTO_THREADS`).
pub(super) fn crypto_threads(workers: usize) -> usize {
    resolve(
        parse_env_usize("WG_CRYPTO_THREADS"),
        workers.min(2),
        1,
        workers.max(1),
    )
}

/// Number of handshake preprocessing workers (`WG_HANDSHAKE_WORKERS`).
pub(super) fn handshake_workers(workers: usize) -> usize {
    resolve(
        parse_env_usize("WG_HANDSHAKE_WORKERS"),
        workers.min(2),
        1,
        workers.max(1),
    )
}

fn env_flag(name: &str) -> bool {
    std::env::var(name)
        .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
        .unwrap_or(false)
}

/// Whether parallel fast-path transport crypto is enabled. Disable with
/// `WG_DISABLE_PARALLEL_CRYPTO=1` for diagnostics or A/B benchmarks.
pub(super) fn parallel_crypto_enabled() -> bool {
    !env_flag("WG_DISABLE_PARALLEL_CRYPTO")
}

/// Number of TX fast-path crypto workers (`WG_TX_CRYPTO_THREADS`).
pub(super) fn tx_crypto_threads(workers: usize) -> usize {
    if !parallel_crypto_enabled() {
        return 0;
    }
    resolve(
        parse_env_usize("WG_TX_CRYPTO_THREADS"),
        workers,
        1,
        workers.max(1),
    )
}

/// Number of RX fast-path crypto workers (`WG_RX_CRYPTO_THREADS`).
pub(super) fn rx_crypto_threads(workers: usize) -> usize {
    if !parallel_crypto_enabled() {
        return 0;
    }
    resolve(
        parse_env_usize("WG_RX_CRYPTO_THREADS"),
        workers,
        1,
        workers.max(1),
    )
}

/// Minimum job count before a batch is dispatched to crypto workers instead
/// of being processed inline (`WG_CRYPTO_MIN_BATCH`).
pub(super) fn fast_crypto_min_batch() -> usize {
    resolve(parse_env_usize("WG_CRYPTO_MIN_BATCH"), 8, 1, 1024)
}

/// Maximum number of in-flight TX batches per TUN reader
/// (`WG_TX_PIPELINE_DEPTH`).
pub(super) fn tx_pipeline_depth() -> usize {
    resolve(parse_env_usize("WG_TX_PIPELINE_DEPTH"), 4, 1, 16)
}

/// Whether TCP connection analytics/handshakes should run (`WG_DISABLE_TCP_ANALYTICS=1`
/// disables it).
pub(super) fn tcp_analytics_enabled() -> bool {
    std::env::var("WG_DISABLE_TCP_ANALYTICS")
        .map(|v| v != "1")
        .unwrap_or(true)
}

#[cfg(test)]
mod tests {
    use super::resolve;

    #[test]
    fn defaults_and_bounds_are_enforced() {
        assert_eq!(resolve(None, 1, 0, 4), 1);
        assert_eq!(resolve(Some(0), 1, 0, 4), 0);
        assert_eq!(resolve(Some(99), 1, 0, 4), 4);
        assert_eq!(resolve(Some(8), 8, 1, 8), 8);
        assert_eq!(resolve(Some(0), 8, 1, 8), 1);
        assert_eq!(resolve(Some(100), 256, 16, 1024), 100);
        assert_eq!(resolve(Some(1), 256, 16, 1024), 16);
        assert_eq!(resolve(Some(5000), 256, 16, 1024), 1024);
    }
}

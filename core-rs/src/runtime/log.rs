//! Small structured stderr logger with WG_LOG_JSON / WG_LOG_LEVEL support.

use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

static LOG_LEVEL: OnceLock<u8> = OnceLock::new();

fn rank(level: &str) -> u8 {
    match level.to_ascii_lowercase().as_str() {
        "error" => 0,
        "warn" | "warning" => 1,
        "info" => 2,
        "debug" => 3,
        "trace" => 4,
        _ => 2,
    }
}

fn enabled(level: &str) -> bool {
    let configured =
        *LOG_LEVEL.get_or_init(|| std::env::var("WG_LOG_LEVEL").map(|v| rank(&v)).unwrap_or(2));
    rank(level) <= configured
}

pub(crate) fn event(level: &str, name: &str, extra_json: &str) {
    if !enabled(level) {
        return;
    }
    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let json = std::env::var("WG_LOG_JSON")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    if json {
        if extra_json.is_empty() {
            eprintln!("{{\"ts_ms\":{ts_ms},\"level\":\"{level}\",\"event\":\"{name}\"}}");
        } else {
            eprintln!(
                "{{\"ts_ms\":{ts_ms},\"level\":\"{level}\",\"event\":\"{name}\",{extra_json}}}"
            );
        }
    } else {
        eprintln!("ts_ms={ts_ms} level={level} event={name} {extra_json}");
    }
}

//! Small structured stderr logger with WG_LOG_JSON / WG_LOG_LEVEL support.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

static LOG_LEVEL: OnceLock<u8> = OnceLock::new();
static RATE_LIMIT: OnceLock<Mutex<HashMap<String, RateEntry>>> = OnceLock::new();

const RATE_WINDOW: Duration = Duration::from_secs(1);
const RATE_MAX_PER_WINDOW: u32 = 10;

struct RateEntry {
    window_start: Instant,
    emitted: u32,
    suppressed: u32,
}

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

/// Escape a string for embedding in a JSON string literal.
pub(crate) fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Returns `(allowed, suppressed_count)` for a non-critical event.
fn allow_event(name: &str) -> (bool, u32) {
    let now = Instant::now();
    let map = RATE_LIMIT.get_or_init(|| Mutex::new(HashMap::new()));
    let Ok(mut map) = map.lock() else {
        return (true, 0);
    };
    let entry = map.entry(name.to_string()).or_insert(RateEntry {
        window_start: now,
        emitted: 0,
        suppressed: 0,
    });
    if now.duration_since(entry.window_start) >= RATE_WINDOW {
        let suppressed = entry.suppressed;
        entry.window_start = now;
        entry.emitted = 0;
        entry.suppressed = suppressed;
    }
    if entry.emitted < RATE_MAX_PER_WINDOW {
        entry.emitted += 1;
        let suppressed = std::mem::take(&mut entry.suppressed);
        (true, suppressed)
    } else {
        entry.suppressed = entry.suppressed.saturating_add(1);
        (false, 0)
    }
}

fn critical_event(name: &str) -> bool {
    matches!(
        name,
        "runtime_start"
            | "runtime_stop"
            | "worker_panicked"
            | "primary_disconnected"
            | "peer_state_persist_failed"
            | "peer_state_load_failed"
    )
}

pub(crate) fn event(level: &str, name: &str, extra_json: &str) {
    if !enabled(level) {
        return;
    }
    let extra = if critical_event(name) {
        extra_json.to_string()
    } else {
        let (allowed, suppressed) = allow_event(name);
        if !allowed {
            return;
        }
        if suppressed > 0 {
            if extra_json.is_empty() {
                format!("\"suppressed\":{suppressed}")
            } else {
                format!("{extra_json},\"suppressed\":{suppressed}")
            }
        } else {
            extra_json.to_string()
        }
    };
    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let json = std::env::var("WG_LOG_JSON")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    if json {
        if extra.is_empty() {
            eprintln!("{{\"ts_ms\":{ts_ms},\"level\":\"{level}\",\"event\":\"{name}\"}}");
        } else {
            eprintln!("{{\"ts_ms\":{ts_ms},\"level\":\"{level}\",\"event\":\"{name}\",{extra}}}");
        }
    } else if extra.is_empty() {
        eprintln!("ts_ms={ts_ms} level={level} event={name}");
    } else {
        eprintln!("ts_ms={ts_ms} level={level} event={name} {extra}");
    }
}

#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let args: Vec<String> = text
        .split(|c: char| c.is_whitespace() || c == '\0')
        .filter(|s| !s.is_empty())
        .take(64)
        .map(str::to_string)
        .collect();
    wg_road_cli::fuzz_cli_args(&args);
    wg_road::fuzz::config(data);
});

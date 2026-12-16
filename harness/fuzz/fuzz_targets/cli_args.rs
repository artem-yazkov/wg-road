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
    cli_rs::fuzz_cli_args(&args);
    core_rs::fuzz::config(data);
});

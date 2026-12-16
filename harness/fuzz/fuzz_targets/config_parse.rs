#![no_main]
use libfuzzer_sys::fuzz_target;
use core_rs::config::parse_config_str_no_dns;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let _ = parse_config_str_no_dns(&text);
});

#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    core_rs::fuzz::uapi_set(data);
});

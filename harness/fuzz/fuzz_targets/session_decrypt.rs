#![no_main]
use libfuzzer_sys::fuzz_target;
use core_rs::session::Session;

fuzz_target!(|data: &[u8]| {
    let mut session = Session::new(1, 2, [7u8; 32], [9u8; 32], 0, false);
    let _ = session.decrypt(data, 1000);
});

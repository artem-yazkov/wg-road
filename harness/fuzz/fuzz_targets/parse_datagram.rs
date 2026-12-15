#![no_main]
use libfuzzer_sys::fuzz_target;
use core_rs::messages::{CookieReply, HandshakeInit, HandshakeResponse, TransportData};

fuzz_target!(|data: &[u8]| {
    let _ = HandshakeInit::parse(data);
    let _ = HandshakeResponse::parse(data);
    let _ = CookieReply::parse(data);
    let _ = TransportData::parse(data);
});

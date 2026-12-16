#![no_main]
use core_rs::crypto::public_key;
use core_rs::engine::{Engine, PeerConfig};
use core_rs::ipnet::AllowedIp;
use std::net::SocketAddr;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let server_priv = [5u8; 32];
    let client_priv = [6u8; 32];
    let client_pub = public_key(&client_priv);
    let mut server = Engine::new(server_priv, data.first().copied() == Some(1)).unwrap();
    server
        .add_peer(PeerConfig {
            public_key: client_pub,
            preshared_key: None,
            endpoint: None,
            allowed_ips: vec![AllowedIp::parse("10.0.0.0/24").unwrap()],
            persistent_keepalive_secs: None,
        })
        .unwrap();
    let src: SocketAddr = "127.0.0.1:51820".parse().unwrap();
    let mut out = Vec::new();
    let _ = server.handle_datagram(1000, src, data, &mut out);
    server.tick(6000, &mut out);
});

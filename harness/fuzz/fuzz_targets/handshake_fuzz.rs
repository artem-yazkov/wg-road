#![no_main]
use core_rs::crypto::public_key;
use core_rs::handshake::{
    create_initiation, create_response, decrypt_cookie_reply, try_create_cookie_reply,
    process_initiation, process_response,
};
use core_rs::messages::CookieReply;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() < 2 {
        return;
    }
    let c_priv = [1u8; 32];
    let c_pub = public_key(&c_priv);
    let s_priv = [2u8; 32];
    let s_pub = public_key(&s_priv);
    let psk = [3u8; 32];

    // Mutate a valid initiation so the fuzzer reaches Noise decoding paths
    // instead of always failing MAC1 on random bytes.
    let (state, mut init) =
        create_initiation(&c_priv, &c_pub, &s_pub, 77, [4u8; 12], None).unwrap();
    let pos = (data[0] as usize) % init.len();
    init[pos] ^= data[1];
    if data.len() > 3 {
        let pos2 = (data[2] as usize) % init.len();
        init[pos2] ^= data[3];
    }
    let _ = process_initiation(&s_priv, &s_pub, data);
    if let Ok(rstate) = process_initiation(&s_priv, &s_pub, &init) {
        if let Ok((_keys, resp)) =
            create_response(&rstate, &s_priv, &s_pub, &psk, 88, None)
        {
            let pos2 = (data[0] as usize) % resp.len();
            let mut resp_bad = resp.clone();
            resp_bad[pos2] ^= data[1];
            let _ = process_response(&state, &c_priv, &c_pub, &psk, &resp_bad);
            let _ = process_response(&state, &c_priv, &c_pub, &psk, &resp);
        }
    }

    let _ = create_initiation(&c_priv, &c_pub, &s_pub, 1, [0u8; 12], Some(&[0u8; 16]));
    let Ok(reply) = try_create_cookie_reply(&s_pub, 1, &[0u8; 16], &[0u8; 16]) else { return; };
    let _ = decrypt_cookie_reply(&s_pub, &[0u8; 16], &reply);
    if let Some(parsed) = CookieReply::parse(data) {
        let _ = decrypt_cookie_reply(&s_pub, &[0u8; 16], &parsed);
    }
});

//! Deterministic randomized property tests for parser, handshake, transport,
//! cookie and AllowedIPs invariants.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use wg_road::crypto::{public_key, random_key};
use wg_road::handshake::{
    create_initiation, create_response, decrypt_cookie_reply, process_initiation, process_response,
    try_create_cookie_reply,
};
use wg_road::ipnet::AllowedIp;
use wg_road::messages::{CookieReply, HandshakeInit, HandshakeResponse, TransportData};
use wg_road::session::{Session, TransportError};

struct Rng(u64);
impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed | 1)
    }
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn byte(&mut self) -> u8 {
        self.next() as u8
    }
    fn usize(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn key(&mut self) -> [u8; 32] {
        let mut k = [0u8; 32];
        for b in &mut k {
            *b = self.byte();
        }
        k
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.byte()).collect()
    }
}

#[test]
fn property_message_parsers_and_roundtrip() {
    let mut rng = Rng::new(0x1111_2222_3333_4444);
    for _ in 0..300 {
        let init = HandshakeInit {
            sender_index: rng.next() as u32,
            ephemeral: rng.key(),
            encrypted_static: rng.bytes(48).try_into().unwrap(),
            encrypted_timestamp: rng.bytes(28).try_into().unwrap(),
            mac1: rng.bytes(16).try_into().unwrap(),
            mac2: rng.bytes(16).try_into().unwrap(),
        };
        let raw = init.encode(init.mac1, init.mac2);
        assert_eq!(HandshakeInit::parse(&raw), Some(init.clone()));
        for cut in [0usize, 1, 4, 40, 116, 132, 147] {
            assert!(HandshakeInit::parse(&raw[..cut]).is_none());
        }
        let mut extra = raw.clone();
        extra.push(rng.byte());
        assert!(HandshakeInit::parse(&extra).is_none());
        let mut reserved = raw.clone();
        reserved[1 + rng.usize(3)] = 1;
        assert!(HandshakeInit::parse(&reserved).is_none());

        let resp = HandshakeResponse {
            sender_index: rng.next() as u32,
            receiver_index: rng.next() as u32,
            ephemeral: rng.key(),
            encrypted_nothing: rng.bytes(16).try_into().unwrap(),
            mac1: rng.bytes(16).try_into().unwrap(),
            mac2: rng.bytes(16).try_into().unwrap(),
        };
        let raw = resp.encode(resp.mac1, resp.mac2);
        assert_eq!(HandshakeResponse::parse(&raw), Some(resp.clone()));
        assert!(HandshakeResponse::parse(&raw[..91]).is_none());
        let mut extra = raw.clone();
        extra.push(rng.byte());
        assert!(HandshakeResponse::parse(&extra).is_none());
        let mut reserved = raw.clone();
        reserved[1 + rng.usize(3)] = rng.byte() | 1;
        assert!(HandshakeResponse::parse(&reserved).is_none());

        let cookie = CookieReply {
            receiver_index: rng.next() as u32,
            nonce: rng.bytes(24).try_into().unwrap(),
            encrypted_cookie: rng.bytes(32).try_into().unwrap(),
        };
        let raw = cookie.encode();
        assert_eq!(CookieReply::parse(&raw), Some(cookie));
        assert!(CookieReply::parse(&raw[..63]).is_none());
        let mut reserved = raw.clone();
        reserved[1 + rng.usize(3)] = 1;
        assert!(CookieReply::parse(&reserved).is_none());

        let ct_len = 16 + rng.usize(2048);
        let ct = rng.bytes(ct_len);
        let raw = TransportData::encode_header(rng.next() as u32, rng.next(), &ct);
        let parsed = TransportData::parse(&raw).unwrap();
        assert_eq!(
            parsed.receiver_index,
            u32::from_le_bytes(raw[4..8].try_into().unwrap())
        );
        assert_eq!(
            parsed.counter,
            u64::from_le_bytes(raw[8..16].try_into().unwrap())
        );
        assert_eq!(parsed.encrypted_packet, &ct[..]);
    }
    // Arbitrary random buffers of any length must never panic in any parser.
    for _ in 0..2000 {
        let len = rng.usize(200);
        let mut buf = rng.bytes(len);
        if !buf.is_empty() && rng.usize(2) == 0 {
            buf[0] = 1 + (rng.usize(4) as u8);
        }
        let _ = HandshakeInit::parse(&buf);
        let _ = HandshakeResponse::parse(&buf);
        let _ = CookieReply::parse(&buf);
        let _ = TransportData::parse(&buf);
    }
}

#[test]
fn property_session_encrypt_decrypt_tamper_replay() {
    let mut rng = Rng::new(0x5555_6666_7777_8888);
    for _ in 0..150 {
        let ka = random_key().unwrap();
        let kb = random_key().unwrap();
        let mut a = Session::new(1, 2, ka, kb, 0, true);
        let mut b = Session::new(2, 1, kb, ka, 0, false);
        let len = if rng.usize(10) == 0 {
            0
        } else {
            1 + rng.usize(1500)
        };
        let mut payload = rng.bytes(len);
        if let Some(last) = payload.last_mut() {
            *last |= 1;
        }
        let ct = a.encrypt(&payload, 0).unwrap();
        assert_eq!(ct.len() % 16, 0);
        assert_eq!(TransportData::parse(&ct).unwrap().counter, 0);

        // Tampering with ciphertext must fail authentication and not consume replay slot.
        let mut bad = ct.clone();
        let pos = 16 + rng.usize(bad.len() - 16);
        bad[pos] ^= 1 << rng.usize(8);
        assert_eq!(b.decrypt(&bad, 0).err(), Some(TransportError::Decrypt));
        assert_eq!(b.decrypt(&ct, 0).unwrap(), payload);
        assert_eq!(b.decrypt(&ct, 0).err(), Some(TransportError::Replay));

        // Wrong receiver index is rejected before crypto.
        let ka2 = random_key().unwrap();
        let kb2 = random_key().unwrap();
        let mut wrong = Session::new(99, 999, ka2, kb2, 0, true);
        let bad_idx = wrong.encrypt(b"x", 0).unwrap();
        let mut c = Session::new(1, 2, ka2, kb2, 0, false);
        assert_eq!(
            c.decrypt(&bad_idx, 0).err(),
            Some(TransportError::InvalidPacket)
        );
    }
}

#[test]
fn property_handshake_tamper_and_psk_cookie() {
    let mut rng = Rng::new(0x9999_aaaa_bbbb_cccc);
    for i in 0..80 {
        let i_priv = random_key().unwrap();
        let i_pub = public_key(&i_priv);
        let r_priv = random_key().unwrap();
        let r_pub = public_key(&r_priv);
        let psk = if i % 4 == 0 {
            [0u8; 32]
        } else {
            random_key().unwrap()
        };
        let mut ts = [0u8; 12];
        ts[4..].copy_from_slice(&(i as u64 + 1).to_be_bytes());
        let cookie = if i % 3 == 0 {
            Some(rng.bytes(16).try_into().unwrap())
        } else {
            None
        };
        let (init_state, init_msg) =
            create_initiation(&i_priv, &i_pub, &r_pub, 10 + i as u32, ts, cookie.as_ref()).unwrap();

        // Flipping any byte up to and including mac1 must break initiation authentication/decryption.
        let mut bad = init_msg.clone();
        let pos = rng.usize(132);
        bad[pos] ^= 1 << rng.usize(8);
        assert!(
            process_initiation(&r_priv, &r_pub, &bad).is_err(),
            "pos={pos}"
        );

        // Flipping mac2 only is tolerated for a non-load responder.
        let mut bad_mac2 = init_msg.clone();
        bad_mac2[132 + rng.usize(16)] ^= 1;
        assert!(process_initiation(&r_priv, &r_pub, &bad_mac2).is_ok());

        let rstate = process_initiation(&r_priv, &r_pub, &init_msg).unwrap();
        let (rkeys, resp_msg) =
            create_response(&rstate, &r_priv, &r_pub, &psk, 200 + i as u32, None).unwrap();
        let ikeys = process_response(&init_state, &i_priv, &i_pub, &psk, &resp_msg).unwrap();
        assert_eq!(ikeys.send_key, rkeys.recv_key);
        assert_eq!(ikeys.recv_key, rkeys.send_key);

        // Flipping any byte from ephemeral through mac1 in the response must fail.
        let mut bad_resp = resp_msg.clone();
        let pos = 12 + rng.usize(64);
        bad_resp[pos] ^= 1 << rng.usize(8);
        // Re-create initiator state since process_response consumes only by reference (can reuse).
        assert!(
            process_response(&init_state, &i_priv, &i_pub, &psk, &bad_resp).is_err(),
            "pos={pos}"
        );

        // Cookie reply roundtrip and tamper property.
        let mac1: [u8; 16] = init_msg[116..132].try_into().unwrap();
        let cookie_val: [u8; 16] = rng.bytes(16).try_into().unwrap();
        let reply =
            try_create_cookie_reply(&r_pub, init_state.sender_index, &mac1, &cookie_val).unwrap();
        assert_eq!(
            decrypt_cookie_reply(&r_pub, &mac1, &reply).unwrap(),
            cookie_val
        );
        let mut bad_reply = reply;
        bad_reply.encrypted_cookie[rng.usize(32)] ^= 1;
        assert!(decrypt_cookie_reply(&r_pub, &mac1, &bad_reply).is_err());
    }
}

#[test]
fn property_allowed_ips_parse_display_and_match() {
    let mut rng = Rng::new(0xdddd_eeee_ffff_0001);
    for _ in 0..500 {
        let v4: Ipv4Addr = Ipv4Addr::from(rng.next() as u32);
        let prefix = rng.usize(33) as u8;
        let net = AllowedIp::new(IpAddr::V4(v4), prefix).unwrap();
        let text = net.to_string();
        let parsed = AllowedIp::parse(&text).unwrap();
        assert_eq!(parsed, net);
        assert!(parsed.contains(IpAddr::V4(v4)));
        let other: Ipv4Addr = Ipv4Addr::from(rng.next() as u32);
        let mask: u32 = if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix)
        };
        assert_eq!(
            parsed.contains(IpAddr::V4(other)),
            (u32::from(v4) & mask) == (u32::from(other) & mask)
        );

        let v6: Ipv6Addr = Ipv6Addr::from(((rng.next() as u128) << 64) | rng.next() as u128);
        let prefix6 = rng.usize(129) as u8;
        let net6 = AllowedIp::new(IpAddr::V6(v6), prefix6).unwrap();
        let parsed6 = AllowedIp::parse(&net6.to_string()).unwrap();
        assert_eq!(parsed6, net6);
        assert!(parsed6.contains(IpAddr::V6(v6)));
        let other6: Ipv6Addr = Ipv6Addr::from(((rng.next() as u128) << 64) | rng.next() as u128);
        let mask6: u128 = if prefix6 == 0 {
            0
        } else {
            u128::MAX << (128 - prefix6)
        };
        assert_eq!(
            parsed6.contains(IpAddr::V6(other6)),
            (u128::from(v6) & mask6) == (u128::from(other6) & mask6)
        );
        assert!(AllowedIp::parse(&format!("{v4}/33")).is_err());
        assert!(AllowedIp::parse(&format!("{v6}/129")).is_err());
    }
}

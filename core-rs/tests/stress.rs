use std::net::SocketAddr;
use wg_road::crypto::{public_key, random_key, Key32};
use wg_road::engine::{Action, Engine, PeerConfig};
use wg_road::handshake::{
    create_initiation, create_response, process_initiation, process_response,
    try_create_cookie_reply, verify_mac2,
};
use wg_road::ipnet::AllowedIp;
use wg_road::session::{Session, TransportError};

struct XorShift(u64);

impl XorShift {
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
    fn usize(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

fn ipv4(src: [u8; 4], dst: [u8; 4], payload: &[u8]) -> Vec<u8> {
    let total = 20 + payload.len();
    let mut p = vec![0u8; total];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&src);
    p[16..20].copy_from_slice(&dst);
    p[20..].copy_from_slice(payload);
    p
}

#[test]
fn stress_handshake_500_random_sessions() {
    let mut rng = XorShift::new(0x1234_5678_9abc_def0);
    let rounds = if cfg!(debug_assertions) { 120 } else { 500 };
    for i in 0..rounds {
        let i_priv = random_key().unwrap();
        let r_priv = random_key().unwrap();
        let i_pub = public_key(&i_priv);
        let r_pub = public_key(&r_priv);
        let psk = if i % 3 == 0 {
            [0u8; 32]
        } else {
            random_key().unwrap()
        };
        let mut ts = [0u8; 12];
        let t = (i as u64) + 1;
        ts[4..12].copy_from_slice(&t.to_be_bytes());
        let cookie = if i % 5 == 0 {
            Some([(i as u8).wrapping_mul(3); 16])
        } else {
            None
        };
        let (init_state, init_msg) = create_initiation(
            &i_priv,
            &i_pub,
            &r_pub,
            1000 + i as u32,
            ts,
            cookie.as_ref(),
        )
        .unwrap();
        assert_eq!(init_msg.len(), 148);
        if let Some(c) = cookie {
            assert!(verify_mac2(&c, &init_msg, 132));
        }
        let rstate = process_initiation(&r_priv, &r_pub, &init_msg).unwrap();
        assert_eq!(rstate.timestamp, ts);
        let (rkeys, resp_msg) =
            create_response(&rstate, &r_priv, &r_pub, &psk, 2000 + i as u32, None).unwrap();
        assert_eq!(resp_msg.len(), 92);
        let ikeys = process_response(&init_state, &i_priv, &i_pub, &psk, &resp_msg).unwrap();
        assert_eq!(ikeys.send_key, rkeys.recv_key);
        assert_eq!(ikeys.recv_key, rkeys.send_key);

        let mut a = Session::new(
            ikeys.local_index,
            ikeys.remote_index,
            ikeys.send_key,
            ikeys.recv_key,
            0,
            true,
        );
        let mut b = Session::new(
            rkeys.local_index,
            rkeys.remote_index,
            rkeys.send_key,
            rkeys.recv_key,
            0,
            false,
        );
        let msg = vec![(i % 251) as u8 | 1; 32 + (rng.usize(1000))];
        let ct = a.encrypt(&msg, 0).unwrap();
        assert_eq!(b.decrypt(&ct, 0).unwrap(), msg);
        let ct2 = b.encrypt(b"reply", 0).unwrap();
        assert_eq!(a.decrypt(&ct2, 0).unwrap(), b"reply");
    }
}

#[test]
fn stress_transport_5000_packets_reordered_and_replayed() {
    let key_a = random_key().unwrap();
    let key_b = random_key().unwrap();
    let mut a = Session::new(1, 2, key_a, key_b, 0, true);
    let mut b = Session::new(2, 1, key_b, key_a, 0, false);
    let mut rng = XorShift::new(0x0f0e_0d0c_0b0a_0908);

    const BATCH: usize = 1000;
    const BATCHES: usize = 5;
    for batch in 0..BATCHES {
        let mut packets: Vec<(u64, Vec<u8>, Vec<u8>)> = Vec::with_capacity(BATCH);
        for j in 0..BATCH {
            let idx = batch * BATCH + j;
            let len = if idx == 0 { 0 } else { 1 + (idx * 37) % 1400 };
            let mut payload: Vec<u8> = (0..len).map(|k| ((idx + k) % 251) as u8).collect();
            if let Some(last) = payload.last_mut() {
                *last |= 1;
            }
            let ct = a.encrypt(&payload, 100).unwrap();
            let counter = a.send_counter() - 1;
            packets.push((counter, payload, ct));
        }
        // Fisher-Yates shuffle.
        for i in (1..packets.len()).rev() {
            let j = rng.usize(i + 1);
            packets.swap(i, j);
        }
        for (counter, payload, ct) in &packets {
            let got = b
                .decrypt(ct, 100)
                .unwrap_or_else(|e| panic!("packet {counter} failed: {e:?}"));
            assert_eq!(&got, payload);
        }
        // Replaying a sample must be rejected.
        for _ in 0..20 {
            let idx = rng.usize(packets.len());
            let (counter, _, ct) = &packets[idx];
            assert_eq!(
                b.decrypt(ct, 100).err(),
                Some(TransportError::Replay),
                "replay of {counter} was not rejected"
            );
        }
    }
    assert_eq!(a.send_packets, (BATCH * BATCHES) as u64);
    assert_eq!(b.recv_packets, (BATCH * BATCHES) as u64);
}

#[test]
fn stress_transport_tamper_and_random_ciphertext() {
    let mut rng = XorShift::new(0xdead_beef_cafe_babe);
    let mut total_tamper = 0usize;
    for _ in 0..50 {
        let key_a = random_key().unwrap();
        let key_b = random_key().unwrap();
        let mut a = Session::new(1, 2, key_a, key_b, 0, true);
        let mut b = Session::new(2, 1, key_b, key_a, 0, false);
        let payload = vec![0x5Au8; 64];
        let ct = a.encrypt(&payload, 0).unwrap();
        let mut bad = ct.clone();
        let pos = 16 + rng.usize(bad.len() - 16);
        bad[pos] ^= 1 << (rng.usize(8));
        assert_eq!(b.decrypt(&bad, 0).err(), Some(TransportError::Decrypt));
        // Original still accepted because tampered packet did not consume the replay slot.
        assert_eq!(b.decrypt(&ct, 0).unwrap(), payload);
        total_tamper += 1;
        // Random garbage transport message must be rejected, never panic.
        let mut garbage = vec![4u8, 0, 0, 0];
        garbage.extend_from_slice(&1u32.to_le_bytes());
        garbage.extend_from_slice(&rng.next().to_le_bytes());
        for _ in 0..(rng.usize(128) + 1) {
            garbage.push(rng.next() as u8);
        }
        assert!(b.decrypt(&garbage, 0).is_err());
    }
    assert_eq!(total_tamper, 50);
}

#[test]
fn stress_engine_burst_bidirectional_1000_packets() {
    let c_priv = random_key().unwrap();
    let s_priv = random_key().unwrap();
    let c_pub = public_key(&c_priv);
    let s_pub = public_key(&s_priv);
    let c_addr: SocketAddr = "127.0.0.1:54000".parse().unwrap();
    let s_addr: SocketAddr = "127.0.0.1:54001".parse().unwrap();
    let mut c = Engine::new(c_priv, false).unwrap();
    let mut s = Engine::new(s_priv, false).unwrap();
    c.add_peer(PeerConfig {
        public_key: s_pub,
        preshared_key: None,
        endpoint: Some(s_addr),
        allowed_ips: vec![AllowedIp::parse("10.50.0.0/24").unwrap()],
        persistent_keepalive_secs: None,
    })
    .unwrap();
    s.add_peer(PeerConfig {
        public_key: c_pub,
        preshared_key: None,
        endpoint: None,
        allowed_ips: vec![AllowedIp::parse("10.50.0.0/24").unwrap()],
        persistent_keepalive_secs: None,
    })
    .unwrap();

    let mut delivered_s: Vec<Vec<u8>> = Vec::new();
    let mut delivered_c: Vec<Vec<u8>> = Vec::new();
    #[allow(clippy::too_many_arguments)]
    fn pump_pair(
        c: &mut Engine,
        s: &mut Engine,
        from_client: bool,
        actions: Vec<Action>,
        delivered_c: &mut Vec<Vec<u8>>,
        delivered_s: &mut Vec<Vec<u8>>,
        c_addr: SocketAddr,
        s_addr: SocketAddr,
    ) {
        let mut stack: Vec<(bool, Action)> =
            actions.into_iter().map(|a| (from_client, a)).collect();
        let mut guard = 0;
        while let Some((fc, action)) = stack.pop() {
            guard += 1;
            assert!(guard < 1_000_000);
            match action {
                Action::SendDatagram { dest, data, .. } => {
                    let mut next = Vec::new();
                    if fc {
                        assert_eq!(dest, s_addr);
                        s.handle_datagram(7, c_addr, &data, &mut next).unwrap();
                    } else {
                        assert_eq!(dest, c_addr);
                        c.handle_datagram(7, s_addr, &data, &mut next).unwrap();
                    }
                    for a in next {
                        stack.push((!fc, a));
                    }
                }
                Action::DeliverPacket { packet, .. } => {
                    if fc {
                        delivered_c.push(packet);
                    } else {
                        delivered_s.push(packet);
                    }
                }
            }
        }
    }

    // Handshake via first packet.
    let first = ipv4([10, 50, 0, 1], [10, 50, 0, 2], b"start");
    let mut actions = Vec::new();
    c.send_ip_packet(7, &first, &mut actions).unwrap();
    pump_pair(
        &mut c,
        &mut s,
        true,
        actions,
        &mut delivered_c,
        &mut delivered_s,
        c_addr,
        s_addr,
    );
    assert!(c.peer_is_established(0));
    assert!(s.peer_is_established(0));
    delivered_s.clear();
    delivered_c.clear();

    const N: usize = 1000;
    for i in 0..N {
        let payload = format!("client-packet-{i:04}").into_bytes();
        let pkt = ipv4([10, 50, 0, 1], [10, 50, 0, 2], &payload);
        let mut a = Vec::new();
        c.send_ip_packet(100, &pkt, &mut a).unwrap();
        pump_pair(
            &mut c,
            &mut s,
            true,
            a,
            &mut delivered_c,
            &mut delivered_s,
            c_addr,
            s_addr,
        );

        let payload = format!("server-packet-{i:04}").into_bytes();
        let pkt = ipv4([10, 50, 0, 2], [10, 50, 0, 1], &payload);
        let mut a = Vec::new();
        s.send_ip_packet(100, &pkt, &mut a).unwrap();
        pump_pair(
            &mut c,
            &mut s,
            false,
            a,
            &mut delivered_c,
            &mut delivered_s,
            c_addr,
            s_addr,
        );
    }
    assert_eq!(delivered_s.len(), N);
    assert_eq!(delivered_c.len(), N);
    assert_eq!(c.stats().tx_packets, N as u64 + 1);
    assert_eq!(s.stats().tx_packets, N as u64);
    assert_eq!(c.stats().rx_packets, N as u64);
    assert_eq!(s.stats().rx_packets, N as u64 + 1);
}

#[test]
fn stress_malformed_and_random_datagrams_do_not_crash_engine() {
    let mut rng = XorShift::new(0xabad_1dea_1234_5678);
    for under_load in [false, true] {
        let s_priv = random_key().unwrap();
        let c_priv = random_key().unwrap();
        let s_pub = public_key(&s_priv);
        let c_pub = public_key(&c_priv);
        let mut s = Engine::new(s_priv, under_load).unwrap();
        s.add_peer(PeerConfig {
            public_key: c_pub,
            preshared_key: None,
            endpoint: None,
            allowed_ips: vec![AllowedIp::parse("10.0.0.0/24").unwrap()],
            persistent_keepalive_secs: None,
        })
        .unwrap();
        let src: SocketAddr = "127.0.0.1:55000".parse().unwrap();
        let mut out = Vec::new();
        for _ in 0..1000 {
            let len = rng.usize(180);
            let mut buf: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
            if rng.usize(2) == 0 && !buf.is_empty() {
                buf[0] = (rng.usize(5)) as u8;
            }
            let _ = s.handle_datagram(rng.next() % 100_000, src, &buf, &mut out);
            out.clear();
        }
        // Mutate a real initiation at every byte offset; none may panic.
        let (init_state, init_msg) = create_initiation(
            &c_priv,
            &c_pub,
            &s_pub,
            allocate_dummy_index(),
            [1u8; 12],
            None,
        )
        .unwrap();
        for pos in 0..init_msg.len() {
            let mut bad = init_msg.clone();
            bad[pos] ^= 0x01;
            let _ = s.handle_datagram(1000, src, &bad, &mut out);
            out.clear();
        }
        // Cookie reply path still works after garbage if we use under_load=false engine;
        // for both engines just verify no panic and then valid initiation processing works
        // (for under_load we need a cookie, skip direct processing expectation).
        if !under_load {
            let (_fresh_state, fresh_msg) = create_initiation(
                &c_priv,
                &c_pub,
                &s_pub,
                allocate_dummy_index(),
                [3u8; 12],
                None,
            )
            .unwrap();
            let mut actions = Vec::new();
            s.handle_datagram(2000, src, &fresh_msg, &mut actions)
                .unwrap();
            assert!(matches!(actions.first(), Some(Action::SendDatagram { .. })));
        } else {
            let cookie = [7u8; 16];
            let (_st, msg_with_cookie) = create_initiation(
                &c_priv,
                &c_pub,
                &s_pub,
                allocate_dummy_index(),
                [2u8; 12],
                Some(&cookie),
            )
            .unwrap();
            // Invalid cookie yields cookie reply, proving the engine is alive and responsive.
            let before = s.stats().cookies_sent;
            let mut actions = Vec::new();
            s.handle_datagram(2000, src, &msg_with_cookie, &mut actions)
                .unwrap();
            assert!(s.stats().cookies_sent > before);
            assert!(matches!(actions.first(), Some(Action::SendDatagram { .. })));
        }
        let _ = init_state;
    }
}

fn allocate_dummy_index() -> u32 {
    use std::sync::atomic::{AtomicU32, Ordering};
    static NEXT: AtomicU32 = AtomicU32::new(100);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

#[test]
fn stress_cookie_reply_roundtrip_many() {
    let r_priv = random_key().unwrap();
    let r_pub = public_key(&r_priv);
    let cookie = [0xABu8; 16];
    for i in 0..100 {
        let mut mac1 = [0u8; 16];
        mac1[0] = i as u8;
        let reply = try_create_cookie_reply(&r_pub, i, &mac1, &cookie).unwrap();
        let raw = reply.encode();
        let parsed = wg_road::messages::CookieReply::parse(&raw).unwrap();
        let got = wg_road::handshake::decrypt_cookie_reply(&r_pub, &mac1, &parsed).unwrap();
        assert_eq!(got, cookie);
    }
    let _: Key32 = random_key().unwrap();
}

#[test]
fn stress_long_running_rekey_with_packet_loss_and_reordering() {
    let c_priv = random_key().unwrap();
    let s_priv = random_key().unwrap();
    let c_pub = public_key(&c_priv);
    let s_pub = public_key(&s_priv);
    let c_addr: SocketAddr = "127.0.0.1:56000".parse().unwrap();
    let s_addr: SocketAddr = "127.0.0.1:56001".parse().unwrap();
    let mut c = Engine::new(c_priv, false).unwrap();
    let mut s = Engine::new(s_priv, false).unwrap();
    c.add_peer(PeerConfig {
        public_key: s_pub,
        preshared_key: None,
        endpoint: Some(s_addr),
        allowed_ips: vec![AllowedIp::parse("10.77.0.0/24").unwrap()],
        persistent_keepalive_secs: None,
    })
    .unwrap();
    s.add_peer(PeerConfig {
        public_key: c_pub,
        preshared_key: None,
        endpoint: None,
        allowed_ips: vec![AllowedIp::parse("10.77.0.0/24").unwrap()],
        persistent_keepalive_secs: None,
    })
    .unwrap();

    let mut rng = XorShift::new(0x7777_8888_9999_aaaa);
    let mut delivered_s = 0usize;
    let mut delivered_c = 0usize;
    // (deliver_at_step, sent_by_client, raw_datagram)
    let mut delayed: Vec<(u64, bool, Vec<u8>)> = Vec::new();

    #[allow(clippy::too_many_arguments)]
    fn process_stack(
        c: &mut Engine,
        s: &mut Engine,
        mut stack: Vec<(bool, Action)>,
        now: u64,
        step: u64,
        c_addr: SocketAddr,
        s_addr: SocketAddr,
        rng: &mut XorShift,
        delayed: &mut Vec<(u64, bool, Vec<u8>)>,
        delivered_s: &mut usize,
        delivered_c: &mut usize,
    ) {
        let mut guard = 0;
        while let Some((origin_client, action)) = stack.pop() {
            guard += 1;
            assert!(guard < 100_000);
            match action {
                Action::DeliverPacket { packet, .. } => {
                    assert!(!packet.is_empty());
                    if origin_client {
                        *delivered_c += 1;
                    } else {
                        *delivered_s += 1;
                    }
                }
                Action::SendDatagram { dest, data, .. } => {
                    if origin_client {
                        assert_eq!(dest, s_addr);
                    } else {
                        assert_eq!(dest, c_addr);
                    }
                    let r = rng.usize(100);
                    if r < 5 {
                        continue; // drop
                    }
                    if r < 12 {
                        delayed.push((step + 1, origin_client, data));
                        continue; // hold for one or more steps (reordering)
                    }
                    let mut next = Vec::new();
                    if origin_client {
                        s.handle_datagram(now, c_addr, &data, &mut next).unwrap();
                        for a in next {
                            stack.push((false, a));
                        }
                    } else {
                        c.handle_datagram(now, s_addr, &data, &mut next).unwrap();
                        for a in next {
                            stack.push((true, a));
                        }
                    }
                }
            }
        }
    }

    // Simulate 400 seconds with 100ms steps, bidirectional traffic every 500ms,
    // 5% packet loss and ~7% reordering (one-step delay).
    for step in 0..4000u64 {
        let now = step * 100;

        // Deliver previously delayed datagrams.
        let mut due = Vec::new();
        let mut keep = Vec::new();
        for item in delayed.drain(..) {
            if item.0 <= step {
                due.push(item);
            } else {
                keep.push(item);
            }
        }
        delayed.extend(keep);
        for (_, from_client, data) in due {
            let mut next = Vec::new();
            if from_client {
                s.handle_datagram(now, c_addr, &data, &mut next).unwrap();
                let stack: Vec<(bool, Action)> = next.into_iter().map(|a| (false, a)).collect();
                process_stack(
                    &mut c,
                    &mut s,
                    stack,
                    now,
                    step,
                    c_addr,
                    s_addr,
                    &mut rng,
                    &mut delayed,
                    &mut delivered_s,
                    &mut delivered_c,
                );
            } else {
                c.handle_datagram(now, s_addr, &data, &mut next).unwrap();
                let stack: Vec<(bool, Action)> = next.into_iter().map(|a| (true, a)).collect();
                process_stack(
                    &mut c,
                    &mut s,
                    stack,
                    now,
                    step,
                    c_addr,
                    s_addr,
                    &mut rng,
                    &mut delayed,
                    &mut delivered_s,
                    &mut delivered_c,
                );
            }
        }

        let mut ca = Vec::new();
        if step % 5 == 0 {
            let pkt_c = ipv4(
                [10, 77, 0, 1],
                [10, 77, 0, 2],
                format!("c{step}").as_bytes(),
            );
            let _ = c.send_ip_packet(now, &pkt_c, &mut ca);
        }
        c.tick(now, &mut ca);
        let stack: Vec<(bool, Action)> = ca.into_iter().map(|a| (true, a)).collect();
        process_stack(
            &mut c,
            &mut s,
            stack,
            now,
            step,
            c_addr,
            s_addr,
            &mut rng,
            &mut delayed,
            &mut delivered_s,
            &mut delivered_c,
        );

        let mut sa = Vec::new();
        if step % 5 == 2 {
            let pkt_s = ipv4(
                [10, 77, 0, 2],
                [10, 77, 0, 1],
                format!("s{step}").as_bytes(),
            );
            let _ = s.send_ip_packet(now, &pkt_s, &mut sa);
        }
        s.tick(now, &mut sa);
        let stack: Vec<(bool, Action)> = sa.into_iter().map(|a| (false, a)).collect();
        process_stack(
            &mut c,
            &mut s,
            stack,
            now,
            step,
            c_addr,
            s_addr,
            &mut rng,
            &mut delayed,
            &mut delivered_s,
            &mut delivered_c,
        );
    }
    assert!(c.stats().handshakes >= 1, "initial handshake");
    assert!(c.stats().rekeys >= 1, "long-running session must rekey");
    assert!(
        delivered_s > 100,
        "client->server traffic delivered under loss: {delivered_s}"
    );
    assert!(
        delivered_c > 100,
        "server->client traffic delivered under loss: {delivered_c}"
    );
}

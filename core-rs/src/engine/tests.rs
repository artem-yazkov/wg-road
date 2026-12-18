//! Engine unit tests.

use super::cookie::MAX_HANDSHAKE_RATE_IPS;
use super::*;
use crate::crypto::{public_key, random_key};
use crate::ipnet::AllowedIp;
use crate::messages::TransportData;
use crate::session::Session;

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
fn jitter_is_bounded_and_zero_key_dh_rejected() {
    for _ in 0..200 {
        assert!(random_jitter_ms().unwrap() <= REKEY_TIMEOUT_JITTER_MAX_MS);
    }
    let priv_key = random_key().unwrap();
    assert!(crate::crypto::dh(&priv_key, &[0u8; 32]).is_err());
    // Low-order point u=1 also yields the all-zero shared secret for X25519.
    let mut one = [0u8; 32];
    one[0] = 1;
    assert!(crate::crypto::dh(&priv_key, &one).is_err());
}

#[test]
fn sharded_indices_carry_shard_id_in_high_byte() {
    for shard in [0u8, 1, 42, 255] {
        let e = Engine::new_sharded(random_key().unwrap(), false, shard).unwrap();
        for _ in 0..100 {
            let idx = e.allocate_index().unwrap();
            assert_ne!(idx, 0);
            assert_eq!((idx >> 24) as u8, shard);
        }
    }
}

#[test]
fn auto_under_load_switches_to_cookies_under_flood() {
    let c_priv = random_key().unwrap();
    let c_pub = public_key(&c_priv);
    let s_priv = random_key().unwrap();
    let s_pub = public_key(&s_priv);
    let mut s = Engine::new(s_priv, false).unwrap();
    s.set_auto_under_load(true);
    s.add_peer(PeerConfig {
        public_key: c_pub,
        preshared_key: None,
        endpoint: None,
        allowed_ips: vec![AllowedIp::parse("10.0.0.0/24").unwrap()],
        persistent_keepalive_secs: None,
    })
    .unwrap();
    let src: SocketAddr = "127.0.0.1:44000".parse().unwrap();
    let mut saw_type2 = false;
    let mut saw_cookie = false;
    let mut out = Vec::new();
    for i in 0..120u64 {
        let mut ts = [0u8; 12];
        ts[4..].copy_from_slice(&(i + 1).to_be_bytes());
        let (_, msg) =
            create_initiation(&c_priv, &c_pub, &s_pub, 100 + i as u32, ts, None).unwrap();
        out.clear();
        let _ = s.handle_datagram(0, src, &msg, &mut out);
        if out
            .iter()
            .any(|a| matches!(a, Action::SendDatagram { data, .. } if data[0] == 2))
        {
            saw_type2 = true;
        }
        if out
            .iter()
            .any(|a| matches!(a, Action::SendDatagram { data, .. } if data[0] == 3))
        {
            saw_cookie = true;
            break;
        }
    }
    assert!(saw_type2);
    assert!(saw_cookie);
    assert!(s.stats().cookies_sent >= 1);
}

#[test]
fn outgoing_ipv6_fragments_are_reassembled_before_tcp_analytics() {
    use std::net::Ipv6Addr;

    let peer_pub = public_key(&random_key().unwrap());
    let ep: SocketAddr = "127.0.0.1:62002".parse().unwrap();
    let mut e = Engine::new(random_key().unwrap(), false).unwrap();
    e.add_peer(PeerConfig {
        public_key: peer_pub,
        preshared_key: None,
        endpoint: Some(ep),
        allowed_ips: vec![AllowedIp::parse("fd00::/64").unwrap()],
        persistent_keepalive_secs: None,
    })
    .unwrap();
    let ka = random_key().unwrap();
    let kb = random_key().unwrap();
    e.peers[0].current = Some(Session::new(1, 2, ka, kb, 0, true));

    let src: Ipv6Addr = "fd00::1".parse().unwrap();
    let dst: Ipv6Addr = "fd00::2".parse().unwrap();
    let frag_packet = |offset: usize, more: bool, payload: &[u8]| {
        let mut p = vec![0u8; 40 + 8 + payload.len()];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        p[6] = 44;
        p[7] = 64;
        p[8..24].copy_from_slice(&src.octets());
        p[24..40].copy_from_slice(&dst.octets());
        p[40] = 6;
        let frag = (((offset / 8) as u16) << 3) | u16::from(more);
        p[42..44].copy_from_slice(&frag.to_be_bytes());
        p[44..48].copy_from_slice(&7u32.to_be_bytes());
        p[48..].copy_from_slice(payload);
        p
    };
    // TCP SYN split inside the 20-byte TCP header (first fragment 8 bytes).
    let mut tcp = [0u8; 20];
    tcp[0..2].copy_from_slice(&43000u16.to_be_bytes());
    tcp[2..4].copy_from_slice(&443u16.to_be_bytes());
    tcp[12] = 0x50;
    tcp[13] = 0x02; // SYN
    let f1 = frag_packet(0, true, &tcp[..8]);
    let f2 = frag_packet(8, false, &tcp[8..]);

    let mut out = Vec::new();
    e.send_ip_packet(0, &f1, &mut out).unwrap();
    assert!(matches!(
        out.as_slice(),
        [Action::SendDatagram {
            plaintext_len,
            tcp: None,
            ..
        }] if *plaintext_len == f1.len()
    ));
    assert_eq!(e.tcp_fragments.pending_entries(), 1);

    out.clear();
    e.send_ip_packet(0, &f2, &mut out).unwrap();
    assert!(matches!(
        out.as_slice(),
        [Action::SendDatagram {
            plaintext_len,
            tcp: Some(_),
            ..
        }] if *plaintext_len == f2.len()
    ));
    assert_eq!(e.tcp_fragments.pending_entries(), 0);

    // Incomplete outgoing fragments are dropped when the peer is removed.
    e.send_ip_packet(0, &f1, &mut out).unwrap();
    assert_eq!(e.tcp_fragments.pending_entries(), 1);
    e.remove_peer(0).unwrap();
    assert_eq!(e.tcp_fragments.pending_entries(), 0);
}

#[test]
fn remove_peer_removes_routes_and_allows_readd() {
    use std::net::{IpAddr, Ipv4Addr};
    let pubkey = public_key(&random_key().unwrap());
    let mut e = Engine::new(random_key().unwrap(), false).unwrap();
    let cfg = || PeerConfig {
        public_key: pubkey,
        preshared_key: None,
        endpoint: Some("127.0.0.1:65000".parse().unwrap()),
        allowed_ips: vec![AllowedIp::parse("10.123.0.0/24").unwrap()],
        persistent_keepalive_secs: None,
    };
    let idx = e.add_peer(cfg()).unwrap();
    assert_eq!(e.peer_count(), 1);
    let dst = IpAddr::V4(Ipv4Addr::new(10, 123, 0, 9));
    assert_eq!(e.routes.lookup(dst), Some(idx));
    e.remove_peer_by_pub(&pubkey).unwrap();
    assert_eq!(e.peer_count(), 0);
    assert_eq!(e.routes.lookup(dst), None);
    let pkt = ipv4([10, 0, 0, 1], [10, 123, 0, 9], b"x");
    let mut out = Vec::new();
    assert_eq!(
        e.send_ip_packet(0, &pkt, &mut out),
        Err(EngineError::NoRoute)
    );
    assert_eq!(e.remove_peer_by_pub(&pubkey), Err(EngineError::UnknownPeer));
    // Same peer key can be added again after removal, reusing the freed slot.
    let old_generation = e.peers[idx].generation;
    let idx2 = e.add_peer(cfg()).unwrap();
    assert_eq!(idx2, idx);
    assert_eq!(e.peer_count(), 1);
    assert_eq!(e.peers.len(), 1);
    assert_eq!(e.peer_deadlines.len(), 1);
    assert!(e.peers[idx2].generation > old_generation);
    assert_eq!(e.routes.lookup(dst), Some(idx2));

    // Repeated add/remove must not grow the peer slot vector.
    for i in 0..100u8 {
        let key = public_key(&random_key().unwrap());
        let idx = e
            .add_peer(PeerConfig {
                public_key: key,
                preshared_key: Some([i; 32]),
                endpoint: None,
                allowed_ips: vec![
                    AllowedIp::new(IpAddr::V4(Ipv4Addr::new(10, 124, 0, i)), 32).unwrap()
                ],
                persistent_keepalive_secs: None,
            })
            .unwrap();
        assert!(idx < 2);
        e.remove_peer(idx).unwrap();
        assert_eq!(e.peers[idx].psk, [0u8; 32]);
    }
    assert!(e.peers.len() <= 2);
    assert_eq!(e.free_peers.len(), 1);
}

#[test]
fn next_timestamp_is_strictly_monotonic_after_clock_rollback() {
    let mut last = [0x7Fu8; 12];
    let old = last;
    let ts = next_timestamp(&mut last);
    assert!(ts > old);
    assert_eq!(last, ts);
    let ts2 = next_timestamp(&mut last);
    assert!(ts2 > ts);
    assert_eq!(last, ts2);
}

#[test]
fn rekey_after_messages_triggers_handshake() {
    let peer_pub = public_key(&random_key().unwrap());
    let ep: SocketAddr = "127.0.0.1:62001".parse().unwrap();
    let mut e = Engine::new(random_key().unwrap(), false).unwrap();
    e.add_peer(PeerConfig {
        public_key: peer_pub,
        preshared_key: None,
        endpoint: Some(ep),
        allowed_ips: vec![AllowedIp::parse("10.0.0.0/24").unwrap()],
        persistent_keepalive_secs: None,
    })
    .unwrap();
    let ka = random_key().unwrap();
    let kb = random_key().unwrap();
    let sess = Session::new(123, 456, ka, kb, 0, true);
    sess.set_send_counter_for_test(REKEY_AFTER_MESSAGES);
    e.peers[0].current = Some(sess);
    let mut out = Vec::new();
    e.send_ip_packet(
        1000,
        &ipv4([10, 0, 0, 1], [10, 0, 0, 2], b"trigger"),
        &mut out,
    )
    .unwrap();
    assert!(out
        .iter()
        .any(|a| matches!(a, Action::SendDatagram { data, .. } if data[0] == 4)));
    assert!(
        out.iter()
            .any(|a| matches!(a, Action::SendDatagram { data, .. } if data[0] == 1)),
        "REKEY_AFTER_MESSAGES must trigger a new handshake"
    );
}

#[test]
fn receive_side_rekey_threshold_triggers_handshake() {
    let c_priv = random_key().unwrap();
    let c_pub = public_key(&c_priv);
    let s_priv = random_key().unwrap();
    let s_pub = public_key(&s_priv);
    let c_addr: SocketAddr = "127.0.0.1:62010".parse().unwrap();
    let s_addr: SocketAddr = "127.0.0.1:62011".parse().unwrap();
    let ka = random_key().unwrap();
    let kb = random_key().unwrap();

    let mut c = Engine::new(c_priv, false).unwrap();
    c.add_peer(PeerConfig {
        public_key: s_pub,
        preshared_key: None,
        endpoint: Some(s_addr),
        allowed_ips: vec![AllowedIp::parse("10.0.0.0/24").unwrap()],
        persistent_keepalive_secs: None,
    })
    .unwrap();
    c.peers[0].current = Some(Session::new(1, 2, ka, kb, 0, true));
    c.session_map.insert(
        1,
        SessionRef {
            peer: 0,
            slot: SessionSlot::Current,
        },
    );

    let mut s = Engine::new(s_priv, false).unwrap();
    s.add_peer(PeerConfig {
        public_key: c_pub,
        preshared_key: None,
        endpoint: Some(c_addr),
        allowed_ips: vec![AllowedIp::parse("10.0.0.0/24").unwrap()],
        persistent_keepalive_secs: None,
    })
    .unwrap();
    let mut server_sess = Session::new(2, 1, kb, ka, 0, false);
    server_sess.confirmed = true;
    s.peers[0].current = Some(server_sess);

    // Build a valid transport packet from server at exactly 120s - 10s - 5s.
    let now = REKEY_AFTER_TIME_MS - KEEPALIVE_TIMEOUT_MS - REKEY_TIMEOUT_MS;
    let data = {
        let sess = s.peers[0].current.as_mut().unwrap();
        sess.encrypt(&ipv4([10, 0, 0, 2], [10, 0, 0, 1], b"incoming"), now)
            .unwrap()
    };
    assert_eq!(TransportData::parse(&data).unwrap().receiver_index, 1);
    let mut out = Vec::new();
    c.handle_datagram(now, s_addr, &data, &mut out).unwrap();
    assert!(out
        .iter()
        .any(|a| matches!(a, Action::DeliverPacket { .. })));
    assert!(
        out.iter()
            .any(|a| matches!(a, Action::SendDatagram { data, .. } if data[0] == 1)),
        "initiator must start rekey after receive-side threshold"
    );
}

#[test]
fn tick_drops_expired_previous_and_next_sessions() {
    let mut e = Engine::new(random_key().unwrap(), false).unwrap();
    let peer_pub = public_key(&random_key().unwrap());
    e.add_peer(PeerConfig {
        public_key: peer_pub,
        preshared_key: None,
        endpoint: Some("127.0.0.1:62020".parse().unwrap()),
        allowed_ips: vec![AllowedIp::parse("10.0.0.0/24").unwrap()],
        persistent_keepalive_secs: None,
    })
    .unwrap();
    let ka = random_key().unwrap();
    let kb = random_key().unwrap();
    e.peers[0].current = Some(Session::new(1, 2, ka, kb, 100, true));
    e.peers[0].previous = Some(Session::new(3, 4, ka, kb, 100, true));
    e.peers[0].next = Some(Session::new(5, 6, ka, kb, 100, false));
    e.session_map.insert(
        1,
        SessionRef {
            peer: 0,
            slot: SessionSlot::Current,
        },
    );
    e.session_map.insert(
        3,
        SessionRef {
            peer: 0,
            slot: SessionSlot::Previous,
        },
    );
    e.session_map.insert(
        5,
        SessionRef {
            peer: 0,
            slot: SessionSlot::Next,
        },
    );
    e.schedule_peer(0, 100);
    let mut out = Vec::new();
    e.tick(100 + REJECT_AFTER_TIME_MS - 1, &mut out);
    assert!(e.peers[0].current.is_some());
    assert!(e.peers[0].previous.is_some());
    assert!(e.peers[0].next.is_some());
    e.tick(100 + REJECT_AFTER_TIME_MS, &mut out);
    assert!(e.peers[0].current.is_none());
    assert!(e.peers[0].previous.is_none());
    assert!(e.peers[0].next.is_none());
}

#[test]
fn auto_under_load_handles_distributed_ips_and_bounds_rate_map() {
    let mut c = CookieState::new(0).unwrap();
    // 100 unique source IPs within one window must trip the global limit
    // on the 101st handshake (previously only per-IP counters existed).
    for i in 0..100u16 {
        let ip = Ipv4Addr::new(10, 0, (i / 256) as u8, (i % 256) as u8);
        let src = SocketAddr::new(IpAddr::V4(ip), 40000);
        assert!(!c.under_load(false, true, src, 10));
    }
    let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 1, 0, 1)), 40000);
    assert!(c.under_load(false, true, src, 10));

    // A spoofed-IP flood must not grow the per-IP table without bound.
    for i in 0..20_000u32 {
        let ip = Ipv4Addr::from(0x0b00_0000u32 + i);
        let src = SocketAddr::new(IpAddr::V4(ip), 40000);
        let _ = c.under_load(false, true, src, 20);
    }
    assert!(c.handshake_rates.len() <= MAX_HANDSHAKE_RATE_IPS);
    // After the window expires the counters reset.
    let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 2, 0, 1)), 40000);
    assert!(!c.under_load(false, true, src, 1021));
}

#[test]
fn update_peer_resumes_queued_packets_and_psk_rehandshake() {
    let local_priv = random_key().unwrap();
    let peer_priv = random_key().unwrap();
    let peer_pub = public_key(&peer_priv);
    let mut e = Engine::new(local_priv, false).unwrap();
    let cfg = |endpoint: Option<&str>, psk: Option<[u8; 32]>| PeerConfig {
        public_key: peer_pub,
        preshared_key: psk,
        endpoint: endpoint.map(|s| s.parse().unwrap()),
        allowed_ips: vec![AllowedIp::parse("10.0.0.0/24").unwrap()],
        persistent_keepalive_secs: None,
    };
    let idx = e.add_peer(cfg(None, None)).unwrap();
    let mut out = Vec::new();
    let pkt = ipv4([10, 0, 0, 1], [10, 0, 0, 2], b"queued");
    e.send_ip_packet(1000, &pkt, &mut out).unwrap();
    assert!(out.is_empty());
    assert_eq!(e.queued_packets(idx), 1);

    // Adding an endpoint via UAPI must immediately start a handshake for
    // the already queued packet instead of waiting for new traffic.
    e.update_peer(1001, idx, cfg(Some("127.0.0.1:51820"), None), &mut out)
        .unwrap();
    assert!(matches!(
        out.first(),
        Some(Action::SendDatagram { peer: Some(p), data, .. }) if *p == idx && data[0] == 1
    ));

    // Changing the PSK invalidates the keyed state and must initiate a
    // fresh handshake immediately, even within the normal retry interval.
    out.clear();
    e.update_peer(
        1002,
        idx,
        PeerConfig {
            public_key: peer_pub,
            preshared_key: Some([9u8; 32]),
            endpoint: Some("127.0.0.1:51820".parse().unwrap()),
            allowed_ips: vec![AllowedIp::parse("10.0.0.0/24").unwrap()],
            persistent_keepalive_secs: None,
        },
        &mut out,
    )
    .unwrap();
    assert!(matches!(
        out.first(),
        Some(Action::SendDatagram { peer: Some(p), data, .. }) if *p == idx && data[0] == 1
    ));
}

#[test]
fn scales_to_100k_peers_with_o1_routing_and_session_lookup() {
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Instant;
    let mut e = Engine::new(random_key().unwrap(), false).unwrap();
    let count = 100_000usize;
    let c_priv = random_key().unwrap();
    let c_pub = public_key(&c_priv);
    let start = Instant::now();
    for i in 0..count {
        let key = if i == count - 1 {
            c_pub
        } else {
            let mut k = [0u8; 32];
            k[24..28].copy_from_slice(&(i as u32).to_be_bytes());
            k[0] = (i & 0xff) as u8;
            k
        };
        let ip = Ipv4Addr::from(0x0a00_0000u32 + i as u32);
        e.add_peer(PeerConfig {
            public_key: key,
            preshared_key: None,
            endpoint: None,
            allowed_ips: vec![AllowedIp::new(IpAddr::V4(ip), 32).unwrap()],
            persistent_keepalive_secs: None,
        })
        .unwrap();
    }
    assert_eq!(e.peer_count(), count);
    assert!(
        start.elapsed().as_secs() < 30,
        "adding 100k peers took {:?}",
        start.elapsed()
    );

    let target_ip = IpAddr::V4(Ipv4Addr::from(0x0a00_0000u32 + (count as u32 - 1)));
    assert_eq!(e.routes.lookup(target_ip), Some(count - 1));

    // Handshake for the last peer must be found via the public-key index.
    let server_pub = e.local_public_key();
    let (_, init) =
        create_initiation(&c_priv, &c_pub, &server_pub, 424242, [7u8; 12], None).unwrap();
    let src: SocketAddr = "127.0.0.1:43000".parse().unwrap();
    let mut out = Vec::new();
    let hs_start = Instant::now();
    e.handle_datagram(1000, src, &init, &mut out).unwrap();
    assert!(out
        .iter()
        .any(|a| matches!(a, Action::SendDatagram { data, .. } if data[0] == 2)));
    assert!(hs_start.elapsed().as_millis() < 5000);

    // Transport packet for the same peer must be found via session_map directly.
    let (client_send_key, client_recv_key, remote_index) = {
        let sess = e.peers[count - 1].next.as_ref().unwrap();
        (*sess.recv_key(), *sess.send_key(), sess.local_index)
    };
    let mut client_sess = Session::new(
        424242,
        remote_index,
        client_send_key,
        client_recv_key,
        1000,
        true,
    );
    let IpAddr::V4(target_v4) = target_ip else {
        panic!("ipv4")
    };
    let data = client_sess
        .encrypt(&ipv4(target_v4.octets(), [1, 2, 3, 4], b"hello"), 1001)
        .unwrap();
    let mut out = Vec::new();
    let data_start = Instant::now();
    e.handle_datagram(1001, src, &data, &mut out).unwrap();
    assert!(out
        .iter()
        .any(|a| matches!(a, Action::DeliverPacket { peer, .. } if *peer == count - 1)));
    assert!(data_start.elapsed().as_millis() < 5000);
}
#[test]
fn overlapping_allowed_ips_steal_prefix_and_enforce_lpm_on_receive() {
    let mut e = Engine::new(random_key().unwrap(), false).unwrap();
    let pk_a = public_key(&random_key().unwrap());
    let pk_b = public_key(&random_key().unwrap());
    let pk_c = public_key(&random_key().unwrap());
    let add = |e: &mut Engine, pk: Key32, cidr: &str| {
        e.add_peer(PeerConfig {
            public_key: pk,
            preshared_key: None,
            endpoint: Some("127.0.0.1:63000".parse().unwrap()),
            allowed_ips: vec![AllowedIp::parse(cidr).unwrap()],
            persistent_keepalive_secs: None,
        })
        .unwrap()
    };
    let a = add(&mut e, pk_a, "10.0.0.0/8");
    let b = add(&mut e, pk_b, "10.1.0.0/16");
    assert_eq!(
        e.routes.lookup("10.1.2.3".parse().unwrap()),
        Some(b),
        "more specific prefix wins"
    );
    assert_eq!(e.routes.lookup("10.2.3.4".parse().unwrap()), Some(a));

    // Transport from peer A with source 10.1.2.3 is dropped because the
    // longest-prefix owner is peer B, even though A's /8 covers the address.
    let key_a = random_key().unwrap();
    let sess = Session::new(1, 1, key_a, key_a, 0, true);
    e.peers[a].current = Some(sess);
    e.session_map.insert(
        1,
        SessionRef {
            peer: a,
            slot: SessionSlot::Current,
        },
    );
    let src: SocketAddr = "127.0.0.1:63001".parse().unwrap();
    let rejected = {
        let sess = e.peers[a].current.as_mut().unwrap();
        sess.encrypt(&ipv4([10, 1, 2, 3], [10, 1, 2, 4], b"x"), 1000)
            .unwrap()
    };
    let mut out = Vec::new();
    e.handle_datagram(1000, src, &rejected, &mut out).unwrap();
    assert!(
        !out.iter()
            .any(|act| matches!(act, Action::DeliverPacket { .. })),
        "spoofed source via less-specific prefix must be rejected"
    );
    let accepted = {
        let sess = e.peers[a].current.as_mut().unwrap();
        sess.encrypt(&ipv4([10, 2, 3, 4], [10, 1, 2, 4], b"y"), 1001)
            .unwrap()
    };
    out.clear();
    e.handle_datagram(1001, src, &accepted, &mut out).unwrap();
    assert!(out
        .iter()
        .any(|act| matches!(act, Action::DeliverPacket { peer, .. } if *peer == a)));

    // Exact duplicate prefix transfers ownership and removes it from the old peer.
    let c = add(&mut e, pk_c, "10.0.0.0/8");
    assert_eq!(e.routes.lookup("10.2.3.4".parse().unwrap()), Some(c));
    assert!(e.peers[a]
        .allowed_ips
        .iter()
        .all(|n| n.to_string() != "10.0.0.0/8"));
}

#[test]
fn handshake_attempt_timer_is_reset_by_outbound_traffic() {
    let peer_pub = public_key(&random_key().unwrap());
    let ep: SocketAddr = "127.0.0.1:63010".parse().unwrap();
    let mut e = Engine::new(random_key().unwrap(), false).unwrap();
    e.add_peer(PeerConfig {
        public_key: peer_pub,
        preshared_key: None,
        endpoint: Some(ep),
        allowed_ips: vec![AllowedIp::parse("10.0.0.0/24").unwrap()],
        persistent_keepalive_secs: None,
    })
    .unwrap();
    let pkt = ipv4([10, 0, 0, 1], [10, 0, 0, 2], b"queued");
    let mut out = Vec::new();
    e.send_ip_packet(0, &pkt, &mut out).unwrap();
    for now in [1_000u64, 5_000, 10_000, 40_000, 80_000] {
        e.send_ip_packet(now, &pkt, &mut out).unwrap();
        assert_eq!(e.peers[0].attempt_started_ms, Some(now));
    }
    // Last queued packet was at 80s, so 90s does not expire the attempt yet.
    e.tick(REKEY_ATTEMPT_TIME_MS, &mut out);
    assert!(!e.peers[0].give_up);
    assert!(!e.peers[0].queue.is_empty());
    // 80s + 90s expires the reset attempt and clears the queue.
    e.tick(80_000 + REKEY_ATTEMPT_TIME_MS, &mut out);
    assert!(e.peers[0].give_up);
    assert_eq!(e.queued_packets(0), 0);
    assert!(e.peers[0].attempt_started_ms.is_none());
    out.clear();
    e.send_ip_packet(80_000 + REKEY_ATTEMPT_TIME_MS + 1, &pkt, &mut out)
        .unwrap();
    assert!(!e.peers[0].give_up);
    assert!(e.peers[0].attempt_started_ms.is_some());
    assert!(out
        .iter()
        .any(|act| matches!(act, Action::SendDatagram { data, .. } if data[0] == 1)));
}

#[test]
fn responder_persistent_keepalive_does_not_time_rekey() {
    let peer_pub = public_key(&random_key().unwrap());
    let ep: SocketAddr = "127.0.0.1:63011".parse().unwrap();
    let mut e = Engine::new(random_key().unwrap(), false).unwrap();
    e.add_peer(PeerConfig {
        public_key: peer_pub,
        preshared_key: None,
        endpoint: Some(ep),
        allowed_ips: vec![AllowedIp::parse("10.0.0.0/24").unwrap()],
        persistent_keepalive_secs: Some(25),
    })
    .unwrap();
    let ka = random_key().unwrap();
    let kb = random_key().unwrap();
    let mut sess = Session::new(1, 2, ka, kb, 0, false);
    sess.confirmed = true;
    e.peers[0].current = Some(sess);
    e.peers[0].last_sent_ms = Some(0);
    e.peers[0].last_recv_ms = Some(0);
    e.session_map.insert(
        1,
        SessionRef {
            peer: 0,
            slot: SessionSlot::Current,
        },
    );
    let mut out = Vec::new();
    e.tick(REKEY_AFTER_TIME_MS, &mut out);
    assert!(
        !out.iter()
            .any(|a| matches!(a, Action::SendDatagram { data, .. } if data[0] == 1)),
        "responder must not rekey solely on REKEY_AFTER_TIME even with persistent keepalive"
    );
    assert!(out
        .iter()
        .any(|a| matches!(a, Action::SendDatagram { data, .. } if data[0] == 4)));
}

#[test]
fn shard_fallback_decrypt_applies_outer_ecn() {
    let (mut c, mut s, c_addr, _s_addr) = offload_pair();
    let mut packet = ipv4([10, 0, 0, 1], [10, 0, 0, 2], b"ecn-fallback");
    packet[1] = 0xB9;
    let mut buf = Vec::new();
    let mut out = Vec::new();
    let prep = c
        .prepare_outgoing(10, &packet, &mut buf, &mut out)
        .unwrap()
        .unwrap();
    assert_eq!(prep.tos, 1);
    prep.encrypt(&mut buf).unwrap();
    let mut incoming = buf;
    let prep = s
        .prepare_incoming_with_tos(c_addr, &incoming, Some(0x03))
        .unwrap();
    let plain_len = prep.decrypt(20, &mut incoming).unwrap();
    let mut sout = Vec::new();
    let delivery = s
        .finish_incoming(prep, 20, Ok(plain_len), &mut incoming, &mut sout)
        .unwrap()
        .expect("allowed source must be delivered");
    let delivered = &delivery.packet[delivery.start..delivery.start + delivery.len];
    assert_eq!(delivered[1] & 0x03, 3);
    assert_eq!(delivered[1] & !0x03, 0xB8);
}

#[test]
fn response_under_load_requires_and_produces_cookie_mac2() {
    let a_priv = random_key().unwrap();
    let a_pub = public_key(&a_priv);
    let b_priv = random_key().unwrap();
    let b_pub = public_key(&b_priv);
    let a_addr: SocketAddr = "127.0.0.1:62110".parse().unwrap();
    let b_addr: SocketAddr = "127.0.0.1:62111".parse().unwrap();
    let mut a = Engine::new(a_priv, true).unwrap();
    let mut b = Engine::new(b_priv, false).unwrap();
    for (e, pk, ep) in [(&mut a, b_pub, b_addr), (&mut b, a_pub, a_addr)] {
        e.add_peer(PeerConfig {
            public_key: pk,
            preshared_key: None,
            endpoint: Some(ep),
            allowed_ips: vec![AllowedIp::parse("10.0.0.0/24").unwrap()],
            persistent_keepalive_secs: None,
        })
        .unwrap();
    }
    let send_buf = |from_a: bool| {
        if from_a {
            ipv4([10, 0, 0, 1], [10, 0, 0, 2], b"from-a")
        } else {
            ipv4([10, 0, 0, 2], [10, 0, 0, 1], b"from-b")
        }
    };
    // A initiates; B has no cookie from A yet, so its response MAC2 is zero.
    let mut a_out = Vec::new();
    a.send_ip_packet(0, &send_buf(true), &mut a_out).unwrap();
    let init1 = a_out
        .iter()
        .find_map(|action| match action {
            Action::SendDatagram { data, tos, .. } if data.first() == Some(&1) => {
                assert_eq!(*tos, crate::constants::HANDSHAKE_TOS);
                Some(data.clone())
            }
            _ => None,
        })
        .expect("A initiation");
    let mut b_out = Vec::new();
    b.handle_datagram(0, a_addr, &init1, &mut b_out).unwrap();
    let resp1 = b_out
        .iter()
        .find_map(|action| match action {
            Action::SendDatagram { data, tos, .. } if data.first() == Some(&2) => {
                assert_eq!(*tos, crate::constants::HANDSHAKE_TOS);
                Some(data.clone())
            }
            _ => None,
        })
        .expect("B response");
    assert_eq!(&resp1[76..92], &[0u8; 16], "B had no cookie yet");

    // A is under load, so it rejects the response without MAC2 and sends a
    // cookie reply to B instead of establishing a session.
    let mut a_out2 = Vec::new();
    a.handle_datagram(0, b_addr, &resp1, &mut a_out2).unwrap();
    assert!(!a.peer_is_established(0));
    let cookie_reply = a_out2
        .iter()
        .find_map(|action| match action {
            Action::SendDatagram { data, tos, .. } if data.first() == Some(&3) => {
                assert_eq!(*tos, crate::constants::HANDSHAKE_TOS);
                Some(data.clone())
            }
            _ => None,
        })
        .expect("A cookie reply to response");
    let mut b_out2 = Vec::new();
    b.handle_datagram(0, a_addr, &cookie_reply, &mut b_out2)
        .unwrap();
    assert!(b.peers[0].cookie.is_some(), "B must store cookie from A");

    // A retries after REKEY_TIMEOUT; B now has a cookie and must include MAC2.
    a.tick(6_000, &mut a_out2);
    let init2 = a_out2
        .iter()
        .rev()
        .find_map(|action| match action {
            Action::SendDatagram { data, .. } if data.first() == Some(&1) => Some(data.clone()),
            _ => None,
        })
        .expect("A retry initiation");
    b_out.clear();
    b.handle_datagram(6_000, a_addr, &init2, &mut b_out)
        .unwrap();
    let resp2 = b_out
        .iter()
        .find_map(|action| match action {
            Action::SendDatagram { data, .. } if data.first() == Some(&2) => Some(data.clone()),
            _ => None,
        })
        .expect("B response with cookie");
    assert_ne!(
        &resp2[76..92],
        &[0u8; 16],
        "B response must carry MAC2 when it has a cookie"
    );
    a_out2.clear();
    a.handle_datagram(6_000, b_addr, &resp2, &mut a_out2)
        .unwrap();
    assert!(
        a.peer_is_established(0),
        "A must accept valid response MAC2"
    );
    // Pump A's confirmation/data so B promotes its pending responder session.
    for action in a_out2 {
        if let Action::SendDatagram { data, .. } = action {
            let mut b_final = Vec::new();
            b.handle_datagram(6_000, a_addr, &data, &mut b_final)
                .unwrap();
        }
    }
    assert!(b.peer_is_established(0));
}

fn offload_pair() -> (Engine, Engine, SocketAddr, SocketAddr) {
    let c_priv = random_key().unwrap();
    let c_pub = public_key(&c_priv);
    let s_priv = random_key().unwrap();
    let s_pub = public_key(&s_priv);
    let c_addr: SocketAddr = "127.0.0.1:62100".parse().unwrap();
    let s_addr: SocketAddr = "127.0.0.1:62101".parse().unwrap();
    let ka = random_key().unwrap();
    let kb = random_key().unwrap();

    let mut c = Engine::new(c_priv, false).unwrap();
    c.add_peer(PeerConfig {
        public_key: s_pub,
        preshared_key: None,
        endpoint: Some(s_addr),
        allowed_ips: vec![AllowedIp::parse("10.0.0.0/24").unwrap()],
        persistent_keepalive_secs: None,
    })
    .unwrap();
    let mut cs = Session::new(1, 2, ka, kb, 0, true);
    cs.confirmed = true;
    c.peers[0].current = Some(cs);
    c.session_map.insert(
        1,
        SessionRef {
            peer: 0,
            slot: SessionSlot::Current,
        },
    );

    let mut s = Engine::new(s_priv, false).unwrap();
    s.add_peer(PeerConfig {
        public_key: c_pub,
        preshared_key: None,
        endpoint: Some(c_addr),
        allowed_ips: vec![AllowedIp::parse("10.0.0.0/24").unwrap()],
        persistent_keepalive_secs: None,
    })
    .unwrap();
    let mut ss = Session::new(2, 1, kb, ka, 0, false);
    ss.confirmed = true;
    s.peers[0].current = Some(ss);
    s.session_map.insert(
        2,
        SessionRef {
            peer: 0,
            slot: SessionSlot::Current,
        },
    );
    (c, s, c_addr, s_addr)
}

#[test]
fn offloaded_batch_path_roundtrips_accounts_and_rejects_replay() {
    let (mut c, mut s, c_addr, _s_addr) = offload_pair();
    let packet = ipv4([10, 0, 0, 1], [10, 0, 0, 2], b"offloaded-batch");
    let mut buf = Vec::new();
    let mut out = Vec::new();
    let prep = c
        .prepare_outgoing(10, &packet, &mut buf, &mut out)
        .unwrap()
        .expect("established peer must use offload path");
    assert!(out.is_empty());
    prep.encrypt(&mut buf).unwrap();
    let datagram = buf.clone();
    let original_datagram = datagram.clone();
    c.finish_outgoing(prep, 10, buf, Ok(()), &mut out).unwrap();
    assert_eq!(c.stats().tx_packets, 1);
    assert_eq!(c.stats().tx_bytes, packet.len() as u64);
    assert!(matches!(out.as_slice(), [Action::SendDatagram { .. }]));

    let mut incoming = datagram;
    let prep = s.prepare_incoming(c_addr, &incoming).unwrap();
    let plain_len = prep.decrypt(20, &mut incoming).unwrap();
    assert_eq!(plain_len, packet.len());
    let mut sout = Vec::new();
    let delivery = s
        .finish_incoming(prep, 20, Ok(plain_len), &mut incoming, &mut sout)
        .unwrap()
        .expect("allowed source must be delivered");
    assert_eq!(
        &delivery.packet[delivery.start..delivery.start + delivery.len],
        packet.as_slice()
    );
    assert_eq!(s.stats().rx_packets, 1);
    assert_eq!(s.stats().rx_bytes, packet.len() as u64);

    // Replaying the same counter must be rejected without advancing counters.
    let mut replay = original_datagram;
    let prep = s.prepare_incoming(c_addr, &replay).unwrap();
    let len = prep.decrypt(20, &mut replay).unwrap();
    assert!(matches!(
        s.finish_incoming(prep, 20, Ok(len), &mut replay, &mut sout),
        Err(EngineError::Transport(
            crate::session::TransportError::Replay
        ))
    ));
    assert_eq!(s.stats().dropped, 1);
}

#[test]
fn fallback_transport_roaming_bumps_session_version() {
    let (mut c, mut s, c_addr, _s_addr) = offload_pair();
    let initial: SocketAddr = "127.0.0.1:62150".parse().unwrap();
    let roamed: SocketAddr = "127.0.0.1:62151".parse().unwrap();
    assert_eq!(s.peer_endpoint(0), Some(c_addr));

    // Shard fallback path via Engine::handle_transport_owned.
    let packet = ipv4([10, 0, 0, 1], [10, 0, 0, 2], b"roam-1");
    let first = {
        let mut buf = Vec::new();
        let mut out = Vec::new();
        let prep = c
            .prepare_outgoing(10, &packet, &mut buf, &mut out)
            .unwrap()
            .unwrap();
        prep.encrypt(&mut buf).unwrap();
        buf
    };
    let version_before = s.session_version();
    let mut out = Vec::new();
    s.handle_datagram(20, initial, &first, &mut out).unwrap();
    assert_eq!(s.peer_endpoint(0), Some(initial));
    assert_eq!(s.session_version(), version_before.wrapping_add(1));
    let version_after_roam = s.session_version();

    // Same source address must not republish the snapshot.
    let second = {
        let mut buf = Vec::new();
        let mut out = Vec::new();
        let prep = c
            .prepare_outgoing(11, &packet, &mut buf, &mut out)
            .unwrap()
            .unwrap();
        prep.encrypt(&mut buf).unwrap();
        buf
    };
    out.clear();
    s.handle_datagram(21, initial, &second, &mut out).unwrap();
    assert_eq!(s.session_version(), version_after_roam);

    // Shard offloaded batch path.
    let offloaded_before = s.session_version();
    s.record_offloaded_rx(0, 22, 1, packet.len() as u64, Some(roamed))
        .unwrap();
    assert_eq!(s.peer_endpoint(0), Some(roamed));
    assert_eq!(s.session_version(), offloaded_before.wrapping_add(1));
    let offloaded_after = s.session_version();
    s.record_offloaded_rx(0, 23, 1, packet.len() as u64, Some(roamed))
        .unwrap();
    assert_eq!(s.session_version(), offloaded_after);
}

#[test]
fn finish_incoming_roaming_bumps_session_version() {
    let (mut c, mut s, c_addr, _s_addr) = offload_pair();
    let initial = c_addr;
    let roamed: SocketAddr = "127.0.0.1:62160".parse().unwrap();
    let packet = ipv4([10, 0, 0, 1], [10, 0, 0, 2], b"roam-finish");
    let mut buf = Vec::new();
    let mut out = Vec::new();
    let prep = c
        .prepare_outgoing(10, &packet, &mut buf, &mut out)
        .unwrap()
        .unwrap();
    prep.encrypt(&mut buf).unwrap();
    let mut incoming = buf;
    let prep = s.prepare_incoming(initial, &incoming).unwrap();
    let plain_len = prep.decrypt(20, &mut incoming).unwrap();
    let version_before = s.session_version();
    let mut sout = Vec::new();
    let delivery = s
        .finish_incoming(prep, 20, Ok(plain_len), &mut incoming, &mut sout)
        .unwrap()
        .expect("allowed source must be delivered");
    assert_eq!(delivery.len, packet.len());
    assert_eq!(s.peer_endpoint(0), Some(initial));
    // Source equals the configured endpoint: no snapshot version bump.
    assert_eq!(s.session_version(), version_before);

    let mut buf2 = Vec::new();
    let mut out2 = Vec::new();
    let prep = c
        .prepare_outgoing(11, &packet, &mut buf2, &mut out2)
        .unwrap()
        .unwrap();
    prep.encrypt(&mut buf2).unwrap();
    let mut incoming2 = buf2;
    let prep = s.prepare_incoming(roamed, &incoming2).unwrap();
    let plain_len = prep.decrypt(21, &mut incoming2).unwrap();
    let version_after_roam = s.session_version();
    let mut sout2 = Vec::new();
    s.finish_incoming(prep, 21, Ok(plain_len), &mut incoming2, &mut sout2)
        .unwrap()
        .expect("roamed source must be delivered");
    assert_eq!(s.peer_endpoint(0), Some(roamed));
    assert_eq!(s.session_version(), version_after_roam.wrapping_add(1));
}

#[test]
fn offloaded_batch_records_stats_roaming_and_rekey() {
    let (_c, mut s, _c_addr, s_addr) = offload_pair();
    let mut out = Vec::new();
    assert_eq!(s.record_offloaded_tx(99, 10, 1, 1, &mut out), Ok(()));
    assert_eq!(s.record_offloaded_rx(99, 10, 1, 1, None), Ok(()));

    assert_eq!(s.record_offloaded_rx(0, 30, 2, 200, Some(s_addr)), Ok(()));
    assert_eq!(s.peer_endpoint(0), Some(s_addr));
    assert_eq!(s.stats().rx_packets, 2);
    assert_eq!(s.stats().rx_bytes, 200);

    // Initiator past REKEY_AFTER_TIME must trigger a handshake from the TX
    // fast path while still recording the offloaded counters.
    let c_priv = random_key().unwrap();
    let c_pub = public_key(&c_priv);
    let s_priv = random_key().unwrap();
    let s_pub = public_key(&s_priv);
    let mut c = Engine::new(c_priv, false).unwrap();
    c.add_peer(PeerConfig {
        public_key: s_pub,
        preshared_key: None,
        endpoint: Some(s_addr),
        allowed_ips: vec![AllowedIp::parse("10.0.0.0/24").unwrap()],
        persistent_keepalive_secs: None,
    })
    .unwrap();
    let ka = random_key().unwrap();
    let kb = random_key().unwrap();
    c.peers[0].current = Some(Session::new(1, 2, ka, kb, 0, true));
    let mut cout = Vec::new();
    c.record_offloaded_tx(0, REKEY_AFTER_TIME_MS + 1, 3, 300, &mut cout)
        .unwrap();
    assert_eq!(c.stats().tx_packets, 3);
    assert_eq!(c.stats().tx_bytes, 300);
    assert!(cout.iter().any(|a| matches!(
        a,
        Action::SendDatagram { data, .. } if data.first() == Some(&1)
    )));
    let _ = (c_pub, s);
}

#[test]
fn offloaded_batch_error_paths_and_next_session_promotion() {
    use crate::session::TransportError;
    let (mut c, mut s, c_addr, s_addr) = offload_pair();
    let mut out = Vec::new();
    assert!(matches!(
        s.prepare_incoming(c_addr, b"short"),
        Err(EngineError::InvalidMessage)
    ));
    let mut unknown = vec![0u8; 32];
    unknown[0] = 4;
    unknown[4..8].copy_from_slice(&77u32.to_le_bytes());
    assert!(matches!(
        s.prepare_incoming(c_addr, &unknown),
        Err(EngineError::UnknownPeer)
    ));

    // Packet with disallowed source IP is decrypted but not delivered.
    let bad_src = ipv4([10, 0, 9, 9], [10, 0, 0, 2], b"blocked");
    let mut buf = Vec::new();
    let prep = c
        .prepare_outgoing(10, &bad_src, &mut buf, &mut out)
        .unwrap()
        .unwrap();
    prep.encrypt(&mut buf).unwrap();
    let mut incoming = buf;
    let prep = s.prepare_incoming(c_addr, &incoming).unwrap();
    let len = prep.decrypt(20, &mut incoming).unwrap();
    let mut sout = Vec::new();
    assert!(s
        .finish_incoming(prep, 20, Ok(len), &mut incoming, &mut sout)
        .unwrap()
        .is_none());
    assert_eq!(s.stats().dropped, 1);

    // Transport decrypt errors increment dropped and propagate.
    let mut incoming = {
        let mut b = Vec::new();
        let p = c
            .prepare_outgoing(
                10,
                &ipv4([10, 0, 0, 1], [10, 0, 0, 2], b"err"),
                &mut b,
                &mut out,
            )
            .unwrap()
            .unwrap();
        p.encrypt(&mut b).unwrap();
        b
    };
    let prep = s.prepare_incoming(c_addr, &incoming).unwrap();
    assert!(matches!(
        s.finish_incoming(
            prep,
            20,
            Err(TransportError::Decrypt),
            &mut incoming,
            &mut sout
        ),
        Err(EngineError::Transport(TransportError::Decrypt))
    ));

    // Outgoing failures: bad direction/endpoint/oversize and crypto result.
    let mut buf = Vec::new();
    assert!(matches!(
        c.prepare_outgoing(10, b"", &mut buf, &mut out),
        Err(EngineError::InvalidPacket)
    ));
    c.peers[0].endpoint = None;
    assert!(matches!(
        c.prepare_outgoing(
            10,
            &ipv4([10, 0, 0, 1], [10, 0, 0, 2], b"x"),
            &mut buf,
            &mut out
        ),
        Err(EngineError::Transport(TransportError::InvalidPacket))
    ));
    c.peers[0].endpoint = Some(s_addr);
    let mut big = vec![0u8; 65536];
    big[0] = 0x45;
    big[16..20].copy_from_slice(&[10, 0, 0, 2]);
    assert!(matches!(
        c.prepare_outgoing(10, &big, &mut buf, &mut out),
        Err(EngineError::Transport(TransportError::TooLarge))
    ));
    let prep = c
        .prepare_outgoing(
            10,
            &ipv4([10, 0, 0, 1], [10, 0, 0, 2], b"fail"),
            &mut buf,
            &mut out,
        )
        .unwrap()
        .unwrap();
    assert!(matches!(
        c.finish_outgoing(
            prep,
            10,
            buf.clone(),
            Err(TransportError::Decrypt),
            &mut out
        ),
        Err(EngineError::Transport(TransportError::Decrypt))
    ));

    // Peer without a session falls back to queueing/handshake path.
    let mut idle = Engine::new(random_key().unwrap(), false).unwrap();
    idle.add_peer(PeerConfig {
        public_key: public_key(&random_key().unwrap()),
        preshared_key: None,
        endpoint: Some(s_addr),
        allowed_ips: vec![AllowedIp::parse("10.1.0.0/24").unwrap()],
        persistent_keepalive_secs: None,
    })
    .unwrap();
    assert!(idle
        .prepare_outgoing(
            10,
            &ipv4([10, 1, 0, 1], [10, 1, 0, 2], b"queued"),
            &mut buf,
            &mut out
        )
        .unwrap()
        .is_none());
    assert!(!idle.peers[0].queue.is_empty());

    // Incoming prep rejections: age, message counter, truncated packet.
    let mut incoming = {
        let mut b = Vec::new();
        let p = c
            .prepare_outgoing(
                10,
                &ipv4([10, 0, 0, 1], [10, 0, 0, 2], b"old"),
                &mut b,
                &mut out,
            )
            .unwrap()
            .unwrap();
        p.encrypt(&mut b).unwrap();
        b
    };
    let prep = s.prepare_incoming(c_addr, &incoming).unwrap();
    assert!(matches!(
        prep.decrypt(REJECT_AFTER_TIME_MS + 1000, &mut incoming),
        Err(TransportError::TooOld)
    ));
    let mut too_many = s.prepare_incoming(c_addr, &incoming).unwrap();
    too_many.counter = REJECT_AFTER_MESSAGES;
    assert!(matches!(
        too_many.decrypt(20, &mut incoming),
        Err(TransportError::TooManyMessages)
    ));
    let mut short = incoming[..31].to_vec();
    let mut truncated = s.prepare_incoming(c_addr, &incoming).unwrap();
    truncated.src = c_addr;
    assert!(matches!(
        truncated.decrypt(20, &mut short),
        Err(TransportError::InvalidPacket)
    ));

    // Next-session packet promotes to current, moves previous session, and
    // flushes queued packets on handshake completion.
    let ka = random_key().unwrap();
    let kb = random_key().unwrap();
    let mut next_server = Session::new(3, 1, kb, ka, 0, false);
    next_server.confirmed = false;
    s.peers[0].next = Some(next_server);
    s.session_map.insert(
        3,
        SessionRef {
            peer: 0,
            slot: SessionSlot::Next,
        },
    );
    let mut client_next = Session::new(4, 3, ka, kb, 0, true);
    let payload = ipv4([10, 0, 0, 1], [10, 0, 0, 2], b"promote");
    let mut encrypted = client_next.encrypt(&payload, 0).unwrap();
    let prep = s.prepare_incoming(c_addr, &encrypted).unwrap();
    let len = prep.decrypt(25, &mut encrypted).unwrap();
    let delivery = s
        .finish_incoming(prep, 25, Ok(len), &mut encrypted, &mut sout)
        .unwrap()
        .expect("promoted session packet must deliver");
    assert_eq!(
        &delivery.packet[delivery.start..delivery.start + delivery.len],
        payload.as_slice()
    );
    assert_eq!(s.peers[0].current.as_ref().unwrap().local_index, 3);
    assert_eq!(s.peers[0].previous.as_ref().unwrap().local_index, 2);
    assert_eq!(s.stats().handshakes, 1);
}

use std::net::{IpAddr, Ipv6Addr, SocketAddr, UdpSocket};
use wg_road::constants::REJECT_AFTER_MESSAGES;
use wg_road::crypto::{public_key, random_key};
use wg_road::engine::{apply_ip_ecn, ip_ecn, Action, Engine, EngineError, PeerConfig};
use wg_road::handshake::{create_initiation, try_create_cookie_reply};
use wg_road::ipnet::AllowedIp;
use wg_road::messages::{CookieReply, TransportData};
use wg_road::runtime::{parse_runtime_peer, Runtime, RuntimeConfig, RuntimePeer};
use wg_road::session::{Session, TransportError};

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

fn ipv6(src: [u8; 16], dst: [u8; 16], payload: &[u8]) -> Vec<u8> {
    let mut p = vec![0u8; 40 + payload.len()];
    p[0] = 0x60;
    p[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    p[6] = 17;
    p[7] = 64;
    p[8..24].copy_from_slice(&src);
    p[24..40].copy_from_slice(&dst);
    p[40..].copy_from_slice(payload);
    p
}

struct Pair {
    c: Engine,
    s: Engine,
    now: u64,
    c_addr: SocketAddr,
    s_addr: SocketAddr,
    delivered_c: Vec<Vec<u8>>,
    delivered_s: Vec<(usize, Vec<u8>)>,
}

impl Pair {
    fn new(under_load_server: bool, psk: Option<[u8; 32]>) -> Self {
        Self::new_custom(
            under_load_server,
            psk,
            "10.99.0.0/24",
            "10.99.0.0/24",
            false,
            None,
        )
    }

    fn new_custom(
        under_load_server: bool,
        psk: Option<[u8; 32]>,
        client_allowed: &str,
        server_allowed: &str,
        both_endpoints: bool,
        keepalive: Option<u16>,
    ) -> Self {
        let c_priv = random_key().unwrap();
        let s_priv = random_key().unwrap();
        let c_pub = public_key(&c_priv);
        let s_pub = public_key(&s_priv);
        let c_addr: SocketAddr = "127.0.0.1:51820".parse().unwrap();
        let s_addr: SocketAddr = "127.0.0.1:51821".parse().unwrap();
        let mut c = Engine::new(c_priv, false).unwrap();
        let mut s = Engine::new(s_priv, under_load_server).unwrap();
        c.add_peer(PeerConfig {
            public_key: s_pub,
            preshared_key: psk,
            endpoint: Some(s_addr),
            allowed_ips: vec![AllowedIp::parse(client_allowed).unwrap()],
            persistent_keepalive_secs: keepalive,
        })
        .unwrap();
        s.add_peer(PeerConfig {
            public_key: c_pub,
            preshared_key: psk,
            endpoint: if both_endpoints { Some(c_addr) } else { None },
            allowed_ips: vec![AllowedIp::parse(server_allowed).unwrap()],
            persistent_keepalive_secs: None,
        })
        .unwrap();
        Self {
            c,
            s,
            now: 0,
            c_addr,
            s_addr,
            delivered_c: Vec::new(),
            delivered_s: Vec::new(),
        }
    }

    fn pump(&mut self, from_client: bool, actions: Vec<Action>) {
        let mut stack: Vec<(bool, Action)> =
            actions.into_iter().map(|a| (from_client, a)).collect();
        let mut guard = 0;
        while let Some((fc, action)) = stack.pop() {
            guard += 1;
            assert!(guard < 20_000, "action loop");
            match action {
                Action::SendDatagram { dest, data, .. } => {
                    let src = if fc { self.c_addr } else { self.s_addr };
                    let mut next = Vec::new();
                    if fc {
                        assert_eq!(dest, self.s_addr);
                        let r = self.s.handle_datagram(self.now, src, &data, &mut next);
                        if fc {
                            // propagate errors for visibility in most scenarios
                            r.expect("server handle_datagram");
                        }
                    } else {
                        assert_eq!(dest, self.c_addr);
                        self.c
                            .handle_datagram(self.now, src, &data, &mut next)
                            .expect("client handle_datagram");
                    }
                    for a in next {
                        stack.push((!fc, a));
                    }
                }
                Action::DeliverPacket { peer, packet } => {
                    if fc {
                        self.delivered_c.push(packet);
                    } else {
                        self.delivered_s.push((peer, packet));
                    }
                }
            }
        }
    }

    fn client_send(&mut self, payload: &[u8]) -> Vec<Action> {
        let pkt = ipv4([10, 99, 0, 1], [10, 99, 0, 2], payload);
        let mut actions = Vec::new();
        self.c.send_ip_packet(self.now, &pkt, &mut actions).unwrap();
        self.pump(true, actions.clone());
        actions
    }

    fn server_send(&mut self, payload: &[u8]) -> Vec<Action> {
        let pkt = ipv4([10, 99, 0, 2], [10, 99, 0, 1], payload);
        let mut actions = Vec::new();
        self.s.send_ip_packet(self.now, &pkt, &mut actions).unwrap();
        self.pump(false, actions.clone());
        actions
    }

    fn tick_both(&mut self, now: u64) {
        self.now = now;
        let mut ca = Vec::new();
        self.c.tick(now, &mut ca);
        self.pump(true, ca);
        let mut sa = Vec::new();
        self.s.tick(now, &mut sa);
        self.pump(false, sa);
    }
}

fn data_actions(actions: &[Action]) -> Vec<Vec<u8>> {
    actions
        .iter()
        .filter_map(|a| match a {
            Action::SendDatagram { data, .. } => Some(data.clone()),
            _ => None,
        })
        .collect()
}

#[test]
fn timer_handshake_attempt_gives_up_and_queue_is_cleared() {
    let c_priv = random_key().unwrap();
    let s_pub = public_key(&random_key().unwrap());
    let s_addr: SocketAddr = "127.0.0.1:52000".parse().unwrap();
    let mut c = Engine::new(c_priv, false).unwrap();
    c.add_peer(PeerConfig {
        public_key: s_pub,
        preshared_key: None,
        endpoint: Some(s_addr),
        allowed_ips: vec![AllowedIp::parse("10.0.0.0/24").unwrap()],
        persistent_keepalive_secs: None,
    })
    .unwrap();
    let pkt = ipv4([10, 0, 0, 1], [10, 0, 0, 2], b"queued");
    let mut actions = Vec::new();
    c.send_ip_packet(0, &pkt, &mut actions).unwrap();
    assert_eq!(c.queued_packets(0), 1);
    assert!(actions
        .iter()
        .any(|a| matches!(a, Action::SendDatagram { data, .. } if data[0] == 1)));

    let mut t = 0u64;
    let mut saw_retry = false;
    while t < 90_000 {
        t += 2_500;
        actions.clear();
        c.tick(t, &mut actions);
        if actions
            .iter()
            .any(|a| matches!(a, Action::SendDatagram { data, .. } if data[0] == 1))
        {
            saw_retry = true;
        }
    }
    assert!(
        saw_retry,
        "handshake initiation should be retried before timeout"
    );
    assert_eq!(
        c.queued_packets(0),
        0,
        "queue is cleared after REKEY_ATTEMPT_TIME"
    );
    assert!(!c.peer_is_established(0));

    // After giving up, ticks alone must not restart handshakes.
    actions.clear();
    c.tick(100_000, &mut actions);
    assert!(!actions
        .iter()
        .any(|a| matches!(a, Action::SendDatagram { data, .. } if data[0] == 1)));

    // A newly queued packet resets the attempt timer and eventually retries.
    let mut actions = Vec::new();
    c.send_ip_packet(100_001, &pkt, &mut actions).unwrap();
    assert_eq!(c.queued_packets(0), 1);
    for step in 1..=5 {
        actions.clear();
        c.tick(100_001 + step * 6_000, &mut actions);
        if actions
            .iter()
            .any(|a| matches!(a, Action::SendDatagram { data, .. } if data[0] == 1))
        {
            return;
        }
    }
    panic!("handshake did not restart after a new packet was queued");
}

#[test]
fn timer_keepalive_after_receive_without_send() {
    let mut p = Pair::new(false, None);
    p.client_send(b"first");
    assert!(p.c.peer_is_established(0));
    assert!(p.s.peer_is_established(0));

    // Server receives another packet at t=1000; its last transport send was t=0 (confirmation).
    p.now = 1000;
    p.client_send(b"second");
    let mut actions = Vec::new();
    p.s.tick(11_000, &mut actions);
    let sent = data_actions(&actions);
    assert!(
        sent.iter().any(|d| d[0] == 4 && d.len() == 32),
        "expected empty keepalive transport packet after KEEPALIVE_TIMEOUT"
    );
}

#[test]
fn timer_initiates_handshake_when_sent_without_receiving() {
    let mut p = Pair::new(false, None);
    p.client_send(b"first");
    // Send from client at t=1000 and drop it (never delivered to server).
    p.now = 1000;
    let pkt = ipv4([10, 99, 0, 1], [10, 99, 0, 2], b"lost");
    let mut actions = Vec::new();
    p.c.send_ip_packet(1000, &pkt, &mut actions).unwrap();
    assert_eq!(actions.len(), 1);
    // No response received for KEEPALIVE + REKEY_TIMEOUT = 15s.
    actions.clear();
    p.c.tick(16_000, &mut actions);
    assert!(
        actions
            .iter()
            .any(|a| matches!(a, Action::SendDatagram { data, .. } if data[0] == 1)),
        "expected new handshake initiation after send-without-receive timeout"
    );
}

#[test]
fn tick_expires_sessions_and_allows_new_handshake() {
    let mut p = Pair::new(false, None);
    p.client_send(b"first");
    assert!(p.c.peer_is_established(0));
    p.tick_both(180_001);
    assert!(!p.c.peer_is_established(0));
    assert!(!p.s.peer_is_established(0));

    p.now = 180_002;
    p.delivered_s.clear();
    p.delivered_c.clear();
    p.client_send(b"after-expiry");
    assert!(p.c.peer_is_established(0));
    assert!(p.s.peer_is_established(0));
    assert!(p
        .delivered_s
        .iter()
        .any(|(_, pkt)| pkt.ends_with(b"after-expiry")));
}

#[test]
fn cookie_secret_rotation_invalidates_old_cookie() {
    let mut p = Pair::new(true, None);
    p.client_send(b"hello");
    assert_eq!(p.s.stats().cookies_sent, 1);
    assert!(!p.c.peer_is_established(0));

    // Client retries with the received cookie at t=6000; capture the initiation.
    p.now = 6000;
    let mut retry_actions = Vec::new();
    p.c.tick(6000, &mut retry_actions);
    let init = data_actions(&retry_actions)
        .into_iter()
        .find(|d| d.len() == 148 && d[0] == 1)
        .expect("retry initiation with cookie");
    assert_ne!(
        &init[132..148],
        &[0u8; 16],
        "mac2 must be populated with cookie"
    );

    // Rotate the server's cookie secret; the old cookie must no longer be
    // accepted (strict 2-minute cookie lifetime).
    p.now = 120_001;
    let mut server_tick = Vec::new();
    p.s.tick(120_001, &mut server_tick);
    let mut out = Vec::new();
    p.s.handle_datagram(120_001, p.c_addr, &init, &mut out)
        .unwrap();
    assert!(
        !data_actions(&out)
            .iter()
            .any(|d| d.len() == 92 && d[0] == 2),
        "old cookie MAC2 must not produce a handshake response"
    );
    let cookie_reply = data_actions(&out)
        .into_iter()
        .find(|d| d.len() == 64 && d[0] == 3)
        .expect("server must issue a fresh cookie reply");
    assert_eq!(p.s.stats().cookies_sent, 2);

    // Deliver the fresh cookie to the client and queue new traffic; the client
    // immediately sends a new initiation using the rotated cookie.
    p.now = 120_001;
    let mut client_out = Vec::new();
    p.c.handle_datagram(120_001, p.s_addr, &cookie_reply, &mut client_out)
        .unwrap();
    let pkt = ipv4([10, 99, 0, 1], [10, 99, 0, 2], b"after-rotation");
    let mut actions = Vec::new();
    p.c.send_ip_packet(120_001, &pkt, &mut actions).unwrap();
    p.pump(true, actions);
    assert!(p.c.peer_is_established(0));
    assert!(p.s.peer_is_established(0));
    assert!(p
        .delivered_s
        .iter()
        .any(|(_, pkt)| pkt.ends_with(b"after-rotation")));
}

#[test]
fn cookie_expires_and_new_cookie_reply_is_issued() {
    let mut p = Pair::new(true, None);
    p.client_send(b"payload");
    assert_eq!(p.s.stats().cookies_sent, 1);
    assert!(!p.c.peer_is_established(0));

    // Advance past REKEY_ATTEMPT_TIME and cookie expiration; attempt is abandoned.
    let mut actions = Vec::new();
    p.c.tick(120_001, &mut actions);
    assert_eq!(p.c.queued_packets(0), 0);

    // New outbound packet starts a fresh handshake with an expired cookie (mac2=0).
    p.now = 120_002;
    let pkt = ipv4([10, 99, 0, 1], [10, 99, 0, 2], b"fresh");
    let mut actions = Vec::new();
    p.c.send_ip_packet(120_002, &pkt, &mut actions).unwrap();
    p.pump(true, actions);
    assert_eq!(p.s.stats().cookies_sent, 2);
    assert!(!p.c.peer_is_established(0));

    // Retry after REKEY_TIMEOUT uses the new cookie and succeeds.
    p.tick_both(126_000);
    assert!(p.c.peer_is_established(0));
    assert!(p.s.peer_is_established(0));
    assert!(p.delivered_s.iter().any(|(_, pkt)| pkt.ends_with(b"fresh")));
}

#[test]
fn cookie_reply_edge_cases_and_invalid_mac1_under_load() {
    let c_priv = random_key().unwrap();
    let c_pub = public_key(&c_priv);
    let s_priv = random_key().unwrap();
    let s_pub = public_key(&s_priv);
    let c_addr: SocketAddr = "127.0.0.1:52100".parse().unwrap();
    let s_addr: SocketAddr = "127.0.0.1:52101".parse().unwrap();

    let mut c = Engine::new(c_priv, false).unwrap();
    c.add_peer(PeerConfig {
        public_key: s_pub,
        preshared_key: None,
        endpoint: Some(s_addr),
        allowed_ips: vec![AllowedIp::parse("10.0.0.0/24").unwrap()],
        persistent_keepalive_secs: None,
    })
    .unwrap();
    let mut init_actions = Vec::new();
    c.send_ip_packet(
        0,
        &ipv4([10, 0, 0, 1], [10, 0, 0, 2], b"x"),
        &mut init_actions,
    )
    .unwrap();
    let init = data_actions(&init_actions)
        .into_iter()
        .find(|d| d[0] == 1)
        .unwrap();
    let sender_index = u32::from_le_bytes(init[4..8].try_into().unwrap());
    let mut mac1 = [0u8; 16];
    mac1.copy_from_slice(&init[116..132]);
    let cookie = [0x33u8; 16];

    // Wrong receiver index -> UnknownPeer.
    let wrong = try_create_cookie_reply(&s_pub, sender_index ^ 0xFFFF, &mac1, &cookie)
        .unwrap()
        .encode();
    let mut out = Vec::new();
    assert_eq!(
        c.handle_datagram(100, s_addr, &wrong, &mut out),
        Err(EngineError::UnknownPeer)
    );

    // Tampered encrypted cookie -> Handshake error.
    let mut tampered = try_create_cookie_reply(&s_pub, sender_index, &mac1, &cookie)
        .unwrap()
        .encode();
    tampered[40] ^= 0x80;
    assert_eq!(
        c.handle_datagram(100, s_addr, &tampered, &mut out),
        Err(EngineError::Handshake)
    );

    // Malformed cookie reply length/type.
    assert_eq!(
        c.handle_datagram(100, s_addr, &wrong[..10], &mut out),
        Err(EngineError::InvalidMessage)
    );
    let parsed = CookieReply::parse(&wrong).unwrap();
    let mut bad_type = parsed.encode();
    bad_type[0] = 99;
    assert_eq!(
        c.handle_datagram(100, s_addr, &bad_type, &mut out),
        Err(EngineError::InvalidMessage)
    );

    // Under-load server must reject bad mac1 silently (no cookie reply).
    let mut s = Engine::new(s_priv, true).unwrap();
    s.add_peer(PeerConfig {
        public_key: c_pub,
        preshared_key: None,
        endpoint: None,
        allowed_ips: vec![AllowedIp::parse("10.0.0.0/24").unwrap()],
        persistent_keepalive_secs: None,
    })
    .unwrap();
    let (_, mut bad_init) =
        create_initiation(&c_priv, &c_pub, &s_pub, 77, [5u8; 12], None).unwrap();
    bad_init[120] ^= 1; // corrupt mac1
    let mut server_out = Vec::new();
    assert_eq!(
        s.handle_datagram(0, c_addr, &bad_init, &mut server_out),
        Err(EngineError::InvalidMac1)
    );
    assert!(server_out.is_empty());
    assert_eq!(s.stats().cookies_sent, 0);
}

#[test]
fn timestamp_stale_and_equal_are_rejected() {
    let c_priv = random_key().unwrap();
    let c_pub = public_key(&c_priv);
    let s_priv = random_key().unwrap();
    let s_pub = public_key(&s_priv);
    let c_addr: SocketAddr = "127.0.0.1:52200".parse().unwrap();
    let mut s = Engine::new(s_priv, false).unwrap();
    s.add_peer(PeerConfig {
        public_key: c_pub,
        preshared_key: None,
        endpoint: None,
        allowed_ips: vec![AllowedIp::parse("10.0.0.0/24").unwrap()],
        persistent_keepalive_secs: None,
    })
    .unwrap();

    let (_, init10) = create_initiation(&c_priv, &c_pub, &s_pub, 1, [10u8; 12], None).unwrap();
    let mut out = Vec::new();
    s.handle_datagram(0, c_addr, &init10, &mut out).unwrap();

    let (_, init9) = create_initiation(&c_priv, &c_pub, &s_pub, 2, [9u8; 12], None).unwrap();
    assert_eq!(
        s.handle_datagram(1, c_addr, &init9, &mut out),
        Err(EngineError::Replay)
    );

    let (_, init10_again) =
        create_initiation(&c_priv, &c_pub, &s_pub, 3, [10u8; 12], None).unwrap();
    assert_eq!(
        s.handle_datagram(2, c_addr, &init10_again, &mut out),
        Err(EngineError::Replay)
    );

    let (_, init11) = create_initiation(&c_priv, &c_pub, &s_pub, 4, [11u8; 12], None).unwrap();
    out.clear();
    s.handle_datagram(3, c_addr, &init11, &mut out).unwrap();
    assert!(out
        .iter()
        .any(|a| matches!(a, Action::SendDatagram { data, .. } if data[0] == 2)));
}

#[test]
fn handshake_response_wrong_receiver_index_and_replay() {
    let mut p = Pair::new(false, None);
    p.now = 0;
    let pkt = ipv4([10, 99, 0, 1], [10, 99, 0, 2], b"payload");
    let mut actions = Vec::new();
    p.c.send_ip_packet(0, &pkt, &mut actions).unwrap();
    let init = data_actions(&actions)
        .into_iter()
        .find(|d| d[0] == 1)
        .unwrap();

    let mut server_out = Vec::new();
    p.s.handle_datagram(0, p.c_addr, &init, &mut server_out)
        .unwrap();
    let resp = data_actions(&server_out)
        .into_iter()
        .find(|d| d[0] == 2)
        .unwrap();

    // Corrupting receiver_index also breaks MAC1, which is checked before
    // peer/session lookup.
    let mut bad = resp.clone();
    bad[8] ^= 0x01;
    let mut out = Vec::new();
    assert_eq!(
        p.c.handle_datagram(100, p.s_addr, &bad, &mut out),
        Err(EngineError::InvalidMac1)
    );

    // Valid response establishes the session.
    p.c.handle_datagram(100, p.s_addr, &resp, &mut out).unwrap();
    assert!(p.c.peer_is_established(0));

    // Replaying the response after the initiator state is consumed is rejected.
    let mut out2 = Vec::new();
    assert_eq!(
        p.c.handle_datagram(101, p.s_addr, &resp, &mut out2),
        Err(EngineError::UnknownPeer)
    );

    // Truncated response is malformed.
    let mut out3 = Vec::new();
    assert_eq!(
        p.c.handle_datagram(102, p.s_addr, &resp[..resp.len() - 1], &mut out3),
        Err(EngineError::InvalidMessage)
    );
}

#[test]
fn simultaneous_handshake_both_sides() {
    let mut p = Pair::new_custom(false, None, "10.99.0.0/24", "10.99.0.0/24", true, None);
    let pkt_c = ipv4([10, 99, 0, 1], [10, 99, 0, 2], b"client-simultaneous");
    let pkt_s = ipv4([10, 99, 0, 2], [10, 99, 0, 1], b"server-simultaneous");
    let mut ca = Vec::new();
    let mut sa = Vec::new();
    p.c.send_ip_packet(0, &pkt_c, &mut ca).unwrap();
    p.s.send_ip_packet(0, &pkt_s, &mut sa).unwrap();
    let init_c = data_actions(&ca).into_iter().find(|d| d[0] == 1).unwrap();
    let init_s = data_actions(&sa).into_iter().find(|d| d[0] == 1).unwrap();

    // Both process the remote initiation and produce responses.
    let mut s_out = Vec::new();
    p.s.handle_datagram(0, p.c_addr, &init_c, &mut s_out)
        .unwrap();
    let resp_s = data_actions(&s_out)
        .into_iter()
        .find(|d| d[0] == 2)
        .unwrap();
    let mut c_out = Vec::new();
    p.c.handle_datagram(0, p.s_addr, &init_s, &mut c_out)
        .unwrap();
    let resp_c = data_actions(&c_out)
        .into_iter()
        .find(|d| d[0] == 2)
        .unwrap();

    // Both process responses to their own initiations.
    let mut c_after = Vec::new();
    p.c.handle_datagram(1, p.s_addr, &resp_s, &mut c_after)
        .unwrap();
    p.pump(true, c_after);
    let mut s_after = Vec::new();
    p.s.handle_datagram(1, p.c_addr, &resp_c, &mut s_after)
        .unwrap();
    p.pump(false, s_after);
    assert!(p.c.peer_is_established(0));
    assert!(p.s.peer_is_established(0));

    // Both sides can exchange data through the surviving pending sessions.
    p.now = 2;
    p.delivered_s.clear();
    p.delivered_c.clear();
    p.client_send(b"to-server");
    assert!(p
        .delivered_s
        .iter()
        .any(|(_, pkt)| pkt.ends_with(b"to-server")));
    p.server_send(b"to-client");
    assert!(p.delivered_c.iter().any(|pkt| pkt.ends_with(b"to-client")));
}

#[test]
fn duplicate_initiation_replaces_pending_session() {
    let mut p = Pair::new(false, None);
    let pkt = ipv4([10, 99, 0, 1], [10, 99, 0, 2], b"payload");
    let mut a1 = Vec::new();
    p.c.send_ip_packet(0, &pkt, &mut a1).unwrap();
    let init1 = data_actions(&a1).into_iter().find(|d| d[0] == 1).unwrap();

    // Client retries while first initiation is still pending -> new initiation.
    p.now = 6000;
    let mut a2 = Vec::new();
    p.c.tick(6000, &mut a2);
    let init2 = data_actions(&a2).into_iter().find(|d| d[0] == 1).unwrap();

    let mut s_out1 = Vec::new();
    p.s.handle_datagram(6000, p.c_addr, &init1, &mut s_out1)
        .unwrap();
    let resp1 = data_actions(&s_out1)
        .into_iter()
        .find(|d| d[0] == 2)
        .unwrap();
    let mut s_out2 = Vec::new();
    p.s.handle_datagram(6000, p.c_addr, &init2, &mut s_out2)
        .unwrap();
    let resp2 = data_actions(&s_out2)
        .into_iter()
        .find(|d| d[0] == 2)
        .unwrap();

    // First response refers to the superseded initiation.
    let mut out = Vec::new();
    assert_eq!(
        p.c.handle_datagram(6001, p.s_addr, &resp1, &mut out),
        Err(EngineError::UnknownPeer)
    );
    let mut out2 = Vec::new();
    p.c.handle_datagram(6001, p.s_addr, &resp2, &mut out2)
        .unwrap();
    assert!(p.c.peer_is_established(0));
    p.pump(true, out2);
    assert!(p.s.peer_is_established(0));
    assert!(p
        .delivered_s
        .iter()
        .any(|(_, pkt)| pkt.ends_with(b"payload")));
}

#[test]
fn incoming_allowed_ips_source_validation() {
    let mut p = Pair::new(false, None);
    p.client_send(b"valid-first");
    assert_eq!(p.delivered_s.len(), 1);
    p.delivered_s.clear();
    let dropped_before = p.s.stats().dropped;

    // Forged inner source outside server's AllowedIPs (10.99.0.0/24).
    let forged = ipv4([10, 99, 99, 1], [10, 99, 0, 2], b"forged");
    let mut actions = Vec::new();
    p.c.send_ip_packet(p.now, &forged, &mut actions).unwrap();
    p.pump(true, actions);
    assert!(p.delivered_s.is_empty());
    assert_eq!(p.s.stats().dropped, dropped_before + 1);

    let ok = ipv4([10, 99, 0, 1], [10, 99, 0, 2], b"valid-second");
    let mut actions = Vec::new();
    p.c.send_ip_packet(p.now, &ok, &mut actions).unwrap();
    p.pump(true, actions);
    assert_eq!(p.delivered_s.len(), 1);
    assert!(p.delivered_s[0].1.ends_with(b"valid-second"));
}

#[test]
fn ipv6_routing_padding_and_source_validation() {
    let mut p = Pair::new_custom(false, None, "fd00:99::/64", "fd00:99::/64", false, None);
    let src = Ipv6Addr::from_str_radix_fallback("fd00:99::1");
    let dst = Ipv6Addr::from_str_radix_fallback("fd00:99::2");
    let dst_other = Ipv6Addr::from_str_radix_fallback("fd00:99::3");
    let src_bad = Ipv6Addr::from_str_radix_fallback("fd00:aa::1");
    let pkt = ipv6(src.octets(), dst.octets(), b"hello-v6");
    let mut actions = Vec::new();
    assert_eq!(p.c.send_ip_packet(0, &pkt, &mut actions), Ok(0));
    p.pump(true, actions);
    assert_eq!(p.delivered_s.len(), 1);
    assert_eq!(p.delivered_s[0].1, pkt);

    p.delivered_s.clear();
    let forged = ipv6(src_bad.octets(), dst_other.octets(), b"forged-v6");
    let mut actions = Vec::new();
    assert_eq!(p.c.send_ip_packet(10, &forged, &mut actions), Ok(0));
    p.pump(true, actions);
    assert!(p.delivered_s.is_empty());

    // Session-level IPv6 padding preserves the exact packet (including a trailing zero
    // inside the payload as declared by the IPv6 payload length).
    let ka = random_key().unwrap();
    let kb = random_key().unwrap();
    let mut a = Session::new(1, 2, ka, kb, 0, true);
    let mut b = Session::new(2, 1, kb, ka, 0, false);
    let p6 = ipv6(
        [0xfd, 0, 0, 0x99, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        [0xfd, 0, 0, 0x99, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
        b"v6\0",
    );
    let ct = a.encrypt(&p6, 0).unwrap();
    assert_eq!(b.decrypt(&ct, 0).unwrap(), p6);
}

trait Ipv6Ext {
    fn from_str_radix_fallback(s: &str) -> Ipv6Addr;
}
impl Ipv6Ext for Ipv6Addr {
    fn from_str_radix_fallback(s: &str) -> Ipv6Addr {
        s.parse().unwrap()
    }
}

#[test]
fn longest_prefix_routing_duplicate_peer_and_ipv6() {
    let priv_key = random_key().unwrap();
    let mut e = Engine::new(priv_key, false).unwrap();
    let p1 = PeerConfig {
        public_key: public_key(&random_key().unwrap()),
        preshared_key: None,
        endpoint: Some("127.0.0.1:61001".parse().unwrap()),
        allowed_ips: vec![AllowedIp::parse("10.0.0.0/8").unwrap()],
        persistent_keepalive_secs: None,
    };
    let p1_key = p1.public_key;
    let p2 = PeerConfig {
        public_key: public_key(&random_key().unwrap()),
        preshared_key: None,
        endpoint: Some("127.0.0.1:61002".parse().unwrap()),
        allowed_ips: vec![AllowedIp::parse("10.1.0.0/16").unwrap()],
        persistent_keepalive_secs: None,
    };
    let p3 = PeerConfig {
        public_key: public_key(&random_key().unwrap()),
        preshared_key: None,
        endpoint: Some("127.0.0.1:61003".parse().unwrap()),
        allowed_ips: vec![AllowedIp::parse("fd00::/16").unwrap()],
        persistent_keepalive_secs: None,
    };
    assert_eq!(e.add_peer(p1), Ok(0));
    assert_eq!(e.add_peer(p2), Ok(1));
    assert_eq!(e.add_peer(p3), Ok(2));
    let dup = PeerConfig {
        public_key: p1_key,
        preshared_key: None,
        endpoint: None,
        allowed_ips: vec![AllowedIp::parse("10.0.0.0/8").unwrap()],
        persistent_keepalive_secs: None,
    };
    assert_eq!(e.add_peer(dup), Err(EngineError::DuplicatePeer));

    let mut actions = Vec::new();
    let to_10_1 = ipv4([10, 0, 0, 1], [10, 1, 2, 3], b"a");
    assert_eq!(e.send_ip_packet(0, &to_10_1, &mut actions), Ok(1));
    let to_10_2 = ipv4([10, 0, 0, 1], [10, 2, 3, 4], b"b");
    assert_eq!(e.send_ip_packet(0, &to_10_2, &mut actions), Ok(0));
    let to_v6 = ipv6(
        [0; 16],
        Ipv6Addr::from_str_radix_fallback("fd00::1").octets(),
        b"c",
    );
    assert_eq!(e.send_ip_packet(0, &to_v6, &mut actions), Ok(2));
    let no_route = ipv4([10, 0, 0, 1], [11, 0, 0, 1], b"d");
    assert_eq!(
        e.send_ip_packet(0, &no_route, &mut actions),
        Err(EngineError::NoRoute)
    );
    assert_eq!(e.queued_packets(0), 1);
    assert_eq!(e.queued_packets(1), 1);
    assert_eq!(e.queued_packets(2), 1);
}

#[test]
fn multiple_peers_exchange_data_on_one_engine() {
    let s_priv = random_key().unwrap();
    let s_pub = public_key(&s_priv);
    let c1_priv = random_key().unwrap();
    let c1_pub = public_key(&c1_priv);
    let c2_priv = random_key().unwrap();
    let c2_pub = public_key(&c2_priv);
    let s_addr: SocketAddr = "127.0.0.1:52010".parse().unwrap();
    let c1_addr: SocketAddr = "127.0.0.1:52011".parse().unwrap();
    let c2_addr: SocketAddr = "127.0.0.1:52012".parse().unwrap();

    let mut s = Engine::new(s_priv, false).unwrap();
    s.add_peer(PeerConfig {
        public_key: c1_pub,
        preshared_key: None,
        endpoint: None,
        allowed_ips: vec![AllowedIp::parse("10.99.1.1/32").unwrap()],
        persistent_keepalive_secs: None,
    })
    .unwrap();
    s.add_peer(PeerConfig {
        public_key: c2_pub,
        preshared_key: None,
        endpoint: None,
        allowed_ips: vec![AllowedIp::parse("10.99.2.1/32").unwrap()],
        persistent_keepalive_secs: None,
    })
    .unwrap();
    let mut c1 = Engine::new(c1_priv, false).unwrap();
    c1.add_peer(PeerConfig {
        public_key: s_pub,
        preshared_key: None,
        endpoint: Some(s_addr),
        allowed_ips: vec![AllowedIp::parse("10.99.1.0/24").unwrap()],
        persistent_keepalive_secs: None,
    })
    .unwrap();
    let mut c2 = Engine::new(c2_priv, false).unwrap();
    c2.add_peer(PeerConfig {
        public_key: s_pub,
        preshared_key: None,
        endpoint: Some(s_addr),
        allowed_ips: vec![AllowedIp::parse("10.99.2.0/24").unwrap()],
        persistent_keepalive_secs: None,
    })
    .unwrap();

    // Handshake from client 1.
    let pkt1 = ipv4([10, 99, 1, 1], [10, 99, 1, 2], b"one");
    let mut a = Vec::new();
    c1.send_ip_packet(0, &pkt1, &mut a).unwrap();
    // c1 -> s init, s -> c1 response, c1 -> s data
    let init1 = data_actions(&a).into_iter().find(|d| d[0] == 1).unwrap();
    let mut so = Vec::new();
    s.handle_datagram(0, c1_addr, &init1, &mut so).unwrap();
    let resp1 = data_actions(&so).into_iter().find(|d| d[0] == 2).unwrap();
    let mut co = Vec::new();
    c1.handle_datagram(0, s_addr, &resp1, &mut co).unwrap();
    // c1's flush sends data packet
    for d in data_actions(&co) {
        if d[0] == 4 {
            let mut s_out = Vec::new();
            s.handle_datagram(1, c1_addr, &d, &mut s_out).unwrap();
            assert!(s_out.iter().any(|act| matches!(act, Action::DeliverPacket { peer: 0, packet } if packet.ends_with(b"one"))));
            // server confirmation keepalive action goes back to c1
            for act in s_out {
                if let Action::SendDatagram { dest, data, .. } = act {
                    assert_eq!(dest, c1_addr);
                    let mut o = Vec::new();
                    let _ = c1.handle_datagram(2, s_addr, &data, &mut o);
                }
            }
        }
    }
    assert!(s.peer_is_established(0));

    // Handshake from client 2.
    let pkt2 = ipv4([10, 99, 2, 1], [10, 99, 2, 2], b"two");
    let mut a2 = Vec::new();
    c2.send_ip_packet(0, &pkt2, &mut a2).unwrap();
    let init2 = data_actions(&a2).into_iter().find(|d| d[0] == 1).unwrap();
    let mut so2 = Vec::new();
    s.handle_datagram(3, c2_addr, &init2, &mut so2).unwrap();
    let resp2 = data_actions(&so2).into_iter().find(|d| d[0] == 2).unwrap();
    let mut co2 = Vec::new();
    c2.handle_datagram(3, s_addr, &resp2, &mut co2).unwrap();
    for d in data_actions(&co2) {
        if d[0] == 4 {
            let mut s_out = Vec::new();
            s.handle_datagram(4, c2_addr, &d, &mut s_out).unwrap();
            assert!(s_out.iter().any(|act| matches!(act, Action::DeliverPacket { peer: 1, packet } if packet.ends_with(b"two"))));
        }
    }
    assert!(s.peer_is_established(1));
    assert_eq!(s.peer_endpoint(0), Some(c1_addr));
    assert_eq!(s.peer_endpoint(1), Some(c2_addr));

    // Server replies to both peers via learned endpoints.
    let reply1 = ipv4([10, 99, 1, 2], [10, 99, 1, 1], b"reply1");
    let mut ra = Vec::new();
    assert_eq!(s.send_ip_packet(5, &reply1, &mut ra), Ok(0));
    let d1 = ra
        .iter()
        .find_map(|a| match a {
            Action::SendDatagram { dest, data, .. } => Some((*dest, data.clone())),
            _ => None,
        })
        .unwrap();
    assert_eq!(d1.0, c1_addr);
    let mut c1o = Vec::new();
    c1.handle_datagram(6, s_addr, &d1.1, &mut c1o).unwrap();
    assert!(c1o
        .iter()
        .any(|a| matches!(a, Action::DeliverPacket { packet, .. } if packet.ends_with(b"reply1"))));

    let reply2 = ipv4([10, 99, 2, 2], [10, 99, 2, 1], b"reply2");
    let mut ra2 = Vec::new();
    assert_eq!(s.send_ip_packet(7, &reply2, &mut ra2), Ok(1));
    let d2 = ra2
        .iter()
        .find_map(|a| match a {
            Action::SendDatagram { dest, data, .. } => Some((*dest, data.clone())),
            _ => None,
        })
        .unwrap();
    assert_eq!(d2.0, c2_addr);
    let mut c2o = Vec::new();
    c2.handle_datagram(8, s_addr, &d2.1, &mut c2o).unwrap();
    assert!(c2o
        .iter()
        .any(|a| matches!(a, Action::DeliverPacket { packet, .. } if packet.ends_with(b"reply2"))));
}

#[test]
fn endpoint_roaming_only_updates_on_authenticated_packets() {
    let mut p = Pair::new(false, None);
    p.client_send(b"init");
    assert_eq!(p.s.peer_endpoint(0), Some(p.c_addr));
    let attacker: SocketAddr = "127.0.0.1:59999".parse().unwrap();

    // Garbage must not change the endpoint.
    let mut out = Vec::new();
    let _ =
        p.s.handle_datagram(100, attacker, b"not wireguard", &mut out);
    assert_eq!(p.s.peer_endpoint(0), Some(p.c_addr));

    // Capture an authenticated transport packet and deliver it from a new source address.
    p.now = 1000;
    let pkt = ipv4([10, 99, 0, 1], [10, 99, 0, 2], b"roamed");
    let mut ca = Vec::new();
    p.c.send_ip_packet(1000, &pkt, &mut ca).unwrap();
    let data = data_actions(&ca).into_iter().find(|d| d[0] == 4).unwrap();
    let mut s_out = Vec::new();
    p.s.handle_datagram(1000, attacker, &data, &mut s_out)
        .unwrap();
    assert_eq!(p.s.peer_endpoint(0), Some(attacker));
    assert!(s_out
        .iter()
        .any(|a| matches!(a, Action::DeliverPacket { packet, .. } if packet.ends_with(b"roamed"))));

    // Server reply now goes to the roamed endpoint.
    p.now = 1001;
    let reply = ipv4([10, 99, 0, 2], [10, 99, 0, 1], b"to-roamed");
    let mut sa = Vec::new();
    p.s.send_ip_packet(1001, &reply, &mut sa).unwrap();
    let dest = sa.iter().find_map(|a| match a {
        Action::SendDatagram { dest, data, .. } if data[0] == 4 => Some(*dest),
        _ => None,
    });
    assert_eq!(dest, Some(attacker));
}

#[test]
fn transport_unknown_receiver_and_previous_session_decrypt() {
    let mut p = Pair::new(false, None);
    p.client_send(b"first");
    assert_eq!(p.delivered_s.len(), 1);

    // Unknown receiver index.
    let bogus = TransportData::encode_header(0xDEADBEEF, 0, &[0u8; 32]);
    let mut out = Vec::new();
    assert_eq!(
        p.s.handle_datagram(p.now, p.c_addr, &bogus, &mut out),
        Err(EngineError::UnknownPeer)
    );

    // Capture a valid old-session packet and delay it.
    p.now = 1000;
    let delayed = ipv4([10, 99, 0, 1], [10, 99, 0, 2], b"delayed-old-session");
    let mut da = Vec::new();
    p.c.send_ip_packet(1000, &delayed, &mut da).unwrap();
    let delayed_data = data_actions(&da).into_iter().find(|d| d[0] == 4).unwrap();

    // Trigger rekey at t=121s and complete the handshake.
    p.now = 121_000;
    p.delivered_s.clear();
    p.client_send(b"trigger-rekey");
    assert_eq!(p.c.stats().rekeys, 1);
    assert!(p
        .delivered_s
        .iter()
        .any(|(_, pkt)| pkt.ends_with(b"trigger-rekey")));

    // Deliver the delayed old-session packet: it must be accepted via `previous`.
    p.now = 121_001;
    let mut out = Vec::new();
    p.s.handle_datagram(121_001, p.c_addr, &delayed_data, &mut out)
        .unwrap();
    assert!(out.iter().any(|a| matches!(a, Action::DeliverPacket { packet, .. } if packet.ends_with(b"delayed-old-session"))));
}

#[test]
fn queue_overflow_drops_oldest_and_session_limits() {
    let s_pub = public_key(&random_key().unwrap());
    let mut e = Engine::new(random_key().unwrap(), false).unwrap();
    e.add_peer(PeerConfig {
        public_key: s_pub,
        preshared_key: None,
        endpoint: None,
        allowed_ips: vec![AllowedIp::parse("10.0.0.0/8").unwrap()],
        persistent_keepalive_secs: None,
    })
    .unwrap();
    let pkt = ipv4([10, 0, 0, 1], [10, 0, 0, 2], b"x");
    for _ in 0..1100 {
        let mut a = Vec::new();
        e.send_ip_packet(0, &pkt, &mut a).unwrap();
        assert!(a.is_empty(), "no endpoint -> cannot send handshake");
    }
    assert_eq!(e.queued_packets(0), 1024);
    assert_eq!(e.stats().queued, 1100);
    assert_eq!(e.stats().dropped, 76);

    // Session payload/counter limits.
    let ka = random_key().unwrap();
    let kb = random_key().unwrap();
    let mut a = Session::new(1, 2, ka, kb, 0, true);
    let mut b = Session::new(2, 1, kb, ka, 0, false);
    let too_big = vec![0x55u8; 65_520];
    assert_eq!(a.encrypt(&too_big, 0).err(), Some(TransportError::TooLarge));
    a.set_send_counter_for_test(REJECT_AFTER_MESSAGES);
    assert_eq!(
        a.encrypt(b"x", 0).err(),
        Some(TransportError::TooManyMessages)
    );
    let high_counter = TransportData::encode_header(2, REJECT_AFTER_MESSAGES, &[0u8; 32]);
    assert_eq!(
        b.decrypt(&high_counter, 0).err(),
        Some(TransportError::TooManyMessages)
    );
}

#[test]
fn combined_psk_cookie_and_persistent_keepalive() {
    let psk = random_key().unwrap();
    let mut p = Pair::new_custom(
        true,
        Some(psk),
        "10.99.0.0/24",
        "10.99.0.0/24",
        false,
        Some(1),
    );
    p.client_send(b"psk-cookie");
    assert_eq!(p.s.stats().cookies_sent, 1);
    assert!(!p.c.peer_is_established(0));

    p.tick_both(6000);
    assert!(p.c.peer_is_established(0));
    assert!(p.s.peer_is_established(0));
    assert!(p
        .delivered_s
        .iter()
        .any(|(_, pkt)| pkt.ends_with(b"psk-cookie")));

    // Persistent keepalive interval 1s sends an empty transport packet.
    let mut actions = Vec::new();
    p.c.tick(7001, &mut actions);
    let sent = data_actions(&actions);
    assert!(sent.iter().any(|d| d[0] == 4 && d.len() == 32));
}

#[test]
fn persistent_keepalive_reconnects_after_idle_session_expiry() {
    let mut p = Pair::new_custom(false, None, "10.99.0.0/24", "10.99.0.0/24", false, Some(25));
    p.client_send(b"established");
    assert!(p.c.peer_is_established(0));
    assert!(p.s.peer_is_established(0));

    // Simulate 200 s of complete silence (past REJECT_AFTER_TIME).
    p.now = 200_000;
    let mut client_actions = Vec::new();
    p.c.tick(200_000, &mut client_actions);
    assert!(
        client_actions.iter().any(|a| matches!(
            a,
            Action::SendDatagram { data, .. } if data.first() == Some(&1)
        )),
        "persistent keepalive must re-initiate handshake after session expiry"
    );
    p.pump(true, client_actions);
    assert!(p.c.peer_is_established(0));
    assert!(p.s.peer_is_established(0));
}

#[test]
fn runtime_start_error_paths() {
    // Busy UDP port fails before touching TUN.
    let holder = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = holder.local_addr().unwrap();
    let cfg = RuntimeConfig {
        private_key: random_key().unwrap(),
        listen: addr,
        tun_name: "wgtest0".to_string(),
        peers: Vec::new(),
        under_load: false,
        address: None,
        address6: None,
        mtu: None,
        dns: None,
        redirect_gateway: false,
        gateway: false,
        workers: 1,
        auto_under_load: false,
        uapi_path: None,
        manage_network: true,
        persist_peers: true,
        network_backend: Default::default(),
    };
    let err = Runtime::start(cfg).err().expect("bind error expected");
    assert!(err.contains("bind UDP"), "unexpected error: {err}");

    // Invalid TUN name fails during runtime setup.
    let cfg = RuntimeConfig {
        private_key: random_key().unwrap(),
        listen: "127.0.0.1:0".parse().unwrap(),
        tun_name: "this_tun_name_is_too_long".to_string(),
        peers: Vec::new(),
        under_load: false,
        address: None,
        address6: None,
        mtu: None,
        dns: None,
        redirect_gateway: false,
        gateway: false,
        workers: 1,
        auto_under_load: false,
        uapi_path: None,
        manage_network: true,
        persist_peers: true,
        network_backend: Default::default(),
    };
    let err = Runtime::start(cfg).err().expect("tun name error expected");
    assert!(!err.is_empty());

    // Peer config validation.
    let key = random_key().unwrap();
    assert!(parse_runtime_peer(key, None, None, &[], None).is_err());
    assert!(parse_runtime_peer(key, None, None, &["bad-cidr".to_string()], None).is_err());
    let peer: RuntimePeer = parse_runtime_peer(
        key,
        None,
        Some("127.0.0.1:1234".parse().unwrap()),
        &["10.0.0.0/8".into()],
        Some(25),
    )
    .unwrap();
    assert_eq!(peer.allowed_ips.len(), 1);
    assert_eq!(peer.persistent_keepalive_secs, Some(25));
}

#[test]
fn send_actions_carry_tcp_observation_and_preserve_dscp_ecn() {
    let mut p = Pair::new(false, None);
    p.client_send(b"establish");
    p.now = 10;
    // IPv4 TCP SYN with DSCP EF (46) and ECN ECT(1) in the TOS byte.
    let mut pkt = vec![0u8; 40];
    pkt[0] = 0x45;
    pkt[1] = 0xB9;
    pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 6;
    pkt[12..16].copy_from_slice(&[10, 99, 0, 1]);
    pkt[16..20].copy_from_slice(&[10, 99, 0, 2]);
    pkt[20..22].copy_from_slice(&40000u16.to_be_bytes());
    pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
    pkt[32] = 0x50;
    pkt[33] = 0x02; // SYN
    let mut actions = Vec::new();
    p.c.send_ip_packet(p.now, &pkt, &mut actions).unwrap();
    let data_action = actions
        .iter()
        .find(|a| matches!(a, Action::SendDatagram { plaintext_len, .. } if *plaintext_len > 0))
        .expect("expected encrypted transport datagram");
    match data_action {
        Action::SendDatagram {
            plaintext_len,
            tcp,
            tos,
            ..
        } => {
            assert_eq!(*plaintext_len, pkt.len());
            assert!(tcp.is_some(), "TCP metadata must be attached to the action");
            assert_eq!(
                *tos, 1,
                "outer transport DSCP must be 0 with inner ECN copied (ECT(1) -> 1)"
            );
        }
        _ => unreachable!(),
    }
    p.pump(true, actions);
    assert_eq!(
        p.delivered_s.last().map(|(_, pkt)| pkt.as_slice()),
        Some(pkt.as_slice()),
        "inner DSCP/ECN bits must survive encryption/decryption unchanged"
    );
    // Non-TCP packets still carry length for traffic accounting but no TCP metadata.
    p.now = 11;
    let udp = ipv4([10, 99, 0, 1], [10, 99, 0, 2], b"payload");
    let mut actions = Vec::new();
    p.c.send_ip_packet(p.now, &udp, &mut actions).unwrap();
    assert!(actions.iter().any(|a| matches!(
        a,
        Action::SendDatagram {
            plaintext_len,
            tcp: None,
            ..
        } if *plaintext_len == udp.len()
    )));
}

#[test]
fn handshake_tos_and_ecn_copy_helpers() {
    let mut p = Pair::new(false, None);
    let pkt = ipv4([10, 99, 0, 1], [10, 99, 0, 2], b"ecn");
    let mut actions = Vec::new();
    p.c.send_ip_packet(0, &pkt, &mut actions).unwrap();
    let handshake = actions
        .iter()
        .find(|a| matches!(a, Action::SendDatagram { data, .. } if data[0] == 1))
        .expect("handshake initiation");
    match handshake {
        Action::SendDatagram { tos, .. } => assert_eq!(*tos, 0x88),
        _ => unreachable!(),
    }
    p.pump(true, actions);

    let mut inner = ipv4([10, 99, 0, 1], [10, 99, 0, 2], b"data");
    inner[1] = 0xB9; // DSCP EF + ECN ECT(1)
    let mut data_actions = Vec::new();
    p.c.send_ip_packet(10, &inner, &mut data_actions).unwrap();
    let transport = data_actions
        .iter()
        .find(|a| matches!(a, Action::SendDatagram { plaintext_len, .. } if *plaintext_len > 0))
        .expect("transport datagram");
    match transport {
        Action::SendDatagram { tos, .. } => assert_eq!(*tos, 1),
        _ => unreachable!(),
    }

    assert_eq!(ip_ecn(&inner), 1);
    let mut v4 = inner.clone();
    apply_ip_ecn(&mut v4, 2);
    assert_eq!(ip_ecn(&v4), 2);
    assert_eq!(v4[1] & !0x03, 0xB8, "inner DSCP bits must be preserved");

    let mut v6 = ipv6([0xfd; 16], [0xfe; 16], b"v6");
    v6[0] = 0x6B; // version 6 + upper TC nibble 0xB
    v6[1] = 0x90; // TC 0xB9: ECN = 1
    assert_eq!(ip_ecn(&v6), 1);
    apply_ip_ecn(&mut v6, 3);
    assert_eq!(ip_ecn(&v6), 3);
    assert_eq!(v6[1], 0xB0, "IPv6 traffic class DSCP bits preserved");

    let short = [0x45u8];
    assert_eq!(ip_ecn(&short), 0);
    let mut short_mut = short.to_vec();
    apply_ip_ecn(&mut short_mut, 3);
    assert_eq!(short_mut, short);
}

#[test]
fn ip_helpers_edge_cases() {
    assert_eq!(wg_road::engine::ip_source(&[]), None);
    assert_eq!(wg_road::engine::ip_destination(&[]), None);
    assert_eq!(wg_road::engine::ip_source(&[0x60; 10]), None);
    assert_eq!(wg_road::engine::ip_destination(&[0x45; 10]), None);
    let src: IpAddr = "10.0.0.1".parse().unwrap();
    let _ = src;
}

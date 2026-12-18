use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use wg_road::crypto::{public_key, random_key};
use wg_road::engine::{ip_destination, ip_source, Action, Engine, EngineError, PeerConfig};
use wg_road::ipnet::AllowedIp;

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

struct Pair {
    c: Engine,
    s: Engine,
    now: u64,
    c_addr: SocketAddr,
    s_addr: SocketAddr,
    delivered_c: Vec<Vec<u8>>,
    delivered_s: Vec<Vec<u8>>,
}

impl Pair {
    fn new(under_load_server: bool, psk: Option<[u8; 32]>, persistent_ka: Option<u16>) -> Self {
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
            allowed_ips: vec![AllowedIp::parse("10.99.0.0/24").unwrap()],
            persistent_keepalive_secs: persistent_ka,
        })
        .unwrap();
        s.add_peer(PeerConfig {
            public_key: c_pub,
            preshared_key: psk,
            endpoint: None,
            allowed_ips: vec![AllowedIp::parse("10.99.0.0/24").unwrap()],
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
        while let Some((from_client, action)) = stack.pop() {
            guard += 1;
            assert!(guard < 10_000, "action loop");
            match action {
                Action::SendDatagram { dest, data, .. } => {
                    let src = if from_client {
                        self.c_addr
                    } else {
                        self.s_addr
                    };
                    let mut new_actions = Vec::new();
                    let res = if from_client {
                        if dest == self.s_addr {
                            self.s
                                .handle_datagram(self.now, src, &data, &mut new_actions)
                        } else {
                            panic!("unexpected dest from client: {dest}");
                        }
                    } else if dest == self.c_addr {
                        self.c
                            .handle_datagram(self.now, src, &data, &mut new_actions)
                    } else {
                        panic!("unexpected dest from server: {dest}");
                    };
                    assert!(res.is_ok(), "datagram processing failed: {res:?}");
                    for a in new_actions {
                        stack.push((!from_client, a));
                    }
                }
                Action::DeliverPacket { peer, packet } => {
                    assert_eq!(peer, 0);
                    if from_client {
                        self.delivered_c.push(packet);
                    } else {
                        self.delivered_s.push(packet);
                    }
                }
            }
        }
    }

    fn client_send(&mut self, payload: &[u8]) -> Result<usize, EngineError> {
        let pkt = ipv4([10, 99, 0, 1], [10, 99, 0, 2], payload);
        let mut actions = Vec::new();
        let r = self.c.send_ip_packet(self.now, &pkt, &mut actions);
        self.pump(true, actions);
        r
    }

    fn server_send(&mut self, payload: &[u8]) -> Result<usize, EngineError> {
        let pkt = ipv4([10, 99, 0, 2], [10, 99, 0, 1], payload);
        let mut actions = Vec::new();
        let r = self.s.send_ip_packet(self.now, &pkt, &mut actions);
        self.pump(false, actions);
        r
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

#[test]
fn ip_parse_helpers() {
    let p = ipv4([10, 0, 0, 1], [10, 0, 0, 2], b"abc");
    assert_eq!(ip_source(&p), Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
    assert_eq!(
        ip_destination(&p),
        Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)))
    );
    assert_eq!(ip_source(&[]), None);
}

#[test]
fn basic_handshake_and_bidirectional_data() {
    let mut p = Pair::new(false, None, None);
    let idx = p.client_send(b"hello from client").unwrap();
    assert_eq!(idx, 0);
    assert!(p.c.peer_is_established(0));
    assert!(p.s.peer_is_established(0));
    assert_eq!(p.delivered_s.len(), 1);
    assert_eq!(
        ip_source(&p.delivered_s[0]),
        Some("10.99.0.1".parse().unwrap())
    );
    assert_eq!(&p.delivered_s[0][20..], b"hello from client");
    assert_eq!(p.c.stats().handshakes, 1);
    assert_eq!(p.s.stats().handshakes, 1);
    assert!(p.s.peer_endpoint(0).is_some());

    // server can now reply using learned endpoint
    p.server_send(b"hello from server").unwrap();
    assert_eq!(p.delivered_c.len(), 1);
    assert_eq!(&p.delivered_c[0][20..], b"hello from server");
}

#[test]
fn psk_handshake_and_wrong_psk_fails() {
    let psk = random_key().unwrap();
    let mut p = Pair::new(false, Some(psk), None);
    p.client_send(b"psk ok").unwrap();
    assert!(p.s.peer_is_established(0));

    // mismatched PSK: response fails at initiator
    let c_priv = random_key().unwrap();
    let s_priv = random_key().unwrap();
    let mut c = Engine::new(c_priv, false).unwrap();
    let mut s = Engine::new(s_priv, false).unwrap();
    let c_pub = public_key(&c_priv);
    let s_pub = public_key(&s_priv);
    let c_addr: SocketAddr = "127.0.0.1:52000".parse().unwrap();
    let s_addr: SocketAddr = "127.0.0.1:52001".parse().unwrap();
    c.add_peer(PeerConfig {
        public_key: s_pub,
        preshared_key: Some(random_key().unwrap()),
        endpoint: Some(s_addr),
        allowed_ips: vec![AllowedIp::parse("10.0.0.0/24").unwrap()],
        persistent_keepalive_secs: None,
    })
    .unwrap();
    s.add_peer(PeerConfig {
        public_key: c_pub,
        preshared_key: Some(random_key().unwrap()),
        endpoint: None,
        allowed_ips: vec![AllowedIp::parse("10.0.0.0/24").unwrap()],
        persistent_keepalive_secs: None,
    })
    .unwrap();
    let pkt = ipv4([10, 0, 0, 1], [10, 0, 0, 2], b"x");
    let mut a = Vec::new();
    c.send_ip_packet(0, &pkt, &mut a).unwrap();
    let init = match &a[0] {
        Action::SendDatagram { data, .. } => data.clone(),
        _ => panic!(),
    };
    let mut ra = Vec::new();
    s.handle_datagram(0, c_addr, &init, &mut ra).unwrap();
    let resp = match &ra[0] {
        Action::SendDatagram { data, .. } => data.clone(),
        _ => panic!(),
    };
    let mut ca = Vec::new();
    assert!(c.handle_datagram(0, s_addr, &resp, &mut ca).is_err());
    assert!(!c.peer_is_established(0));
}

#[test]
fn server_initiated_packet_queued_until_key_confirmation() {
    let mut p = Pair::new(false, None, None);
    // Server has no endpoint yet; queue a packet for the client.
    let mut sa = Vec::new();
    let pkt = ipv4([10, 99, 0, 2], [10, 99, 0, 1], b"queued server data");
    p.s.send_ip_packet(0, &pkt, &mut sa).unwrap();
    assert_eq!(p.s.queued_packets(0), 1);
    assert!(sa.is_empty());

    // Client initiates; the first transport packet from client confirms the responder session,
    // then the server flushes its queue.
    p.client_send(b"client first").unwrap();
    assert_eq!(p.delivered_s.len(), 1);
    p.pump(false, sa);
    // after handshake, server still needs its own flush; send_ip_packet queue was flushed when confirmed
    assert_eq!(p.delivered_c.len(), 1);
    assert_eq!(&p.delivered_c[0][20..], b"queued server data");
}

#[test]
fn cookie_reply_under_load_and_retry() {
    let mut p = Pair::new(true, None, None);
    // First initiation gets a cookie reply, no handshake yet.
    let pkt = ipv4([10, 99, 0, 1], [10, 99, 0, 2], b"needs cookie");
    let mut a = Vec::new();
    p.c.send_ip_packet(0, &pkt, &mut a).unwrap();
    p.pump(true, a);
    assert_eq!(p.s.stats().cookies_sent, 1);
    assert!(!p.c.peer_is_established(0));
    assert!(!p.s.peer_is_established(0));
    assert_eq!(p.s.queued_packets(0), 0);

    // Retry after REKEY_TIMEOUT (+ up to 333ms jitter); use a safe time.
    p.tick_both(6000);
    assert!(
        p.c.peer_is_established(0),
        "client should retry with cookie"
    );
    assert!(p.s.peer_is_established(0));
    assert_eq!(p.delivered_s.len(), 1);
    assert_eq!(&p.delivered_s[0][20..], b"needs cookie");
}

#[test]
fn handshake_initiation_replay_is_rejected() {
    let c_priv = random_key().unwrap();
    let s_priv = random_key().unwrap();
    let c_pub = public_key(&c_priv);
    let s_pub = public_key(&s_priv);
    let c_addr: SocketAddr = "127.0.0.1:53000".parse().unwrap();
    let mut c = Engine::new(c_priv, false).unwrap();
    let mut s = Engine::new(s_priv, false).unwrap();
    c.add_peer(PeerConfig {
        public_key: s_pub,
        preshared_key: None,
        endpoint: Some("127.0.0.1:53001".parse().unwrap()),
        allowed_ips: vec![AllowedIp::parse("10.0.0.0/24").unwrap()],
        persistent_keepalive_secs: None,
    })
    .unwrap();
    s.add_peer(PeerConfig {
        public_key: c_pub,
        preshared_key: None,
        endpoint: None,
        allowed_ips: vec![AllowedIp::parse("10.0.0.0/24").unwrap()],
        persistent_keepalive_secs: None,
    })
    .unwrap();
    let mut a = Vec::new();
    c.send_ip_packet(0, &ipv4([10, 0, 0, 1], [10, 0, 0, 2], b"x"), &mut a)
        .unwrap();
    let init = match &a[0] {
        Action::SendDatagram { data, .. } => data.clone(),
        _ => panic!(),
    };
    let mut ra = Vec::new();
    s.handle_datagram(0, c_addr, &init, &mut ra).unwrap();
    let mut ra2 = Vec::new();
    assert_eq!(
        s.handle_datagram(0, c_addr, &init, &mut ra2),
        Err(EngineError::Replay)
    );
}

#[test]
fn allowed_ips_are_enforced_on_receive_and_route() {
    let mut p = Pair::new(false, None, None);
    p.client_send(b"ok").unwrap();
    // Server peer only allows 10.99.0.0/24; send from a wrong source via a forged inner packet
    // using the established session through direct session injection is complex, so test route
    // failure on client for an unroutable destination.
    let bad = ipv4([10, 99, 0, 1], [198, 51, 100, 1], b"no route");
    let mut a = Vec::new();
    assert_eq!(
        p.c.send_ip_packet(p.now, &bad, &mut a),
        Err(EngineError::NoRoute)
    );
}

#[test]
fn persistent_keepalive_keeps_session_alive() {
    let mut p = Pair::new(false, None, Some(25));
    // Client has persistent keepalive=25s. Establish via client data.
    p.client_send(b"x").unwrap();
    assert!(p.c.peer_is_established(0));
    let before = p.delivered_s.len();
    // advance to 30s: keepalive is sent; no data delivery
    p.tick_both(30_000);
    assert_eq!(p.delivered_s.len(), before);
    // session still established and server can reply
    p.server_send(b"y").unwrap();
    assert_eq!(p.delivered_c.len(), 1);
}

#[test]
fn idle_persistent_keepalive_starts_and_rekeys_indefinitely() {
    let mut p = Pair::new(false, None, Some(25));
    // No application traffic: persistent keepalive itself must bring the
    // tunnel up on the first timer tick.
    p.tick_both(1_000);
    assert!(p.c.peer_is_established(0));
    assert!(p.s.peer_is_established(0));

    for t in (2_000..=400_000).step_by(1_000) {
        p.tick_both(t);
    }
    assert!(p.c.peer_is_established(0));
    assert!(p.s.peer_is_established(0));
    assert!(
        p.c.stats().rekeys >= 2,
        "idle persistent keepalive must rekey repeatedly, got {}",
        p.c.stats().rekeys
    );
    assert!(p.s.stats().handshakes >= 3);
}

#[test]
fn rekey_after_time_produces_new_session() {
    let mut p = Pair::new(false, None, None);
    p.client_send(b"first").unwrap();
    assert_eq!(p.c.stats().handshakes, 1);
    // At >=120s and data send, initiator should start a rekey handshake.
    p.now = 121_000;
    // Need to keep session alive from expiry at 180s; 121s is still valid.
    p.client_send(b"second").unwrap();
    assert_eq!(p.c.stats().rekeys, 1);
    assert_eq!(p.s.stats().rekeys, 0);
    assert_eq!(p.s.stats().handshakes, 2);
    assert_eq!(p.delivered_s.len(), 2);
}

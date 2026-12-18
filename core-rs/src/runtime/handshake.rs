//! Handshake pre-check gate, bounded accepted-initiation queue and frontend.

use super::SharedIdentity;
use crate::constants::HANDSHAKE_QUEUE_CAPACITY;
use crate::engine::{CookieState, EngineError};
use crate::handshake::{try_create_cookie_reply, verify_mac1, verify_mac2};
use crate::messages::{HandshakeInit, MAC1_OFFSET_INIT, MAC2_OFFSET_INIT};
use std::collections::VecDeque;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};

pub(super) struct HandshakeGate {
    identity: Arc<SharedIdentity>,
    under_load: bool,
    auto_under_load: bool,
    state: Arc<Mutex<CookieState>>,
}

enum GateDecision {
    Pass,
    CookieReply {
        sender_index: u32,
        mac1: [u8; 16],
        cookie: [u8; 16],
    },
    RateLimited,
    Drop,
}

impl HandshakeGate {
    #[cfg(test)]
    pub(super) fn new(
        identity: Arc<SharedIdentity>,
        under_load: bool,
        auto_under_load: bool,
        now_ms: u64,
    ) -> Result<Self, EngineError> {
        let state = Arc::new(Mutex::new(
            CookieState::new(now_ms).map_err(|_| EngineError::Random)?,
        ));
        Self::new_with_cookie(identity, under_load, auto_under_load, state)
    }

    pub(super) fn new_with_cookie(
        identity: Arc<SharedIdentity>,
        under_load: bool,
        auto_under_load: bool,
        state: Arc<Mutex<CookieState>>,
    ) -> Result<Self, EngineError> {
        Ok(Self {
            identity,
            under_load,
            auto_under_load,
            state,
        })
    }

    fn precheck(&self, now_ms: u64, src: SocketAddr, data: &[u8]) -> GateDecision {
        let Some(msg) = HandshakeInit::parse(data) else {
            return GateDecision::Drop;
        };
        if !self.identity.is_configured() {
            return GateDecision::Drop;
        }
        if !verify_mac1(&self.identity.public_key(), data, MAC1_OFFSET_INIT) {
            return GateDecision::Drop;
        }
        let cur = {
            let mut st = match self.state.lock() {
                Ok(st) => st,
                Err(_) => return GateDecision::Drop,
            };
            st.rotate(now_ms);
            let under_load = st.under_load(self.under_load, self.auto_under_load, src, now_ms);
            if !under_load {
                return GateDecision::Pass;
            }
            let cur = st.value(src);
            if verify_mac2(&cur, data, MAC2_OFFSET_INIT) {
                return GateDecision::Pass;
            }
            if !st.allow_cookie_reply(src, now_ms) {
                return GateDecision::RateLimited;
            }
            cur
        };
        let mut mac1 = [0u8; 16];
        mac1.copy_from_slice(&data[MAC1_OFFSET_INIT..MAC1_OFFSET_INIT + 16]);
        GateDecision::CookieReply {
            sender_index: msg.sender_index,
            mac1,
            cookie: cur,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn send_cookie_reply(
        &self,
        src: SocketAddr,
        sender_index: u32,
        mac1: &[u8; 16],
        cookie: &[u8; 16],
        udp: &UdpSocket,
        gate_cookies_sent: &AtomicU64,
        queue_drops: &AtomicU64,
    ) {
        let local_public = self.identity.public_key();
        match try_create_cookie_reply(&local_public, sender_index, mac1, cookie) {
            Ok(reply) => match udp.send_to(&reply.encode(), src) {
                Ok(_) => {
                    gate_cookies_sent.fetch_add(1, Ordering::Relaxed);
                }
                Err(_) => {
                    queue_drops.fetch_add(1, Ordering::Relaxed);
                }
            },
            Err(_) => {
                queue_drops.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

pub(super) struct HandshakeQueue {
    state: Mutex<HandshakeQueueState>,
    cv: Condvar,
}

struct HandshakeQueueState {
    items: VecDeque<(SocketAddr, Vec<u8>)>,
    closed: bool,
}

impl HandshakeQueue {
    pub(super) fn new() -> Self {
        Self {
            state: Mutex::new(HandshakeQueueState {
                items: VecDeque::new(),
                closed: false,
            }),
            cv: Condvar::new(),
        }
    }

    pub(super) fn push(&self, item: (SocketAddr, Vec<u8>)) -> bool {
        let mut st = match self.state.lock() {
            Ok(st) => st,
            Err(_) => return false,
        };
        if st.closed || st.items.len() >= HANDSHAKE_QUEUE_CAPACITY {
            return false;
        }
        st.items.push_back(item);
        self.cv.notify_one();
        true
    }

    pub(super) fn pop(&self) -> Option<(SocketAddr, Vec<u8>)> {
        let mut st = match self.state.lock() {
            Ok(st) => st,
            Err(_) => return None,
        };
        loop {
            if let Some(item) = st.items.pop_front() {
                return Some(item);
            }
            if st.closed {
                return None;
            }
            st = match self.cv.wait(st) {
                Ok(st) => st,
                Err(_) => return None,
            };
        }
    }

    pub(super) fn close(&self) {
        if let Ok(mut st) = self.state.lock() {
            st.closed = true;
        }
        self.cv.notify_all();
    }
}

/// Front-end that owns the cheap handshake pre-check and accepted work queue,
/// keeping handshake protocol concerns out of the UDP reader loop.
pub(super) struct HandshakeFrontend {
    gate: Arc<HandshakeGate>,
    queue: Arc<HandshakeQueue>,
    udp: Arc<UdpSocket>,
    cookies_sent: Arc<AtomicU64>,
}

impl HandshakeFrontend {
    pub(super) fn new(
        gate: Arc<HandshakeGate>,
        queue: Arc<HandshakeQueue>,
        udp: Arc<UdpSocket>,
        cookies_sent: Arc<AtomicU64>,
    ) -> Self {
        Self {
            gate,
            queue,
            udp,
            cookies_sent,
        }
    }

    pub(super) fn handle_initiation(
        &self,
        src: SocketAddr,
        data: &[u8],
        now_ms: u64,
        queue_drops: &AtomicU64,
    ) {
        match self.gate.precheck(now_ms, src, data) {
            GateDecision::Drop => {}
            GateDecision::RateLimited => {
                queue_drops.fetch_add(1, Ordering::Relaxed);
            }
            GateDecision::CookieReply {
                sender_index,
                mac1,
                cookie,
            } => self.gate.send_cookie_reply(
                src,
                sender_index,
                &mac1,
                &cookie,
                &self.udp,
                &self.cookies_sent,
                queue_drops,
            ),
            GateDecision::Pass => {
                if !self.queue.push((src, data.to_vec())) {
                    queue_drops.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }
}

#[cfg(test)]
mod gate_tests {
    use super::*;
    use crate::crypto::Key32;
    use crate::crypto::{public_key, random_key};
    use crate::handshake::{
        compute_mac1, create_initiation, decrypt_cookie_reply, try_create_cookie_reply,
    };

    fn keys() -> (Key32, Key32, Key32, Arc<SharedIdentity>) {
        let c_priv = random_key().unwrap();
        let c_pub = public_key(&c_priv);
        let s_priv = random_key().unwrap();
        let s_pub = public_key(&s_priv);
        (c_priv, c_pub, s_pub, Arc::new(SharedIdentity::new(s_priv)))
    }

    #[test]
    fn gate_cookie_check_precedes_noise_preprocessing() {
        let (c_priv, c_pub, s_pub, identity) = keys();
        let src: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        let gate = HandshakeGate::new(identity.clone(), true, false, 0).unwrap();
        let (_state, init) =
            create_initiation(&c_priv, &c_pub, &s_pub, 123, [1u8; 12], None).unwrap();

        let cookie = match gate.precheck(1000, src, &init) {
            GateDecision::CookieReply {
                sender_index,
                mac1,
                cookie,
            } => {
                assert_eq!(sender_index, 123);
                let reply = try_create_cookie_reply(&s_pub, sender_index, &mac1, &cookie).unwrap();
                assert_eq!(decrypt_cookie_reply(&s_pub, &mac1, &reply).unwrap(), cookie);
                cookie
            }
            _ => panic!("expected cookie reply"),
        };

        // Even a corrupt Noise body with a valid MAC1 gets a cookie reply
        // before any expensive process_initiation call.
        let mut bad = init.clone();
        bad[40] ^= 0xff;
        let m1 = compute_mac1(&s_pub, &bad[..MAC1_OFFSET_INIT]);
        bad[MAC1_OFFSET_INIT..MAC1_OFFSET_INIT + 16].copy_from_slice(&m1);
        bad[MAC2_OFFSET_INIT..MAC2_OFFSET_INIT + 16].copy_from_slice(&[0u8; 16]);
        assert!(matches!(
            gate.precheck(1001, src, &bad),
            GateDecision::CookieReply { .. }
        ));

        let (_state2, init2) =
            create_initiation(&c_priv, &c_pub, &s_pub, 124, [2u8; 12], Some(&cookie)).unwrap();
        assert!(matches!(
            gate.precheck(1002, src, &init2),
            GateDecision::Pass
        ));

        let mut bad_mac1 = init.clone();
        bad_mac1[10] ^= 1;
        assert!(matches!(
            gate.precheck(1003, src, &bad_mac1),
            GateDecision::Drop
        ));
    }

    #[test]
    fn gate_auto_under_load_switches_to_cookies() {
        let (c_priv, c_pub, s_pub, identity) = keys();
        let src: SocketAddr = "127.0.0.1:41000".parse().unwrap();
        let gate = HandshakeGate::new(identity.clone(), false, true, 0).unwrap();
        for i in 0..100u32 {
            let ts = [i as u8; 12];
            let (_state, init) =
                create_initiation(&c_priv, &c_pub, &s_pub, i + 1, ts, None).unwrap();
            assert!(
                matches!(gate.precheck(200, src, &init), GateDecision::Pass),
                "attempt {i} unexpectedly got cookie reply"
            );
        }
        let (_state, init) =
            create_initiation(&c_priv, &c_pub, &s_pub, 999, [9u8; 12], None).unwrap();
        assert!(matches!(
            gate.precheck(200, src, &init),
            GateDecision::CookieReply { .. }
        ));
    }
    #[test]
    fn gate_rate_limits_cookie_replies_and_accepts_valid_mac2() {
        let (c_priv, c_pub, s_pub, identity) = keys();
        let src: SocketAddr = "127.0.0.1:42000".parse().unwrap();
        let gate = HandshakeGate::new(identity.clone(), true, false, 0).unwrap();
        let mut cookie = None;
        let mut replies = 0usize;
        let mut limited = 0usize;
        for i in 0..25u32 {
            let (_st, init) =
                create_initiation(&c_priv, &c_pub, &s_pub, i + 1, [i as u8; 12], None).unwrap();
            match gate.precheck(1000, src, &init) {
                GateDecision::CookieReply { cookie: c, .. } => {
                    replies += 1;
                    if cookie.is_none() {
                        cookie = Some(c);
                    }
                }
                GateDecision::RateLimited => limited += 1,
                GateDecision::Pass => panic!("unexpected pass without mac2"),
                GateDecision::Drop => panic!("unexpected drop for valid mac1"),
            }
        }
        assert_eq!(replies, 10);
        assert_eq!(limited, 15);
        // A packet with a valid MAC2 is still accepted while replies are throttled.
        let c = cookie.unwrap();
        let (_st, init_cookie) =
            create_initiation(&c_priv, &c_pub, &s_pub, 999, [9u8; 12], Some(&c)).unwrap();
        assert!(matches!(
            gate.precheck(1000, src, &init_cookie),
            GateDecision::Pass
        ));
        // After the rate window expires cookie replies are allowed again.
        let (_st, init_new) =
            create_initiation(&c_priv, &c_pub, &s_pub, 1000, [10u8; 12], None).unwrap();
        assert!(matches!(
            gate.precheck(2001, src, &init_new),
            GateDecision::CookieReply { .. }
        ));
    }
    #[test]
    fn gate_uses_shared_cookie_state() {
        let (c_priv, c_pub, s_pub, identity) = keys();
        let src: SocketAddr = "127.0.0.1:43000".parse().unwrap();
        let state = Arc::new(Mutex::new(CookieState::new(0).unwrap()));
        let gate =
            HandshakeGate::new_with_cookie(identity.clone(), true, false, state.clone()).unwrap();
        let (_st, init) = create_initiation(&c_priv, &c_pub, &s_pub, 7, [4u8; 12], None).unwrap();
        match gate.precheck(1000, src, &init) {
            GateDecision::CookieReply { cookie, .. } => {
                assert_eq!(state.lock().unwrap().value(src), cookie);
            }
            _ => panic!("expected cookie reply"),
        }
    }
}

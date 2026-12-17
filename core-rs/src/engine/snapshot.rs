//! Immutable data-plane snapshots (foundation for flow-sharded lanes).
#![allow(dead_code)]

use super::*;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::Arc;
use std::sync::Mutex;
use zeroize::Zeroizing;

/// Immutable session epoch shared by the control plane and data-plane lanes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum EpochSlot {
    Current,
    Previous,
    Next,
}

pub(crate) struct SessionEpoch {
    pub(crate) slot: EpochSlot,
    pub(crate) peer_idx: usize,
    pub(crate) replay_shared: Arc<Mutex<crate::session::ReplayWindow>>,
    pub(crate) local_index: u32,
    pub(crate) remote_index: u32,
    pub(crate) send_key: Arc<Zeroizing<Key32>>,
    pub(crate) recv_key: Arc<Zeroizing<Key32>>,
    pub(crate) created_ms: u64,
    pub(crate) is_initiator: bool,
    pub(crate) generation: u64,
    pub(crate) confirmed: AtomicBool,
    pub(crate) send_counter: Arc<AtomicU64>,
}

/// Immutable snapshot of the current session table and peer endpoints.
#[derive(Clone)]
pub(crate) struct SessionTableSnapshot {
    pub(crate) generation: u64,
    pub(crate) by_index: HashMap<u32, Arc<SessionEpoch>>,
    pub(crate) by_peer: HashMap<usize, Arc<SessionEpoch>>,
    pub(crate) endpoints: HashMap<usize, SocketAddr>,
}

impl Engine {
    /// Build an immutable data-plane snapshot for session lookup. The caller
    /// (control plane) bumps `generation` whenever sessions or endpoints change.
    pub(crate) fn build_session_snapshot(&self, generation: u64) -> SessionTableSnapshot {
        let mut by_index = HashMap::new();
        let mut by_peer = HashMap::new();
        let mut endpoints = HashMap::new();
        for (peer_idx, peer) in self.peers.iter().enumerate() {
            if let Some(ep) = peer.endpoint {
                endpoints.insert(peer_idx, ep);
            }
            let mut add = |session: &Session, slot: EpochSlot, current: bool| {
                let epoch = Arc::new(SessionEpoch {
                    slot,
                    peer_idx,
                    replay_shared: session.replay_shared(),
                    local_index: session.local_index,
                    remote_index: session.remote_index,
                    send_key: session.send_key_shared(),
                    recv_key: session.recv_key_shared(),
                    created_ms: session.created_ms,
                    is_initiator: session.is_initiator,
                    generation,
                    confirmed: AtomicBool::new(session.confirmed),
                    send_counter: session.send_counter_shared(),
                });
                by_index.insert(epoch.local_index, epoch.clone());
                if current {
                    by_peer.insert(peer_idx, epoch);
                }
            };
            if let Some(session) = peer.current.as_ref() {
                add(session, EpochSlot::Current, true);
            }
            if let Some(session) = peer.previous.as_ref() {
                add(session, EpochSlot::Previous, false);
            }
            if let Some(session) = peer.next.as_ref() {
                add(session, EpochSlot::Next, false);
            }
        }
        SessionTableSnapshot {
            generation,
            by_index,
            by_peer,
            endpoints,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::random_key;
    use crate::engine::Engine;
    use crate::session::Session;

    #[test]
    fn session_snapshot_shares_keys_and_preserves_generation() {
        let mut engine = Engine::new(random_key().unwrap(), false).unwrap();
        let peer_key = random_key().unwrap();
        engine
            .add_peer(PeerConfig {
                public_key: peer_key,
                preshared_key: None,
                endpoint: Some("127.0.0.1:51820".parse().unwrap()),
                allowed_ips: vec![crate::ipnet::AllowedIp::parse("10.0.0.0/24").unwrap()],
                persistent_keepalive_secs: None,
            })
            .unwrap();
        engine.peers[0].current = Some(Session::new(
            7,
            9,
            random_key().unwrap(),
            random_key().unwrap(),
            100,
            true,
        ));
        let snap = engine.build_session_snapshot(42);
        assert_eq!(snap.generation, 42);
        assert_eq!(snap.by_index.len(), 1);
        assert!(snap.by_peer.contains_key(&0));
        assert!(snap.by_index.contains_key(&7));
        assert!(snap.endpoints.contains_key(&0));
        let arc = snap.by_index.get(&7).unwrap();
        assert_eq!(arc.remote_index, 9);
        assert!(arc.confirmed.load(std::sync::atomic::Ordering::Relaxed));
    }
}

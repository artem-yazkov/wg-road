//! Split out transport encryption/decryption from engine state updates so the
//! runtime can execute the expensive AEAD work in parallel batches.

use super::*;
use crate::constants::{
    KEEPALIVE_TIMEOUT_MS, REJECT_AFTER_MESSAGES, REJECT_AFTER_TIME_MS, REKEY_AFTER_MESSAGES,
    REKEY_AFTER_TIME_MS, REKEY_TIMEOUT_MS,
};
use crate::crypto::{aead_decrypt_in_place_combined, aead_encrypt_in_place};
use crate::messages::MSG_TRANSPORT_DATA;
use crate::session::strip_padding_len;
use std::net::SocketAddr;
use std::sync::Arc;
use zeroize::Zeroizing;

/// Pre-validated incoming transport packet awaiting parallel AEAD decrypt.
pub(crate) struct IncomingPrep {
    pub(crate) src: SocketAddr,
    pub(crate) ridx: u32,
    pub(crate) counter: u64,
    pub(crate) key: Arc<Zeroizing<Key32>>,
    pub(crate) created_ms: u64,
    pub(crate) outer_tos: Option<u8>,
}

impl IncomingPrep {
    /// Authenticate and decrypt the packet payload in place, stripping the
    /// WireGuard transport header and padding. Replay/session state updates
    /// are performed later by `Engine::finish_incoming` on the shard thread.
    pub(crate) fn decrypt(
        &self,
        now_ms: u64,
        packet: &mut Vec<u8>,
    ) -> Result<usize, TransportError> {
        if now_ms.saturating_sub(self.created_ms) >= REJECT_AFTER_TIME_MS {
            return Err(TransportError::TooOld);
        }
        if self.counter >= REJECT_AFTER_MESSAGES {
            return Err(TransportError::TooManyMessages);
        }
        if packet.len() < 32 {
            return Err(TransportError::InvalidPacket);
        }
        aead_decrypt_in_place_combined(&self.key, self.counter, &mut packet[16..], &[])
            .map_err(|_| TransportError::Decrypt)?;
        let packet_len = strip_padding_len(&packet[16..packet.len() - 16]);
        // Keep the 16-byte WireGuard header prefix in front of the plaintext
        // and let the runtime write from an offset instead of memmoving the
        // packet to the start of the allocation.
        packet.truncate(16 + packet_len);
        Ok(packet_len)
    }
}

pub(crate) struct IncomingDelivery {
    pub(crate) peer: usize,
    pub(crate) packet: Vec<u8>,
    pub(crate) start: usize,
    pub(crate) len: usize,
}

/// Pre-validated outgoing packet with an assigned nonce and prepared buffer
/// awaiting parallel AEAD encrypt.
pub(crate) struct OutgoingPrep {
    pub(crate) peer_idx: usize,
    pub(crate) dest: SocketAddr,
    pub(crate) counter: u64,
    pub(crate) key: Arc<Zeroizing<Key32>>,
    pub(crate) plaintext_len: usize,
    pub(crate) tcp: Option<crate::tcp::TcpPacket>,
    pub(crate) tos: u8,
}

impl OutgoingPrep {
    pub(crate) fn encrypt(&self, packet: &mut Vec<u8>) -> Result<(), TransportError> {
        let padded_len = packet
            .len()
            .checked_sub(16)
            .ok_or(TransportError::InvalidPacket)?;
        let tag = aead_encrypt_in_place(
            &self.key,
            self.counter,
            &mut packet[16..16 + padded_len],
            &[],
        )
        .map_err(|_| TransportError::Decrypt)?;
        packet.extend_from_slice(&tag);
        Ok(())
    }
}

impl Engine {
    pub(crate) fn record_offloaded_tx(
        &mut self,
        peer_idx: usize,
        now_ms: u64,
        packets: u64,
        bytes: u64,
        out: &mut Vec<Action>,
    ) -> Result<(), EngineError> {
        let Some(peer) = self.peers.get_mut(peer_idx) else {
            return Ok(());
        };
        peer.last_sent_ms = Some(now_ms);
        peer.tx_packets += packets;
        peer.tx_bytes += bytes;
        self.stats.tx_packets += packets;
        self.stats.tx_bytes += bytes;
        let needs_rekey = self
            .peers
            .get(peer_idx)
            .and_then(|p| p.current.as_ref())
            .map(|s| {
                s.is_initiator
                    && (s.age_ms(now_ms) >= REKEY_AFTER_TIME_MS
                        || s.current_send_counter() > REKEY_AFTER_MESSAGES)
            })
            .unwrap_or(false);
        if needs_rekey {
            self.trigger_handshake(peer_idx, now_ms, out, false);
        }
        self.mark_schedule_dirty(peer_idx);
        Ok(())
    }

    pub(crate) fn record_offloaded_rx(
        &mut self,
        peer_idx: usize,
        now_ms: u64,
        packets: u64,
        bytes: u64,
        endpoint: Option<SocketAddr>,
    ) -> Result<(), EngineError> {
        let Some(peer) = self.peers.get_mut(peer_idx) else {
            return Ok(());
        };
        peer.last_recv_ms = Some(now_ms);
        peer.rx_packets += packets;
        peer.rx_bytes += bytes;
        self.stats.rx_packets += packets;
        self.stats.rx_bytes += bytes;
        if let Some(ep) = endpoint {
            if peer.endpoint != Some(ep) {
                peer.endpoint = Some(ep);
                self.session_version = self.session_version.wrapping_add(1);
            }
        }
        self.mark_schedule_dirty(peer_idx);
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn prepare_incoming(
        &self,
        src: SocketAddr,
        data: &[u8],
    ) -> Result<IncomingPrep, EngineError> {
        self.prepare_incoming_with_tos(src, data, None)
    }

    pub(crate) fn prepare_incoming_with_tos(
        &self,
        src: SocketAddr,
        data: &[u8],
        outer_tos: Option<u8>,
    ) -> Result<IncomingPrep, EngineError> {
        let msg = TransportData::parse(data).ok_or(EngineError::InvalidMessage)?;
        let ridx = msg.receiver_index;
        let sref = self.lookup_session(ridx).ok_or(EngineError::UnknownPeer)?;
        let peer = &self.peers[sref.peer];
        let session = match sref.slot {
            SessionSlot::Current => peer.current.as_ref(),
            SessionSlot::Previous => peer.previous.as_ref(),
            SessionSlot::Next => peer.next.as_ref(),
        }
        .ok_or(EngineError::UnknownPeer)?;
        Ok(IncomingPrep {
            src,
            ridx,
            counter: msg.counter,
            key: session.recv_key_shared(),
            created_ms: session.created_ms,
            outer_tos,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn finish_incoming(
        &mut self,
        prep: IncomingPrep,
        now_ms: u64,
        result: Result<usize, TransportError>,
        data: &mut Vec<u8>,
        out: &mut Vec<Action>,
    ) -> Result<Option<IncomingDelivery>, EngineError> {
        let plain_len = match result {
            Ok(len) => len,
            Err(e) => {
                self.stats.dropped += 1;
                return Err(EngineError::Transport(e));
            }
        };
        let sref = self
            .lookup_session(prep.ridx)
            .ok_or(EngineError::UnknownPeer)?;
        let (peer_idx, slot) = (sref.peer, sref.slot);
        let (is_initiator, age, promoted) = {
            let peer = &mut self.peers[peer_idx];
            let session = match slot {
                SessionSlot::Current => peer.current.as_mut(),
                SessionSlot::Previous => peer.previous.as_mut(),
                SessionSlot::Next => peer.next.as_mut(),
            }
            .ok_or(EngineError::UnknownPeer)?;
            let replay_shared = session.replay_shared();
            {
                let mut replay = match replay_shared.lock() {
                    Ok(g) => g,
                    Err(p) => p.into_inner(),
                };
                if !replay.check_and_mark(prep.counter) {
                    self.stats.dropped += 1;
                    return Err(EngineError::Transport(TransportError::Replay));
                }
            }
            session.recv_packets += 1;
            session.recv_bytes += plain_len as u64;
            if slot == SessionSlot::Next {
                session.confirmed = true;
            }
            (
                session.is_initiator,
                session.age_ms(now_ms),
                slot == SessionSlot::Next,
            )
        };
        if promoted {
            let peer = &mut self.peers[peer_idx];
            let new_session = peer.next.take().ok_or(EngineError::UnknownPeer)?;
            if let Some(old_prev) = peer.previous.take() {
                Self::cache_remove_session(
                    &mut self.session_map,
                    &mut self.session_cache,
                    &mut self.session_version,
                    old_prev.local_index,
                );
            }
            if let Some(old_cur) = peer.current.take() {
                Self::cache_insert_session(
                    &mut self.session_map,
                    &mut self.session_cache,
                    &mut self.session_version,
                    old_cur.local_index,
                    SessionRef {
                        peer: peer_idx,
                        slot: SessionSlot::Previous,
                    },
                );
                peer.previous = Some(old_cur);
            }
            peer.current = Some(new_session);
            Self::cache_insert_session(
                &mut self.session_map,
                &mut self.session_cache,
                &mut self.session_version,
                prep.ridx,
                SessionRef {
                    peer: peer_idx,
                    slot: SessionSlot::Current,
                },
            );
            peer.last_handshake_completed_ms = Some(now_ms);
            peer.handshakes += 1;
            self.stats.handshakes += 1;
        }
        if plain_len > 0 {
            if let Some(tos) = prep.outer_tos {
                apply_ip_ecn(&mut data[16..16 + plain_len], tos & 0x03);
            }
        }
        let source_allowed = if plain_len == 0 {
            true
        } else {
            ip_source(&data[16..16 + plain_len])
                .map(|src_ip| self.routes.lookup(src_ip) == Some(peer_idx))
                .unwrap_or(false)
        };
        let (deliver, endpoint_changed) = {
            let peer = &mut self.peers[peer_idx];
            let endpoint_changed = peer.endpoint != Some(prep.src);
            peer.endpoint = Some(prep.src);
            peer.last_recv_ms = Some(now_ms);
            (plain_len > 0 && source_allowed, endpoint_changed)
        };
        if endpoint_changed {
            self.session_version = self.session_version.wrapping_add(1);
        }
        if plain_len > 0 && !source_allowed {
            self.stats.dropped += 1;
        }
        let delivery = if deliver {
            self.stats.rx_packets += 1;
            self.stats.rx_bytes += plain_len as u64;
            self.peers[peer_idx].rx_packets += 1;
            self.peers[peer_idx].rx_bytes += plain_len as u64;
            Some(IncomingDelivery {
                peer: peer_idx,
                packet: std::mem::take(data),
                start: 16,
                len: plain_len,
            })
        } else {
            None
        };
        if promoted {
            let peer = &mut self.peers[peer_idx];
            flush_peer_queue(
                peer,
                peer_idx,
                now_ms,
                out,
                &mut self.stats,
                &mut self.total_queued,
                &mut self.tcp_fragments,
                self.tcp_analytics,
            );
        }
        if is_initiator
            && age >= REKEY_AFTER_TIME_MS.saturating_sub(KEEPALIVE_TIMEOUT_MS + REKEY_TIMEOUT_MS)
        {
            self.trigger_handshake(peer_idx, now_ms, out, false);
        }
        self.mark_schedule_dirty(peer_idx);
        Ok(delivery)
    }

    /// Prepare an outbound transport packet. Returns `None` when the packet
    /// took the existing queueing/handshake path (actions were appended to
    /// `out`). The expensive AEAD encryption is done later by a crypto worker.
    pub(crate) fn prepare_outgoing(
        &mut self,
        now_ms: u64,
        packet: &[u8],
        buf: &mut Vec<u8>,
        out: &mut Vec<Action>,
    ) -> Result<Option<OutgoingPrep>, EngineError> {
        let dst = ip_destination(packet).ok_or(EngineError::InvalidPacket)?;
        let idx = self.routes.lookup(dst).ok_or(EngineError::NoRoute)?;
        let has_session = self.peers[idx]
            .current
            .as_ref()
            .map(|s| s.confirmed && !s.is_expired(now_ms))
            .unwrap_or(false);
        if !has_session {
            self.send_ip_packet(now_ms, packet, out)?;
            return Ok(None);
        }
        if packet.len() > 65535 - 32 {
            return Err(EngineError::Transport(TransportError::TooLarge));
        }
        let pad_len = (16 - (packet.len() % 16)) % 16;
        let padded_len = packet.len() + pad_len;
        if padded_len + 16 + 16 > 65535 {
            return Err(EngineError::Transport(TransportError::TooLarge));
        }
        let dest;
        let counter;
        let remote_index;
        let key;
        {
            let peer = &mut self.peers[idx];
            dest = peer
                .endpoint
                .ok_or(EngineError::Transport(TransportError::InvalidPacket))?;
            let session = peer
                .current
                .as_mut()
                .ok_or(EngineError::Transport(TransportError::InvalidPacket))?;
            counter = session
                .reserve_send_counter()
                .map_err(EngineError::Transport)?;
            remote_index = session.remote_index;
            key = session.send_key_shared();
            session.send_packets += 1;
            session.send_bytes += packet.len() as u64;
        }
        buf.clear();
        buf.reserve(16 + padded_len + 16);
        buf.resize(16 + padded_len, 0);
        buf[16..16 + packet.len()].copy_from_slice(packet);
        buf[16 + packet.len()..16 + padded_len].fill(0);
        buf[0] = MSG_TRANSPORT_DATA;
        buf[1..4].fill(0);
        buf[4..8].copy_from_slice(&remote_index.to_le_bytes());
        buf[8..16].copy_from_slice(&counter.to_le_bytes());
        let tcp = if packet.is_empty() || !self.tcp_analytics {
            None
        } else {
            self.tcp_fragments.observe_packet(idx, packet, now_ms)
        };
        Ok(Some(OutgoingPrep {
            peer_idx: idx,
            dest,
            counter,
            key,
            plaintext_len: packet.len(),
            tcp,
            tos: ip_ecn(packet),
        }))
    }

    pub(crate) fn finish_outgoing(
        &mut self,
        prep: OutgoingPrep,
        now_ms: u64,
        packet: Vec<u8>,
        result: Result<(), TransportError>,
        out: &mut Vec<Action>,
    ) -> Result<(), EngineError> {
        if let Err(e) = result {
            return Err(EngineError::Transport(e));
        }
        let mut prep = prep;
        let idx = prep.peer_idx;
        let plaintext_len = prep.plaintext_len;
        let tcp = prep.tcp.take();
        {
            let peer = &mut self.peers[idx];
            peer.last_sent_ms = Some(now_ms);
            if plaintext_len > 0 {
                self.stats.tx_packets += 1;
                self.stats.tx_bytes += plaintext_len as u64;
                peer.tx_packets += 1;
                peer.tx_bytes += plaintext_len as u64;
            }
        }
        out.push(Action::SendDatagram {
            peer: Some(idx),
            dest: prep.dest,
            data: packet,
            plaintext_len,
            tcp,
            tos: prep.tos,
        });
        let needs_rekey = self.peers[idx]
            .current
            .as_ref()
            .map(|s| {
                s.is_initiator
                    && (s.age_ms(now_ms) >= REKEY_AFTER_TIME_MS
                        || s.current_send_counter() > REKEY_AFTER_MESSAGES)
            })
            .unwrap_or(false);
        if needs_rekey {
            self.trigger_handshake(idx, now_ms, out, false);
        }
        self.mark_schedule_dirty(idx);
        Ok(())
    }
}

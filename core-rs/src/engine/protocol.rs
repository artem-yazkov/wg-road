//! Engine handshake, transport, timer and datagram processing.

use super::types::{Action, EngineError};
use super::*;

impl Engine {
    pub(super) fn trigger_handshake(
        &mut self,
        peer_idx: usize,
        now_ms: u64,
        out: &mut Vec<Action>,
        reset_attempt: bool,
    ) {
        let Some(endpoint) = self.peers[peer_idx].endpoint else {
            return;
        };
        if self.local_private == [0u8; 32] || self.local_public == [0u8; 32] {
            return;
        }
        let mut rate_limited = false;
        let mut gave_up = false;
        {
            let peer = &mut self.peers[peer_idx];
            if reset_attempt {
                peer.give_up = false;
                peer.attempt_started_ms = Some(now_ms);
            } else if peer.give_up {
                return;
            }
            if peer.attempt_started_ms.is_none() {
                peer.attempt_started_ms = Some(now_ms);
            }
            if let Some(last) = peer.last_init_sent_ms {
                if now_ms.saturating_sub(last) < REKEY_TIMEOUT_MS {
                    let target = last + REKEY_TIMEOUT_MS;
                    if peer.retry_at_ms.is_none_or(|t| target < t) {
                        peer.retry_at_ms = Some(target);
                    }
                    rate_limited = true;
                }
            }
            if !rate_limited {
                let started = peer.attempt_started_ms.unwrap_or(now_ms);
                if now_ms.saturating_sub(started) >= REKEY_ATTEMPT_TIME_MS {
                    peer.retry_at_ms = None;
                    peer.attempt_started_ms = None;
                    peer.give_up = true;
                    self.total_queued = self.total_queued.saturating_sub(peer.queue.len());
                    for mut packet in peer.queue.drain(..) {
                        packet.fill(0);
                    }
                    gave_up = true;
                }
            }
        }
        if rate_limited {
            self.schedule_peer(peer_idx, now_ms);
            return;
        }
        if gave_up {
            self.clear_peer_initiator(peer_idx);
            self.schedule_peer(peer_idx, now_ms);
            return;
        }

        if self.peers[peer_idx].initiator.is_none()
            && self.initiator_map.len() >= MAX_HANDSHAKE_STATES
        {
            self.stats.dropped += 1;
            return;
        }
        let ts = next_timestamp(&mut self.last_ts);
        let cookie = self.peers[peer_idx]
            .cookie
            .as_ref()
            .filter(|c| c.expires_ms > now_ms)
            .map(|c| c.value);
        let Some(sender_index) = self.allocate_index() else {
            self.stats.dropped += 1;
            return;
        };
        let local_private = self.local_private;
        let local_public = self.local_public;
        let peer_public = self.peers[peer_idx].public_key;
        match create_initiation(
            &local_private,
            &local_public,
            &peer_public,
            sender_index,
            ts,
            cookie.as_ref(),
        ) {
            Ok((state, msg)) => {
                let jitter = random_jitter_ms().unwrap_or(0);
                if let Some(old) = self.peers[peer_idx].initiator.take() {
                    self.initiator_map.remove(&old.sender_index);
                }
                self.initiator_map.insert(sender_index, peer_idx);
                let mut last_mac1 = [0u8; 16];
                last_mac1.copy_from_slice(&msg[MAC1_OFFSET_INIT..MAC1_OFFSET_INIT + 16]);
                let peer = &mut self.peers[peer_idx];
                peer.initiator = Some(state);
                peer.last_mac1 = Some(last_mac1);
                peer.last_init_sent_ms = Some(now_ms);
                peer.retry_at_ms = Some(now_ms + REKEY_TIMEOUT_MS + jitter);
                peer.attempt_started_ms.get_or_insert(now_ms);
                self.schedule_peer(peer_idx, now_ms);
                out.push(Action::SendDatagram {
                    peer: Some(peer_idx),
                    dest: endpoint,
                    data: msg,
                    plaintext_len: 0,
                    tcp: None,
                    tos: HANDSHAKE_TOS,
                });
            }
            Err(_) => {
                self.stats.dropped += 1;
            }
        }
    }

    fn send_keepalive(&mut self, peer_idx: usize, now_ms: u64, out: &mut Vec<Action>) {
        let peer = &mut self.peers[peer_idx];
        let usable = peer
            .current
            .as_ref()
            .map(|s| s.confirmed && !s.is_expired(now_ms))
            .unwrap_or(false);
        if !usable {
            return;
        }
        let _ = send_transport_packet(
            peer,
            peer_idx,
            now_ms,
            &[],
            out,
            &mut self.stats,
            &mut self.tcp_fragments,
            self.tcp_analytics,
        );
        self.schedule_peer(peer_idx, now_ms);
    }

    /// Route and encrypt an inner IP packet, queueing it if no session exists.
    pub fn send_ip_packet(
        &mut self,
        now_ms: u64,
        packet: &[u8],
        out: &mut Vec<Action>,
    ) -> Result<usize, EngineError> {
        let dst = ip_destination(packet).ok_or(EngineError::InvalidPacket)?;
        let idx = self.routes.lookup(dst).ok_or(EngineError::NoRoute)?;
        let has_session = self.peers[idx]
            .current
            .as_ref()
            .map(|s| s.confirmed && !s.is_expired(now_ms))
            .unwrap_or(false);
        if has_session {
            let res = {
                let peer = &mut self.peers[idx];
                send_transport_packet(
                    peer,
                    idx,
                    now_ms,
                    packet,
                    out,
                    &mut self.stats,
                    &mut self.tcp_fragments,
                    self.tcp_analytics,
                )
            };
            match res {
                Ok(()) => {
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
                    self.schedule_peer(idx, now_ms);
                    Ok(idx)
                }
                Err(e) => Err(EngineError::Transport(e)),
            }
        } else {
            if self.total_queued >= MAX_TOTAL_QUEUED_PACKETS && self.peers[idx].queue.is_empty() {
                self.stats.dropped += 1;
                return Ok(idx);
            }
            let peer = &mut self.peers[idx];
            if (peer.queue.len() >= MAX_QUEUE_DEPTH
                || self.total_queued >= MAX_TOTAL_QUEUED_PACKETS)
                && peer.queue.pop_front().is_some()
            {
                self.total_queued = self.total_queued.saturating_sub(1);
                self.stats.dropped += 1;
            }
            peer.queue.push_back(packet.to_vec());
            self.total_queued += 1;
            self.stats.queued += 1;
            let restart_attempt = self.peers[idx].give_up;
            // A newly queued packet explicitly resets the handshake attempt
            // timer while preserving the REKEY_TIMEOUT initiation rate limit.
            if restart_attempt || self.peers[idx].attempt_started_ms.is_some() {
                self.peers[idx].attempt_started_ms = Some(now_ms);
                self.peers[idx].give_up = false;
            }
            self.trigger_handshake(idx, now_ms, out, restart_attempt);
            self.schedule_peer(idx, now_ms);
            Ok(idx)
        }
    }

    /// Process one received UDP datagram and append generated actions.
    pub fn handle_datagram(
        &mut self,
        now_ms: u64,
        src: SocketAddr,
        data: &[u8],
        out: &mut Vec<Action>,
    ) -> Result<(), EngineError> {
        match message_type(data).ok_or(EngineError::InvalidMessage)? {
            crate::messages::MSG_HANDSHAKE_INIT => self.handle_initiation(now_ms, src, data, out),
            crate::messages::MSG_HANDSHAKE_RESPONSE => self.handle_response(now_ms, src, data, out),
            crate::messages::MSG_COOKIE_REPLY => self.handle_cookie_reply(now_ms, data),
            crate::messages::MSG_TRANSPORT_DATA => self.handle_transport(now_ms, src, data, out),
            _ => Err(EngineError::InvalidMessage),
        }
    }

    /// Owned-buffer variant used by the runtime: decrypts transport packets in
    /// place and moves the plaintext packet into `Action::DeliverPacket` with
    /// no full-packet copy or extra allocation.
    pub fn handle_datagram_owned(
        &mut self,
        now_ms: u64,
        src: SocketAddr,
        data: Vec<u8>,
        out: &mut Vec<Action>,
    ) -> Result<(), EngineError> {
        self.handle_datagram_owned_with_tos(now_ms, src, data, None, out)
    }

    pub(crate) fn handle_datagram_owned_with_tos(
        &mut self,
        now_ms: u64,
        src: SocketAddr,
        mut data: Vec<u8>,
        outer_tos: Option<u8>,
        out: &mut Vec<Action>,
    ) -> Result<(), EngineError> {
        match message_type(&data).ok_or(EngineError::InvalidMessage)? {
            crate::messages::MSG_TRANSPORT_DATA => {
                self.handle_transport_owned(now_ms, src, &mut data, outer_tos, out)
            }
            _ => self.handle_datagram(now_ms, src, &data, out),
        }
    }

    fn handle_initiation(
        &mut self,
        now_ms: u64,
        src: SocketAddr,
        data: &[u8],
        out: &mut Vec<Action>,
    ) -> Result<(), EngineError> {
        let msg = HandshakeInit::parse(data).ok_or(EngineError::InvalidMessage)?;
        if !verify_mac1(&self.local_public, data, MAC1_OFFSET_INIT) {
            return Err(EngineError::InvalidMac1);
        }
        if self.effective_under_load(src, now_ms) {
            self.rotate_cookie_secret(now_ms);
            let cur = self.cookie_value(src);
            if !verify_mac2(&cur, data, MAC2_OFFSET_INIT) {
                if !self.allow_cookie_reply(src, now_ms) {
                    self.stats.dropped += 1;
                    return Ok(());
                }
                let mut last_mac1 = [0u8; 16];
                last_mac1.copy_from_slice(&data[MAC1_OFFSET_INIT..MAC1_OFFSET_INIT + 16]);
                let reply =
                    try_create_cookie_reply(&self.local_public, msg.sender_index, &last_mac1, &cur)
                        .map_err(|_| EngineError::Handshake)?;
                self.stats.cookies_sent += 1;
                out.push(Action::SendDatagram {
                    peer: None,
                    dest: src,
                    data: reply.encode(),
                    plaintext_len: 0,
                    tcp: None,
                    tos: HANDSHAKE_TOS,
                });
                return Ok(());
            }
        }
        let local_private = self.local_private;
        let local_public = self.local_public;
        let rstate = process_initiation(&local_private, &local_public, data)
            .map_err(|_| EngineError::Handshake)?;
        self.complete_initiation(now_ms, src, rstate, out)
    }

    /// Handle a handshake initiation whose MAC1/cookie checks and expensive
    /// Noise preprocessing (`process_initiation`) were already performed by the
    /// caller (see the runtime's `HandshakeGate`). Only per-peer replay state
    /// and session creation remain here.
    pub(crate) fn handle_prepared_initiation(
        &mut self,
        now_ms: u64,
        src: SocketAddr,
        data: &[u8],
        rstate: crate::handshake::ResponderState,
        out: &mut Vec<Action>,
    ) -> Result<(), EngineError> {
        let msg = HandshakeInit::parse(data).ok_or(EngineError::InvalidMessage)?;
        if msg.sender_index != rstate.sender_index {
            return Err(EngineError::InvalidMessage);
        }
        self.complete_initiation(now_ms, src, rstate, out)
    }

    fn complete_initiation(
        &mut self,
        now_ms: u64,
        src: SocketAddr,
        rstate: crate::handshake::ResponderState,
        out: &mut Vec<Action>,
    ) -> Result<(), EngineError> {
        let peer_idx = *self
            .peer_by_pub
            .get(&rstate.initiator_static)
            .ok_or(EngineError::UnknownPeer)?;
        let local_private = self.local_private;
        let local_public = self.local_public;
        let ts = rstate.timestamp;
        let sender_index = self.allocate_index().ok_or(EngineError::Random)?;
        let (psk, cookie) = {
            let peer = &self.peers[peer_idx];
            if ts <= peer.last_timestamp_received {
                return Err(EngineError::Replay);
            }
            let cookie = peer
                .cookie
                .as_ref()
                .filter(|c| c.expires_ms > now_ms)
                .map(|c| c.value);
            (peer.psk, cookie)
        };
        let (keys, resp) = create_response(
            &rstate,
            &local_private,
            &local_public,
            &psk,
            sender_index,
            cookie.as_ref(),
        )
        .map_err(|_| EngineError::Handshake)?;
        let session = Session::new(
            keys.local_index,
            keys.remote_index,
            keys.send_key,
            keys.recv_key,
            now_ms,
            false,
        );
        let new_next_idx = session.local_index;
        {
            let peer = &mut self.peers[peer_idx];
            let mut last_mac1 = [0u8; 16];
            last_mac1.copy_from_slice(&resp[MAC1_OFFSET_RESPONSE..MAC1_OFFSET_RESPONSE + 16]);
            peer.last_mac1 = Some(last_mac1);
            peer.last_timestamp_received = ts;
            peer.endpoint = Some(src);
            // Store pending responder session; it activates on the first authenticated transport packet.
            if let Some(old) = peer.next.take() {
                Self::cache_remove_session(
                    &mut self.session_map,
                    &mut self.session_cache,
                    &mut self.session_version,
                    old.local_index,
                );
            }
            peer.next = Some(session);
        }
        Self::cache_insert_session(
            &mut self.session_map,
            &mut self.session_cache,
            &mut self.session_version,
            new_next_idx,
            SessionRef {
                peer: peer_idx,
                slot: SessionSlot::Next,
            },
        );
        self.schedule_peer(peer_idx, now_ms);
        out.push(Action::SendDatagram {
            peer: Some(peer_idx),
            dest: src,
            data: resp,
            plaintext_len: 0,
            tcp: None,
            tos: HANDSHAKE_TOS,
        });
        Ok(())
    }

    fn handle_response(
        &mut self,
        now_ms: u64,
        src: SocketAddr,
        data: &[u8],
        out: &mut Vec<Action>,
    ) -> Result<(), EngineError> {
        let msg = HandshakeResponse::parse(data).ok_or(EngineError::InvalidMessage)?;
        if !verify_mac1(&self.local_public, data, MAC1_OFFSET_RESPONSE) {
            return Err(EngineError::InvalidMac1);
        }
        if self.effective_under_load(src, now_ms) {
            self.rotate_cookie_secret(now_ms);
            let cur = self.cookie_value(src);
            if !verify_mac2(&cur, data, MAC2_OFFSET_RESPONSE) {
                if !self.allow_cookie_reply(src, now_ms) {
                    self.stats.dropped += 1;
                    return Ok(());
                }
                let mut last_mac1 = [0u8; 16];
                last_mac1.copy_from_slice(&data[MAC1_OFFSET_RESPONSE..MAC1_OFFSET_RESPONSE + 16]);
                let reply =
                    try_create_cookie_reply(&self.local_public, msg.sender_index, &last_mac1, &cur)
                        .map_err(|_| EngineError::Handshake)?;
                self.stats.cookies_sent += 1;
                out.push(Action::SendDatagram {
                    peer: None,
                    dest: src,
                    data: reply.encode(),
                    plaintext_len: 0,
                    tcp: None,
                    tos: HANDSHAKE_TOS,
                });
                return Ok(());
            }
        }
        let peer_idx = *self
            .initiator_map
            .get(&msg.receiver_index)
            .ok_or(EngineError::UnknownPeer)?;
        let local_private = self.local_private;
        let local_public = self.local_public;
        let keys = {
            let peer = &self.peers[peer_idx];
            let init = peer.initiator.as_ref().ok_or(EngineError::Handshake)?;
            process_response(init, &local_private, &local_public, &peer.psk, data)
                .map_err(|_| EngineError::Handshake)?
        };
        let session = Session::new(
            keys.local_index,
            keys.remote_index,
            keys.send_key,
            keys.recv_key,
            now_ms,
            true,
        );
        self.stats.handshakes += 1;
        let new_idx = session.local_index;
        {
            let peer = &mut self.peers[peer_idx];
            let had_session = peer.current.is_some();
            if had_session {
                self.stats.rekeys += 1;
            }
            if let Some(init) = peer.initiator.take() {
                self.initiator_map.remove(&init.sender_index);
            }
            peer.retry_at_ms = None;
            peer.attempt_started_ms = None;
            peer.give_up = false;
            peer.endpoint = Some(src);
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
            peer.current = Some(session);
            // Keep a pending responder session (`next`): it may belong to a
            // simultaneous handshake initiated by the remote peer, and the
            // remote side can start using it before we promote it.
            peer.last_handshake_completed_ms = Some(now_ms);
            peer.last_recv_ms = Some(now_ms);
            peer.handshakes += 1;
        }
        Self::cache_insert_session(
            &mut self.session_map,
            &mut self.session_cache,
            &mut self.session_version,
            new_idx,
            SessionRef {
                peer: peer_idx,
                slot: SessionSlot::Current,
            },
        );
        {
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
        self.schedule_peer(peer_idx, now_ms);
        Ok(())
    }

    fn handle_cookie_reply(&mut self, now_ms: u64, data: &[u8]) -> Result<(), EngineError> {
        let msg = CookieReply::parse(data).ok_or(EngineError::InvalidMessage)?;
        let peer_idx = self
            .initiator_map
            .get(&msg.receiver_index)
            .copied()
            .or_else(|| {
                self.session_map
                    .get(&msg.receiver_index)
                    .map(|sref| sref.peer)
            })
            .ok_or(EngineError::UnknownPeer)?;
        let (remote_public, last_mac1) = {
            let peer = &self.peers[peer_idx];
            let last_mac1 = peer.last_mac1.ok_or(EngineError::Handshake)?;
            (peer.public_key, last_mac1)
        };
        let cookie = decrypt_cookie_reply(&remote_public, &last_mac1, &msg)
            .map_err(|_| EngineError::Handshake)?;
        self.peers[peer_idx].cookie = Some(PeerCookie {
            value: cookie,
            expires_ms: now_ms + COOKIE_EXPIRATION_MS,
        });
        Ok(())
    }

    fn handle_transport(
        &mut self,
        now_ms: u64,
        src: SocketAddr,
        data: &[u8],
        out: &mut Vec<Action>,
    ) -> Result<(), EngineError> {
        let mut packet = data.to_vec();
        self.handle_transport_owned(now_ms, src, &mut packet, None, out)
    }

    fn handle_transport_owned(
        &mut self,
        now_ms: u64,
        src: SocketAddr,
        data: &mut Vec<u8>,
        outer_tos: Option<u8>,
        out: &mut Vec<Action>,
    ) -> Result<(), EngineError> {
        let ridx = TransportData::parse(data)
            .ok_or(EngineError::InvalidMessage)?
            .receiver_index;
        let sref = *self
            .session_map
            .get(&ridx)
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
            match session.decrypt_in_place(data, now_ms) {
                Ok(()) => {
                    if slot == SessionSlot::Next {
                        session.confirmed = true;
                    }
                    (
                        session.is_initiator,
                        session.age_ms(now_ms),
                        slot == SessionSlot::Next,
                    )
                }
                Err(e) => {
                    self.stats.dropped += 1;
                    return Err(EngineError::Transport(e));
                }
            }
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
                ridx,
                SessionRef {
                    peer: peer_idx,
                    slot: SessionSlot::Current,
                },
            );
            peer.last_handshake_completed_ms = Some(now_ms);
            peer.handshakes += 1;
            self.stats.handshakes += 1;
        }
        if let Some(tos) = outer_tos {
            apply_ip_ecn(data, tos & 0x03);
        }
        let source_allowed = if data.is_empty() {
            true
        } else {
            ip_source(data)
                .map(|src_ip| self.routes.lookup(src_ip) == Some(peer_idx))
                .unwrap_or(false)
        };
        let (deliver, endpoint_changed) = {
            let peer = &mut self.peers[peer_idx];
            let endpoint_changed = peer.endpoint != Some(src);
            peer.endpoint = Some(src);
            peer.last_recv_ms = Some(now_ms);
            let deliver = if data.is_empty() {
                None
            } else if source_allowed {
                Some(std::mem::take(data))
            } else {
                None
            };
            (deliver, endpoint_changed)
        };
        if endpoint_changed {
            self.session_version = self.session_version.wrapping_add(1);
        }
        if deliver.is_none() && !data.is_empty() {
            self.stats.dropped += 1;
        }
        if let Some(packet) = deliver {
            self.stats.rx_packets += 1;
            self.stats.rx_bytes += packet.len() as u64;
            self.peers[peer_idx].rx_packets += 1;
            self.peers[peer_idx].rx_bytes += packet.len() as u64;
            out.push(Action::DeliverPacket {
                peer: peer_idx,
                packet,
            });
        }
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
        self.schedule_peer(peer_idx, now_ms);
        Ok(())
    }

    fn process_peer_timer(&mut self, idx: usize, now_ms: u64, out: &mut Vec<Action>) {
        let mut do_retry = false;
        let mut do_keepalive = false;
        let mut do_norecv_handshake = false;
        let mut do_rekey = false;
        let mut do_reconnect = false;
        {
            let peer = &mut self.peers[idx];
            for slot in [
                SessionSlot::Current,
                SessionSlot::Previous,
                SessionSlot::Next,
            ] {
                let expired = match slot {
                    SessionSlot::Current => peer
                        .current
                        .as_ref()
                        .map(|s| s.is_expired(now_ms))
                        .unwrap_or(false),
                    SessionSlot::Previous => peer
                        .previous
                        .as_ref()
                        .map(|s| s.is_expired(now_ms))
                        .unwrap_or(false),
                    SessionSlot::Next => peer
                        .next
                        .as_ref()
                        .map(|s| s.is_expired(now_ms))
                        .unwrap_or(false),
                };
                if expired {
                    let removed = match slot {
                        SessionSlot::Current => peer.current.take(),
                        SessionSlot::Previous => peer.previous.take(),
                        SessionSlot::Next => peer.next.take(),
                    };
                    if let Some(s) = removed {
                        Self::cache_remove_session(
                            &mut self.session_map,
                            &mut self.session_cache,
                            &mut self.session_version,
                            s.local_index,
                        );
                    }
                }
            }
            if let Some(c) = &peer.cookie {
                if c.expires_ms <= now_ms {
                    peer.cookie = None;
                }
            }
            if let Some(started) = peer.attempt_started_ms {
                if now_ms.saturating_sub(started) >= REKEY_ATTEMPT_TIME_MS {
                    peer.retry_at_ms = None;
                    peer.attempt_started_ms = None;
                    peer.give_up = true;
                    self.total_queued = self.total_queued.saturating_sub(peer.queue.len());
                    for mut packet in peer.queue.drain(..) {
                        packet.fill(0);
                    }
                    if let Some(init) = peer.initiator.take() {
                        self.initiator_map.remove(&init.sender_index);
                    }
                } else if let Some(t) = peer.retry_at_ms {
                    if now_ms >= t {
                        do_retry = true;
                    }
                }
            }
            let persistent = peer.persistent_keepalive_ms.is_some();
            let usable = peer
                .current
                .as_ref()
                .map(|s| s.confirmed && !s.is_expired(now_ms))
                .unwrap_or(false);
            if !usable && persistent && peer.endpoint.is_some() && peer.attempt_started_ms.is_none()
            {
                do_reconnect = true;
            }
            if usable {
                if persistent && peer.give_up && peer.attempt_started_ms.is_none() {
                    do_reconnect = true;
                }
                if let Some(recv) = peer.last_recv_ms {
                    let last_sent = peer.last_sent_ms.unwrap_or(0);
                    if last_sent < recv && now_ms.saturating_sub(recv) >= KEEPALIVE_TIMEOUT_MS {
                        do_keepalive = true;
                    }
                }
                if let Some(ka) = peer.persistent_keepalive_ms {
                    let created = peer.current.as_ref().unwrap().created_ms;
                    let last_sent = peer.last_sent_ms.unwrap_or(created);
                    if now_ms.saturating_sub(last_sent) >= ka {
                        do_keepalive = true;
                    }
                }
                if peer.attempt_started_ms.is_none() && !peer.give_up {
                    if let Some(cur) = peer.current.as_ref() {
                        if cur.is_initiator && cur.age_ms(now_ms) >= REKEY_AFTER_TIME_MS {
                            do_rekey = true;
                        }
                    }
                    if let (Some(sent), Some(recv)) = (peer.last_sent_ms, peer.last_recv_ms) {
                        if sent > recv
                            && now_ms.saturating_sub(sent) >= KEEPALIVE_MS + REKEY_TIMEOUT_MS
                        {
                            do_norecv_handshake = true;
                        }
                    }
                }
            }
        }
        if do_reconnect {
            self.trigger_handshake(idx, now_ms, out, true);
        } else {
            if do_retry {
                self.trigger_handshake(idx, now_ms, out, false);
            }
            if do_rekey {
                self.trigger_handshake(idx, now_ms, out, false);
            }
            if do_norecv_handshake {
                self.trigger_handshake(idx, now_ms, out, false);
            }
        }
        if do_keepalive {
            self.send_keepalive(idx, now_ms, out);
        }
    }

    /// Return the next timer deadline in engine milliseconds.
    pub fn next_deadline_ms(&self) -> Option<u64> {
        self.timer_heap.peek().map(|Reverse((due, _, _))| *due)
    }

    /// Return the number of active peers.
    pub fn peer_count(&self) -> usize {
        self.peers.iter().filter(|p| p.active).count()
    }

    /// Return completed handshake counts per peer index.
    pub fn peer_handshake_counts(&self) -> Vec<u64> {
        self.peers
            .iter()
            .map(|p| if p.active { p.handshakes } else { 0 })
            .collect()
    }

    /// Advance timers to the given engine time and emit scheduled actions.
    pub fn tick(&mut self, now_ms: u64, out: &mut Vec<Action>) {
        self.rotate_cookie_secret(now_ms);
        self.tcp_fragments.expire(now_ms);
        loop {
            let Some(&Reverse((due, idx, generation))) = self.timer_heap.peek() else {
                break;
            };
            if due > now_ms {
                break;
            }
            self.timer_heap.pop();
            let current = self
                .peers
                .get(idx)
                .filter(|p| p.active && p.generation == generation);
            if self.peer_deadlines.get(idx).copied().flatten() != Some(due) || current.is_none() {
                continue;
            }
            self.peer_deadlines[idx] = None;
            self.process_peer_timer(idx, now_ms, out);
            self.schedule_peer(idx, now_ms);
        }
    }
}

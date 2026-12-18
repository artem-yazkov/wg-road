//! Transport data sessions, replay window and padding.

use crate::constants::{REJECT_AFTER_MESSAGES, REJECT_AFTER_TIME_MS};
use crate::crypto::{aead_decrypt_in_place_combined, aead_encrypt_in_place, Key32};
use crate::messages::{TransportData, MSG_TRANSPORT_DATA};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

/// Transport replay window size in packets.
pub const REPLAY_WINDOW_SIZE: u64 = 2048;
const REPLAY_WORDS: usize = (REPLAY_WINDOW_SIZE as usize) / 64;

#[derive(Debug, Clone, PartialEq, Eq)]
/// Public `TransportError` enum.
pub enum TransportError {
    /// Malformed or invalid packet.
    InvalidPacket,
    /// Authenticated decryption failed.
    Decrypt,
    /// Replayed or stale packet/counter.
    Replay,
    /// Packet counter is older than the replay window.
    TooOld,
    /// Session message limit exceeded.
    TooManyMessages,
    /// Packet exceeds protocol size limits.
    TooLarge,
}

#[derive(Clone)]
/// Sliding anti-replay window for transport counters.
///
/// Implemented as a ring bitmap indexed by `counter % REPLAY_WINDOW_SIZE`:
/// advancing the window clears only the slots that enter the window (usually
/// one per packet), making sequential `mark` O(1) instead of shifting the
/// whole 2048-bit window.
pub struct ReplayWindow {
    max: Option<u64>,
    bits: [u64; REPLAY_WORDS],
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self::new()
    }
}

impl ReplayWindow {
    /// Create a new session with local/remote indices and directional keys.
    pub fn new() -> Self {
        Self {
            max: None,
            bits: [0u64; REPLAY_WORDS],
        }
    }

    /// Implements `max`.
    pub fn max(&self) -> Option<u64> {
        self.max
    }

    #[inline]
    fn bit_is_set(&self, counter: u64) -> bool {
        let offset = (counter % REPLAY_WINDOW_SIZE) as usize;
        let idx = offset / 64;
        let bit = (offset % 64) as u32;
        (self.bits[idx] >> bit) & 1 == 1
    }

    #[inline]
    fn set_bit(&mut self, counter: u64) {
        let offset = (counter % REPLAY_WINDOW_SIZE) as usize;
        let idx = offset / 64;
        let bit = (offset % 64) as u32;
        self.bits[idx] |= 1u64 << bit;
    }

    #[inline]
    fn clear_bit(&mut self, counter: u64) {
        let offset = (counter % REPLAY_WINDOW_SIZE) as usize;
        let idx = offset / 64;
        let bit = (offset % 64) as u32;
        self.bits[idx] &= !(1u64 << bit);
    }

    /// True if the counter is fresh (not seen before and not older than the window).
    pub fn would_accept(&self, counter: u64) -> bool {
        match self.max {
            None => true,
            Some(m) => {
                if counter > m {
                    true
                } else {
                    m - counter < REPLAY_WINDOW_SIZE && !self.bit_is_set(counter)
                }
            }
        }
    }

    /// Record an authenticated counter. The counter must satisfy `would_accept`.
    pub fn mark(&mut self, counter: u64) {
        match self.max {
            None => {
                self.bits = [0u64; REPLAY_WORDS];
                self.max = Some(counter);
                self.set_bit(counter);
            }
            Some(m) if counter > m => {
                let diff = counter - m;
                if diff >= REPLAY_WINDOW_SIZE {
                    self.bits = [0u64; REPLAY_WORDS];
                } else {
                    for c in (m + 1)..=counter {
                        self.clear_bit(c);
                    }
                }
                self.max = Some(counter);
                self.set_bit(counter);
            }
            Some(m) => {
                if m - counter < REPLAY_WINDOW_SIZE {
                    self.set_bit(counter);
                }
            }
        }
    }

    /// Atomically (under the caller's lock) test and mark a counter.
    #[inline]
    pub(crate) fn check_and_mark(&mut self, counter: u64) -> bool {
        if !self.would_accept(counter) {
            return false;
        }
        self.mark(counter);
        true
    }
}

/// Transport session state (keys, counters, replay window and timestamps).
pub struct Session {
    /// Local session receiver index.
    pub local_index: u32,
    /// Remote session receiver index.
    pub remote_index: u32,
    send_key: Arc<Zeroizing<Key32>>,
    recv_key: Arc<Zeroizing<Key32>>,
    send_counter_shared: Arc<AtomicU64>,
    replay_shared: Arc<Mutex<ReplayWindow>>,
    /// Session creation time in engine milliseconds.
    pub created_ms: u64,
    /// Whether the local side initiated this session.
    pub is_initiator: bool,
    /// Responder sessions become usable for sending only after key confirmation.
    pub confirmed: bool,
    /// Packets sent on this session.
    pub send_packets: u64,
    /// Packets received on this session.
    pub recv_packets: u64,
    /// Plaintext bytes sent on this session.
    pub send_bytes: u64,
    /// Plaintext bytes received on this session.
    pub recv_bytes: u64,
}

impl Session {
    /// Create a new session with local/remote indices and directional keys.
    pub fn new(
        local_index: u32,
        remote_index: u32,
        send_key: Key32,
        recv_key: Key32,
        created_ms: u64,
        is_initiator: bool,
    ) -> Self {
        Self {
            local_index,
            remote_index,
            send_key: Arc::new(Zeroizing::new(send_key)),
            recv_key: Arc::new(Zeroizing::new(recv_key)),
            send_counter_shared: Arc::new(AtomicU64::new(0)),
            replay_shared: Arc::new(Mutex::new(ReplayWindow::new())),
            created_ms,
            is_initiator,
            confirmed: is_initiator,
            send_packets: 0,
            recv_packets: 0,
            send_bytes: 0,
            recv_bytes: 0,
        }
    }

    /// Return the transport send key.
    pub fn send_key(&self) -> &Key32 {
        &self.send_key
    }

    /// Return the transport receive key.
    pub fn recv_key(&self) -> &Key32 {
        &self.recv_key
    }

    pub(crate) fn send_key_shared(&self) -> Arc<Zeroizing<Key32>> {
        self.send_key.clone()
    }

    pub(crate) fn recv_key_shared(&self) -> Arc<Zeroizing<Key32>> {
        self.recv_key.clone()
    }

    pub(crate) fn send_counter_shared(&self) -> Arc<AtomicU64> {
        self.send_counter_shared.clone()
    }

    pub(crate) fn replay_shared(&self) -> Arc<Mutex<ReplayWindow>> {
        self.replay_shared.clone()
    }

    /// Return the next transport send counter.
    pub fn send_counter(&self) -> u64 {
        self.send_counter_shared.load(Ordering::Relaxed)
    }

    /// Set the send counter for tests that exercise the message-limit path.
    #[doc(hidden)]
    pub fn set_send_counter_for_test(&self, value: u64) {
        self.send_counter_shared.store(value, Ordering::Relaxed);
    }

    pub(crate) fn current_send_counter(&self) -> u64 {
        self.send_counter()
    }

    pub(crate) fn reserve_send_counter(&self) -> Result<u64, TransportError> {
        self.send_counter_shared
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
                if cur >= REJECT_AFTER_MESSAGES {
                    None
                } else {
                    Some(cur + 1)
                }
            })
            .map_err(|_| TransportError::TooManyMessages)
    }

    /// Return a snapshot of the receive anti-replay window.
    pub fn replay_window(&self) -> ReplayWindow {
        match self.replay_shared.lock() {
            Ok(g) => g.clone(),
            Err(p) => p.into_inner().clone(),
        }
    }

    /// Return session age at the given time.
    pub fn age_ms(&self, now_ms: u64) -> u64 {
        now_ms.saturating_sub(self.created_ms)
    }

    /// Return whether the session has reached its reject-after time.
    pub fn is_expired(&self, now_ms: u64) -> bool {
        self.age_ms(now_ms) >= REJECT_AFTER_TIME_MS
    }

    /// Encrypt a transport payload into a new wire packet.
    pub fn encrypt(&mut self, plaintext: &[u8], now_ms: u64) -> Result<Vec<u8>, TransportError> {
        let mut out = Vec::new();
        self.encrypt_into(plaintext, now_ms, &mut out)?;
        Ok(out)
    }

    /// Encrypt a transport packet into `out`, reusing its allocation if it has
    /// spare capacity. The header, padded plaintext and tag are written in one
    /// buffer with a single in-place ChaCha20-Poly1305 call.
    pub fn encrypt_into(
        &mut self,
        plaintext: &[u8],
        now_ms: u64,
        out: &mut Vec<u8>,
    ) -> Result<(), TransportError> {
        if self.is_expired(now_ms) {
            return Err(TransportError::TooOld);
        }
        if plaintext.len() > 65535 - 32 {
            return Err(TransportError::TooLarge);
        }
        let pad_len = (16 - (plaintext.len() % 16)) % 16;
        let padded_len = plaintext.len() + pad_len;
        let ciphertext_len = padded_len + 16;
        if ciphertext_len + 16 > 65535 {
            return Err(TransportError::TooLarge);
        }
        let counter = self.reserve_send_counter()?;
        out.clear();
        out.reserve(16 + padded_len + 16);
        out.resize(16 + padded_len, 0);
        out[16..16 + plaintext.len()].copy_from_slice(plaintext);
        let tag =
            aead_encrypt_in_place(&self.send_key, counter, &mut out[16..16 + padded_len], &[])
                .map_err(|_| TransportError::Decrypt)?;
        out.extend_from_slice(&tag);
        out[0] = MSG_TRANSPORT_DATA;
        out[1..4].fill(0);
        out[4..8].copy_from_slice(&self.remote_index.to_le_bytes());
        out[8..16].copy_from_slice(&counter.to_le_bytes());
        self.send_packets += 1;
        self.send_bytes += plaintext.len() as u64;
        Ok(())
    }

    /// Decrypt a transport packet into a new plaintext vector.
    pub fn decrypt(&mut self, outer: &[u8], now_ms: u64) -> Result<Vec<u8>, TransportError> {
        let mut packet = outer.to_vec();
        self.decrypt_in_place(&mut packet, now_ms)?;
        Ok(packet)
    }

    /// Authenticate and decrypt a complete transport packet in place, avoiding
    /// intermediate plaintext allocations and copies. On success `packet`
    /// contains only the unpadded inner IP packet (or is empty for keepalive).
    pub fn decrypt_in_place(
        &mut self,
        packet: &mut Vec<u8>,
        now_ms: u64,
    ) -> Result<(), TransportError> {
        if self.is_expired(now_ms) {
            return Err(TransportError::TooOld);
        }
        let (receiver_index, counter) = {
            let msg = TransportData::parse(packet).ok_or(TransportError::InvalidPacket)?;
            (msg.receiver_index, msg.counter)
        };
        if receiver_index != self.local_index {
            return Err(TransportError::InvalidPacket);
        }
        if counter >= REJECT_AFTER_MESSAGES {
            return Err(TransportError::TooManyMessages);
        }
        if packet.len() < 32 {
            return Err(TransportError::InvalidPacket);
        }
        let tag_start = packet.len() - 16;
        aead_decrypt_in_place_combined(&self.recv_key, counter, &mut packet[16..], &[])
            .map_err(|_| TransportError::Decrypt)?;
        // Anti-replay is enforced only after successful authentication.
        {
            let mut replay = match self.replay_shared.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            if !replay.check_and_mark(counter) {
                return Err(TransportError::Replay);
            }
        }
        let packet_len = strip_padding_len(&packet[16..tag_start]);
        packet.copy_within(16..16 + packet_len, 0);
        packet.truncate(packet_len);
        self.recv_packets += 1;
        self.recv_bytes += packet_len as u64;
        Ok(())
    }
}

/// Compute the length of the inner IP packet after removing WireGuard padding.
pub fn strip_padding_len(plain: &[u8]) -> usize {
    if plain.is_empty() {
        return 0;
    }
    if plain.len() >= 20 && (plain[0] >> 4) == 4 {
        let total = u16::from_be_bytes([plain[2], plain[3]]) as usize;
        if total >= 20 && total <= plain.len() {
            return total;
        }
    }
    if plain.len() >= 40 && (plain[0] >> 4) == 6 {
        let payload = u16::from_be_bytes([plain[4], plain[5]]) as usize;
        let total = 40 + payload;
        if total <= plain.len() {
            return total;
        }
    }
    // Keepalive or non-IP test payload: strip at most 15 trailing zero padding bytes.
    let mut end = plain.len();
    let mut stripped = 0;
    while end > 0 && stripped < 15 && plain[end - 1] == 0 {
        end -= 1;
        stripped += 1;
    }
    end
}

/// Remove WireGuard transport padding. Prefer the length from the inner IP header.
pub fn strip_padding(plain: &[u8]) -> Vec<u8> {
    plain[..strip_padding_len(plain)].to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::random_key;

    #[test]
    fn replay_window_basic_and_out_of_order() {
        let mut w = ReplayWindow::new();
        assert!(w.would_accept(0));
        w.mark(0);
        assert!(!w.would_accept(0));
        assert!(w.would_accept(1));
        w.mark(1);
        assert!(!w.would_accept(1));
        // out of order within window
        assert!(w.would_accept(5));
        w.mark(5);
        assert!(!w.would_accept(5));
        assert!(w.would_accept(3));
        w.mark(3);
        assert!(!w.would_accept(3));
        assert!(w.would_accept(6));
        // too old
        assert!(!w.would_accept(0));
    }

    #[test]
    fn replay_window_boundary_and_shift() {
        let mut w = ReplayWindow::new();
        w.mark(5000);
        assert!(w.would_accept(5000 - 2047));
        assert!(!w.would_accept(5000 - 2048));
        w.mark(5000 - 2047);
        assert!(!w.would_accept(5000 - 2047));
        // jump window
        w.mark(10000);
        assert!(w.would_accept(10000 - 2047));
        assert!(w.would_accept(9000));
        assert!(!w.would_accept(5000));
        // duplicate of max
        assert!(!w.would_accept(10000));
        // shift by exactly 64 and 65
        let mut w = ReplayWindow::new();
        w.mark(0);
        w.mark(64);
        assert!(w.would_accept(1));
        w.mark(1);
        assert!(!w.would_accept(1));
        w.mark(65);
        assert!(w.would_accept(2));
        // large jump clears old
        w.mark(3000);
        assert!(!w.would_accept(65));
        assert!(!w.would_accept(0));
        assert!(w.would_accept(3000 - 2047));
    }

    #[test]
    fn session_roundtrip_and_padding() {
        let key_a = random_key().unwrap();
        let key_b = random_key().unwrap();
        let mut a = Session::new(1, 2, key_a, key_b, 1000, true);
        let mut b = Session::new(2, 1, key_b, key_a, 1000, false);
        for len in [0usize, 1, 15, 16, 17, 31, 32, 33, 100, 1420] {
            let mut payload: Vec<u8> = (0..len)
                .map(|i| (i as u8).wrapping_mul(31).wrapping_add(7) | 1)
                .collect();
            if len == 0 {
                payload.clear();
            }
            let c = a.encrypt(&payload, 1001).unwrap();
            assert_eq!(c.len() % 16, 0, "transport ciphertext is 16-byte aligned");
            let p = b.decrypt(&c, 1001).unwrap();
            assert_eq!(p, payload, "len={len}");
            assert!(!b.replay_window().would_accept(0));
        }
    }

    #[test]
    fn session_ip_length_preserved_with_trailing_zero() {
        let key_a = random_key().unwrap();
        let key_b = random_key().unwrap();
        let mut a = Session::new(1, 2, key_a, key_b, 0, true);
        let mut b = Session::new(2, 1, key_b, key_a, 0, false);
        // IPv4 header with total length 24, payload ending in zero byte
        let mut ip = vec![0u8; 24];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&24u16.to_be_bytes());
        ip[9] = 1;
        ip[23] = 0;
        let c = a.encrypt(&ip, 0).unwrap();
        let p = b.decrypt(&c, 0).unwrap();
        assert_eq!(p, ip);
    }

    #[test]
    fn replay_and_tamper_rejected_at_session_level() {
        let key_a = random_key().unwrap();
        let key_b = random_key().unwrap();
        let mut a = Session::new(1, 2, key_a, key_b, 0, true);
        let mut b = Session::new(2, 1, key_b, key_a, 0, false);
        let c1 = a.encrypt(b"hello", 0).unwrap();
        let c2 = a.encrypt(b"world", 0).unwrap();
        assert_eq!(b.decrypt(&c2, 0).unwrap(), b"world");
        assert_eq!(b.decrypt(&c1, 0).unwrap(), b"hello");
        assert_eq!(b.decrypt(&c1, 0).unwrap_err(), TransportError::Replay);
        let mut bad = c2.clone();
        let idx = bad.len() - 1;
        bad[idx] ^= 0x40;
        assert_eq!(b.decrypt(&bad, 0).unwrap_err(), TransportError::Decrypt);
        // expired session
        assert_eq!(
            b.decrypt(&c2, REJECT_AFTER_TIME_MS).unwrap_err(),
            TransportError::TooOld
        );
    }

    #[test]
    fn zero_length_keepalive_roundtrip() {
        let key_a = random_key().unwrap();
        let key_b = random_key().unwrap();
        let mut a = Session::new(1, 2, key_a, key_b, 0, true);
        let mut b = Session::new(2, 1, key_b, key_a, 0, false);
        let c = a.encrypt(&[], 0).unwrap();
        assert_eq!(c.len(), 32);
        let p = b.decrypt(&c, 0).unwrap();
        assert!(p.is_empty());
    }
    #[test]
    fn reserve_send_counter_is_atomic_and_bounded() {
        let s = Arc::new(Session::new(
            1,
            2,
            random_key().unwrap(),
            random_key().unwrap(),
            0,
            true,
        ));
        let mut handles = Vec::new();
        for _ in 0..4 {
            let s = s.clone();
            handles.push(std::thread::spawn(move || {
                (0..250)
                    .map(|_| s.reserve_send_counter().unwrap())
                    .collect::<Vec<_>>()
            }));
        }
        let mut all = Vec::new();
        for h in handles {
            all.extend(h.join().unwrap());
        }
        all.sort_unstable();
        assert_eq!(all, (0..1000).collect::<Vec<u64>>());

        s.set_send_counter_for_test(REJECT_AFTER_MESSAGES - 2);
        assert_eq!(s.reserve_send_counter(), Ok(REJECT_AFTER_MESSAGES - 2));
        assert_eq!(s.reserve_send_counter(), Ok(REJECT_AFTER_MESSAGES - 1));
        assert_eq!(
            s.reserve_send_counter(),
            Err(TransportError::TooManyMessages)
        );
        assert_eq!(
            s.reserve_send_counter(),
            Err(TransportError::TooManyMessages)
        );
        assert_eq!(s.send_counter(), REJECT_AFTER_MESSAGES);
    }

    #[test]
    fn in_place_roundtrip_matches_allocating_api() {
        let key_a = random_key().unwrap();
        let key_b = random_key().unwrap();
        for len in [0usize, 1, 15, 16, 17, 100, 1420] {
            let payload: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(13) | 1).collect();
            let mut a = Session::new(1, 2, key_a, key_b, 0, true);
            let mut out = Vec::with_capacity(2048);
            a.encrypt_into(&payload, 0, &mut out).unwrap();
            let expected = {
                let mut c = Session::new(1, 2, key_a, key_b, 0, true);
                c.encrypt(&payload, 0).unwrap()
            };
            assert_eq!(out, expected, "len={len}");
            let mut packet = out.clone();
            let mut b = Session::new(2, 1, key_b, key_a, 0, false);
            b.decrypt_in_place(&mut packet, 0).unwrap();
            let mut ref_b = Session::new(2, 1, key_b, key_a, 0, false);
            let reference = ref_b.decrypt(&expected, 0).unwrap();
            assert_eq!(packet, reference, "len={len}");
            assert_eq!(packet, payload, "len={len}");
        }
    }
}

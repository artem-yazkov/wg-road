//! Noise_IKpsk2 handshake for WireGuard.
#![allow(clippy::explicit_auto_deref)]

use crate::crypto::{
    aead_decrypt, aead_encrypt, constant_time_eq, dh, hash, hmac, kdf1, kdf2, kdf3, mac,
    xaead_decrypt, xaead_encrypt, Key32,
};
use crate::messages::{
    CookieReply, HandshakeInit, HandshakeResponse, MAC1_OFFSET_INIT, MAC1_OFFSET_RESPONSE,
};
use zeroize::{Zeroize, Zeroizing};

/// Noise protocol construction name.
pub const CONSTRUCTION: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
/// WireGuard protocol identifier.
pub const IDENTIFIER: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";
/// BLAKE2s MAC1 key derivation label.
pub const LABEL_MAC1: &[u8; 8] = b"mac1----";
/// BLAKE2s cookie key derivation label.
pub const LABEL_COOKIE: &[u8; 8] = b"cookie--";

#[derive(Debug, Clone, PartialEq, Eq)]
/// Public `HandshakeError` enum.
pub enum HandshakeError {
    /// Malformed or unexpected message.
    InvalidMessage,
    /// MAC1 authentication failed.
    InvalidMac1,
    /// MAC2 authentication failed.
    InvalidMac2,
    /// Invalid key material.
    InvalidKey,
    /// Authenticated decryption failed.
    Decrypt,
    /// Replayed or stale packet/counter.
    Replay,
    /// Operation is invalid for the current handshake state.
    InvalidState,
    /// OS randomness is unavailable.
    Random,
}

/// Implements `mac1_key`.
pub fn mac1_key(local_public: &Key32) -> Key32 {
    let mut buf = [0u8; 40];
    buf[..8].copy_from_slice(LABEL_MAC1);
    buf[8..].copy_from_slice(local_public);
    hash(&buf)
}

/// Implements `cookie_key`.
pub fn cookie_key(local_public: &Key32) -> Key32 {
    let mut buf = [0u8; 40];
    buf[..8].copy_from_slice(LABEL_COOKIE);
    buf[8..].copy_from_slice(local_public);
    hash(&buf)
}

/// Implements `compute_mac1`.
pub fn compute_mac1(local_public: &Key32, msg_without_macs: &[u8]) -> [u8; 16] {
    mac(&mac1_key(local_public), msg_without_macs)
}

/// Implements `verify_mac1`.
pub fn verify_mac1(local_public: &Key32, data: &[u8], mac_offset: usize) -> bool {
    if data.len() < mac_offset + 16 {
        return false;
    }
    let expect = compute_mac1(local_public, &data[..mac_offset]);
    constant_time_eq(&expect, &data[mac_offset..mac_offset + 16])
}

/// Implements `compute_mac2`.
pub fn compute_mac2(cookie: &[u8; 16], msg_without_mac2: &[u8]) -> [u8; 16] {
    mac(cookie, msg_without_mac2)
}

/// Implements `verify_mac2`.
pub fn verify_mac2(cookie: &[u8; 16], data: &[u8], mac2_offset: usize) -> bool {
    if data.len() < mac2_offset + 16 {
        return false;
    }
    let expect = compute_mac2(cookie, &data[..mac2_offset]);
    constant_time_eq(&expect, &data[mac2_offset..mac2_offset + 16])
}

/// Pending initiator handshake state.
pub struct InitiatorState {
    /// Noise chaining key.
    pub chaining_key: Key32,
    /// Noise transcript hash.
    pub hash: Key32,
    /// Initiator ephemeral private key.
    pub ephemeral_private: Key32,
    /// Sender receiver index.
    pub sender_index: u32,
    /// Encoded initiation message.
    pub message: Vec<u8>,
}

impl Drop for InitiatorState {
    fn drop(&mut self) {
        self.chaining_key.zeroize();
        self.hash.zeroize();
        self.ephemeral_private.zeroize();
    }
}

/// Processed responder handshake state awaiting a response/confirmation.
pub struct ResponderState {
    /// Noise chaining key.
    pub chaining_key: Key32,
    /// Noise transcript hash.
    pub hash: Key32,
    /// Initiator ephemeral public key.
    pub initiator_ephemeral: Key32,
    /// Initiator static public key.
    pub initiator_static: Key32,
    /// TAI64N timestamp.
    pub timestamp: [u8; 12],
    /// Sender receiver index.
    pub sender_index: u32,
}

impl Drop for ResponderState {
    fn drop(&mut self) {
        self.chaining_key.zeroize();
        self.hash.zeroize();
    }
}

/// Negotiated transport session keys and indices.
pub struct SessionKeys {
    /// Local session receiver index.
    pub local_index: u32,
    /// Remote session receiver index.
    pub remote_index: u32,
    /// Transport send key.
    pub send_key: Key32,
    /// Transport receive key.
    pub recv_key: Key32,
    /// Whether the local side initiated this session.
    pub is_initiator: bool,
}

impl Drop for SessionKeys {
    fn drop(&mut self) {
        self.send_key.zeroize();
        self.recv_key.zeroize();
    }
}

/// Create handshake initiation message and the initiator-side pending state.
pub fn create_initiation(
    local_private: &Key32,
    local_public: &Key32,
    remote_public: &Key32,
    sender_index: u32,
    timestamp: [u8; 12],
    cookie: Option<&[u8; 16]>,
) -> Result<(InitiatorState, Vec<u8>), HandshakeError> {
    let mut chaining_key = Zeroizing::new(hash(CONSTRUCTION));
    let mut hbuf = Vec::with_capacity(128);
    hbuf.extend_from_slice(&*chaining_key);
    hbuf.extend_from_slice(IDENTIFIER);
    let mut h = hash(&hbuf);
    hbuf.clear();
    hbuf.extend_from_slice(&h);
    hbuf.extend_from_slice(remote_public);
    h = hash(&hbuf);

    let ephemeral_private =
        Zeroizing::new(crate::crypto::random_key().map_err(|_| HandshakeError::Random)?);
    let ephemeral_public = crate::crypto::public_key(&*ephemeral_private);

    hbuf.clear();
    hbuf.extend_from_slice(&h);
    hbuf.extend_from_slice(&ephemeral_public);
    h = hash(&hbuf);

    *chaining_key = kdf1(&*chaining_key, &ephemeral_public);
    let ss = Zeroizing::new(
        dh(&*ephemeral_private, remote_public).map_err(|_| HandshakeError::InvalidKey)?,
    );
    let (new_ck, key) = kdf2(&*chaining_key, &*ss);
    *chaining_key = new_ck;
    let key = Zeroizing::new(key);
    let encrypted_static =
        aead_encrypt(&*key, 0, local_public, &h).map_err(|_| HandshakeError::Decrypt)?;
    hbuf.clear();
    hbuf.extend_from_slice(&h);
    hbuf.extend_from_slice(&encrypted_static);
    h = hash(&hbuf);

    let ss =
        Zeroizing::new(dh(local_private, remote_public).map_err(|_| HandshakeError::InvalidKey)?);
    let (new_ck, key) = kdf2(&*chaining_key, &*ss);
    *chaining_key = new_ck;
    let key = Zeroizing::new(key);
    let encrypted_timestamp =
        aead_encrypt(&*key, 0, &timestamp, &h).map_err(|_| HandshakeError::Decrypt)?;
    hbuf.clear();
    hbuf.extend_from_slice(&h);
    hbuf.extend_from_slice(&encrypted_timestamp);
    h = hash(&hbuf);

    let msg = HandshakeInit {
        sender_index,
        ephemeral: ephemeral_public,
        encrypted_static: encrypted_static.try_into().unwrap(),
        encrypted_timestamp: encrypted_timestamp.try_into().unwrap(),
        mac1: [0u8; 16],
        mac2: [0u8; 16],
    };
    let body = msg.encode_without_macs();
    let m1 = compute_mac1(remote_public, &body);
    let mut full = body;
    full.extend_from_slice(&m1);
    let m2 = match cookie {
        Some(c) => compute_mac2(c, &full),
        None => [0u8; 16],
    };
    full.extend_from_slice(&m2);

    let state = InitiatorState {
        chaining_key: *chaining_key,
        hash: h,
        ephemeral_private: *ephemeral_private,
        sender_index,
        message: full.clone(),
    };
    Ok((state, full))
}

/// First half of responder processing: validates MAC1 and decrypts static key and timestamp.
/// Does not allocate peer state and does not apply replay protection (caller does).
pub fn process_initiation(
    local_private: &Key32,
    local_public: &Key32,
    data: &[u8],
) -> Result<ResponderState, HandshakeError> {
    let msg = HandshakeInit::parse(data).ok_or(HandshakeError::InvalidMessage)?;
    if !verify_mac1(local_public, data, MAC1_OFFSET_INIT) {
        return Err(HandshakeError::InvalidMac1);
    }
    let mut chaining_key = Zeroizing::new(hash(CONSTRUCTION));
    let mut hbuf = Vec::with_capacity(128);
    hbuf.extend_from_slice(&*chaining_key);
    hbuf.extend_from_slice(IDENTIFIER);
    let mut h = hash(&hbuf);
    hbuf.clear();
    hbuf.extend_from_slice(&h);
    hbuf.extend_from_slice(local_public);
    h = hash(&hbuf);

    hbuf.clear();
    hbuf.extend_from_slice(&h);
    hbuf.extend_from_slice(&msg.ephemeral);
    h = hash(&hbuf);

    *chaining_key = kdf1(&*chaining_key, &msg.ephemeral);
    let ss =
        Zeroizing::new(dh(local_private, &msg.ephemeral).map_err(|_| HandshakeError::InvalidKey)?);
    let (new_ck, key) = kdf2(&*chaining_key, &*ss);
    *chaining_key = new_ck;
    let key = Zeroizing::new(key);
    let static_plain =
        aead_decrypt(&*key, 0, &msg.encrypted_static, &h).map_err(|_| HandshakeError::Decrypt)?;
    if static_plain.len() != 32 {
        return Err(HandshakeError::InvalidMessage);
    }
    let mut initiator_static = [0u8; 32];
    initiator_static.copy_from_slice(&static_plain);
    hbuf.clear();
    hbuf.extend_from_slice(&h);
    hbuf.extend_from_slice(&msg.encrypted_static);
    h = hash(&hbuf);

    let ss = Zeroizing::new(
        dh(local_private, &initiator_static).map_err(|_| HandshakeError::InvalidKey)?,
    );
    let (new_ck, key) = kdf2(&*chaining_key, &*ss);
    *chaining_key = new_ck;
    let key = Zeroizing::new(key);
    let ts_plain = aead_decrypt(&*key, 0, &msg.encrypted_timestamp, &h)
        .map_err(|_| HandshakeError::Decrypt)?;
    if ts_plain.len() != 12 {
        return Err(HandshakeError::InvalidMessage);
    }
    let mut timestamp = [0u8; 12];
    timestamp.copy_from_slice(&ts_plain);
    hbuf.clear();
    hbuf.extend_from_slice(&h);
    hbuf.extend_from_slice(&msg.encrypted_timestamp);
    h = hash(&hbuf);

    Ok(ResponderState {
        chaining_key: *chaining_key,
        hash: h,
        initiator_ephemeral: msg.ephemeral,
        initiator_static,
        timestamp,
        sender_index: msg.sender_index,
    })
}

/// Second half of responder processing: creates handshake response and responder keys.
pub fn create_response(
    state: &ResponderState,
    _local_private: &Key32,
    _local_public: &Key32,
    psk: &Key32,
    sender_index: u32,
    cookie: Option<&[u8; 16]>,
) -> Result<(SessionKeys, Vec<u8>), HandshakeError> {
    let mut chaining_key = Zeroizing::new(state.chaining_key);
    let mut h = state.hash;

    let eph_private =
        Zeroizing::new(crate::crypto::random_key().map_err(|_| HandshakeError::Random)?);
    let eph_public = crate::crypto::public_key(&*eph_private);

    let mut hbuf = Vec::with_capacity(128);
    hbuf.extend_from_slice(&h);
    hbuf.extend_from_slice(&eph_public);
    h = hash(&hbuf);

    *chaining_key = kdf1(&*chaining_key, &eph_public);
    let ss = Zeroizing::new(
        dh(&*eph_private, &state.initiator_ephemeral).map_err(|_| HandshakeError::InvalidKey)?,
    );
    *chaining_key = kdf1(&*chaining_key, &*ss);
    let ss = Zeroizing::new(
        dh(&*eph_private, &state.initiator_static).map_err(|_| HandshakeError::InvalidKey)?,
    );
    *chaining_key = kdf1(&*chaining_key, &*ss);

    // PSK mixing, identical to Noise psk2:
    // t0 = HMAC(ck, psk); t1 = HMAC(t0, 0x01); t2 = HMAC(t0, t1||0x02); t3 = HMAC(t0, t2||0x03)
    let (new_ck, temp2, key) = kdf3(&*chaining_key, psk);
    *chaining_key = new_ck;
    let key = Zeroizing::new(key);
    hbuf.clear();
    hbuf.extend_from_slice(&h);
    hbuf.extend_from_slice(&temp2);
    h = hash(&hbuf);

    let encrypted_nothing = aead_encrypt(&*key, 0, &[], &h).map_err(|_| HandshakeError::Decrypt)?;
    hbuf.clear();
    hbuf.extend_from_slice(&h);
    hbuf.extend_from_slice(&encrypted_nothing);
    let _h_after = hash(&hbuf);

    // Transport keys: responder receives t1, sends t2.
    let temp1 = Zeroizing::new(hmac(&*chaining_key, &[]));
    let recv_key = Zeroizing::new(hmac(&*temp1, &[0x01]));
    let mut in2 = Vec::with_capacity(33);
    in2.extend_from_slice(&*recv_key);
    in2.push(0x02);
    let send_key = Zeroizing::new(hmac(&*temp1, &in2));
    in2.zeroize();

    let msg = HandshakeResponse {
        sender_index,
        receiver_index: state.sender_index,
        ephemeral: eph_public,
        encrypted_nothing: encrypted_nothing.try_into().unwrap(),
        mac1: [0u8; 16],
        mac2: [0u8; 16],
    };
    let body = msg.encode_without_macs();
    let m1 = compute_mac1(&state.initiator_static, &body);
    let mut full = body;
    full.extend_from_slice(&m1);
    let m2 = match cookie {
        Some(c) => compute_mac2(c, &full),
        None => [0u8; 16],
    };
    full.extend_from_slice(&m2);

    let keys = SessionKeys {
        local_index: sender_index,
        remote_index: state.sender_index,
        send_key: *send_key,
        recv_key: *recv_key,
        is_initiator: false,
    };
    Ok((keys, full))
}

/// Initiator processing of handshake response.
pub fn process_response(
    init: &InitiatorState,
    local_private: &Key32,
    local_public: &Key32,
    psk: &Key32,
    data: &[u8],
) -> Result<SessionKeys, HandshakeError> {
    let msg = HandshakeResponse::parse(data).ok_or(HandshakeError::InvalidMessage)?;
    if !verify_mac1(local_public, data, MAC1_OFFSET_RESPONSE) {
        return Err(HandshakeError::InvalidMac1);
    }
    if msg.receiver_index != init.sender_index {
        return Err(HandshakeError::InvalidMessage);
    }
    let mut chaining_key = Zeroizing::new(init.chaining_key);
    let mut h = init.hash;

    let mut hbuf = Vec::with_capacity(128);
    hbuf.extend_from_slice(&h);
    hbuf.extend_from_slice(&msg.ephemeral);
    h = hash(&hbuf);

    *chaining_key = kdf1(&*chaining_key, &msg.ephemeral);
    let ss = Zeroizing::new(
        dh(&init.ephemeral_private, &msg.ephemeral).map_err(|_| HandshakeError::InvalidKey)?,
    );
    *chaining_key = kdf1(&*chaining_key, &*ss);
    let ss =
        Zeroizing::new(dh(local_private, &msg.ephemeral).map_err(|_| HandshakeError::InvalidKey)?);
    *chaining_key = kdf1(&*chaining_key, &*ss);

    let (new_ck, temp2, key) = kdf3(&*chaining_key, psk);
    *chaining_key = new_ck;
    let key = Zeroizing::new(key);
    hbuf.clear();
    hbuf.extend_from_slice(&h);
    hbuf.extend_from_slice(&temp2);
    h = hash(&hbuf);

    let nothing =
        aead_decrypt(&*key, 0, &msg.encrypted_nothing, &h).map_err(|_| HandshakeError::Decrypt)?;
    if !nothing.is_empty() {
        return Err(HandshakeError::InvalidMessage);
    }

    // Transport keys: initiator sends t1, receives t2.
    let temp1 = Zeroizing::new(hmac(&*chaining_key, &[]));
    let send_key = Zeroizing::new(hmac(&*temp1, &[0x01]));
    let mut in2 = Vec::with_capacity(33);
    in2.extend_from_slice(&*send_key);
    in2.push(0x02);
    let recv_key = Zeroizing::new(hmac(&*temp1, &in2));
    in2.zeroize();

    Ok(SessionKeys {
        local_index: init.sender_index,
        remote_index: msg.sender_index,
        send_key: *send_key,
        recv_key: *recv_key,
        is_initiator: true,
    })
}

/// Fallible cookie reply builder (used by the runtime to avoid panics on RNG
/// or AEAD failure).
pub fn try_create_cookie_reply(
    local_public: &Key32,
    receiver_index: u32,
    last_mac1: &[u8; 16],
    cookie: &[u8; 16],
) -> Result<CookieReply, HandshakeError> {
    let mut nonce = [0u8; 24];
    crate::crypto::try_random_bytes(&mut nonce).map_err(|_| HandshakeError::Random)?;
    let key = cookie_key(local_public);
    let encrypted =
        xaead_encrypt(&key, &nonce, cookie, last_mac1).map_err(|_| HandshakeError::Decrypt)?;
    let mut encrypted_cookie = [0u8; 32];
    encrypted_cookie.copy_from_slice(&encrypted);
    Ok(CookieReply {
        receiver_index,
        nonce,
        encrypted_cookie,
    })
}

/// Decrypt a cookie reply sent by a peer. `last_mac1` is MAC1 of the message we sent.
pub fn decrypt_cookie_reply(
    remote_public: &Key32,
    last_mac1: &[u8; 16],
    reply: &CookieReply,
) -> Result<[u8; 16], HandshakeError> {
    let key = cookie_key(remote_public);
    let plain = xaead_decrypt(&key, &reply.nonce, &reply.encrypted_cookie, last_mac1)
        .map_err(|_| HandshakeError::Decrypt)?;
    if plain.len() != 16 {
        return Err(HandshakeError::InvalidMessage);
    }
    let mut out = [0u8; 16];
    out.copy_from_slice(&plain);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{public_key, random_key};

    #[test]
    fn full_handshake_symmetric_keys() {
        let i_priv = random_key().unwrap();
        let i_pub = public_key(&i_priv);
        let r_priv = random_key().unwrap();
        let r_pub = public_key(&r_priv);
        let psk = random_key().unwrap();

        let (init_state, init_msg) =
            create_initiation(&i_priv, &i_pub, &r_pub, 1001, [7u8; 12], None).unwrap();
        assert_eq!(init_msg.len(), 148);
        let rstate = process_initiation(&r_priv, &r_pub, &init_msg).unwrap();
        assert_eq!(rstate.initiator_static, i_pub);
        assert_eq!(rstate.timestamp, [7u8; 12]);
        let (rkeys, resp_msg) =
            create_response(&rstate, &r_priv, &r_pub, &psk, 2002, None).unwrap();
        assert_eq!(resp_msg.len(), 92);
        let ikeys = process_response(&init_state, &i_priv, &i_pub, &psk, &resp_msg).unwrap();

        assert_eq!(ikeys.local_index, 1001);
        assert_eq!(ikeys.remote_index, 2002);
        assert_eq!(&ikeys.send_key, &rkeys.recv_key);
        assert_eq!(&ikeys.recv_key, &rkeys.send_key);
        assert_eq!(rkeys.local_index, 2002);
        assert_eq!(rkeys.remote_index, 1001);
        assert!(ikeys.is_initiator);
        assert!(!rkeys.is_initiator);
    }

    #[test]
    fn wrong_psk_or_keys_fail() {
        let i_priv = random_key().unwrap();
        let i_pub = public_key(&i_priv);
        let r_priv = random_key().unwrap();
        let r_pub = public_key(&r_priv);
        let psk = random_key().unwrap();

        let (init_state, init_msg) =
            create_initiation(&i_priv, &i_pub, &r_pub, 1, [1u8; 12], None).unwrap();
        let rstate = process_initiation(&r_priv, &r_pub, &init_msg).unwrap();
        let (_rkeys, resp_msg) = create_response(&rstate, &r_priv, &r_pub, &psk, 2, None).unwrap();
        assert!(process_response(
            &init_state,
            &i_priv,
            &i_pub,
            &random_key().unwrap(),
            &resp_msg
        )
        .is_err());

        // tampered static ciphertext fails
        let mut bad = init_msg.clone();
        bad[50] ^= 1;
        assert!(process_initiation(&r_priv, &r_pub, &bad).is_err());

        // bad MAC1
        let mut bad = init_msg.clone();
        bad[120] ^= 1;
        assert_eq!(
            process_initiation(&r_priv, &r_pub, &bad).err().unwrap(),
            HandshakeError::InvalidMac1
        );

        // wrong responder key
        let other_priv = random_key().unwrap();
        let other_pub = public_key(&other_priv);
        assert!(process_initiation(&r_priv, &other_pub, &init_msg).is_err());
    }

    #[test]
    fn response_tampering_rejected() {
        let i_priv = random_key().unwrap();
        let i_pub = public_key(&i_priv);
        let r_priv = random_key().unwrap();
        let r_pub = public_key(&r_priv);
        let psk = [0u8; 32];
        let (init_state, init_msg) =
            create_initiation(&i_priv, &i_pub, &r_pub, 10, [2u8; 12], None).unwrap();
        let rstate = process_initiation(&r_priv, &r_pub, &init_msg).unwrap();
        let (_rk, resp_msg) = create_response(&rstate, &r_priv, &r_pub, &psk, 20, None).unwrap();

        let mut bad = resp_msg.clone();
        bad[50] ^= 0x80;
        assert!(process_response(&init_state, &i_priv, &i_pub, &psk, &bad).is_err());
        let mut bad = resp_msg.clone();
        bad[70] ^= 0x01;
        assert_eq!(
            process_response(&init_state, &i_priv, &i_pub, &psk, &bad)
                .err()
                .unwrap(),
            HandshakeError::InvalidMac1
        );
    }

    #[test]
    fn cookie_mac_and_reply_roundtrip() {
        let i_priv = random_key().unwrap();
        let i_pub = public_key(&i_priv);
        let r_priv = random_key().unwrap();
        let r_pub = public_key(&r_priv);
        let cookie = [0x5Au8; 16];

        // initiation with cookie carries valid mac2
        let (_s, msg) =
            create_initiation(&i_priv, &i_pub, &r_pub, 1, [3u8; 12], Some(&cookie)).unwrap();
        assert!(verify_mac2(&cookie, &msg, 132));
        assert!(!verify_mac2(&[0u8; 16], &msg, 132));

        // cookie reply encrypted to the peer and decrypted by initiator using last mac1
        let mut mac1 = [0u8; 16];
        mac1.copy_from_slice(&msg[116..132]);
        let reply = try_create_cookie_reply(&r_pub, 1, &mac1, &cookie).unwrap();
        let got = decrypt_cookie_reply(&r_pub, &mac1, &reply).unwrap();
        assert_eq!(got, cookie);
        let mut wrong_mac = mac1;
        wrong_mac[0] ^= 1;
        assert!(decrypt_cookie_reply(&r_pub, &wrong_mac, &reply).is_err());
    }
}

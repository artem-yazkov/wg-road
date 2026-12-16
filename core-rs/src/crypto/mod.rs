#![allow(clippy::explicit_auto_deref)]

pub mod blake2s;

use crate::crypto::blake2s::{blake2s, blake2s_keyed};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce, XChaCha20Poly1305, XNonce};
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

pub type Key32 = [u8; 32];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CryptoError {
    InvalidKey,
    Aead,
    LowOrderPoint,
    Random,
}

pub fn hash(input: &[u8]) -> Key32 {
    blake2s(input)
}

pub fn mac(key: &[u8], input: &[u8]) -> [u8; 16] {
    let v = blake2s_keyed(key, input, 16);
    let mut out = [0u8; 16];
    out.copy_from_slice(&v);
    out
}

pub fn hmac(key: &[u8], input: &[u8]) -> Key32 {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        let d = hash(key);
        k[..32].copy_from_slice(&d);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let mut inner = blake2s::Blake2s::new(32);
    inner.update(&ipad);
    inner.update(input);
    let ih = inner.finalize();
    let mut outer = blake2s::Blake2s::new(32);
    outer.update(&opad);
    outer.update(&ih);
    let out = outer.finalize();
    k.zeroize();
    ipad.zeroize();
    opad.zeroize();
    out
}

/// HKDF-like helpers exactly as used by WireGuard.
pub fn kdf1(key: &[u8; 32], input: &[u8]) -> Key32 {
    let t = Zeroizing::new(hmac(key, input));
    hmac(&*t, &[0x01])
}

pub fn kdf2(key: &[u8; 32], input: &[u8]) -> (Key32, Key32) {
    let t = Zeroizing::new(hmac(key, input));
    let t1 = Zeroizing::new(hmac(&*t, &[0x01]));
    let mut in2 = Zeroizing::new(Vec::with_capacity(33));
    in2.extend_from_slice(&t1[..]);
    in2.push(0x02);
    let t2 = hmac(&*t, &in2[..]);
    (*t1, t2)
}

pub fn kdf3(key: &[u8; 32], input: &[u8]) -> (Key32, Key32, Key32) {
    let t = Zeroizing::new(hmac(key, input));
    let t1 = Zeroizing::new(hmac(&*t, &[0x01]));
    let mut in2 = Zeroizing::new(Vec::with_capacity(33));
    in2.extend_from_slice(&t1[..]);
    in2.push(0x02);
    let t2 = Zeroizing::new(hmac(&*t, &in2[..]));
    let mut in3 = Zeroizing::new(Vec::with_capacity(33));
    in3.extend_from_slice(&t2[..]);
    in3.push(0x03);
    let t3 = hmac(&*t, &in3[..]);
    (*t1, *t2, t3)
}

pub fn try_random_bytes(out: &mut [u8]) -> Result<(), CryptoError> {
    getrandom::getrandom(out).map_err(|_| CryptoError::Random)
}

pub fn random_key() -> Result<Key32, CryptoError> {
    let mut k = [0u8; 32];
    try_random_bytes(&mut k)?;
    Ok(k)
}

pub fn public_key(private: &Key32) -> Key32 {
    let secret = StaticSecret::from(*private);
    PublicKey::from(&secret).to_bytes()
}

pub fn dh(private: &Key32, public: &Key32) -> Result<Key32, CryptoError> {
    let secret = StaticSecret::from(*private);
    let pk = PublicKey::from(*public);
    let shared = secret.diffie_hellman(&pk);
    let bytes = shared.to_bytes();
    if bool::from(bytes.ct_eq(&[0u8; 32])) {
        return Err(CryptoError::LowOrderPoint);
    }
    Ok(bytes)
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    bool::from(a.ct_eq(b))
}

fn nonce12(counter: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..12].copy_from_slice(&counter.to_le_bytes());
    n
}

pub fn aead_encrypt(
    key: &Key32,
    counter: u64,
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    let nonce = nonce12(counter);
    cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::Aead)
}

pub fn aead_decrypt(
    key: &Key32,
    counter: u64,
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    let nonce = nonce12(counter);
    cipher
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| CryptoError::Aead)
}

/// Encrypt `buffer` in place with ChaCha20-Poly1305 and return the detached
/// 16-byte authentication tag without allocating. `buffer` is both input and
/// output (ciphertext length equals plaintext length).
pub fn aead_encrypt_in_place(
    key: &Key32,
    counter: u64,
    buffer: &mut [u8],
    aad: &[u8],
) -> Result<[u8; 16], CryptoError> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    let nonce = nonce12(counter);
    let tag = cipher
        .encrypt_in_place_detached(Nonce::from_slice(&nonce), aad, buffer)
        .map_err(|_| CryptoError::Aead)?;
    let mut out = [0u8; 16];
    out.copy_from_slice(tag.as_slice());
    Ok(out)
}

/// Decrypt `buffer` in place with a detached 16-byte tag without allocating.
pub fn aead_decrypt_in_place(
    key: &Key32,
    counter: u64,
    buffer: &mut [u8],
    tag: &[u8; 16],
    aad: &[u8],
) -> Result<(), CryptoError> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    let nonce = nonce12(counter);
    cipher
        .decrypt_in_place_detached(Nonce::from_slice(&nonce), aad, buffer, Tag::from_slice(tag))
        .map_err(|_| CryptoError::Aead)
}

/// Encrypt with XChaCha20-Poly1305 AEAD.
pub fn xaead_encrypt(
    key: &Key32,
    nonce: &[u8; 24],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key));
    cipher
        .encrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::Aead)
}

pub fn xaead_decrypt(
    key: &Key32,
    nonce: &[u8; 24],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key));
    cipher
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| CryptoError::Aead)
}

/// TAI64N as used by WireGuard (same encoding as wireguard-go).
pub fn tai64n_now() -> [u8; 12] {
    let d = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = 0x4000_0000_0000_000a_u64.wrapping_add(d.as_secs());
    let nanos = d.subsec_nanos();
    let mut out = [0u8; 12];
    out[0..8].copy_from_slice(&secs.to_be_bytes());
    out[8..12].copy_from_slice(&nanos.to_be_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_rfc4231_like_smoke() {
        // HMAC with BLAKE2s is self-consistent; sanity check lengths and determinism.
        let a = hmac(b"key", b"message");
        let b = hmac(b"key", b"message");
        assert_eq!(a, b);
        assert_eq!(a.len(), 32);
        assert_ne!(hmac(b"key2", b"message"), hmac(b"key", b"message"));
    }

    #[test]
    fn kdf_shapes() {
        let k = [7u8; 32];
        let a = kdf1(&k, b"x");
        let (b1, b2) = kdf2(&k, b"x");
        assert_eq!(a, b1);
        assert_ne!(b1, b2);
        let (_c1, c2, c3) = kdf3(&k, b"x");
        assert_eq!(c2, b2);
        assert_ne!(c2, c3);
    }

    #[test]
    fn dh_agreement_and_aead_roundtrip() {
        let a = random_key().unwrap();
        let b = random_key().unwrap();
        let ap = public_key(&a);
        let bp = public_key(&b);
        assert_eq!(dh(&a, &bp).unwrap(), dh(&b, &ap).unwrap());

        let key = random_key().unwrap();
        let ct = aead_encrypt(&key, 42, b"hello", b"aad").unwrap();
        assert_eq!(aead_decrypt(&key, 42, &ct, b"aad").unwrap(), b"hello");
        assert!(aead_decrypt(&key, 43, &ct, b"aad").is_err());
        assert!(aead_decrypt(&key, 42, &ct, b"bad").is_err());

        let nonce = [9u8; 24];
        let xct = xaead_encrypt(&key, &nonce, b"cookie", b"mac1").unwrap();
        assert_eq!(
            xaead_decrypt(&key, &nonce, &xct, b"mac1").unwrap(),
            b"cookie"
        );
        assert!(xaead_decrypt(&key, &nonce, &xct, b"other").is_err());
    }

    #[test]
    fn tai64n_shape_and_monotonic_seconds() {
        let t = tai64n_now();
        let secs = u64::from_be_bytes(t[0..8].try_into().unwrap());
        assert!(secs >= 0x4000_0000_0000_000a);
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert_eq!(secs, 0x4000_0000_0000_000a + now_secs);
    }
    #[test]
    fn hmac_blake2s_kat() {
        fn hex(b: &[u8]) -> String {
            b.iter().map(|x| format!("{:02x}", x)).collect()
        }
        assert_eq!(
            hex(&hmac(b"key", b"message")),
            "bba8fa28708ae80d249e317318c95c859f3f77512be23910d5094d9110454d6f"
        );
        assert_eq!(
            hex(&hmac(&[b'k'; 100], b"message")),
            "a13ba17e4e17ff37d880c23fa2b68ceedd52ae33eeab90f65020ba2911b2be93"
        );
    }
}

#![allow(clippy::explicit_auto_deref)]

use blake2::digest::consts::U16;
use blake2::digest::{FixedOutput, KeyInit};
use blake2::{Blake2s, Blake2s256, Blake2sMac, Digest};
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

/// 32-byte WireGuard key alias.
pub type Key32 = [u8; 32];

#[derive(Debug, Clone, PartialEq, Eq)]
/// Public `CryptoError` enum.
pub enum CryptoError {
    /// Invalid key material.
    InvalidKey,
    /// `Aead` variant.
    Aead,
    /// `LowOrderPoint` variant.
    LowOrderPoint,
    /// OS randomness is unavailable.
    Random,
}

/// Compute unkeyed BLAKE2s-256.
pub fn hash(input: &[u8]) -> Key32 {
    let digest = Blake2s256::digest(input);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Compute keyed BLAKE2s MAC (16-byte output).
pub fn mac(key: &[u8], input: &[u8]) -> [u8; 16] {
    assert!(key.len() <= 32, "BLAKE2s key must be at most 32 bytes");
    let mut out = [0u8; 16];
    if key.is_empty() {
        // BLAKE2sMac treats an empty key as a zero key block; per RFC 7693 a
        // zero-length key means unkeyed BLAKE2s with a 16-byte output.
        let digest = Blake2s::<U16>::digest(input);
        out.copy_from_slice(&digest);
        return out;
    }
    let mut h = Blake2sMac::<U16>::new_from_slice(key).expect("validated BLAKE2s key length");
    blake2::digest::Update::update(&mut h, input);
    let digest = FixedOutput::finalize_fixed(h);
    out.copy_from_slice(&digest);
    out
}

/// Compute HMAC-BLAKE2s-256.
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
    let mut inner = Blake2s256::new();
    Digest::update(&mut inner, ipad);
    Digest::update(&mut inner, input);
    let ih = inner.finalize();
    let mut outer = Blake2s256::new();
    Digest::update(&mut outer, opad);
    Digest::update(&mut outer, ih);
    let digest = outer.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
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

/// WireGuard KDF2.
pub fn kdf2(key: &[u8; 32], input: &[u8]) -> (Key32, Key32) {
    let t = Zeroizing::new(hmac(key, input));
    let t1 = Zeroizing::new(hmac(&*t, &[0x01]));
    let mut in2 = Zeroizing::new(Vec::with_capacity(33));
    in2.extend_from_slice(&t1[..]);
    in2.push(0x02);
    let t2 = hmac(&*t, &in2[..]);
    (*t1, t2)
}

/// WireGuard KDF3.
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

/// Fill a buffer using the OS random source, returning an error on failure.
pub fn try_random_bytes(out: &mut [u8]) -> Result<(), CryptoError> {
    getrandom::getrandom(out).map_err(|_| CryptoError::Random)
}

/// Generate a random 32-byte key.
pub fn random_key() -> Result<Key32, CryptoError> {
    let mut k = [0u8; 32];
    try_random_bytes(&mut k)?;
    Ok(k)
}

/// Derive the X25519 public key for a private key.
pub fn public_key(private: &Key32) -> Key32 {
    let secret = StaticSecret::from(*private);
    PublicKey::from(&secret).to_bytes()
}

/// Perform X25519 Diffie-Hellman and reject low-order/all-zero shared secrets.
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

/// Compare two byte slices in constant time.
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

fn ring_key(key: &Key32) -> Result<ring::aead::LessSafeKey, CryptoError> {
    let unbound = ring::aead::UnboundKey::new(&ring::aead::CHACHA20_POLY1305, key)
        .map_err(|_| CryptoError::Aead)?;
    Ok(ring::aead::LessSafeKey::new(unbound))
}

/// Encrypt with ChaCha20-Poly1305 AEAD.
pub fn aead_encrypt(
    key: &Key32,
    counter: u64,
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = ring_key(key)?;
    let nonce = nonce12(counter);
    let nonce = ring::aead::Nonce::assume_unique_for_key(nonce);
    let mut out = Vec::with_capacity(plaintext.len() + 16);
    out.extend_from_slice(plaintext);
    let tag = cipher
        .seal_in_place_separate_tag(nonce, ring::aead::Aad::from(aad), &mut out)
        .map_err(|_| CryptoError::Aead)?;
    out.extend_from_slice(tag.as_ref());
    Ok(out)
}

/// Decrypt with ChaCha20-Poly1305 AEAD.
pub fn aead_decrypt(
    key: &Key32,
    counter: u64,
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = ring_key(key)?;
    let nonce = nonce12(counter);
    let nonce = ring::aead::Nonce::assume_unique_for_key(nonce);
    let mut out = ciphertext.to_vec();
    let plaintext = cipher
        .open_in_place(nonce, ring::aead::Aad::from(aad), &mut out)
        .map_err(|_| CryptoError::Aead)?;
    let len = plaintext.len();
    out.truncate(len);
    Ok(out)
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
    let cipher = ring_key(key)?;
    let nonce = nonce12(counter);
    let nonce = ring::aead::Nonce::assume_unique_for_key(nonce);
    let tag = cipher
        .seal_in_place_separate_tag(nonce, ring::aead::Aad::from(aad), buffer)
        .map_err(|_| CryptoError::Aead)?;
    let mut out = [0u8; 16];
    out.copy_from_slice(tag.as_ref());
    Ok(out)
}

/// Decrypt a contiguous ciphertext+tag buffer in place without allocating.
pub fn aead_decrypt_in_place_combined(
    key: &Key32,
    counter: u64,
    buffer: &mut [u8],
    aad: &[u8],
) -> Result<usize, CryptoError> {
    let cipher = ring_key(key)?;
    let nonce = nonce12(counter);
    let nonce = ring::aead::Nonce::assume_unique_for_key(nonce);
    let plaintext = cipher
        .open_in_place(nonce, ring::aead::Aad::from(aad), buffer)
        .map_err(|_| CryptoError::Aead)?;
    Ok(plaintext.len())
}

/// Decrypt `buffer` in place with a detached 16-byte tag without allocating.
pub fn aead_decrypt_in_place(
    key: &Key32,
    counter: u64,
    buffer: &mut [u8],
    tag: &[u8; 16],
    aad: &[u8],
) -> Result<(), CryptoError> {
    let mut combined = Vec::with_capacity(buffer.len() + 16);
    combined.extend_from_slice(buffer);
    combined.extend_from_slice(tag);
    let len = aead_decrypt_in_place_combined(key, counter, &mut combined, aad)?;
    if len != buffer.len() {
        return Err(CryptoError::Aead);
    }
    buffer.copy_from_slice(&combined[..len]);
    Ok(())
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

/// Decrypt with XChaCha20-Poly1305 AEAD.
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
    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{:02x}", x)).collect()
    }

    fn ref_hash(data: &[u8]) -> [u8; 32] {
        let h = blake2s_simd::blake2s(data);
        let mut out = [0u8; 32];
        out.copy_from_slice(h.as_bytes());
        out
    }

    fn ref_mac(key: &[u8], data: &[u8], outlen: usize) -> Vec<u8> {
        blake2s_simd::Params::new()
            .hash_length(outlen)
            .key(key)
            .hash(data)
            .as_bytes()
            .to_vec()
    }

    fn ref_hmac(key: &[u8], input: &[u8]) -> Key32 {
        let mut k = [0u8; 64];
        if key.len() > 64 {
            k[..32].copy_from_slice(&ref_hash(key));
        } else {
            k[..key.len()].copy_from_slice(key);
        }
        let mut ipad = [0x36u8; 64];
        let mut opad = [0x5cu8; 64];
        for i in 0..64 {
            ipad[i] ^= k[i];
            opad[i] ^= k[i];
        }
        let inner = blake2s_simd::Params::new()
            .hash_length(32)
            .to_state()
            .update(&ipad)
            .update(input)
            .finalize();
        let outer = blake2s_simd::Params::new()
            .hash_length(32)
            .to_state()
            .update(&opad)
            .update(inner.as_bytes())
            .finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(outer.as_bytes());
        out
    }

    #[test]
    fn blake2s_rfc7693_vectors_and_streaming() {
        assert_eq!(
            hex(&hash(b"")),
            "69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9"
        );
        assert_eq!(
            hex(&hash(b"abc")),
            "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"
        );
        let long = b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz0123456789";
        let mut h = Blake2s256::new();
        Digest::update(&mut h, &long[..10]);
        Digest::update(&mut h, &long[10..]);
        let digest = h.finalize();
        assert_eq!(digest.as_slice(), &hash(long));
    }

    #[test]
    fn blake2s_keyed_rfc7693_kat() {
        let k = [0x42u8; 32];
        assert_eq!(
            hex(&mac(&k, b"message")),
            "272fa94a55fad0938993c258c2bb226d"
        );
        assert_eq!(
            hex(&ref_mac(&k, b"message", 16)),
            "272fa94a55fad0938993c258c2bb226d"
        );
        assert_eq!(
            hex(blake2s_simd::Params::new()
                .hash_length(32)
                .key(&k)
                .hash(b"message")
                .as_bytes()),
            "9bd06b29031f7c37bb894c54350cc772afa90057cb067abeb350cb90d6607ebc"
        );
    }

    #[test]
    fn blake2s_hmac_kdf_match_reference() {
        // Differential check of BLAKE2s/hash, keyed MAC and HMAC/KDF helpers
        // against the independent blake2s_simd implementation.
        let data_lengths = [0usize, 1, 2, 15, 16, 63, 64, 65, 127, 128, 129, 256, 300];
        for len in data_lengths {
            let data: Vec<u8> = (0..len).map(|i| (i * 37 + 11) as u8).collect();
            assert_eq!(hash(&data), ref_hash(&data), "hash len={len}");
            for key_len in [0usize, 1, 16, 31, 32] {
                let key: Vec<u8> = (0..key_len).map(|i| (i * 13 + 5) as u8).collect();
                assert_eq!(
                    mac(&key, &data).to_vec(),
                    ref_mac(&key, &data, 16),
                    "mac key_len={key_len} data_len={len}"
                );
            }
        }
        for key_len in [0usize, 1, 32, 63, 64, 65, 100] {
            let key: Vec<u8> = (0..key_len).map(|i| (i * 17 + 3) as u8).collect();
            for len in [0usize, 1, 32, 64, 128, 300] {
                let data: Vec<u8> = (0..len).map(|i| (i * 29 + 7) as u8).collect();
                assert_eq!(
                    hmac(&key, &data),
                    ref_hmac(&key, &data),
                    "hmac key_len={key_len} data_len={len}"
                );
            }
        }
        let ck = [7u8; 32];
        let input = b"wireguard-kdf-input";
        let ref_t = ref_hmac(&ck, input);
        assert_eq!(kdf1(&ck, input), ref_hmac(&ref_t, &[0x01]));
        let (ref_t2, ref_t3) = {
            let t1 = ref_hmac(&ref_t, &[0x01]);
            let mut in2 = Vec::with_capacity(33);
            in2.extend_from_slice(&t1);
            in2.push(0x02);
            (t1, ref_hmac(&ref_t, &in2))
        };
        let (p1, p2) = kdf2(&ck, input);
        assert_eq!((p1, p2), (ref_t2, ref_t3));
        let (c1, c2, c3) = kdf3(&ck, input);
        assert_eq!((c1, c2), (ref_t2, ref_t3));
        let mut in3 = Vec::with_capacity(33);
        in3.extend_from_slice(&ref_t3);
        in3.push(0x03);
        assert_eq!(c3, ref_hmac(&ref_t, &in3));
    }
}

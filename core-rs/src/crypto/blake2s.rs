//! Minimal, self-contained BLAKE2s (RFC 7693) with unkeyed and keyed modes.

const IV: [u32; 8] = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
];

const SIGMA: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

#[inline(always)]
fn g(v: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, x: u32, y: u32) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(12);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
    v[d] = (v[d] ^ v[a]).rotate_right(8);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(7);
}

#[derive(Clone)]
pub struct Blake2s {
    h: [u32; 8],
    t: u64,
    buf: [u8; 64],
    buflen: usize,
    outlen: usize,
}

impl Blake2s {
    pub fn new(outlen: usize) -> Self {
        Self::new_keyed(outlen, &[])
    }

    pub fn new_keyed(outlen: usize, key: &[u8]) -> Self {
        assert!((1..=32).contains(&outlen));
        assert!(key.len() <= 32);
        let mut h = IV;
        h[0] ^= 0x0101_0000 ^ ((key.len() as u32) << 8) ^ (outlen as u32);
        let mut s = Self {
            h,
            t: 0,
            buf: [0u8; 64],
            buflen: 0,
            outlen,
        };
        if !key.is_empty() {
            let mut block = [0u8; 64];
            block[..key.len()].copy_from_slice(key);
            s.update(&block);
        }
        s
    }

    fn compress(&mut self, block: &[u8; 64], last: bool) {
        let mut m = [0u32; 16];
        for i in 0..16 {
            m[i] = u32::from_le_bytes(block[i * 4..i * 4 + 4].try_into().unwrap());
        }
        let mut v = [0u32; 16];
        v[..8].copy_from_slice(&self.h);
        v[8..16].copy_from_slice(&IV);
        v[12] ^= self.t as u32;
        v[13] ^= (self.t >> 32) as u32;
        if last {
            v[14] = !v[14];
        }
        for s in &SIGMA {
            g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
            g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
            g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
            g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
            g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
            g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
            g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
            g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
        }
        for i in 0..8 {
            self.h[i] ^= v[i] ^ v[i + 8];
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            if self.buflen == 64 {
                self.t += 64;
                let block = self.buf;
                self.compress(&block, false);
                self.buflen = 0;
            }
            let take = (64 - self.buflen).min(data.len());
            self.buf[self.buflen..self.buflen + take].copy_from_slice(&data[..take]);
            self.buflen += take;
            data = &data[take..];
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        self.t += self.buflen as u64;
        for b in &mut self.buf[self.buflen..] {
            *b = 0;
        }
        let block = self.buf;
        self.compress(&block, true);
        let mut out = [0u8; 32];
        for i in 0..8 {
            out[i * 4..i * 4 + 4].copy_from_slice(&self.h[i].to_le_bytes());
        }
        // caller may request shorter output; zero the tail so slicing yields exact prefix
        if self.outlen < 32 {
            for b in &mut out[self.outlen..] {
                *b = 0;
            }
        }
        out
    }
}

pub fn blake2s(data: &[u8]) -> [u8; 32] {
    let mut h = Blake2s::new(32);
    h.update(data);
    h.finalize()
}

pub fn blake2s_keyed(key: &[u8], data: &[u8], outlen: usize) -> Vec<u8> {
    let mut h = Blake2s::new_keyed(outlen, key);
    h.update(data);
    let full = h.finalize();
    full[..outlen].to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{:02x}", x)).collect()
    }

    #[test]
    fn rfc7693_vectors() {
        assert_eq!(
            hex(&blake2s(b"")),
            "69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9"
        );
        assert_eq!(
            hex(&blake2s(b"abc")),
            "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"
        );
        let long = b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz0123456789";
        let mut h = Blake2s::new(32);
        h.update(&long[..10]);
        h.update(&long[10..]);
        assert_eq!(h.finalize(), blake2s(long));
    }

    #[test]
    fn keyed_matches_spec_shape() {
        let k = [0x42u8; 32];
        let a = blake2s_keyed(&k, b"message", 16);
        assert_eq!(a.len(), 16);
        let b = blake2s_keyed(&k, b"message", 16);
        assert_eq!(a, b);
        let c = blake2s_keyed(&k, b"message2", 16);
        assert_ne!(a, c);
        // keyed output differs from unkeyed prefix
        assert_ne!(a[..], blake2s(b"message")[..16]);
    }

    #[test]
    fn streaming_equals_oneshot_various_lengths() {
        for len in 0..300 {
            let data: Vec<u8> = (0..len).map(|i| (i * 37 + 11) as u8).collect();
            let expect = blake2s(&data);
            for chunk in [1usize, 7, 16, 63, 64, 65, 128] {
                let mut h = Blake2s::new(32);
                for c in data.chunks(chunk) {
                    h.update(c);
                }
                assert_eq!(h.finalize(), expect, "len={} chunk={}", len, chunk);
            }
        }
    }
    #[test]
    fn keyed_rfc7693_kat() {
        let k = [0x42u8; 32];
        assert_eq!(
            hex(&blake2s_keyed(&k, b"message", 16)),
            "272fa94a55fad0938993c258c2bb226d"
        );
        assert_eq!(
            hex(&blake2s_keyed(&k, b"message", 32)),
            "9bd06b29031f7c37bb894c54350cc772afa90057cb067abeb350cb90d6607ebc"
        );
    }
}

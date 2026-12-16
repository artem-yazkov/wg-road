//! Shared cookie/under-load rate-limiting state.

use crate::constants::COOKIE_EXPIRATION_MS;
use crate::crypto::{mac, random_key, CryptoError, Key32};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use zeroize::Zeroize;

/// Shared cookie/under-load state used by both the direct `Engine` API and
/// the runtime's `HandshakeGate` so the logic cannot diverge.
const HANDSHAKE_RATE_WINDOW_MS: u64 = 1000;
const HANDSHAKE_RATE_LIMIT: u32 = 100;
pub(crate) const MAX_HANDSHAKE_RATE_IPS: usize = 4096;
const COOKIE_REPLY_RATE_WINDOW_MS: u64 = 1000;
const COOKIE_REPLY_LIMIT_PER_IP: u32 = 10;
const COOKIE_REPLY_LIMIT_GLOBAL: u32 = 500;

pub(crate) struct CookieState {
    secret: Key32,
    prev_secret: Key32,
    rotated_ms: u64,
    pub(super) handshake_rates: HashMap<IpAddr, (u64, u32)>,
    handshake_total: (u64, u32),
    cookie_reply_rates: HashMap<IpAddr, (u64, u32)>,
    cookie_reply_total: (u64, u32),
}

impl Drop for CookieState {
    fn drop(&mut self) {
        self.secret.zeroize();
        self.prev_secret.zeroize();
    }
}

impl CookieState {
    pub(crate) fn new(now_ms: u64) -> Result<Self, CryptoError> {
        Ok(Self {
            secret: random_key()?,
            prev_secret: random_key()?,
            rotated_ms: now_ms,
            handshake_rates: HashMap::new(),
            handshake_total: (now_ms, 0),
            cookie_reply_rates: HashMap::new(),
            cookie_reply_total: (now_ms, 0),
        })
    }

    pub(crate) fn allow_cookie_reply(&mut self, src: SocketAddr, now_ms: u64) -> bool {
        if now_ms.saturating_sub(self.cookie_reply_total.0) >= COOKIE_REPLY_RATE_WINDOW_MS {
            self.cookie_reply_total = (now_ms, 0);
        }
        if self.cookie_reply_total.1 >= COOKIE_REPLY_LIMIT_GLOBAL {
            return false;
        }
        let ip = src.ip();
        if !self.cookie_reply_rates.contains_key(&ip)
            && self.cookie_reply_rates.len() >= MAX_HANDSHAKE_RATE_IPS
        {
            self.cookie_reply_rates.retain(|_, (window, _)| {
                now_ms.saturating_sub(*window) < COOKIE_REPLY_RATE_WINDOW_MS
            });
        }
        if !self.cookie_reply_rates.contains_key(&ip)
            && self.cookie_reply_rates.len() >= MAX_HANDSHAKE_RATE_IPS
        {
            return false;
        }
        let entry = self.cookie_reply_rates.entry(ip).or_insert((now_ms, 0));
        if now_ms.saturating_sub(entry.0) >= COOKIE_REPLY_RATE_WINDOW_MS {
            *entry = (now_ms, 0);
        }
        if entry.1 >= COOKIE_REPLY_LIMIT_PER_IP {
            return false;
        }
        entry.1 = entry.1.saturating_add(1);
        self.cookie_reply_total.1 = self.cookie_reply_total.1.saturating_add(1);
        true
    }

    pub(crate) fn rotate(&mut self, now_ms: u64) {
        if now_ms.saturating_sub(self.rotated_ms) >= COOKIE_EXPIRATION_MS {
            if let Ok(new_secret) = random_key() {
                self.prev_secret = self.secret;
                self.secret = new_secret;
                self.rotated_ms = now_ms;
            }
        }
    }

    pub(crate) fn under_load(
        &mut self,
        configured: bool,
        auto: bool,
        src: SocketAddr,
        now_ms: u64,
    ) -> bool {
        if !auto {
            return configured;
        }
        if now_ms.saturating_sub(self.handshake_total.0) >= HANDSHAKE_RATE_WINDOW_MS {
            self.handshake_total = (now_ms, 0);
        }
        self.handshake_total.1 = self.handshake_total.1.saturating_add(1);
        // A global window detects distributed source-IP floods, not just a
        // single noisy IP, regardless of whether the per-IP map is full.
        let global_under_load = self.handshake_total.1 > HANDSHAKE_RATE_LIMIT;

        let ip = src.ip();
        if !self.handshake_rates.contains_key(&ip)
            && self.handshake_rates.len() >= MAX_HANDSHAKE_RATE_IPS
        {
            self.handshake_rates
                .retain(|_, (window, _)| now_ms.saturating_sub(*window) < HANDSHAKE_RATE_WINDOW_MS);
        }
        let ip_under_load = if self.handshake_rates.len() < MAX_HANDSHAKE_RATE_IPS
            || self.handshake_rates.contains_key(&ip)
        {
            let entry = self.handshake_rates.entry(ip).or_insert((now_ms, 0));
            if now_ms.saturating_sub(entry.0) >= HANDSHAKE_RATE_WINDOW_MS {
                *entry = (now_ms, 0);
            }
            entry.1 = entry.1.saturating_add(1);
            entry.1 > HANDSHAKE_RATE_LIMIT
        } else {
            false
        };
        configured || global_under_load || ip_under_load
    }

    pub(crate) fn values(&self, src: SocketAddr) -> ([u8; 16], [u8; 16]) {
        (
            cookie_for_secret(&self.secret, src.ip()),
            cookie_for_secret(&self.prev_secret, src.ip()),
        )
    }
}

pub(crate) fn cookie_for_secret(secret: &Key32, ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(v4) => mac(secret, &v4.octets()),
        IpAddr::V6(v6) => mac(secret, &v6.octets()),
    }
}

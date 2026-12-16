//! WireGuard wire message formats (protocol v1).

/// WireGuard handshake initiation message type.
pub const MSG_HANDSHAKE_INIT: u8 = 1;
/// WireGuard handshake response message type.
pub const MSG_HANDSHAKE_RESPONSE: u8 = 2;
/// WireGuard cookie reply message type.
pub const MSG_COOKIE_REPLY: u8 = 3;
/// WireGuard transport data message type.
pub const MSG_TRANSPORT_DATA: u8 = 4;

/// WireGuard handshake initiation length.
pub const HANDSHAKE_INIT_LEN: usize = 148;
/// WireGuard handshake response length.
pub const HANDSHAKE_RESPONSE_LEN: usize = 92;
/// WireGuard cookie reply length.
pub const COOKIE_REPLY_LEN: usize = 64;
/// WireGuard transport header length.
pub const TRANSPORT_HEADER_LEN: usize = 16;

/// Offset of MAC1 in a handshake initiation.
pub const MAC1_OFFSET_INIT: usize = 116;
/// Offset of MAC2 in a handshake initiation.
pub const MAC2_OFFSET_INIT: usize = 132;
/// Offset of MAC1 in a handshake response.
pub const MAC1_OFFSET_RESPONSE: usize = 60;
/// Offset of MAC2 in a handshake response.
pub const MAC2_OFFSET_RESPONSE: usize = 76;

/// Maximum outer transport packet size.
pub const MAX_TRANSPORT_PACKET: usize = 65535;
/// Maximum inner IP packet size.
pub const MAX_INNER_PACKET: usize = 65535;

#[derive(Debug, Clone, PartialEq, Eq)]
/// WireGuard handshake initiation message.
pub struct HandshakeInit {
    /// Sender receiver index.
    pub sender_index: u32,
    /// Ephemeral public key.
    pub ephemeral: [u8; 32],
    /// Encrypted initiator static key.
    pub encrypted_static: [u8; 48],
    /// Encrypted timestamp.
    pub encrypted_timestamp: [u8; 28],
    /// Message authentication code 1.
    pub mac1: [u8; 16],
    /// Message authentication code 2.
    pub mac2: [u8; 16],
}

impl HandshakeInit {
    /// Implements `parse`.
    pub fn parse(data: &[u8]) -> Option<Self> {
        if data.len() != HANDSHAKE_INIT_LEN
            || data[0] != MSG_HANDSHAKE_INIT
            || data[1..4] != [0, 0, 0]
        {
            return None;
        }
        let mut ephemeral = [0u8; 32];
        ephemeral.copy_from_slice(&data[8..40]);
        let mut encrypted_static = [0u8; 48];
        encrypted_static.copy_from_slice(&data[40..88]);
        let mut encrypted_timestamp = [0u8; 28];
        encrypted_timestamp.copy_from_slice(&data[88..116]);
        let mut mac1 = [0u8; 16];
        mac1.copy_from_slice(&data[116..132]);
        let mut mac2 = [0u8; 16];
        mac2.copy_from_slice(&data[132..148]);
        Some(Self {
            sender_index: u32::from_le_bytes(data[4..8].try_into().unwrap()),
            ephemeral,
            encrypted_static,
            encrypted_timestamp,
            mac1,
            mac2,
        })
    }

    /// Implements `encode_without_macs`.
    pub fn encode_without_macs(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HANDSHAKE_INIT_LEN);
        out.push(MSG_HANDSHAKE_INIT);
        out.extend_from_slice(&[0u8; 3]);
        out.extend_from_slice(&self.sender_index.to_le_bytes());
        out.extend_from_slice(&self.ephemeral);
        out.extend_from_slice(&self.encrypted_static);
        out.extend_from_slice(&self.encrypted_timestamp);
        debug_assert_eq!(out.len(), MAC1_OFFSET_INIT);
        out
    }

    /// Implements `encode`.
    pub fn encode(&self, mac1: [u8; 16], mac2: [u8; 16]) -> Vec<u8> {
        let mut out = self.encode_without_macs();
        out.extend_from_slice(&mac1);
        out.extend_from_slice(&mac2);
        debug_assert_eq!(out.len(), HANDSHAKE_INIT_LEN);
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// WireGuard handshake response message.
pub struct HandshakeResponse {
    /// Sender receiver index.
    pub sender_index: u32,
    /// Receiver session index.
    pub receiver_index: u32,
    /// Ephemeral public key.
    pub ephemeral: [u8; 32],
    /// Encrypted empty confirmation payload.
    pub encrypted_nothing: [u8; 16],
    /// Message authentication code 1.
    pub mac1: [u8; 16],
    /// Message authentication code 2.
    pub mac2: [u8; 16],
}

impl HandshakeResponse {
    /// Implements `parse`.
    pub fn parse(data: &[u8]) -> Option<Self> {
        if data.len() != HANDSHAKE_RESPONSE_LEN
            || data[0] != MSG_HANDSHAKE_RESPONSE
            || data[1..4] != [0, 0, 0]
        {
            return None;
        }
        let mut ephemeral = [0u8; 32];
        ephemeral.copy_from_slice(&data[12..44]);
        let mut encrypted_nothing = [0u8; 16];
        encrypted_nothing.copy_from_slice(&data[44..60]);
        let mut mac1 = [0u8; 16];
        mac1.copy_from_slice(&data[60..76]);
        let mut mac2 = [0u8; 16];
        mac2.copy_from_slice(&data[76..92]);
        Some(Self {
            sender_index: u32::from_le_bytes(data[4..8].try_into().unwrap()),
            receiver_index: u32::from_le_bytes(data[8..12].try_into().unwrap()),
            ephemeral,
            encrypted_nothing,
            mac1,
            mac2,
        })
    }

    /// Implements `encode_without_macs`.
    pub fn encode_without_macs(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HANDSHAKE_RESPONSE_LEN);
        out.push(MSG_HANDSHAKE_RESPONSE);
        out.extend_from_slice(&[0u8; 3]);
        out.extend_from_slice(&self.sender_index.to_le_bytes());
        out.extend_from_slice(&self.receiver_index.to_le_bytes());
        out.extend_from_slice(&self.ephemeral);
        out.extend_from_slice(&self.encrypted_nothing);
        debug_assert_eq!(out.len(), MAC1_OFFSET_RESPONSE);
        out
    }

    /// Implements `encode`.
    pub fn encode(&self, mac1: [u8; 16], mac2: [u8; 16]) -> Vec<u8> {
        let mut out = self.encode_without_macs();
        out.extend_from_slice(&mac1);
        out.extend_from_slice(&mac2);
        debug_assert_eq!(out.len(), HANDSHAKE_RESPONSE_LEN);
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// WireGuard cookie reply message.
pub struct CookieReply {
    /// Receiver session index.
    pub receiver_index: u32,
    /// XChaCha20-Poly1305 nonce.
    pub nonce: [u8; 24],
    /// Encrypted cookie payload.
    pub encrypted_cookie: [u8; 32],
}

impl CookieReply {
    /// Implements `parse`.
    pub fn parse(data: &[u8]) -> Option<Self> {
        if data.len() != COOKIE_REPLY_LEN || data[0] != MSG_COOKIE_REPLY || data[1..4] != [0, 0, 0]
        {
            return None;
        }
        let mut nonce = [0u8; 24];
        nonce.copy_from_slice(&data[8..32]);
        let mut encrypted_cookie = [0u8; 32];
        encrypted_cookie.copy_from_slice(&data[32..64]);
        Some(Self {
            receiver_index: u32::from_le_bytes(data[4..8].try_into().unwrap()),
            nonce,
            encrypted_cookie,
        })
    }

    /// Implements `encode`.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(COOKIE_REPLY_LEN);
        out.push(MSG_COOKIE_REPLY);
        out.extend_from_slice(&[0u8; 3]);
        out.extend_from_slice(&self.receiver_index.to_le_bytes());
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.encrypted_cookie);
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// Borrowed WireGuard transport data message.
pub struct TransportData<'a> {
    /// Receiver session index.
    pub receiver_index: u32,
    /// Transport counter.
    pub counter: u64,
    /// Transport ciphertext bytes.
    pub encrypted_packet: &'a [u8],
}

impl<'a> TransportData<'a> {
    /// Implements `parse`.
    pub fn parse(data: &'a [u8]) -> Option<Self> {
        if data.len() < TRANSPORT_HEADER_LEN + 16 || data[0] != MSG_TRANSPORT_DATA {
            return None;
        }
        if data[1..4] != [0, 0, 0] {
            return None;
        }
        Some(Self {
            receiver_index: u32::from_le_bytes(data[4..8].try_into().unwrap()),
            counter: u64::from_le_bytes(data[8..16].try_into().unwrap()),
            encrypted_packet: &data[16..],
        })
    }

    /// Implements `encode_header`.
    pub fn encode_header(receiver_index: u32, counter: u64, ciphertext: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(16 + ciphertext.len());
        out.push(MSG_TRANSPORT_DATA);
        out.extend_from_slice(&[0u8; 3]);
        out.extend_from_slice(&receiver_index.to_le_bytes());
        out.extend_from_slice(&counter.to_le_bytes());
        out.extend_from_slice(ciphertext);
        out
    }
}

/// Implements `message_type`.
pub fn message_type(data: &[u8]) -> Option<u8> {
    if data.is_empty() {
        None
    } else {
        Some(data[0])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn init_roundtrip_and_sizes() {
        let m = HandshakeInit {
            sender_index: 0x11223344,
            ephemeral: [1u8; 32],
            encrypted_static: [2u8; 48],
            encrypted_timestamp: [3u8; 28],
            mac1: [4u8; 16],
            mac2: [5u8; 16],
        };
        let raw = m.encode(m.mac1, m.mac2);
        assert_eq!(raw.len(), HANDSHAKE_INIT_LEN);
        assert_eq!(raw[0], MSG_HANDSHAKE_INIT);
        assert_eq!(&raw[1..4], &[0, 0, 0]);
        assert_eq!(&raw[MAC1_OFFSET_INIT..MAC1_OFFSET_INIT + 16], &[4u8; 16]);
        assert_eq!(HandshakeInit::parse(&raw).unwrap(), m);
        assert!(HandshakeInit::parse(&raw[..147]).is_none());
        let mut bad = raw.clone();
        bad[0] = MSG_HANDSHAKE_RESPONSE;
        assert!(HandshakeInit::parse(&bad).is_none());
        let mut bad = raw.clone();
        bad[2] = 1;
        assert!(HandshakeInit::parse(&bad).is_none());
        let mut extra = raw.clone();
        extra.push(0);
        assert!(HandshakeInit::parse(&extra).is_none());
    }

    #[test]
    fn response_roundtrip_and_sizes() {
        let m = HandshakeResponse {
            sender_index: 7,
            receiver_index: 9,
            ephemeral: [6u8; 32],
            encrypted_nothing: [7u8; 16],
            mac1: [8u8; 16],
            mac2: [9u8; 16],
        };
        let raw = m.encode(m.mac1, m.mac2);
        assert_eq!(raw.len(), HANDSHAKE_RESPONSE_LEN);
        assert_eq!(raw[0], MSG_HANDSHAKE_RESPONSE);
        assert_eq!(HandshakeResponse::parse(&raw).unwrap(), m);
        let mut bad = raw.clone();
        bad[3] = 1;
        assert!(HandshakeResponse::parse(&bad).is_none());
        assert!(HandshakeResponse::parse(&raw[..91]).is_none());
        let mut extra = raw.clone();
        extra.push(0);
        assert!(HandshakeResponse::parse(&extra).is_none());
    }

    #[test]
    fn cookie_roundtrip() {
        let m = CookieReply {
            receiver_index: 123,
            nonce: [4u8; 24],
            encrypted_cookie: [5u8; 32],
        };
        let raw = m.encode();
        assert_eq!(raw.len(), COOKIE_REPLY_LEN);
        assert_eq!(CookieReply::parse(&raw).unwrap(), m);
        let mut bad = raw.clone();
        bad[1] = 1;
        assert!(CookieReply::parse(&bad).is_none());
        assert!(CookieReply::parse(&raw[..63]).is_none());
        let mut extra = raw.clone();
        extra.push(0);
        assert!(CookieReply::parse(&extra).is_none());
    }

    #[test]
    fn transport_roundtrip_and_validation() {
        let ct = [9u8; 32];
        let raw = TransportData::encode_header(0xAABBCCDD, 0x0102030405060708, &ct);
        assert_eq!(raw.len(), 48);
        let t = TransportData::parse(&raw).unwrap();
        assert_eq!(t.receiver_index, 0xAABBCCDD);
        assert_eq!(t.counter, 0x0102030405060708);
        assert_eq!(t.encrypted_packet, &ct[..]);
        assert!(TransportData::parse(&raw[..31]).is_none());
        let mut bad = raw.clone();
        bad[2] = 1;
        assert!(TransportData::parse(&bad).is_none());
    }
}

//! Pure UAPI request parsing helpers (shared with fuzzing and tests).

use crate::crypto::Key32;
use crate::ipnet::AllowedIp;
use std::net::SocketAddr;
use zeroize::{Zeroize, Zeroizing};

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

pub(crate) fn hex_encode_secret(bytes: &[u8]) -> Zeroizing<String> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = Zeroizing::new(String::with_capacity(bytes.len() * 2));
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

pub(crate) fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        return Err("odd hex length".to_string());
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    let val = |c: u8| -> Result<u8, String> {
        match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            b'A'..=b'F' => Ok(c - b'A' + 10),
            _ => Err("invalid hex".to_string()),
        }
    };
    let mut i = 0;
    while i < s.len() {
        out.push((val(bytes[i])? << 4) | val(bytes[i + 1])?);
        i += 2;
    }
    Ok(out)
}

pub(crate) fn decode_key_hex(s: &str) -> Result<Key32, String> {
    let mut v = hex_decode(s)?;
    if v.len() != 32 {
        v.zeroize();
        return Err("key must be 32 bytes".to_string());
    }
    let mut k = [0u8; 32];
    k.copy_from_slice(&v);
    v.zeroize();
    Ok(k)
}

pub(crate) fn parse_uapi_bool(v: &str) -> bool {
    v == "true" || v == "1"
}

/// Parsed global fields and peer blocks from a UAPI `set=1` request.
pub(crate) struct UapiSetRequest {
    pub(crate) replace_peers: bool,
    pub(crate) private_key: Option<Zeroizing<Key32>>,
    pub(crate) listen_port: Option<u16>,
    pub(crate) fwmark: Option<u32>,
    pub(crate) ops: Vec<UapiPeerBuilder>,
}

/// Parse UAPI `set=1` lines without touching runtime state.
pub(crate) fn parse_set_lines(lines: &[String]) -> Result<UapiSetRequest, String> {
    let mut replace_peers = false;
    let mut private_key: Option<Zeroizing<Key32>> = None;
    let mut listen_port: Option<u16> = None;
    let mut fwmark: Option<u32> = None;
    let mut current: Option<UapiPeerBuilder> = None;
    let mut ops: Vec<UapiPeerBuilder> = Vec::new();
    let flush =
        |cur: &mut Option<UapiPeerBuilder>, ops: &mut Vec<UapiPeerBuilder>| -> Result<(), String> {
            if let Some(b) = cur.take() {
                if b.public_key.is_none() {
                    return Err("public_key missing in peer block".to_string());
                }
                ops.push(b);
            }
            Ok(())
        };
    for line in lines {
        let Some((key, value)) = line.split_once('=') else {
            return Err(format!("malformed UAPI line: {line}"));
        };
        let value = value.trim();
        match key.trim() {
            "private_key" => {
                let k = Zeroizing::new(decode_key_hex(value)?);
                if let Some(old) = private_key.replace(k) {
                    drop(old);
                }
            }
            "listen_port" => {
                let port: u16 = value.parse().map_err(|_| "bad listen_port".to_string())?;
                listen_port = Some(port);
            }
            "fwmark" => {
                let mark: u32 = value.parse().map_err(|_| "bad fwmark".to_string())?;
                fwmark = Some(mark);
            }
            "protocol_version" => {
                if value != "1" {
                    return Err(format!("unsupported protocol_version: {value}"));
                }
            }
            "replace_peers" => {
                replace_peers = parse_uapi_bool(value);
            }
            "public_key" => {
                flush(&mut current, &mut ops)?;
                let k = decode_key_hex(value)?;
                current = Some(UapiPeerBuilder {
                    public_key: Some(k),
                    preshared_key: None,
                    preshared_key_set: false,
                    endpoint: None,
                    endpoint_set: false,
                    allowed_ips: Vec::new(),
                    replace_allowed_ips: false,
                    keepalive: None,
                    keepalive_set: false,
                    remove: false,
                    update_only: false,
                });
            }
            "update_only" => {
                let b = current.as_mut().ok_or("update_only without public_key")?;
                b.update_only = parse_uapi_bool(value);
            }
            "preshared_key" => {
                let b = current.as_mut().ok_or("preshared_key without public_key")?;
                let k = decode_key_hex(value)?;
                b.preshared_key_set = true;
                b.preshared_key = if k == [0u8; 32] { None } else { Some(k) };
            }
            "endpoint" => {
                let b = current.as_mut().ok_or("endpoint without public_key")?;
                b.endpoint_set = true;
                b.endpoint = if value.is_empty() {
                    None
                } else {
                    Some(
                        value
                            .parse::<SocketAddr>()
                            .map_err(|e| format!("bad endpoint: {e}"))?,
                    )
                };
            }
            "allowed_ip" => {
                let b = current.as_mut().ok_or("allowed_ip without public_key")?;
                b.allowed_ips.push(AllowedIp::parse(value)?);
            }
            "replace_allowed_ips" => {
                let b = current
                    .as_mut()
                    .ok_or("replace_allowed_ips without public_key")?;
                b.replace_allowed_ips = parse_uapi_bool(value);
            }
            "persistent_keepalive_interval" => {
                let b = current.as_mut().ok_or("keepalive without public_key")?;
                let secs: u16 = value.parse().map_err(|_| "bad keepalive".to_string())?;
                b.keepalive_set = true;
                b.keepalive = if secs == 0 { None } else { Some(secs) };
            }
            "remove" => {
                let b = current.as_mut().ok_or("remove without public_key")?;
                b.remove = parse_uapi_bool(value);
            }
            other => return Err(format!("unsupported UAPI key: {other}")),
        }
    }
    flush(&mut current, &mut ops)?;
    Ok(UapiSetRequest {
        replace_peers,
        private_key,
        listen_port,
        fwmark,
        ops,
    })
}

#[derive(Default)]
pub(crate) struct UapiPeerBuilder {
    pub(crate) public_key: Option<Key32>,
    pub(crate) preshared_key: Option<Key32>,
    pub(crate) preshared_key_set: bool,
    pub(crate) endpoint: Option<SocketAddr>,
    pub(crate) endpoint_set: bool,
    pub(crate) allowed_ips: Vec<AllowedIp>,
    pub(crate) replace_allowed_ips: bool,
    pub(crate) keepalive: Option<u16>,
    pub(crate) keepalive_set: bool,
    pub(crate) remove: bool,
    pub(crate) update_only: bool,
}

impl Drop for UapiPeerBuilder {
    fn drop(&mut self) {
        if let Some(psk) = self.preshared_key.as_mut() {
            psk.zeroize();
        }
    }
}

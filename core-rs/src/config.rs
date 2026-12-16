//! Multi-peer configuration file parser compatible with a WireGuard-style INI subset.
//!
//! Supported sections: `[Interface]` and repeated `[Peer]`.
//! Keys are case-insensitive; `#` and `;` start comments.

use crate::crypto::Key32;
use crate::ipnet::AllowedIp;
use crate::parse_key_base64;
use crate::runtime::{default_workers, NetworkBackendKind, RuntimeConfig, RuntimePeer};
use std::collections::HashSet;
use std::net::SocketAddr;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use zeroize::Zeroize;

#[derive(Clone)]
/// Parsed configuration-file values before runtime construction.
pub struct ParsedConfig {
    /// Local Curve25519 private key (zeroized on drop).
    pub private_key: Option<Key32>,
    /// UDP listen address.
    pub listen: Option<SocketAddr>,
    /// TUN interface name.
    pub tun_name: Option<String>,
    /// Optional IPv4 CIDR assigned to the TUN interface.
    pub address: Option<String>,
    /// Optional IPv6 TUN address.
    pub address6: Option<String>,
    /// Optional TUN MTU.
    pub mtu: Option<u16>,
    /// Optional DNS resolver configured while running.
    pub dns: Option<std::net::IpAddr>,
    /// Always require valid MAC2 cookie replies.
    pub under_load: bool,
    /// Automatically enable cookie replies under handshake load.
    pub auto_under_load: bool,
    /// Optional UAPI Unix socket path.
    pub uapi_path: Option<String>,
    /// Redirect the IPv4 (and optional IPv6) default route through the tunnel.
    pub redirect_gateway: bool,
    /// Enable IP forwarding and NAT to the egress interface.
    pub gateway: bool,
    /// Optional REST listen address.
    pub rest: Option<String>,
    /// Number of protocol worker shards.
    pub workers: Option<usize>,
    /// Preferred link/address/route network backend.
    pub network_backend: NetworkBackendKind,
    /// Configured peers.
    pub peers: Vec<RuntimePeer>,
}

impl Default for ParsedConfig {
    fn default() -> Self {
        Self {
            private_key: None,
            listen: None,
            tun_name: None,
            address: None,
            address6: None,
            mtu: None,
            dns: None,
            under_load: false,
            // Cookie/auto-under-load rate limiting is enabled by default so a
            // valid-MAC1 initiation flood cannot force unbounded DH/AEAD work.
            auto_under_load: true,
            uapi_path: None,
            redirect_gateway: false,
            gateway: false,
            rest: None,
            workers: None,
            network_backend: NetworkBackendKind::Auto,
            peers: Vec::new(),
        }
    }
}

fn parse_bool(v: &str, key: &str) -> Result<bool, String> {
    match v.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => Err(format!("invalid boolean for {key}: {v:?}")),
    }
}

struct PeerBuilder {
    public_key: Option<Key32>,
    preshared_key: Option<Key32>,
    endpoint: Option<SocketAddr>,
    allowed_ips: Vec<AllowedIp>,
    persistent_keepalive_secs: Option<u16>,
}

impl Drop for PeerBuilder {
    fn drop(&mut self) {
        if let Some(psk) = self.preshared_key.as_mut() {
            psk.zeroize();
        }
    }
}

impl PeerBuilder {
    fn new() -> Self {
        Self {
            public_key: None,
            preshared_key: None,
            endpoint: None,
            allowed_ips: Vec::new(),
            persistent_keepalive_secs: None,
        }
    }

    fn finish(mut self, line_no: usize) -> Result<RuntimePeer, String> {
        let public_key = self
            .public_key
            .take()
            .ok_or_else(|| format!("[Peer] near line {line_no} is missing PublicKey"))?;
        if self.allowed_ips.is_empty() {
            return Err(format!("[Peer] near line {line_no} is missing AllowedIPs"));
        }
        Ok(RuntimePeer {
            public_key,
            preshared_key: self.preshared_key.take(),
            endpoint: self.endpoint,
            allowed_ips: std::mem::take(&mut self.allowed_ips),
            persistent_keepalive_secs: self.persistent_keepalive_secs,
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Section {
    None,
    Interface,
    Peer,
}

/// Parse a multi-peer WireGuard-style INI configuration string (resolving DNS endpoints).
pub fn parse_config_str(text: &str) -> Result<ParsedConfig, String> {
    parse_config_str_inner(text, true)
}

/// Parser variant that does not perform DNS resolution for peer endpoints.
/// Used by fuzzing so arbitrary input cannot trigger blocking resolver calls.
pub fn parse_config_str_no_dns(text: &str) -> Result<ParsedConfig, String> {
    parse_config_str_inner(text, false)
}

fn parse_config_str_inner(text: &str, resolve_endpoints: bool) -> Result<ParsedConfig, String> {
    let mut cfg = ParsedConfig::default();
    let mut section = Section::None;
    let mut current_peer: Option<PeerBuilder> = None;
    let mut peer_line = 0usize;
    let mut seen_pubkeys: HashSet<Key32> = HashSet::new();

    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.split(['#', ';']).next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            if let Some(builder) = current_peer.take() {
                let peer = builder.finish(peer_line)?;
                if !seen_pubkeys.insert(peer.public_key) {
                    return Err(format!("duplicate peer PublicKey near line {line_no}"));
                }
                cfg.peers.push(peer);
            }
            let name = line[1..line.len() - 1].trim().to_ascii_lowercase();
            section = match name.as_str() {
                "interface" => Section::Interface,
                "peer" => {
                    current_peer = Some(PeerBuilder::new());
                    peer_line = line_no;
                    Section::Peer
                }
                other => return Err(format!("unknown section [{other}] at line {line_no}")),
            };
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            return Err(format!("expected key = value at line {line_no}"));
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        match section {
            Section::None => return Err(format!("key {key:?} outside section at line {line_no}")),
            Section::Interface => match key.as_str() {
                "privatekey" => cfg.private_key = Some(parse_key_base64(val)?),
                "listen" | "listenaddr" => {
                    cfg.listen = Some(
                        val.parse::<SocketAddr>()
                            .map_err(|e| format!("invalid Listen at line {line_no}: {e}"))?,
                    )
                }
                "listenport" => {
                    let port: u16 = val
                        .parse()
                        .map_err(|_| format!("invalid ListenPort at line {line_no}: {val:?}"))?;
                    cfg.listen = Some(SocketAddr::from(([0, 0, 0, 0], port)));
                }
                "address" => {
                    AllowedIp::parse(val)
                        .map_err(|e| format!("invalid Address at line {line_no}: {e}"))?;
                    cfg.address = Some(val.to_string());
                }
                "address6" => {
                    AllowedIp::parse(val)
                        .map_err(|e| format!("invalid Address6 at line {line_no}: {e}"))?;
                    cfg.address6 = Some(val.to_string());
                }
                "dns" => {
                    cfg.dns = Some(
                        val.parse()
                            .map_err(|e| format!("invalid DNS at line {line_no}: {e}"))?,
                    )
                }
                "autounderload" => cfg.auto_under_load = parse_bool(val, "AutoUnderLoad")?,
                "uapi" => cfg.uapi_path = Some(val.to_string()),
                "tun" | "tunname" => cfg.tun_name = Some(val.to_string()),
                "mtu" => {
                    let mtu: u16 = val
                        .parse()
                        .map_err(|_| format!("invalid MTU at line {line_no}: {val:?}"))?;
                    if mtu < 68 {
                        return Err(format!("invalid MTU {mtu} at line {line_no}"));
                    }
                    cfg.mtu = Some(mtu);
                }
                "underload" => cfg.under_load = parse_bool(val, "UnderLoad")?,
                "gateway" => cfg.gateway = parse_bool(val, "Gateway")?,
                "redirectgateway" => cfg.redirect_gateway = parse_bool(val, "RedirectGateway")?,
                "rest" => cfg.rest = Some(val.to_string()),
                "workers" => {
                    let w: usize = val
                        .parse()
                        .map_err(|_| format!("invalid Workers at line {line_no}: {val:?}"))?;
                    if w == 0 || w > crate::constants::MAX_WORKERS {
                        return Err(format!(
                            "invalid Workers {w} at line {line_no} (1..{})",
                            crate::constants::MAX_WORKERS
                        ));
                    }
                    cfg.workers = Some(w);
                }
                "networkbackend" => {
                    cfg.network_backend = NetworkBackendKind::parse(val)
                        .map_err(|e| format!("invalid NetworkBackend at line {line_no}: {e}"))?;
                }
                other => return Err(format!("unknown Interface key {other:?} at line {line_no}")),
            },
            Section::Peer => {
                let peer = current_peer
                    .as_mut()
                    .ok_or_else(|| format!("internal error: no peer builder at line {line_no}"))?;
                match key.as_str() {
                    "publickey" => {
                        let key = parse_key_base64(val)?;
                        if peer.public_key.is_some() {
                            return Err(format!(
                                "duplicate PublicKey in [Peer] near line {line_no}"
                            ));
                        }
                        peer.public_key = Some(key);
                    }
                    "presharedkey" => peer.preshared_key = Some(parse_key_base64(val)?),
                    "endpoint" => {
                        let addr = if resolve_endpoints {
                            crate::parse_or_resolve_endpoint(val)
                                .map_err(|e| format!("invalid Endpoint at line {line_no}: {e}"))?
                        } else {
                            val.parse::<SocketAddr>()
                                .map_err(|e| format!("invalid Endpoint at line {line_no}: {e}"))?
                        };
                        peer.endpoint = Some(addr);
                    }
                    "allowedips" => {
                        for part in val.split(',') {
                            let part = part.trim();
                            if part.is_empty() {
                                continue;
                            }
                            peer.allowed_ips.push(AllowedIp::parse(part).map_err(|e| {
                                format!("invalid AllowedIPs at line {line_no}: {e}")
                            })?);
                        }
                    }
                    "persistentkeepalive" => {
                        let secs: u16 = val.parse().map_err(|_| {
                            format!("invalid PersistentKeepalive at line {line_no}: {val:?}")
                        })?;
                        if secs > 0 {
                            peer.persistent_keepalive_secs = Some(secs);
                        }
                    }
                    other => return Err(format!("unknown Peer key {other:?} at line {line_no}")),
                }
            }
        }
    }
    if let Some(builder) = current_peer.take() {
        let peer = builder.finish(peer_line)?;
        if !seen_pubkeys.insert(peer.public_key) {
            return Err("duplicate peer PublicKey".to_string());
        }
        cfg.peers.push(peer);
    }
    Ok(cfg)
}

impl std::fmt::Debug for ParsedConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ParsedConfig")
            .field(
                "private_key",
                &self.private_key.as_ref().map(|_| "<redacted>"),
            )
            .field("listen", &self.listen)
            .field("tun_name", &self.tun_name)
            .field("address", &self.address)
            .field("address6", &self.address6)
            .field("mtu", &self.mtu)
            .field("dns", &self.dns)
            .field("under_load", &self.under_load)
            .field("auto_under_load", &self.auto_under_load)
            .field("uapi_path", &self.uapi_path)
            .field("redirect_gateway", &self.redirect_gateway)
            .field("gateway", &self.gateway)
            .field("rest", &self.rest)
            .field("workers", &self.workers)
            .field("network_backend", &self.network_backend)
            .field("peers", &self.peers.len())
            .finish()
    }
}

impl Drop for ParsedConfig {
    fn drop(&mut self) {
        if let Some(key) = self.private_key.as_mut() {
            key.zeroize();
        }
    }
}

/// Read and parse a permission-checked configuration file.
pub fn parse_config_file(path: &str) -> Result<ParsedConfig, String> {
    #[cfg(unix)]
    {
        let meta = std::fs::metadata(path).map_err(|e| format!("stat config {path}: {e}"))?;
        if !meta.is_file() {
            return Err(format!("config {path} is not a regular file"));
        }
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(format!(
                "config {path} mode {mode:04o} is accessible by group/other; chmod 600 it"
            ));
        }
    }
    let mut text = std::fs::read_to_string(path).map_err(|e| format!("read config {path}: {e}"))?;
    let result = parse_config_str(&text);
    text.zeroize();
    result
}

impl ParsedConfig {
    /// Convert the parsed configuration into runtime configuration and optional REST address.
    pub fn into_runtime_config(mut self) -> Result<(RuntimeConfig, Option<String>), String> {
        let private_key = self
            .private_key
            .take()
            .ok_or_else(|| "config is missing PrivateKey".to_string())?;
        let listen = self.listen.unwrap_or_else(|| "0.0.0.0:0".parse().unwrap());
        let tun_name = self.tun_name.take().unwrap_or_else(|| "wg0".to_string());
        let rest = self.rest.take();
        let peers = std::mem::take(&mut self.peers);
        Ok((
            RuntimeConfig {
                private_key,
                listen,
                tun_name,
                peers,
                under_load: self.under_load,
                address: self.address.take(),
                address6: self.address6.take(),
                mtu: self.mtu,
                dns: self.dns,
                redirect_gateway: self.redirect_gateway,
                gateway: self.gateway,
                workers: self.workers.unwrap_or_else(default_workers),
                auto_under_load: self.auto_under_load,
                uapi_path: self.uapi_path.take(),
                manage_network: true,
                persist_peers: true,
                network_backend: self.network_backend,
            },
            rest,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{encode_key_base64, generate_private_key, public_key};

    #[test]
    fn parse_multi_peer_config_and_comments() {
        let priv_key = generate_private_key().unwrap();
        let priv_b64 = encode_key_base64(&priv_key);
        let p1 = encode_key_base64(&public_key(&generate_private_key().unwrap()));
        let p2_priv = generate_private_key().unwrap();
        let p2 = encode_key_base64(&public_key(&p2_priv));
        let text = format!(
            r#"
            # comment
            [Interface]
            PrivateKey = {priv_b64}
            Listen = 0.0.0.0:51820
            Address = 10.99.0.2/24
            Gateway = true
            UnderLoad = yes
            Rest = 0.0.0.0:9090
            Tun = wg0
            MTU = 1420
            Workers = 2

            [Peer] ; first client
            PublicKey = {p1}
            AllowedIPs = 10.99.0.1/32, fd00::1/128
            Endpoint = 192.168.250.10:51820
            PresharedKey = {priv_b64}
            PersistentKeepalive = 25

            [Peer]
            PublicKey = {p2}
            AllowedIPs = 10.99.0.2/32
            "#
        );
        let cfg = parse_config_str(&text).unwrap();
        assert_eq!(cfg.peers.len(), 2);
        assert_eq!(cfg.private_key, Some(priv_key));
        assert_eq!(cfg.listen.unwrap().port(), 51820);
        assert!(cfg.gateway);
        assert!(cfg.under_load);
        assert_eq!(cfg.rest.as_deref(), Some("0.0.0.0:9090"));
        assert_eq!(cfg.workers, Some(2));
        assert_eq!(cfg.peers[0].allowed_ips.len(), 2);
        assert_eq!(cfg.peers[0].persistent_keepalive_secs, Some(25));
        assert!(cfg.peers[0].preshared_key.is_some());

        let (rt, rest) = cfg.into_runtime_config().unwrap();
        assert_eq!(rt.peers.len(), 2);
        assert!(rt.gateway);
        assert_eq!(rt.workers, 2);
        assert_eq!(rest.as_deref(), Some("0.0.0.0:9090"));
    }

    #[test]
    fn config_rejects_bad_inputs() {
        assert!(parse_config_str("[Interface]\nUnknown = 1\n").is_err());
        assert!(parse_config_str("PrivateKey = x\n").is_err());
        assert!(
            parse_config_str("[Peer]\nPublicKey = not-base64\nAllowedIPs = 10.0.0.0/8\n").is_err()
        );
        assert!(parse_config_str("[Peer]\nAllowedIPs = 10.0.0.0/8\n").is_err());
        assert!(parse_config_str("[Interface]\nWorkers = 0\n").is_err());
        assert!(parse_config_str("[Interface]\nWorkers = 999\n").is_err());
        assert!(parse_config_str(
            "[Peer]\nPublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
        )
        .is_err());
        let priv_b64 = encode_key_base64(&generate_private_key().unwrap());
        let pub_b64 = encode_key_base64(&public_key(&generate_private_key().unwrap()));
        let dup = format!(
            "[Interface]\nPrivateKey={priv_b64}\n[Peer]\nPublicKey={pub_b64}\nAllowedIPs=10.0.0.1/32\n[Peer]\nPublicKey={pub_b64}\nAllowedIPs=10.0.0.2/32\n"
        );
        assert!(parse_config_str(&dup).is_err());
        let ok = format!(
            "[Interface]\nPrivateKey={priv_b64}\nListenPort=51820\n[Peer]\nPublicKey={pub_b64}\nAllowedIPs=10.0.0.1/32\n"
        );
        let cfg = parse_config_str(&ok).unwrap();
        assert_eq!(cfg.listen.unwrap().port(), 51820);
        assert_eq!(cfg.peers.len(), 1);
    }

    #[test]
    fn network_backend_config_key_is_parsed_and_validated() {
        let priv_b64 = encode_key_base64(&generate_private_key().unwrap());
        let pub_b64 = encode_key_base64(&public_key(&generate_private_key().unwrap()));
        let text = format!(
            "[Interface]\nPrivateKey = {priv_b64}\nNetworkBackend = netlink\n[Peer]\nPublicKey = {pub_b64}\nAllowedIPs = 10.0.0.2/32\n"
        );
        let cfg = parse_config_str_no_dns(&text).unwrap();
        assert_eq!(
            cfg.network_backend,
            crate::runtime::NetworkBackendKind::Netlink
        );
        let bad = format!(
            "[Interface]\nPrivateKey = {priv_b64}\nNetworkBackend = bogus\n[Peer]\nPublicKey = {pub_b64}\nAllowedIPs = 10.0.0.2/32\n"
        );
        assert!(parse_config_str_no_dns(&bad).is_err());
    }

    #[test]
    fn parse_config_file_rejects_loose_permissions() {
        let priv_key = encode_key_base64(&generate_private_key().unwrap());
        let peer = encode_key_base64(&public_key(&generate_private_key().unwrap()));
        let path =
            std::env::temp_dir().join(format!("wg-config-perm-test-{}.conf", std::process::id()));
        let text = format!(
            "[Interface]\nPrivateKey={priv_key}\n[Peer]\nPublicKey={peer}\nAllowedIPs=10.0.0.1/32\n"
        );
        std::fs::write(&path, &text).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = parse_config_file(path.to_str().unwrap()).unwrap_err();
        assert!(err.contains("chmod 600"), "{err}");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(parse_config_file(path.to_str().unwrap()).is_ok());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn auto_under_load_defaults_on_and_can_be_disabled() {
        let priv_b64 = encode_key_base64(&generate_private_key().unwrap());
        let pub_b64 = encode_key_base64(&public_key(&generate_private_key().unwrap()));
        let base = format!(
            "[Interface]\nPrivateKey={priv_b64}\n[Peer]\nPublicKey={pub_b64}\nAllowedIPs=10.0.0.1/32\n"
        );
        let cfg = parse_config_str(&base).unwrap();
        assert!(cfg.auto_under_load, "auto-under-load must default to on");
        let cfg = parse_config_str(&format!(
            "[Interface]\nPrivateKey={priv_b64}\nAutoUnderLoad=false\n[Peer]\nPublicKey={pub_b64}\nAllowedIPs=10.0.0.1/32\n"
        ))
        .unwrap();
        assert!(
            !cfg.auto_under_load,
            "explicit AutoUnderLoad=false must work"
        );
    }

    #[test]
    fn config_endpoint_supports_dns_hostnames() {
        let priv_b64 = encode_key_base64(&generate_private_key().unwrap());
        let pub_b64 = encode_key_base64(&public_key(&generate_private_key().unwrap()));
        let text = format!(
            "[Interface]\nPrivateKey={priv_b64}\n[Peer]\nPublicKey={pub_b64}\nAllowedIPs=10.0.0.1/32\nEndpoint=localhost:51820\n"
        );
        let cfg = parse_config_str(&text).unwrap();
        let ep = cfg.peers[0].endpoint.unwrap();
        assert_eq!(ep.port(), 51820);
        assert!(ep.ip().is_loopback());
        let unresolved = parse_config_str_no_dns(&text).unwrap_err();
        assert!(unresolved.contains("Endpoint"), "{unresolved}");
        let direct = crate::parse_or_resolve_endpoint("127.0.0.1:1234").unwrap();
        assert_eq!(direct, "127.0.0.1:1234".parse::<SocketAddr>().unwrap());
        assert!(crate::parse_or_resolve_endpoint("").is_err());
        assert!(crate::parse_or_resolve_endpoint("no-port").is_err());
    }

    #[test]
    fn wg_quick_only_keys_are_rejected_not_silently_ignored() {
        let priv_b64 = encode_key_base64(&generate_private_key().unwrap());
        let pub_b64 = encode_key_base64(&public_key(&generate_private_key().unwrap()));
        for (key, val) in [
            ("PostUp", "ip link set up"),
            ("PostDown", "true"),
            ("SaveConfig", "true"),
            ("FwMark", "51820"),
            ("Table", "auto"),
        ] {
            let text = format!(
                "[Interface]\nPrivateKey={priv_b64}\n{key}={val}\n[Peer]\nPublicKey={pub_b64}\nAllowedIPs=10.0.0.1/32\n"
            );
            let err = parse_config_str(&text).unwrap_err();
            assert!(err.contains("unknown Interface key"), "key {key}: {err}");
        }
    }

    #[test]
    fn parse_100k_peers_config() {
        let priv_b64 = encode_key_base64(&generate_private_key().unwrap());
        let mut s = String::with_capacity(100_000 * 130);
        s.push_str("[Interface]\nPrivateKey=");
        s.push_str(&priv_b64);
        s.push_str("\nListen=0.0.0.0:51820\n");
        // Build 100k unique valid base64 public keys (32 bytes each).
        for i in 0..100_000u32 {
            let mut key = [0u8; 32];
            key[24..28].copy_from_slice(&i.to_be_bytes());
            key[0] = (i & 0xff) as u8;
            s.push_str("[Peer]\nPublicKey=");
            s.push_str(&encode_key_base64(&key));
            s.push_str(&format!(
                "\nAllowedIPs=10.{}.{}.{}/32\n",
                100 + (i / 65536) as u8,
                ((i >> 8) & 0xff) as u8,
                (i & 0xff) as u8
            ));
        }
        let start = std::time::Instant::now();
        let cfg = parse_config_str(&s).unwrap();
        assert_eq!(cfg.peers.len(), 100_000);
        assert!(start.elapsed().as_secs() < 30);
    }
}

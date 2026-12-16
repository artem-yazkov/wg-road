//! Structured route representation shared by netlink/CLI backends and state.

use crate::ipnet::AllowedIp;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub(super) const RT_SCOPE_UNIVERSE: u8 = 0;
pub(super) const RT_SCOPE_LINK: u8 = 253;
pub(super) const RT_SCOPE_HOST: u8 = 254;
pub(super) const RT_SCOPE_NOWHERE: u8 = 255;

pub(super) const RTPROT_UNSPEC: u8 = 0;
pub(super) const RTPROT_KERNEL: u8 = 2;
pub(super) const RTPROT_BOOT: u8 = 3;
pub(super) const RTPROT_STATIC: u8 = 4;
pub(super) const RTPROT_DHCP: u8 = 16;

/// Structured IPv4/IPv6 route (destination prefix plus next-hop attributes).
///
/// This is the canonical route model used by both the netlink backend and the
/// CLI fallback, and it is serialized into network state files alongside the
/// legacy text fields for backward compatibility with older state files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct RouteSpec {
    pub(super) v6: bool,
    pub(super) destination: IpAddr,
    pub(super) prefix: u8,
    pub(super) gateway: Option<IpAddr>,
    pub(super) dev: Option<String>,
    pub(super) table: Option<u32>,
    pub(super) metric: Option<u32>,
    pub(super) pref_src: Option<IpAddr>,
    pub(super) proto: Option<u8>,
    pub(super) scope: Option<u8>,
}

impl Default for RouteSpec {
    fn default() -> Self {
        Self::default_v4()
    }
}

impl fmt::Display for RouteSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut parts = vec![self.destination_cidr()];
        if let Some(gw) = self.gateway {
            parts.push("via".to_string());
            parts.push(gw.to_string());
        }
        if let Some(dev) = &self.dev {
            parts.push("dev".to_string());
            parts.push(dev.clone());
        }
        if let Some(proto) = self.proto {
            parts.push("proto".to_string());
            parts.push(proto_name(proto).to_string());
        }
        if let Some(src) = self.pref_src {
            parts.push("src".to_string());
            parts.push(src.to_string());
        }
        if let Some(metric) = self.metric {
            parts.push("metric".to_string());
            parts.push(metric.to_string());
        }
        if let Some(scope) = self.scope {
            parts.push("scope".to_string());
            parts.push(scope_name(scope).to_string());
        }
        if let Some(table) = self.table {
            parts.push("table".to_string());
            parts.push(table.to_string());
        }
        write!(f, "{}", parts.join(" "))
    }
}

fn unspecified(v6: bool) -> IpAddr {
    if v6 {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    } else {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    }
}

pub(super) fn normalize_destination(addr: IpAddr, prefix: u8) -> IpAddr {
    match addr {
        IpAddr::V4(v4) => {
            if prefix == 0 {
                IpAddr::V4(Ipv4Addr::UNSPECIFIED)
            } else {
                let mask = u32::MAX.checked_shl(32 - prefix as u32).unwrap_or(0);
                IpAddr::V4(Ipv4Addr::from(u32::from(v4) & mask))
            }
        }
        IpAddr::V6(v6) => {
            if prefix == 0 {
                IpAddr::V6(Ipv6Addr::UNSPECIFIED)
            } else {
                let mask = u128::MAX.checked_shl(128 - prefix as u32).unwrap_or(0);
                IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask))
            }
        }
    }
}

pub(super) fn proto_name(proto: u8) -> &'static str {
    match proto {
        RTPROT_UNSPEC => "unspec",
        RTPROT_KERNEL => "kernel",
        RTPROT_BOOT => "boot",
        RTPROT_STATIC => "static",
        RTPROT_DHCP => "dhcp",
        9 => "ra",
        11 => "zebra",
        12 => "bird",
        13 => "dnrouted",
        14 => "xorp",
        15 => "ntk",
        17 => "mrouted",
        18 => "keepalived",
        42 => "babel",
        186 => "bgp",
        187 => "isis",
        188 => "ospf",
        189 => "rip",
        192 => "eigrp",
        _ => "boot",
    }
}

pub(super) fn parse_proto_name(name: &str) -> Option<u8> {
    match name {
        "unspec" => Some(RTPROT_UNSPEC),
        "kernel" => Some(RTPROT_KERNEL),
        "boot" => Some(RTPROT_BOOT),
        "static" => Some(RTPROT_STATIC),
        "dhcp" => Some(RTPROT_DHCP),
        "ra" => Some(9),
        "zebra" => Some(11),
        "bird" => Some(12),
        "dnrouted" => Some(13),
        "xorp" => Some(14),
        "ntk" => Some(15),
        "mrouted" => Some(17),
        "keepalived" => Some(18),
        "babel" => Some(42),
        "bgp" => Some(186),
        "isis" => Some(187),
        "ospf" => Some(188),
        "rip" => Some(189),
        "eigrp" => Some(192),
        _ => name.parse().ok(),
    }
}

pub(super) fn scope_name(scope: u8) -> &'static str {
    match scope {
        RT_SCOPE_UNIVERSE => "universe",
        RT_SCOPE_LINK => "link",
        RT_SCOPE_HOST => "host",
        RT_SCOPE_NOWHERE => "nowhere",
        200 => "site",
        _ => "universe",
    }
}

pub(super) fn parse_scope_name(name: &str) -> Option<u8> {
    match name {
        "global" | "universe" => Some(RT_SCOPE_UNIVERSE),
        "site" => Some(200),
        "link" => Some(RT_SCOPE_LINK),
        "host" => Some(RT_SCOPE_HOST),
        "nowhere" => Some(RT_SCOPE_NOWHERE),
        _ => name.parse().ok(),
    }
}

impl RouteSpec {
    pub(super) fn default_v4() -> Self {
        Self {
            v6: false,
            destination: unspecified(false),
            prefix: 0,
            gateway: None,
            dev: None,
            table: None,
            metric: None,
            pref_src: None,
            proto: None,
            scope: None,
        }
    }

    pub(super) fn default_v6() -> Self {
        let mut r = Self::default_v4();
        r.v6 = true;
        r.destination = unspecified(true);
        r
    }

    pub(super) fn default_for(v6: bool) -> Self {
        if v6 {
            Self::default_v6()
        } else {
            Self::default_v4()
        }
    }

    pub(super) fn from_prefix(v6: bool, prefix: &str) -> Result<Self, String> {
        let prefix = prefix.trim();
        if prefix == "default" {
            return Ok(Self::default_for(v6));
        }
        let net = AllowedIp::parse(prefix)?;
        if net.addr.is_ipv6() != v6 {
            return Err(format!(
                "route address family mismatch for {prefix:?} (expected IPv{})",
                if v6 { 6 } else { 4 }
            ));
        }
        Ok(Self {
            v6,
            destination: normalize_destination(net.addr, net.prefix),
            prefix: net.prefix,
            gateway: None,
            dev: None,
            table: None,
            metric: None,
            pref_src: None,
            proto: None,
            scope: None,
        })
    }

    pub(super) fn prefix_only(&self) -> Self {
        let mut r = Self::default_for(self.v6);
        r.destination = self.destination;
        r.prefix = self.prefix;
        r
    }

    pub(super) fn with_dev(v6: bool, dev: &str) -> Self {
        let mut r = Self::default_for(v6);
        r.dev = Some(dev.to_string());
        r
    }

    pub(super) fn destination_cidr(&self) -> String {
        if self.prefix == 0 {
            "default".to_string()
        } else {
            format!("{}/{}", self.destination, self.prefix)
        }
    }

    pub(super) fn same_destination(&self, other: &Self) -> bool {
        self.v6 == other.v6 && self.prefix == other.prefix && self.destination == other.destination
    }

    /// CLI arguments for `ip route add|replace|del ...` including the family
    /// selector. Used by the CLI backend and fake-backend compatibility layer.
    pub(super) fn cli_route_args(&self, action: &str) -> Vec<String> {
        let mut args = Vec::new();
        if self.v6 {
            args.push("-6".to_string());
        }
        args.push("route".to_string());
        args.push(action.to_string());
        args.push(self.destination_cidr());
        if let Some(gw) = self.gateway {
            args.push("via".to_string());
            args.push(gw.to_string());
        }
        if let Some(dev) = &self.dev {
            args.push("dev".to_string());
            args.push(dev.clone());
        }
        if let Some(proto) = self.proto {
            args.push("proto".to_string());
            args.push(proto_name(proto).to_string());
        }
        if let Some(src) = self.pref_src {
            args.push("src".to_string());
            args.push(src.to_string());
        }
        if let Some(metric) = self.metric {
            args.push("metric".to_string());
            args.push(metric.to_string());
        }
        if let Some(scope) = self.scope {
            args.push("scope".to_string());
            args.push(scope_name(scope).to_string());
        }
        if let Some(table) = self.table {
            args.push("table".to_string());
            args.push(table.to_string());
        }
        args
    }

    /// Parse one line of `ip [-4|-6] route show`/`show default` output.
    pub(super) fn parse_ip_route_line(v6: bool, line: &str) -> Result<Self, String> {
        let toks: Vec<&str> = line.split_whitespace().collect();
        let Some(first) = toks.first().copied() else {
            return Err("empty route line".to_string());
        };
        let mut route = Self::from_prefix(v6, first)?;
        let mut i = 1usize;
        while i < toks.len() {
            match toks[i] {
                "via" => {
                    let v = toks.get(i + 1).ok_or("route via missing value")?;
                    let ip: IpAddr = v.parse().map_err(|_| format!("bad route via {v:?}"))?;
                    if ip.is_ipv6() != v6 {
                        return Err(format!("route via family mismatch {v:?}"));
                    }
                    route.gateway = Some(ip);
                    i += 2;
                }
                "dev" => {
                    let v = toks.get(i + 1).ok_or("route dev missing value")?;
                    route.dev = Some(v.to_string());
                    i += 2;
                }
                "proto" => {
                    let v = toks.get(i + 1).ok_or("route proto missing value")?;
                    if let Some(p) = parse_proto_name(v) {
                        route.proto = normalize_proto(p);
                    }
                    i += 2;
                }
                "src" => {
                    let v = toks.get(i + 1).ok_or("route src missing value")?;
                    let ip: IpAddr = v.parse().map_err(|_| format!("bad route src {v:?}"))?;
                    route.pref_src = Some(ip);
                    i += 2;
                }
                "metric" => {
                    let v = toks.get(i + 1).ok_or("route metric missing value")?;
                    route.metric = Some(v.parse().map_err(|_| format!("bad route metric {v:?}"))?);
                    i += 2;
                }
                "scope" => {
                    let v = toks.get(i + 1).ok_or("route scope missing value")?;
                    if let Some(s) = parse_scope_name(v) {
                        route.scope = normalize_scope(s);
                    }
                    i += 2;
                }
                "table" => {
                    let v = toks.get(i + 1).ok_or("route table missing value")?;
                    if *v == "main" {
                        route.table = None;
                    } else if let Ok(t) = v.parse::<u32>() {
                        route.table = normalize_table(t);
                    }
                    i += 2;
                }
                "pref" | "expires" | "hoplimit" | "mtu" | "advmss" | "initcwnd" | "initrwnd"
                | "rto_min" | "quickack" | "weight" | "realm" | "error" => {
                    // Ignore advisory output attributes we do not restore.
                    i += 2;
                }
                _ => {
                    // Unknown token: skip it (and its argument if it looks like a flag).
                    i += 1;
                }
            }
        }
        Ok(route)
    }

    pub(super) fn encode(&self) -> String {
        format!(
            "v6={};dst={};prefix={};via={};dev={};table={};metric={};src={};proto={};scope={}",
            self.v6 as u8,
            self.destination,
            self.prefix,
            self.gateway.map(|g| g.to_string()).unwrap_or_default(),
            self.dev.as_deref().unwrap_or(""),
            self.table.map(|v| v.to_string()).unwrap_or_default(),
            self.metric.map(|v| v.to_string()).unwrap_or_default(),
            self.pref_src.map(|v| v.to_string()).unwrap_or_default(),
            self.proto.map(|v| v.to_string()).unwrap_or_default(),
            self.scope.map(|v| v.to_string()).unwrap_or_default(),
        )
    }

    pub(super) fn parse_encoded(text: &str) -> Result<Self, String> {
        let mut route = Self::default_v4();
        let mut saw_v6 = false;
        let mut dst: Option<IpAddr> = None;
        for part in text.split(';') {
            if part.trim().is_empty() {
                continue;
            }
            let Some((k, v)) = part.split_once('=') else {
                return Err(format!("malformed encoded route field {part:?}"));
            };
            match k.trim() {
                "v6" => {
                    route.v6 = match v.trim() {
                        "0" => false,
                        "1" => true,
                        other => return Err(format!("bad route v6 flag {other:?}")),
                    };
                    saw_v6 = true;
                }
                "dst" if !v.trim().is_empty() => {
                    dst = Some(
                        v.trim()
                            .parse()
                            .map_err(|_| format!("bad route dst {v:?}"))?,
                    );
                }
                "prefix" => {
                    route.prefix = v
                        .trim()
                        .parse()
                        .map_err(|_| format!("bad route prefix {v:?}"))?;
                }
                "via" if !v.trim().is_empty() => {
                    route.gateway = Some(
                        v.trim()
                            .parse()
                            .map_err(|_| format!("bad route via {v:?}"))?,
                    );
                }
                "dev" if !v.trim().is_empty() => {
                    route.dev = Some(v.trim().to_string());
                }
                "table" if !v.trim().is_empty() => {
                    route.table = normalize_table(
                        v.trim()
                            .parse()
                            .map_err(|_| format!("bad route table {v:?}"))?,
                    );
                }
                "metric" if !v.trim().is_empty() => {
                    route.metric = Some(
                        v.trim()
                            .parse()
                            .map_err(|_| format!("bad route metric {v:?}"))?,
                    );
                }
                "src" if !v.trim().is_empty() => {
                    route.pref_src = Some(
                        v.trim()
                            .parse()
                            .map_err(|_| format!("bad route src {v:?}"))?,
                    );
                }
                "proto" if !v.trim().is_empty() => {
                    route.proto = normalize_proto(
                        v.trim()
                            .parse()
                            .map_err(|_| format!("bad route proto {v:?}"))?,
                    );
                }
                "scope" if !v.trim().is_empty() => {
                    route.scope = normalize_scope(
                        v.trim()
                            .parse()
                            .map_err(|_| format!("bad route scope {v:?}"))?,
                    );
                }
                _ => {}
            }
        }
        if !saw_v6 {
            return Err("encoded route missing v6 field".to_string());
        }
        let max = if route.v6 { 128 } else { 32 };
        if route.prefix > max {
            return Err(format!("route prefix {} out of range", route.prefix));
        }
        let destination = dst.unwrap_or_else(|| unspecified(route.v6));
        if destination.is_ipv6() != route.v6 {
            return Err("route destination family mismatch".to_string());
        }
        if let Some(gw) = route.gateway {
            if gw.is_ipv6() != route.v6 {
                return Err("route gateway family mismatch".to_string());
            }
        }
        route.destination = normalize_destination(destination, route.prefix);
        Ok(route)
    }

    pub(super) fn encode_list(routes: &[RouteSpec]) -> String {
        routes
            .iter()
            .map(RouteSpec::encode)
            .collect::<Vec<_>>()
            .join("|")
    }

    pub(super) fn parse_encoded_list(text: &str) -> Result<Vec<RouteSpec>, String> {
        if text.trim().is_empty() {
            return Ok(Vec::new());
        }
        text.split('|')
            .filter(|s| !s.trim().is_empty())
            .map(RouteSpec::parse_encoded)
            .collect()
    }
}

/// Normalize protocol: `boot`/`unspec` are implicit in `ip route show` and
/// omitted when rendering/state; other protocols are preserved.
pub(super) fn normalize_proto(proto: u8) -> Option<u8> {
    if proto == RTPROT_UNSPEC || proto == RTPROT_BOOT {
        None
    } else {
        Some(proto)
    }
}

pub(super) fn normalize_scope(scope: u8) -> Option<u8> {
    if scope == RT_SCOPE_UNIVERSE {
        None
    } else {
        Some(scope)
    }
}

pub(super) fn normalize_table(table: u32) -> Option<u32> {
    if table == 0 || table == 254 {
        None
    } else {
        Some(table)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_spec_roundtrip_and_cli_args() {
        let mut r = RouteSpec::from_prefix(false, "198.51.100.1/32").unwrap();
        r.gateway = Some("192.0.2.1".parse().unwrap());
        r.dev = Some("eth0".to_string());
        assert_eq!(
            r.cli_route_args("add").join(" "),
            "route add 198.51.100.1/32 via 192.0.2.1 dev eth0"
        );
        let decoded = RouteSpec::parse_encoded(&r.encode()).unwrap();
        assert_eq!(decoded, r);
        let mut v6 = RouteSpec::from_prefix(true, "2001:db8::1/128").unwrap();
        v6.gateway = Some("fe80::1".parse().unwrap());
        assert_eq!(
            v6.cli_route_args("del").join(" "),
            "-6 route del 2001:db8::1/128 via fe80::1"
        );
        assert_eq!(RouteSpec::parse_encoded(&v6.encode()).unwrap(), v6);
    }

    #[test]
    fn route_line_parsing_and_normalization() {
        let r = RouteSpec::parse_ip_route_line(
            false,
            "default via 192.0.2.1 dev eth0 proto dhcp src 192.0.2.10 metric 100",
        )
        .unwrap();
        assert_eq!(r.destination_cidr(), "default");
        assert_eq!(r.gateway, Some("192.0.2.1".parse().unwrap()));
        assert_eq!(r.dev.as_deref(), Some("eth0"));
        assert_eq!(r.proto, Some(RTPROT_DHCP));
        assert_eq!(r.pref_src, Some("192.0.2.10".parse().unwrap()));
        assert_eq!(r.metric, Some(100));
        let simple =
            RouteSpec::parse_ip_route_line(false, "default via 192.0.2.1 dev eth0").unwrap();
        assert_eq!(simple.proto, None);
        let v6 = RouteSpec::parse_ip_route_line(
            true,
            "default via fe80::1 dev eth0 proto ra metric 1024 pref medium",
        )
        .unwrap();
        assert_eq!(v6.metric, Some(1024));
        assert_eq!(v6.proto, Some(9));
    }

    #[test]
    fn legacy_route_inputs_are_normalized() {
        let r = RouteSpec::parse_ip_route_line(false, "10.1.2.3/24 dev eth0").unwrap();
        assert_eq!(r.destination_cidr(), "10.1.2.0/24");
        let list = RouteSpec::parse_encoded_list(&format!(
            "{}|{}",
            r.encode(),
            RouteSpec::default_v6().encode()
        ))
        .unwrap();
        assert_eq!(list.len(), 2);
        assert!(list[1].v6);
    }
}

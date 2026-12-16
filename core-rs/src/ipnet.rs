//! AllowedIPs (CIDR) parsing and matching, IPv4 and IPv6.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// IPv4 or IPv6 network prefix used for WireGuard AllowedIPs.
pub struct AllowedIp {
    /// IP address of the prefix.
    pub addr: IpAddr,
    /// Prefix length in bits.
    pub prefix: u8,
}

impl AllowedIp {
    /// Create/validate an IP prefix.
    pub fn new(addr: IpAddr, prefix: u8) -> Result<Self, String> {
        let max = match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix > max {
            return Err(format!("prefix {} too large for {}", prefix, addr));
        }
        Ok(Self { addr, prefix })
    }

    /// Parse an IPv4/IPv6 CIDR or address.
    pub fn parse(s: &str) -> Result<Self, String> {
        let s = s.trim();
        let (ip_str, prefix) = match s.split_once('/') {
            Some((ip, p)) => {
                let prefix: u8 = p.parse().map_err(|_| format!("invalid prefix in {s:?}"))?;
                (ip, prefix)
            }
            None => {
                let ip: IpAddr = s.parse().map_err(|_| format!("invalid IP in {s:?}"))?;
                let prefix = if ip.is_ipv4() { 32 } else { 128 };
                (s, prefix)
            }
        };
        let addr: IpAddr = ip_str.parse().map_err(|_| format!("invalid IP in {s:?}"))?;
        Self::new(addr, prefix)
    }

    /// Return whether an IP address falls within this prefix.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                prefix_match(&net.octets(), &ip.octets(), self.prefix)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                prefix_match(&net.octets(), &ip.octets(), self.prefix)
            }
            _ => false,
        }
    }
}

fn prefix_match(a: &[u8], b: &[u8], prefix: u8) -> bool {
    let full_bytes = (prefix / 8) as usize;
    let rem_bits = prefix % 8;
    if a[..full_bytes] != b[..full_bytes] {
        return false;
    }
    if rem_bits > 0 {
        let mask = 0xFFu8 << (8 - rem_bits);
        if (a[full_bytes] & mask) != (b[full_bytes] & mask) {
            return false;
        }
    }
    true
}

impl fmt::Display for AllowedIp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

impl FromStr for AllowedIp {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

const TRIE_NONE: u32 = u32::MAX;

#[derive(Clone, Copy)]
struct TrieNode {
    child: [u32; 2],
    peer: u32,
}

#[derive(Clone)]
struct Trie {
    nodes: Vec<TrieNode>,
    free: Vec<u32>,
}

impl Trie {
    fn new() -> Self {
        Self {
            nodes: vec![TrieNode {
                child: [TRIE_NONE; 2],
                peer: TRIE_NONE,
            }],
            free: Vec::new(),
        }
    }

    fn alloc_node(&mut self) -> u32 {
        let node = TrieNode {
            child: [TRIE_NONE; 2],
            peer: TRIE_NONE,
        };
        if let Some(idx) = self.free.pop() {
            self.nodes[idx as usize] = node;
            idx
        } else {
            let idx = self.nodes.len() as u32;
            self.nodes.push(node);
            idx
        }
    }

    fn insert(&mut self, octets: &[u8], prefix: u8, peer: usize) {
        let mut cur = 0usize;
        for bit_idx in 0..prefix as usize {
            let byte = octets[bit_idx / 8];
            let bit = ((byte >> (7 - (bit_idx % 8))) & 1) as usize;
            let next = self.nodes[cur].child[bit];
            if next == TRIE_NONE {
                let new_idx = self.alloc_node();
                self.nodes[cur].child[bit] = new_idx;
                cur = new_idx as usize;
            } else {
                cur = next as usize;
            }
        }
        self.nodes[cur].peer = peer as u32;
    }

    fn remove(&mut self, octets: &[u8], prefix: u8, peer: usize) {
        let mut cur = 0usize;
        let mut path: Vec<(usize, usize, u32)> = Vec::with_capacity(prefix as usize);
        for bit_idx in 0..prefix as usize {
            let byte = octets[bit_idx / 8];
            let bit = ((byte >> (7 - (bit_idx % 8))) & 1) as usize;
            let next = self.nodes[cur].child[bit];
            if next == TRIE_NONE {
                return;
            }
            path.push((cur, bit, next));
            cur = next as usize;
        }
        if self.nodes[cur].peer != peer as u32 {
            return;
        }
        self.nodes[cur].peer = TRIE_NONE;
        // Detach and recycle branches that no longer serve any prefix/peer so
        // dynamic UAPI route churn cannot grow memory without bound.
        while let Some((parent, bit, child)) = path.pop() {
            let node = &self.nodes[child as usize];
            if node.peer != TRIE_NONE || node.child[0] != TRIE_NONE || node.child[1] != TRIE_NONE {
                break;
            }
            self.nodes[parent].child[bit] = TRIE_NONE;
            self.nodes[child as usize] = TrieNode {
                child: [TRIE_NONE; 2],
                peer: TRIE_NONE,
            };
            self.free.push(child);
        }
    }

    fn get(&self, octets: &[u8], prefix: u8) -> Option<usize> {
        let mut cur = 0usize;
        for bit_idx in 0..prefix as usize {
            let byte = octets[bit_idx / 8];
            let bit = ((byte >> (7 - (bit_idx % 8))) & 1) as usize;
            let next = self.nodes[cur].child[bit];
            if next == TRIE_NONE {
                return None;
            }
            cur = next as usize;
        }
        let p = self.nodes[cur].peer;
        if p == TRIE_NONE {
            None
        } else {
            Some(p as usize)
        }
    }

    fn lookup(&self, octets: &[u8], max_bits: usize) -> Option<usize> {
        let mut cur = 0usize;
        let mut best = if self.nodes[0].peer != TRIE_NONE {
            Some(self.nodes[0].peer as usize)
        } else {
            None
        };
        for bit_idx in 0..max_bits {
            let byte = octets[bit_idx / 8];
            let bit = ((byte >> (7 - (bit_idx % 8))) & 1) as usize;
            let next = self.nodes[cur].child[bit];
            if next == TRIE_NONE {
                break;
            }
            cur = next as usize;
            let p = self.nodes[cur].peer;
            if p != TRIE_NONE {
                best = Some(p as usize);
            }
        }
        best
    }
}

/// Longest-prefix routing table for AllowedIPs (IPv4 and IPv6).
#[derive(Clone)]
pub struct RouteTable {
    v4: Trie,
    v6: Trie,
}

impl Default for RouteTable {
    fn default() -> Self {
        Self::new()
    }
}

impl RouteTable {
    /// Create/validate an IP prefix.
    pub fn new() -> Self {
        Self {
            v4: Trie::new(),
            v6: Trie::new(),
        }
    }

    /// Insert a prefix-to-peer mapping in the LPM route table.
    pub fn insert(&mut self, net: &AllowedIp, peer: usize) {
        match net.addr {
            IpAddr::V4(a) => self.v4.insert(&a.octets(), net.prefix, peer),
            IpAddr::V6(a) => self.v6.insert(&a.octets(), net.prefix, peer),
        }
    }

    /// Remove a prefix mapping owned by the given peer.
    pub fn remove(&mut self, net: &AllowedIp, peer: usize) {
        match net.addr {
            IpAddr::V4(a) => self.v4.remove(&a.octets(), net.prefix, peer),
            IpAddr::V6(a) => self.v6.remove(&a.octets(), net.prefix, peer),
        }
    }

    /// Parse and insert a CIDR mapping.
    pub fn insert_cidr(&mut self, cidr: &str, peer: usize) -> Result<(), String> {
        let net = AllowedIp::parse(cidr)?;
        self.insert(&net, peer);
        Ok(())
    }

    /// Return the peer currently owning exactly this prefix (not LPM).
    pub fn prefix_owner(&self, net: &AllowedIp) -> Option<usize> {
        match net.addr {
            IpAddr::V4(a) => self.v4.get(&a.octets(), net.prefix),
            IpAddr::V6(a) => self.v6.get(&a.octets(), net.prefix),
        }
    }

    /// Find the peer owning the longest matching prefix for an IP.
    pub fn lookup(&self, ip: IpAddr) -> Option<usize> {
        match ip {
            IpAddr::V4(a) => self.v4.lookup(&a.octets(), 32),
            IpAddr::V6(a) => self.v6.lookup(&a.octets(), 128),
        }
    }
}

/// Return the default IPv4 address.
pub fn default_v4() -> Ipv4Addr {
    Ipv4Addr::UNSPECIFIED
}

/// Return the default IPv6 address.
pub fn default_v6() -> Ipv6Addr {
    Ipv6Addr::UNSPECIFIED
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_match() {
        let a = AllowedIp::parse("10.0.0.0/24").unwrap();
        assert!(a.contains("10.0.0.1".parse().unwrap()));
        assert!(a.contains("10.0.0.255".parse().unwrap()));
        assert!(!a.contains("10.0.1.0".parse().unwrap()));
        let b = AllowedIp::parse("10.0.0.0/0").unwrap();
        assert!(b.contains("1.2.3.4".parse().unwrap()));
        let c = AllowedIp::parse("fd00::/8").unwrap();
        assert!(c.contains("fd12::1".parse().unwrap()));
        assert!(!c.contains("fe80::1".parse().unwrap()));
        let d = AllowedIp::parse("192.168.1.7").unwrap();
        assert_eq!(d.prefix, 32);
        assert!(d.contains("192.168.1.7".parse().unwrap()));
        assert!(!d.contains("192.168.1.8".parse().unwrap()));
        assert!(AllowedIp::parse("10.0.0.0/33").is_err());
        assert!(AllowedIp::parse("garbage").is_err());
    }

    #[test]
    fn prefix_partial_byte() {
        let a = AllowedIp::parse("10.0.0.0/25").unwrap();
        assert!(a.contains("10.0.0.127".parse().unwrap()));
        assert!(!a.contains("10.0.0.128".parse().unwrap()));
        let b = AllowedIp::parse("2001:db8::/33").unwrap();
        assert!(b.contains("2001:db8:7fff::1".parse().unwrap()));
        assert!(!b.contains("2001:db8:8000::1".parse().unwrap()));
    }

    #[test]
    fn route_table_longest_prefix_ipv4_and_ipv6() {
        let mut rt = RouteTable::new();
        rt.insert_cidr("0.0.0.0/0", 10).unwrap();
        rt.insert_cidr("10.0.0.0/8", 0).unwrap();
        rt.insert_cidr("10.1.0.0/16", 1).unwrap();
        rt.insert_cidr("10.1.2.3/32", 2).unwrap();
        assert_eq!(rt.lookup("8.8.8.8".parse().unwrap()), Some(10));
        assert_eq!(rt.lookup("10.2.3.4".parse().unwrap()), Some(0));
        assert_eq!(rt.lookup("10.1.9.9".parse().unwrap()), Some(1));
        assert_eq!(rt.lookup("10.1.2.3".parse().unwrap()), Some(2));
        assert_eq!(rt.lookup("10.1.2.4".parse().unwrap()), Some(1));
        rt.insert_cidr("fd00::/16", 3).unwrap();
        rt.insert_cidr("fd00:1::/32", 4).unwrap();
        assert_eq!(rt.lookup("fd00:2::1".parse().unwrap()), Some(3));
        assert_eq!(rt.lookup("fd00:1::1".parse().unwrap()), Some(4));
        assert_eq!(rt.lookup("2001:db8::1".parse().unwrap()), None);
        let net = AllowedIp::parse("10.1.2.3/32").unwrap();
        rt.remove(&net, 2);
        assert_eq!(rt.lookup("10.1.2.3".parse().unwrap()), Some(1));
    }

    #[test]
    fn route_table_recycles_nodes_on_prefix_churn() {
        let mut rt = RouteTable::new();
        let insert_set = |rt: &mut RouteTable, base: u32| {
            for i in 0..2000u32 {
                let ip = Ipv4Addr::from(base + i);
                let net = AllowedIp::new(IpAddr::V4(ip), 32).unwrap();
                rt.insert(&net, (base + i) as usize);
            }
        };
        insert_set(&mut rt, 0x0a00_0000);
        let high_water = rt.v4.nodes.len();
        for i in 0..2000u32 {
            let ip = Ipv4Addr::from(0x0a00_0000 + i);
            let net = AllowedIp::new(IpAddr::V4(ip), 32).unwrap();
            rt.remove(&net, (0x0a00_0000 + i) as usize);
        }
        assert_eq!(rt.v4.free.len(), high_water - 1);
        insert_set(&mut rt, 0x0b00_0000);
        assert_eq!(rt.v4.nodes.len(), high_water);
        assert_eq!(
            rt.lookup("10.0.0.1".parse().unwrap()),
            None,
            "removed routes must not resolve"
        );
        assert_eq!(
            rt.lookup(IpAddr::V4(Ipv4Addr::from(0x0b00_0000 + 17))),
            Some((0x0b00_0000 + 17) as usize)
        );
    }

    #[test]
    fn route_table_large_peer_set_is_fast_and_correct() {
        let mut rt = RouteTable::new();
        let count = 100_000u32;
        for i in 0..count {
            let ip = Ipv4Addr::from(0x0a00_0000u32 + i);
            let net = AllowedIp::new(IpAddr::V4(ip), 32).unwrap();
            rt.insert(&net, i as usize);
        }
        for i in (0..count).step_by(997) {
            let ip = Ipv4Addr::from(0x0a00_0000u32 + i);
            assert_eq!(rt.lookup(IpAddr::V4(ip)), Some(i as usize));
        }
        assert_eq!(rt.lookup("10.200.200.200".parse().unwrap()), None);
    }
}

//! Synchronous rtnetlink backend for link, address and route operations.
//!
//! Uses `netlink-packet-route`/`netlink-packet-core` packet types over a
//! `netlink-sys` NETLINK_ROUTE socket. nftables, resolvectl and filesystem
//! operations are delegated to the CLI/system backend.

use super::backend::{NetworkBackend, SystemBackend};
use super::route::{
    normalize_destination, normalize_proto, normalize_scope, normalize_table, RouteSpec,
    RTPROT_BOOT, RTPROT_UNSPEC, RT_SCOPE_LINK, RT_SCOPE_UNIVERSE,
};
use crate::ipnet::AllowedIp;
use netlink_packet_core::{
    NetlinkHeader, NetlinkMessage, NetlinkPayload, NLM_F_ACK, NLM_F_CREATE, NLM_F_DUMP, NLM_F_EXCL,
    NLM_F_REPLACE, NLM_F_REQUEST,
};
use netlink_packet_route::address::{
    AddressAttribute, AddressHeader, AddressMessage, AddressScope,
};
use netlink_packet_route::link::{LinkAttribute, LinkFlag, LinkHeader, LinkMessage};
use netlink_packet_route::route::{
    RouteAddress, RouteAttribute, RouteHeader, RouteMessage, RouteProtocol, RouteScope, RouteType,
};
use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};
use netlink_sys::{protocols::NETLINK_ROUTE, Socket};
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

const NETLINK_TIMEOUT: Duration = Duration::from_secs(10);
const NETLINK_RECV_BUF: usize = 64 * 1024;
const RT_TABLE_MAIN: u8 = 254;

fn family(v6: bool) -> AddressFamily {
    if v6 {
        AddressFamily::Inet6
    } else {
        AddressFamily::Inet
    }
}

fn wait_readable(sock: &Socket, deadline: Instant) -> Result<(), String> {
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("netlink request timed out".to_string());
        }
        let timeout_ms = remaining.as_millis().min(i32::MAX as u128) as i32;
        let mut pfd = libc::pollfd {
            fd: sock.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        if rc > 0 {
            return Ok(());
        }
        if rc == 0 {
            return Err("netlink request timed out".to_string());
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(format!("netlink poll: {err}"));
    }
}

struct NetlinkClient {
    socket: Socket,
    next_seq: u32,
}

impl NetlinkClient {
    fn new() -> Result<Self, String> {
        let mut socket = Socket::new(NETLINK_ROUTE).map_err(|e| format!("netlink socket: {e}"))?;
        socket
            .bind_auto()
            .map_err(|e| format!("netlink bind: {e}"))?;
        socket
            .set_non_blocking(true)
            .map_err(|e| format!("netlink nonblocking: {e}"))?;
        Ok(Self {
            socket,
            next_seq: 1,
        })
    }

    fn request(
        &mut self,
        message: RouteNetlinkMessage,
        flags: u16,
    ) -> Result<Vec<RouteNetlinkMessage>, String> {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1).max(1);
        let flags = flags | NLM_F_REQUEST;
        let is_dump = flags & NLM_F_DUMP == NLM_F_DUMP;
        let mut header = NetlinkHeader::default();
        header.sequence_number = seq;
        header.flags = flags;
        let mut packet = NetlinkMessage::new(header, message.into());
        packet.finalize();
        let mut send_buf = vec![0u8; packet.buffer_len()];
        packet.serialize(&mut send_buf);
        let sent = self
            .socket
            .send(&send_buf, 0)
            .map_err(|e| format!("netlink send: {e}"))?;
        if sent != send_buf.len() {
            return Err(format!(
                "netlink short send: {sent} of {} bytes",
                send_buf.len()
            ));
        }
        let deadline = Instant::now() + NETLINK_TIMEOUT;
        let mut replies = Vec::new();
        let mut recv_buf = vec![0u8; NETLINK_RECV_BUF];
        loop {
            wait_readable(&self.socket, deadline)?;
            let datagram_len = loop {
                match self.socket.recv_from(&mut &mut recv_buf[..], 0) {
                    Ok((n, _)) => break n,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(format!("netlink recv: {e}")),
                }
            };
            let mut offset = 0usize;
            while offset + 16 <= datagram_len {
                let length = u32::from_ne_bytes(
                    recv_buf[offset..offset + 4]
                        .try_into()
                        .map_err(|_| "malformed netlink length".to_string())?,
                ) as usize;
                if length < 16 || offset + length > datagram_len {
                    return Err("malformed netlink response length".to_string());
                }
                let bytes = &recv_buf[offset..offset + length];
                let parsed = NetlinkMessage::<RouteNetlinkMessage>::deserialize(bytes)
                    .map_err(|e| format!("netlink decode: {e}"))?;
                let aligned = (length + 3) & !3;
                offset = offset.saturating_add(aligned);
                if parsed.header.sequence_number != 0 && parsed.header.sequence_number != seq {
                    continue;
                }
                match parsed.payload {
                    NetlinkPayload::Error(err) => {
                        if err.raw_code() == 0 {
                            return Ok(replies);
                        }
                        return Err(format!("netlink error: {}", err.to_io()));
                    }
                    NetlinkPayload::Done(_) => return Ok(replies),
                    NetlinkPayload::InnerMessage(inner) => {
                        replies.push(inner);
                        if !is_dump {
                            // Non-dump requests also carry NLM_F_ACK; keep
                            // reading until the ACK/error arrives.
                            continue;
                        }
                    }
                    NetlinkPayload::Noop => {}
                    NetlinkPayload::Overrun(_) => {
                        return Err("netlink response overrun".to_string());
                    }
                    _ => return Err("unsupported netlink payload".to_string()),
                }
            }
        }
    }

    fn dump_links(&mut self) -> Result<Vec<LinkMessage>, String> {
        let request = RouteNetlinkMessage::GetLink(LinkMessage::default());
        let replies = self.request(request, NLM_F_DUMP)?;
        let mut links = Vec::new();
        for reply in replies {
            match reply {
                RouteNetlinkMessage::NewLink(link) | RouteNetlinkMessage::GetLink(link) => {
                    links.push(link);
                }
                _ => {}
            }
        }
        Ok(links)
    }

    fn lookup_ifindex(&mut self, dev: &str) -> Result<u32, String> {
        for link in self.dump_links()? {
            if link
                .attributes
                .iter()
                .any(|attr| matches!(attr, LinkAttribute::IfName(name) if name == dev))
            {
                return Ok(link.header.index);
            }
        }
        Err(format!("netlink link {dev:?}: not found"))
    }

    fn link_indices(&mut self) -> Result<HashMap<u32, String>, String> {
        let mut map = HashMap::new();
        for link in self.dump_links()? {
            if let Some(name) = link.attributes.iter().find_map(|attr| match attr {
                LinkAttribute::IfName(name) => Some(name.clone()),
                _ => None,
            }) {
                map.insert(link.header.index, name);
            }
        }
        Ok(map)
    }

    fn dump_routes(&mut self, v6: bool) -> Result<Vec<RouteMessage>, String> {
        let mut message = RouteMessage::default();
        message.header.address_family = family(v6);
        let replies = self.request(RouteNetlinkMessage::GetRoute(message), NLM_F_DUMP)?;
        let mut routes = Vec::new();
        for reply in replies {
            match reply {
                RouteNetlinkMessage::NewRoute(route) | RouteNetlinkMessage::GetRoute(route) => {
                    routes.push(route);
                }
                _ => {}
            }
        }
        Ok(routes)
    }

    fn link_set_up(&mut self, dev: &str) -> Result<(), String> {
        let index = self.lookup_ifindex(dev)?;
        let header = LinkHeader {
            index,
            flags: vec![LinkFlag::Up],
            change_mask: vec![LinkFlag::Up],
            ..Default::default()
        };
        let mut link = LinkMessage::default();
        link.header = header;
        let message = RouteNetlinkMessage::NewLink(link);
        self.request(message, NLM_F_ACK)?;
        Ok(())
    }

    fn link_set_mtu(&mut self, dev: &str, mtu: u32) -> Result<(), String> {
        let index = self.lookup_ifindex(dev)?;
        let header = LinkHeader {
            index,
            ..Default::default()
        };
        let mut link = LinkMessage::default();
        link.header = header;
        link.attributes = vec![LinkAttribute::Mtu(mtu)];
        let message = RouteNetlinkMessage::NewLink(link);
        self.request(message, NLM_F_ACK)?;
        Ok(())
    }

    fn addr_add(&mut self, dev: &str, addr: AllowedIp) -> Result<(), String> {
        let index = self.lookup_ifindex(dev)?;
        let v6 = addr.addr.is_ipv6();
        // TUN interfaces are point-to-point (no IFF_BROADCAST); iproute2
        // omits IFA_BROADCAST for them, so match that behavior for exact
        // CLI/netlink equivalence.
        let attributes = vec![
            AddressAttribute::Local(addr.addr),
            AddressAttribute::Address(addr.addr),
        ];
        let header = AddressHeader {
            family: family(v6),
            prefix_len: addr.prefix,
            flags: Vec::new(),
            scope: AddressScope::Universe,
            index,
        };
        let mut address = AddressMessage::default();
        address.header = header;
        address.attributes = attributes;
        let message = RouteNetlinkMessage::NewAddress(address);
        self.request(message, NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL)?;
        Ok(())
    }

    fn route_add(&mut self, route: &RouteSpec, replace: bool) -> Result<(), String> {
        if route.destination.is_ipv6() != route.v6 {
            return Err("route destination family mismatch".to_string());
        }
        if let Some(gw) = route.gateway {
            if gw.is_ipv6() != route.v6 {
                return Err("route gateway family mismatch".to_string());
            }
        }
        let table = route.table.unwrap_or(RT_TABLE_MAIN as u32);
        // iproute2 defaults gateway-less device routes to scope link.
        let scope = route.scope.unwrap_or_else(|| {
            if route.gateway.is_none() && route.dev.is_some() {
                RT_SCOPE_LINK
            } else {
                RT_SCOPE_UNIVERSE
            }
        });
        let header = RouteHeader {
            address_family: family(route.v6),
            destination_prefix_length: route.prefix,
            table: if table <= u8::MAX as u32 {
                table as u8
            } else {
                0
            },
            protocol: RouteProtocol::from(route.proto.unwrap_or(RTPROT_BOOT)),
            scope: RouteScope::from(scope),
            kind: RouteType::Unicast,
            ..Default::default()
        };
        let mut attributes = Vec::new();
        if route.prefix > 0 {
            attributes.push(RouteAttribute::Destination(ip_to_route_address(
                route.destination,
            )));
        }
        if let Some(gw) = route.gateway {
            attributes.push(RouteAttribute::Gateway(ip_to_route_address(gw)));
        }
        if let Some(dev) = &route.dev {
            let index = self.lookup_ifindex(dev)?;
            attributes.push(RouteAttribute::Oif(index));
        }
        if table > u8::MAX as u32 {
            attributes.push(RouteAttribute::Table(table));
        }
        if let Some(metric) = route.metric {
            attributes.push(RouteAttribute::Priority(metric));
        }
        if let Some(src) = route.pref_src {
            attributes.push(RouteAttribute::PrefSource(ip_to_route_address(src)));
        }
        let mut message = RouteMessage::default();
        message.header = header;
        message.attributes = attributes;
        let message = RouteNetlinkMessage::NewRoute(message);
        let mut flags = NLM_F_ACK | NLM_F_CREATE;
        if replace {
            flags |= NLM_F_REPLACE;
        } else {
            flags |= NLM_F_EXCL;
        }
        self.request(message, flags)?;
        Ok(())
    }

    fn route_del(&mut self, route: &RouteSpec) -> Result<(), String> {
        let table = route.table.unwrap_or(RT_TABLE_MAIN as u32);
        let scope = route.scope.unwrap_or_else(|| {
            if route.gateway.is_none() && route.dev.is_some() {
                RT_SCOPE_LINK
            } else {
                RT_SCOPE_UNIVERSE
            }
        });
        // Protocol 0 (unspec) matches regardless of how the route was added.
        let header = RouteHeader {
            address_family: family(route.v6),
            destination_prefix_length: route.prefix,
            table: if table <= u8::MAX as u32 {
                table as u8
            } else {
                0
            },
            protocol: RouteProtocol::from(RTPROT_UNSPEC),
            scope: RouteScope::from(scope),
            kind: RouteType::Unicast,
            ..Default::default()
        };
        let mut attributes = Vec::new();
        if route.prefix > 0 {
            attributes.push(RouteAttribute::Destination(ip_to_route_address(
                route.destination,
            )));
        }
        if let Some(gw) = route.gateway {
            attributes.push(RouteAttribute::Gateway(ip_to_route_address(gw)));
        }
        if let Some(dev) = &route.dev {
            let index = self.lookup_ifindex(dev)?;
            attributes.push(RouteAttribute::Oif(index));
        }
        if table > u8::MAX as u32 {
            attributes.push(RouteAttribute::Table(table));
        }
        if let Some(metric) = route.metric {
            attributes.push(RouteAttribute::Priority(metric));
        }
        let mut message = RouteMessage::default();
        message.header = header;
        message.attributes = attributes;
        let message = RouteNetlinkMessage::DelRoute(message);
        self.request(message, NLM_F_ACK)?;
        Ok(())
    }

    fn route_defaults(&mut self, v6: bool) -> Result<Vec<RouteSpec>, String> {
        let links = self.link_indices()?;
        let routes = self.dump_routes(v6)?;
        let mut defaults = Vec::new();
        for msg in routes {
            let Some(route) = route_from_message(&msg, &links) else {
                continue;
            };
            if route.v6 == v6 && route.prefix == 0 && route.table.is_none() {
                defaults.push(route);
            }
        }
        Ok(defaults)
    }

    fn route_exists(&mut self, route: &RouteSpec) -> Result<bool, String> {
        let routes = self.dump_routes(route.v6)?;
        for msg in routes {
            let Some(candidate) = route_from_message(&msg, &HashMap::new()) else {
                continue;
            };
            if candidate.same_destination(route) && candidate.table == route.table {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

fn ip_to_route_address(ip: IpAddr) -> RouteAddress {
    match ip {
        IpAddr::V4(v4) => RouteAddress::Inet(v4),
        IpAddr::V6(v6) => RouteAddress::Inet6(v6),
    }
}

fn route_address_to_ip(addr: &RouteAddress) -> Option<IpAddr> {
    match addr {
        RouteAddress::Inet(v4) => Some(IpAddr::V4(*v4)),
        RouteAddress::Inet6(v6) => Some(IpAddr::V6(*v6)),
        _ => None,
    }
}

fn route_from_message(msg: &RouteMessage, links: &HashMap<u32, String>) -> Option<RouteSpec> {
    let v6 = match msg.header.address_family {
        AddressFamily::Inet => false,
        AddressFamily::Inet6 => true,
        _ => return None,
    };
    let prefix = msg.header.destination_prefix_length;
    let max = if v6 { 128 } else { 32 };
    if prefix > max {
        return None;
    }
    let mut destination = if v6 {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    } else {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    };
    let mut gateway = None;
    let mut dev = None;
    let mut table_attr = None;
    let mut metric = None;
    let mut pref_src = None;
    for attr in &msg.attributes {
        match attr {
            RouteAttribute::Destination(addr) => {
                if let Some(ip) = route_address_to_ip(addr) {
                    destination = ip;
                }
            }
            RouteAttribute::Gateway(addr) => {
                if let Some(ip) = route_address_to_ip(addr) {
                    gateway = Some(ip);
                }
            }
            RouteAttribute::Oif(index) => {
                dev = links.get(index).cloned();
            }
            RouteAttribute::Priority(value) => metric = Some(*value),
            RouteAttribute::PrefSource(addr) => {
                if let Some(ip) = route_address_to_ip(addr) {
                    pref_src = Some(ip);
                }
            }
            RouteAttribute::Table(value) => table_attr = Some(*value),
            _ => {}
        }
    }
    if prefix > 0 && destination.is_unspecified() {
        // Destination attribute is required for non-default routes.
        return None;
    }
    if destination.is_ipv6() != v6 {
        return None;
    }
    if gateway.is_some_and(|gw| gw.is_ipv6() != v6) {
        return None;
    }
    let table = table_attr.unwrap_or(msg.header.table as u32);
    Some(RouteSpec {
        v6,
        destination: normalize_destination(destination, prefix),
        prefix,
        gateway,
        dev,
        table: normalize_table(table),
        metric,
        pref_src,
        proto: normalize_proto(u8::from(msg.header.protocol)),
        scope: normalize_scope(u8::from(msg.header.scope)),
    })
}

pub(super) struct NetlinkBackend {
    cli: SystemBackend,
}

impl NetlinkBackend {
    pub(super) fn new() -> Self {
        Self { cli: SystemBackend }
    }

    pub(super) fn probe() -> Result<(), String> {
        let mut client = NetlinkClient::new()?;
        client.dump_links().map(|_| ())
    }
}

impl NetworkBackend for NetlinkBackend {
    fn link_set_up(&self, dev: &str) -> Result<(), String> {
        NetlinkClient::new()?.link_set_up(dev)
    }

    fn link_set_mtu(&self, dev: &str, mtu: u32) -> Result<(), String> {
        NetlinkClient::new()?.link_set_mtu(dev, mtu)
    }

    fn addr_add(&self, dev: &str, addr: AllowedIp) -> Result<(), String> {
        NetlinkClient::new()?.addr_add(dev, addr)
    }

    fn route_defaults(&self, v6: bool) -> Result<Vec<RouteSpec>, String> {
        NetlinkClient::new()?.route_defaults(v6)
    }

    fn route_add(&self, route: &RouteSpec, replace: bool) -> Result<(), String> {
        NetlinkClient::new()?.route_add(route, replace)
    }

    fn route_del(&self, route: &RouteSpec) -> Result<(), String> {
        NetlinkClient::new()?.route_del(route)
    }

    fn route_exists(&self, route: &RouteSpec) -> Result<bool, String> {
        NetlinkClient::new()?.route_exists(route)
    }

    fn run_cmd(&self, program: &str, args: &[&str]) -> Result<String, String> {
        self.cli.run_cmd(program, args)
    }

    fn nft_stdin(&self, script: &str) -> Result<String, String> {
        self.cli.nft_stdin(script)
    }

    fn read_file(&self, path: &str) -> Result<String, String> {
        self.cli.read_file(path)
    }

    fn write_file(&self, path: &str, contents: &str) -> Result<(), String> {
        self.cli.write_file(path, contents)
    }

    fn copy_file(&self, from: &str, to: &str) -> Result<(), String> {
        self.cli.copy_file(from, to)
    }

    fn remove_file(&self, path: &str) -> Result<(), String> {
        self.cli.remove_file(path)
    }

    fn path_exists(&self, path: &str) -> bool {
        self.cli.path_exists(path)
    }

    fn is_dir(&self, path: &str) -> bool {
        self.cli.is_dir(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip4(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn parses_netlink_route_attributes_into_structured_route() {
        let mut msg = RouteMessage::default();
        msg.header.address_family = AddressFamily::Inet;
        msg.header.destination_prefix_length = 0;
        msg.header.table = 254;
        msg.header.protocol = RouteProtocol::from(16);
        msg.header.scope = RouteScope::from(0);
        msg.header.kind = RouteType::Unicast;
        msg.attributes = vec![
            RouteAttribute::Gateway(RouteAddress::Inet("192.0.2.1".parse().unwrap())),
            RouteAttribute::Oif(7),
            RouteAttribute::Priority(100),
            RouteAttribute::PrefSource(RouteAddress::Inet("192.0.2.10".parse().unwrap())),
        ];
        let mut links = HashMap::new();
        links.insert(7, "eth0".to_string());
        let route = route_from_message(&msg, &links).unwrap();
        assert!(!route.v6);
        assert_eq!(route.destination_cidr(), "default");
        assert_eq!(route.gateway, Some(ip4("192.0.2.1")));
        assert_eq!(route.dev.as_deref(), Some("eth0"));
        assert_eq!(route.metric, Some(100));
        assert_eq!(route.pref_src, Some(ip4("192.0.2.10")));
        assert_eq!(route.proto, Some(16));
        assert_eq!(route.scope, None);
        assert_eq!(route.table, None);
    }

    #[test]
    fn parses_netlink_ipv6_destination_and_normalizes_attributes() {
        let mut msg = RouteMessage::default();
        msg.header.address_family = AddressFamily::Inet6;
        msg.header.destination_prefix_length = 128;
        msg.header.table = 0;
        msg.header.protocol = RouteProtocol::from(3);
        msg.header.scope = RouteScope::from(253);
        msg.header.kind = RouteType::Unicast;
        msg.attributes = vec![
            RouteAttribute::Destination(RouteAddress::Inet6("2001:db8::1".parse().unwrap())),
            RouteAttribute::Table(500),
        ];
        let route = route_from_message(&msg, &HashMap::new()).unwrap();
        assert!(route.v6);
        assert_eq!(route.destination_cidr(), "2001:db8::1/128");
        assert_eq!(route.table, Some(500));
        assert_eq!(route.proto, None);
        assert_eq!(route.scope, Some(253));
    }

    #[test]
    fn rejects_mismatched_or_incomplete_route_messages() {
        let mut msg = RouteMessage::default();
        msg.header.address_family = AddressFamily::Inet;
        msg.header.destination_prefix_length = 24;
        assert!(route_from_message(&msg, &HashMap::new()).is_none());
        msg.header.address_family = AddressFamily::Inet6;
        msg.header.destination_prefix_length = 24;
        msg.attributes = vec![RouteAttribute::Destination(RouteAddress::Inet6(
            "2001:db8::".parse().unwrap(),
        ))];
        assert!(route_from_message(&msg, &HashMap::new()).is_some());
        msg.header.protocol = RouteProtocol::from(3);
        msg.header.address_family = AddressFamily::Unspec;
        assert!(route_from_message(&msg, &HashMap::new()).is_none());
    }
}

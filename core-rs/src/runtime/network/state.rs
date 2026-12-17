//! Persistent per-TUN network state and resource-ownership model.
//!
//! State files keep the original legacy text fields (`orig4`, `fallback4`,
//! `route4`, ...) so older versions and operators can still read them, and
//! add structured route attribute fields (`*_attrs`) consumed by new code.
//! Parsing prefers structured fields when present and falls back to parsing
//! legacy route strings for compatibility with existing state files.

use super::route::RouteSpec;

#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct NetworkState {
    pub(super) pid: u32,
    pub(super) starttime: u64,
    pub(super) tun: String,
    pub(super) orig4: Option<RouteSpec>,
    pub(super) fallback4: Option<RouteSpec>,
    pub(super) routes4: Vec<RouteSpec>,
    pub(super) orig6: Option<RouteSpec>,
    pub(super) fallback6: Option<RouteSpec>,
    pub(super) routes6: Vec<RouteSpec>,
    pub(super) dns: String,
    pub(super) fwd4: String,
    pub(super) fwd6: String,
    pub(super) nft4: bool,
    pub(super) nft6: bool,
    pub(super) redirect4: bool,
    pub(super) redirect6: bool,
    pub(super) order: u64,
    pub(super) dns_server: String,
}

/// Read field 22 (`starttime`) from `/proc/<pid>/stat`. The comm field may
/// contain spaces and parentheses, so parse from the last ')'.
pub(super) fn proc_starttime(pid: u32) -> Option<u64> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let close = text.rfind(')')?;
    let rest = text.get(close + 2..)?;
    // `rest` starts at field 3 (state); field 22 is index 19.
    rest.split_whitespace().nth(19)?.parse().ok()
}

/// Kernel process state character from `/proc/<pid>/stat` field 3.
/// Zombie/dead entries still have a `/proc` directory and a matching
/// starttime, but cannot own a live runtime or hold stale-state locks.
pub(super) fn proc_state(pid: u32) -> Option<char> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let close = text.rfind(')')?;
    text.get(close + 2..)?.chars().next()
}

pub(super) fn current_starttime() -> u64 {
    proc_starttime(std::process::id()).unwrap_or(0)
}

fn legacy_route_list(routes: &[RouteSpec]) -> String {
    routes
        .iter()
        .map(RouteSpec::destination_cidr)
        .collect::<Vec<_>>()
        .join(",")
}

fn parse_legacy_route_list(v6: bool, text: &str) -> Vec<RouteSpec> {
    text.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .filter_map(|s| RouteSpec::from_prefix(v6, s).ok())
        .collect()
}

fn parse_legacy_default(v6: bool, text: &str) -> Option<RouteSpec> {
    let text = text.trim();
    if text.is_empty() {
        None
    } else {
        RouteSpec::parse_ip_route_line(v6, text).ok()
    }
}

impl NetworkState {
    pub(super) fn parse(text: &str) -> Self {
        let mut st = Self::default();
        let mut saw_redirect4 = false;
        let mut saw_redirect6 = false;
        let mut legacy = Self::default();
        let mut legacy_orig4 = String::new();
        let mut legacy_fallback4 = String::new();
        let mut legacy_route4 = String::new();
        let mut legacy_orig6 = String::new();
        let mut legacy_fallback6 = String::new();
        let mut legacy_route6 = String::new();
        let mut attrs_orig4: Option<Option<RouteSpec>> = None;
        let mut attrs_fallback4: Option<Option<RouteSpec>> = None;
        let mut attrs_route4: Option<Vec<RouteSpec>> = None;
        let mut attrs_orig6: Option<Option<RouteSpec>> = None;
        let mut attrs_fallback6: Option<Option<RouteSpec>> = None;
        let mut attrs_route6: Option<Vec<RouteSpec>> = None;

        for line in text.lines() {
            if let Some((k, v)) = line.split_once('=') {
                match k {
                    "pid" => st.pid = v.parse().unwrap_or(0),
                    "starttime" => st.starttime = v.parse().unwrap_or(0),
                    "tun" => st.tun = v.to_string(),
                    "orig4" => legacy_orig4 = v.to_string(),
                    "fallback4" => legacy_fallback4 = v.to_string(),
                    "route4" => legacy_route4 = v.to_string(),
                    "orig6" => legacy_orig6 = v.to_string(),
                    "fallback6" => legacy_fallback6 = v.to_string(),
                    "route6" => legacy_route6 = v.to_string(),
                    "orig4_attrs" => {
                        if v.trim().is_empty() {
                            attrs_orig4 = Some(None);
                        } else if let Ok(route) = RouteSpec::parse_encoded(v) {
                            attrs_orig4 = Some(Some(route));
                        }
                    }
                    "fallback4_attrs" => {
                        if v.trim().is_empty() {
                            attrs_fallback4 = Some(None);
                        } else if let Ok(route) = RouteSpec::parse_encoded(v) {
                            attrs_fallback4 = Some(Some(route));
                        }
                    }
                    "route4_attrs" => {
                        attrs_route4 = RouteSpec::parse_encoded_list(v).ok();
                    }
                    "orig6_attrs" => {
                        if v.trim().is_empty() {
                            attrs_orig6 = Some(None);
                        } else if let Ok(route) = RouteSpec::parse_encoded(v) {
                            attrs_orig6 = Some(Some(route));
                        }
                    }
                    "fallback6_attrs" => {
                        if v.trim().is_empty() {
                            attrs_fallback6 = Some(None);
                        } else if let Ok(route) = RouteSpec::parse_encoded(v) {
                            attrs_fallback6 = Some(Some(route));
                        }
                    }
                    "route6_attrs" => {
                        attrs_route6 = RouteSpec::parse_encoded_list(v).ok();
                    }
                    "dns" => legacy.dns = v.to_string(),
                    "fwd4" => legacy.fwd4 = v.to_string(),
                    "fwd6" => legacy.fwd6 = v.to_string(),
                    "nft4" => legacy.nft4 = v == "1",
                    "nft6" => legacy.nft6 = v == "1",
                    "redirect4" => {
                        legacy.redirect4 = v == "1";
                        saw_redirect4 = true;
                    }
                    "redirect6" => {
                        legacy.redirect6 = v == "1";
                        saw_redirect6 = true;
                    }
                    "order" => legacy.order = v.parse().unwrap_or(0),
                    "dns_server" => legacy.dns_server = v.to_string(),
                    _ => {}
                }
            }
        }
        st.dns = legacy.dns;
        st.fwd4 = legacy.fwd4;
        st.fwd6 = legacy.fwd6;
        st.nft4 = legacy.nft4;
        st.nft6 = legacy.nft6;
        st.order = legacy.order;
        st.dns_server = legacy.dns_server;
        st.orig4 = attrs_orig4
            .flatten()
            .or_else(|| parse_legacy_default(false, &legacy_orig4));
        st.fallback4 = attrs_fallback4
            .flatten()
            .or_else(|| parse_legacy_default(false, &legacy_fallback4));
        st.routes4 = attrs_route4.unwrap_or_else(|| parse_legacy_route_list(false, &legacy_route4));
        st.orig6 = attrs_orig6
            .flatten()
            .or_else(|| parse_legacy_default(true, &legacy_orig6));
        st.fallback6 = attrs_fallback6
            .flatten()
            .or_else(|| parse_legacy_default(true, &legacy_fallback6));
        st.routes6 = attrs_route6.unwrap_or_else(|| parse_legacy_route_list(true, &legacy_route6));
        // Backward compatibility with state files written before explicit
        // redirect flags existed.
        if !saw_redirect4 {
            st.redirect4 = st.orig4.is_some() || st.fallback4.is_some() || !st.routes4.is_empty();
        } else {
            st.redirect4 = legacy.redirect4;
        }
        if !saw_redirect6 {
            st.redirect6 = st.orig6.is_some() || st.fallback6.is_some() || !st.routes6.is_empty();
        } else {
            st.redirect6 = legacy.redirect6;
        }
        st
    }

    pub(super) fn owner_is_live(&self) -> bool {
        if self.pid == 0 || self.pid == std::process::id() {
            return false;
        }
        if !std::path::Path::new(&format!("/proc/{}", self.pid)).exists() {
            return false;
        }
        // A zombie process still has /proc/<pid>/stat with the original
        // starttime, but it has already exited and cannot own resources.
        let state = proc_state(self.pid);
        if matches!(state, Some('Z') | Some('X') | Some('x')) {
            return false;
        }
        // Protect against PID reuse: if the state file recorded the kernel
        // start time, a live PID only counts when it is the same process.
        if self.starttime != 0 {
            proc_starttime(self.pid) == Some(self.starttime)
        } else {
            true
        }
    }

    pub(super) fn format(&self) -> String {
        let orig4 = self
            .orig4
            .as_ref()
            .map(ToString::to_string)
            .unwrap_or_default();
        let fallback4 = self
            .fallback4
            .as_ref()
            .map(ToString::to_string)
            .unwrap_or_default();
        let orig6 = self
            .orig6
            .as_ref()
            .map(ToString::to_string)
            .unwrap_or_default();
        let fallback6 = self
            .fallback6
            .as_ref()
            .map(ToString::to_string)
            .unwrap_or_default();
        let orig4_attrs = self
            .orig4
            .as_ref()
            .map(RouteSpec::encode)
            .unwrap_or_default();
        let fallback4_attrs = self
            .fallback4
            .as_ref()
            .map(RouteSpec::encode)
            .unwrap_or_default();
        let orig6_attrs = self
            .orig6
            .as_ref()
            .map(RouteSpec::encode)
            .unwrap_or_default();
        let fallback6_attrs = self
            .fallback6
            .as_ref()
            .map(RouteSpec::encode)
            .unwrap_or_default();
        format!(
            "pid={}\nstarttime={}\ntun={}\norig4={}\nfallback4={}\nroute4={}\norig6={}\nfallback6={}\nroute6={}\ndns={}\ndns_server={}\nfwd4={}\nfwd6={}\nnft4={}\nnft6={}\nredirect4={}\nredirect6={}\norder={}\norig4_attrs={}\nfallback4_attrs={}\nroute4_attrs={}\norig6_attrs={}\nfallback6_attrs={}\nroute6_attrs={}\n",
            self.pid,
            self.starttime,
            self.tun,
            orig4,
            fallback4,
            legacy_route_list(&self.routes4),
            orig6,
            fallback6,
            legacy_route_list(&self.routes6),
            self.dns,
            self.dns_server,
            self.fwd4,
            self.fwd6,
            self.nft4 as u8,
            self.nft6 as u8,
            self.redirect4 as u8,
            self.redirect6 as u8,
            self.order,
            orig4_attrs,
            fallback4_attrs,
            RouteSpec::encode_list(&self.routes4),
            orig6_attrs,
            fallback6_attrs,
            RouteSpec::encode_list(&self.routes6),
        )
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) struct ResourceOwners {
    pub(super) gateway: bool,
    pub(super) redirect4: bool,
    pub(super) redirect6: bool,
    pub(super) resolv_dns: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::network::route::{RTPROT_DHCP, RT_SCOPE_LINK};

    fn rt4(prefix: &str) -> RouteSpec {
        RouteSpec::from_prefix(false, prefix).unwrap()
    }

    fn rt6(prefix: &str) -> RouteSpec {
        RouteSpec::from_prefix(true, prefix).unwrap()
    }

    #[test]
    fn network_state_roundtrip_with_structured_attributes() {
        let mut orig4 = RouteSpec::default_for(false);
        orig4.gateway = Some("192.0.2.1".parse().unwrap());
        orig4.dev = Some("eth0".to_string());
        orig4.metric = Some(100);
        orig4.proto = Some(RTPROT_DHCP);
        orig4.pref_src = Some("192.0.2.10".parse().unwrap());
        let mut fallback4 = orig4.clone();
        fallback4.dev = Some("eth1".to_string());
        let mut route4 = rt4("198.51.100.1/32");
        route4.gateway = Some("192.0.2.1".parse().unwrap());
        route4.dev = Some("eth0".to_string());
        let mut orig6 = RouteSpec::default_for(true);
        orig6.gateway = Some("fe80::1".parse().unwrap());
        orig6.dev = Some("eth0".to_string());
        orig6.scope = Some(RT_SCOPE_LINK);
        let state = NetworkState {
            pid: 4242,
            starttime: 123456,
            tun: "wg0".to_string(),
            orig4: Some(orig4),
            fallback4: Some(fallback4),
            routes4: vec![route4],
            orig6: Some(orig6),
            fallback6: Some(RouteSpec::from_prefix(true, "default").unwrap()),
            routes6: vec![rt6("2001:db8::1/128")],
            dns: "resolv".to_string(),
            dns_server: "1.1.1.1".to_string(),
            fwd4: "0".to_string(),
            fwd6: String::new(),
            nft4: true,
            nft6: false,
            redirect4: true,
            redirect6: true,
            order: 7,
        };
        let text = state.format();
        assert!(text
            .contains("orig4=default via 192.0.2.1 dev eth0 proto dhcp src 192.0.2.10 metric 100"));
        assert!(text.contains("route4=198.51.100.1/32"));
        assert_eq!(NetworkState::parse(&text), state);
    }

    #[test]
    fn legacy_state_infers_redirect_flags_and_routes() {
        let legacy = NetworkState::parse("tun=wg0\norig4=default via 192.0.2.1 dev eth0\n");
        assert!(legacy.redirect4);
        assert!(!legacy.redirect6);
        assert_eq!(legacy.fallback4, None);
        let orig = legacy.orig4.expect("orig4 route");
        assert_eq!(orig.gateway, Some("192.0.2.1".parse().unwrap()));
        assert_eq!(orig.dev.as_deref(), Some("eth0"));
        let gateway = NetworkState::parse("tun=wg0\nnft4=1\n");
        assert!(!gateway.redirect4);
        assert!(!gateway.redirect6);
    }

    #[test]
    fn multiple_endpoint_routes_roundtrip_and_legacy_single_route() {
        let state = NetworkState {
            routes4: vec![rt4("192.0.2.1/32"), rt4("198.51.100.7/32")],
            routes6: vec![rt6("2001:db8::1/128"), rt6("2001:db8::2/128")],
            ..Default::default()
        };
        let parsed = NetworkState::parse(&state.format());
        assert_eq!(
            parsed
                .routes4
                .iter()
                .map(RouteSpec::destination_cidr)
                .collect::<Vec<_>>(),
            vec!["192.0.2.1/32", "198.51.100.7/32"]
        );
        assert_eq!(
            parsed
                .routes6
                .iter()
                .map(RouteSpec::destination_cidr)
                .collect::<Vec<_>>(),
            vec!["2001:db8::1/128", "2001:db8::2/128"]
        );
        let legacy = NetworkState::parse("tun=wg0\nroute4=192.0.2.9/32\n");
        assert_eq!(legacy.routes4.len(), 1);
        assert_eq!(legacy.routes4[0].destination_cidr(), "192.0.2.9/32");
        assert!(legacy.routes6.is_empty());
    }

    #[test]
    fn new_state_files_still_contain_legacy_fields_readable_by_old_versions() {
        let mut orig4 = RouteSpec::default_for(false);
        orig4.gateway = Some("192.0.2.1".parse().unwrap());
        orig4.dev = Some("eth0".to_string());
        orig4.metric = Some(100);
        orig4.proto = Some(RTPROT_DHCP);
        let state = NetworkState {
            tun: "wg0".to_string(),
            orig4: Some(orig4),
            routes4: vec![rt4("198.51.100.1/32")],
            redirect4: true,
            ..Default::default()
        };
        let text = state.format();
        let legacy_only: String = text
            .lines()
            .filter(|line| !line.contains("_attrs="))
            .collect::<Vec<_>>()
            .join("\n");
        let parsed = NetworkState::parse(&legacy_only);
        assert_eq!(parsed.orig4, state.orig4);
        assert_eq!(
            parsed
                .routes4
                .iter()
                .map(RouteSpec::destination_cidr)
                .collect::<Vec<_>>(),
            vec!["198.51.100.1/32"]
        );
        assert!(parsed.redirect4);
    }

    #[test]
    fn malformed_structured_fields_fall_back_to_legacy() {
        let state = NetworkState::parse(
            "tun=wg0\norig4=default via 192.0.2.1 dev eth0\norig4_attrs=broken;v6=maybe\nroute4=198.51.100.1/32\nroute4_attrs=bad\n",
        );
        assert_eq!(state.orig4.unwrap().dev.as_deref(), Some("eth0"));
        assert_eq!(state.routes4.len(), 1);
        assert_eq!(state.routes4[0].destination_cidr(), "198.51.100.1/32");
    }

    #[test]
    fn pid_reuse_is_rejected_when_starttime_differs() {
        if let Some(real) = proc_starttime(1) {
            let mut st = NetworkState {
                pid: 1,
                starttime: real,
                ..Default::default()
            };
            assert!(st.owner_is_live());
            st.starttime = real.wrapping_add(1);
            assert!(!st.owner_is_live());
        }
        // Legacy state files without starttime still fall back to PID checks.
        let legacy = NetworkState::parse("pid=1\n");
        assert_eq!(legacy.starttime, 0);
    }

    #[test]
    fn live_owner_detection_ignores_missing_self_and_current_process() {
        let mut st = NetworkState::default();
        assert!(!st.owner_is_live());
        st.pid = std::process::id();
        assert!(!st.owner_is_live());
        st.pid = 1;
        let expected = std::process::id() != 1 && std::path::Path::new("/proc/1").exists();
        assert_eq!(st.owner_is_live(), expected);
    }
}

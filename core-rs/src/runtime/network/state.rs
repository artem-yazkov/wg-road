//! Persistent per-TUN network state and resource-ownership model.

#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct NetworkState {
    pub(super) pid: u32,
    pub(super) starttime: u64,
    pub(super) tun: String,
    pub(super) orig4: String,
    pub(super) fallback4: String,
    pub(super) route4: String,
    pub(super) orig6: String,
    pub(super) fallback6: String,
    pub(super) route6: String,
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

pub(super) fn current_starttime() -> u64 {
    proc_starttime(std::process::id()).unwrap_or(0)
}

impl NetworkState {
    pub(super) fn routes4(&self) -> Vec<&str> {
        self.route4
            .split(',')
            .map(str::trim)
            .filter(|r| !r.is_empty())
            .collect()
    }

    pub(super) fn routes6(&self) -> Vec<&str> {
        self.route6
            .split(',')
            .map(str::trim)
            .filter(|r| !r.is_empty())
            .collect()
    }

    pub(super) fn parse(text: &str) -> Self {
        let mut st = Self::default();
        let mut saw_redirect4 = false;
        let mut saw_redirect6 = false;
        for line in text.lines() {
            if let Some((k, v)) = line.split_once('=') {
                match k {
                    "pid" => st.pid = v.parse().unwrap_or(0),
                    "starttime" => st.starttime = v.parse().unwrap_or(0),
                    "tun" => st.tun = v.to_string(),
                    "orig4" => st.orig4 = v.to_string(),
                    "fallback4" => st.fallback4 = v.to_string(),
                    "route4" => st.route4 = v.to_string(),
                    "orig6" => st.orig6 = v.to_string(),
                    "fallback6" => st.fallback6 = v.to_string(),
                    "route6" => st.route6 = v.to_string(),
                    "dns" => st.dns = v.to_string(),
                    "fwd4" => st.fwd4 = v.to_string(),
                    "fwd6" => st.fwd6 = v.to_string(),
                    "nft4" => st.nft4 = v == "1",
                    "nft6" => st.nft6 = v == "1",
                    "redirect4" => {
                        st.redirect4 = v == "1";
                        saw_redirect4 = true;
                    }
                    "redirect6" => {
                        st.redirect6 = v == "1";
                        saw_redirect6 = true;
                    }
                    "order" => st.order = v.parse().unwrap_or(0),
                    "dns_server" => st.dns_server = v.to_string(),
                    _ => {}
                }
            }
        }
        // Backward compatibility with state files written before explicit
        // redirect flags existed.
        if !saw_redirect4 {
            st.redirect4 =
                !st.orig4.is_empty() || !st.fallback4.is_empty() || !st.route4.is_empty();
        }
        if !saw_redirect6 {
            st.redirect6 =
                !st.orig6.is_empty() || !st.fallback6.is_empty() || !st.route6.is_empty();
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
        // Protect against PID reuse: if the state file recorded the kernel
        // start time, a live PID only counts when it is the same process.
        if self.starttime != 0 {
            return proc_starttime(self.pid) == Some(self.starttime);
        }
        true
    }

    pub(super) fn format(&self) -> String {
        format!(
            "pid={}\nstarttime={}\ntun={}\norig4={}\nfallback4={}\nroute4={}\norig6={}\nfallback6={}\nroute6={}\ndns={}\ndns_server={}\nfwd4={}\nfwd6={}\nnft4={}\nnft6={}\nredirect4={}\nredirect6={}\norder={}\n",
            self.pid,
            self.starttime,
            self.tun,
            self.orig4,
            self.fallback4,
            self.route4,
            self.orig6,
            self.fallback6,
            self.route6,
            self.dns,
            self.dns_server,
            self.fwd4,
            self.fwd6,
            self.nft4 as u8,
            self.nft6 as u8,
            self.redirect4 as u8,
            self.redirect6 as u8,
            self.order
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

    #[test]
    fn network_state_roundtrip() {
        let state = NetworkState {
            pid: 4242,
            starttime: 123456,
            tun: "wg0".to_string(),
            orig4: "default via 192.0.2.1 dev eth0".to_string(),
            fallback4: "default via 192.0.2.1 dev eth0".to_string(),
            route4: "198.51.100.1/32".to_string(),
            orig6: "default via fe80::1 dev eth0".to_string(),
            fallback6: "default via fe80::1 dev eth0".to_string(),
            route6: "2001:db8::1/128".to_string(),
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
        assert_eq!(NetworkState::parse(&state.format()), state);
    }

    #[test]
    fn legacy_state_infers_redirect_flags_and_missing_fallbacks() {
        let legacy = NetworkState::parse("tun=wg0\norig4=default via 192.0.2.1 dev eth0\n");
        assert!(legacy.redirect4);
        assert!(!legacy.redirect6);
        assert_eq!(legacy.fallback4, "");
        let gateway = NetworkState::parse("tun=wg0\nnft4=1\n");
        assert!(!gateway.redirect4);
        assert!(!gateway.redirect6);
    }
    #[test]
    fn multiple_endpoint_routes_roundtrip_and_legacy_single_route() {
        let state = NetworkState {
            route4: "192.0.2.1/32,198.51.100.7/32".to_string(),
            route6: "2001:db8::1/128,2001:db8::2/128".to_string(),
            ..Default::default()
        };
        let parsed = NetworkState::parse(&state.format());
        assert_eq!(parsed.routes4(), vec!["192.0.2.1/32", "198.51.100.7/32"]);
        assert_eq!(parsed.routes6(), vec!["2001:db8::1/128", "2001:db8::2/128"]);
        let legacy = NetworkState::parse("tun=wg0\nroute4=192.0.2.9/32\n");
        assert_eq!(legacy.routes4(), vec!["192.0.2.9/32"]);
        assert!(legacy.routes6().is_empty());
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

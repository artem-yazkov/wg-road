//! Stale-state reconciliation and resource-ownership helpers for `NetworkGuard`.

use super::*;

impl NetworkGuard {
    pub(super) fn reconcile_stale_state(&mut self) -> Result<(), String> {
        let path = self.state_path();
        let Ok(text) = std::fs::read_to_string(&path) else {
            return Ok(());
        };
        let state = NetworkState::parse(&text);
        if state.owner_is_live() {
            return Err(format!(
                "network state {path} belongs to live process {}; refusing to reconcile",
                state.pid
            ));
        }
        let mut errors: Vec<String> = Vec::new();
        let mut record = |op: &str, res: Result<(), String>| {
            if let Err(e) = res {
                log_cleanup_failure(op, &e);
                errors.push(format!("{op}: {e}"));
            }
        };

        if state.nft4 {
            let table = self.nft_table_v4();
            record(
                "reconcile_nft_v4",
                nft_delete_table_at(&*self.backend, "ip", &table),
            );
        }
        if state.nft6 {
            let table = self.nft_table_v6();
            record(
                "reconcile_nft_v6",
                nft_delete_table_at(&*self.backend, "ip6", &table),
            );
        }
        let owners = self.other_resource_owners();
        if !owners.gateway {
            if !state.fwd4.is_empty() {
                record(
                    "reconcile_ip_forward",
                    self.backend
                        .write_file(&self.ipv4_forward_path, &state.fwd4),
                );
            }
            if !state.fwd6.is_empty() {
                record(
                    "reconcile_ipv6_forwarding",
                    self.backend
                        .write_file(&self.ipv6_forward_path, &state.fwd6),
                );
            }
        }
        let max_order = if state.order > 0 {
            Some(state.order)
        } else {
            None
        };
        if let Some(orig4) = state.orig4.as_ref() {
            let current = self.current_default_dev(false);
            let should_restore =
                current.is_none() || current.as_deref() == Some(state.tun.as_str());
            if should_restore {
                let restored =
                    if let Some(next) = self.newest_other_state(|st| st.redirect4, max_order) {
                        self.restore_default_to_tun(false, &next.tun)
                    } else {
                        self.restore_saved_default(false, orig4, state.fallback4.as_ref())
                    };
                record("reconcile_default_v4", restored);
            }
        }
        if let Some(orig6) = state.orig6.as_ref() {
            let current = self.current_default_dev(true);
            let should_restore =
                current.is_none() || current.as_deref() == Some(state.tun.as_str());
            if should_restore {
                let restored =
                    if let Some(next) = self.newest_other_state(|st| st.redirect6, max_order) {
                        self.restore_default_to_tun(true, &next.tun)
                    } else {
                        self.restore_saved_default(true, orig6, state.fallback6.as_ref())
                    };
                record("reconcile_default_v6", restored);
            }
        }
        if state.dns == "resolv" {
            let backup = self.resolv_backup_path();
            let current = self.backend.read_file(&self.resolv_conf).ok();
            let is_current = if state.dns_server.is_empty() {
                true
            } else {
                current.as_deref() == Some(format!("nameserver {}\n", state.dns_server).as_str())
            };
            let mut restore_ok = true;
            if is_current {
                let result = if let Some(next) =
                    self.newest_other_state(|st| st.dns == "resolv", max_order)
                {
                    if !next.dns_server.is_empty() {
                        self.backend.write_file(
                            &self.resolv_conf,
                            &format!("nameserver {}\n", next.dns_server),
                        )
                    } else if self.backend.path_exists(&backup) {
                        self.backend.copy_file(&backup, &self.resolv_conf)
                    } else {
                        Ok(())
                    }
                } else if self.backend.path_exists(&backup) {
                    self.backend.copy_file(&backup, &self.resolv_conf)
                } else {
                    Ok(())
                };
                if let Err(e) = result {
                    restore_ok = false;
                    record("reconcile_dns", Err(e));
                }
            }
            // Keep the backup for a retry when the restore itself failed.
            if restore_ok {
                record("reconcile_dns_backup", self.backend.remove_file(&backup));
            }
        }
        // Endpoint host routes are only removed when they still exist and no
        // other live instance shares them. Checking first makes retries
        // idempotent after a partial failure.
        for route in &state.routes4 {
            match self.route_exists_checked(route) {
                Ok(true) => {
                    if !self.other_active_uses_route(route, false) {
                        record(
                            "reconcile_endpoint_route_v4",
                            self.backend.route_del(&route.prefix_only()),
                        );
                    }
                }
                Ok(false) => {}
                Err(e) => record("reconcile_endpoint_route_v4", Err(e)),
            }
        }
        for route in &state.routes6 {
            match self.route_exists_checked(route) {
                Ok(true) => {
                    if !self.other_active_uses_route(route, true) {
                        record(
                            "reconcile_endpoint_route_v6",
                            self.backend.route_del(&route.prefix_only()),
                        );
                    }
                }
                Ok(false) => {}
                Err(e) => record("reconcile_endpoint_route_v6", Err(e)),
            }
        }
        if state.dns == "systemd" {
            record(
                "reconcile_resolvectl",
                self.backend
                    .run_cmd("resolvectl", &["revert", &self.tun])
                    .map(|_| ()),
            );
        }
        if !errors.is_empty() {
            return Err(format!(
                "reconcile stale state {path} incomplete (state preserved): {}",
                errors.join("; ")
            ));
        }
        if let Err(e) = std::fs::remove_file(&path) {
            if e.kind() != std::io::ErrorKind::NotFound {
                let msg = format!("remove reconciled state {path}: {e}");
                log_cleanup_failure("reconcile_state_remove", &msg);
                return Err(msg);
            }
        }
        Ok(())
    }

    pub(super) fn next_order(&self) -> u64 {
        self.active_other_states_in(&PathBuf::from(&self.run_dir), &self.sysfs_net)
            .iter()
            .map(|st| st.order)
            .max()
            .unwrap_or(0)
            + 1
    }

    pub(super) fn newest_other_state<F>(
        &self,
        pred: F,
        max_order: Option<u64>,
    ) -> Option<NetworkState>
    where
        F: Fn(&NetworkState) -> bool,
    {
        self.newest_other_state_in(
            pred,
            max_order,
            &PathBuf::from(&self.run_dir),
            &self.sysfs_net,
        )
    }

    pub(super) fn newest_other_state_in<F>(
        &self,
        pred: F,
        max_order: Option<u64>,
        run_dir: &Path,
        sysfs_net: &Path,
    ) -> Option<NetworkState>
    where
        F: Fn(&NetworkState) -> bool,
    {
        self.active_other_states_in(run_dir, sysfs_net)
            .into_iter()
            .filter(|st| pred(st) && max_order.is_none_or(|max| st.order < max))
            .max_by_key(|st| st.order)
    }

    pub(super) fn inherited_forwarding(&self, v6: bool) -> Option<String> {
        self.newest_other_state(
            |st| {
                if v6 {
                    !st.fwd6.is_empty()
                } else {
                    !st.fwd4.is_empty()
                }
            },
            Some(self.order),
        )
        .map(|st| if v6 { st.fwd6 } else { st.fwd4 })
    }

    pub(super) fn current_default_dev(&self, v6: bool) -> Option<String> {
        let routes = self.backend.route_defaults(v6).ok()?;
        routes.into_iter().find_map(|route| route.dev)
    }

    pub(super) fn restore_default_to_tun(&self, v6: bool, tun: &str) -> Result<(), String> {
        self.backend.route_add(&RouteSpec::with_dev(v6, tun), true)
    }

    pub(super) fn restore_saved_default(
        &self,
        v6: bool,
        orig: &RouteSpec,
        fallback: Option<&RouteSpec>,
    ) -> Result<(), String> {
        if let Some(route) = self.select_restore_default(orig, fallback, v6) {
            self.backend.route_add(&route, true)?;
        }
        Ok(())
    }

    pub(super) fn other_resource_owners(&self) -> ResourceOwners {
        self.other_resource_owners_in(&PathBuf::from(&self.run_dir), &self.sysfs_net)
    }

    pub(super) fn other_resource_owners_in(
        &self,
        run_dir: &Path,
        sysfs_net: &Path,
    ) -> ResourceOwners {
        let mut owners = ResourceOwners::default();
        for st in self.active_other_states_in(run_dir, sysfs_net) {
            owners.gateway |= st.nft4 || st.nft6;
            owners.redirect4 |= st.redirect4;
            owners.redirect6 |= st.redirect6;
            owners.resolv_dns |= st.dns == "resolv";
        }
        owners
    }

    pub(super) fn select_restore_default(
        &self,
        orig: &RouteSpec,
        fallback: Option<&RouteSpec>,
        v6: bool,
    ) -> Option<RouteSpec> {
        let dev_exists = orig
            .dev
            .as_deref()
            .map(|dev| self.sysfs_net.join(dev).exists())
            .unwrap_or(false);
        if dev_exists {
            Some(orig.clone())
        } else if let Some(fb) = fallback {
            Some(fb.clone())
        } else {
            Some(self.resolve_default_base(orig, v6, 0))
        }
    }

    #[cfg(test)]
    pub(super) fn other_active_state_present_in(&self, run_dir: &Path, sysfs_net: &Path) -> bool {
        !self.active_other_states_in(run_dir, sysfs_net).is_empty()
    }

    pub(super) fn active_other_states_in(
        &self,
        run_dir: &Path,
        sysfs_net: &Path,
    ) -> Vec<NetworkState> {
        let own_name = format!("wg-rs-net-state-{}", sanitize_ifname(&self.tun));
        let mut out = Vec::new();
        let Ok(entries) = std::fs::read_dir(run_dir) else {
            return out;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if !name.starts_with("wg-rs-net-state-") || name == own_name {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            let state = NetworkState::parse(&text);
            let tun = if state.tun.is_empty() {
                name.trim_start_matches("wg-rs-net-state-").to_string()
            } else {
                state.tun.clone()
            };
            if sysfs_net.join(&tun).exists() {
                out.push(state);
            }
        }
        out
    }

    pub(super) fn resolve_default_base(
        &self,
        route: &RouteSpec,
        v6: bool,
        depth: usize,
    ) -> RouteSpec {
        if depth > 8 {
            return route.clone();
        }
        let Some(dev) = route.dev.as_deref() else {
            return route.clone();
        };
        let states = self.active_other_states_in(&PathBuf::from(&self.run_dir), &self.sysfs_net);
        for state in states {
            if state.tun == dev {
                let prev = if v6 {
                    state.orig6.as_ref()
                } else {
                    state.orig4.as_ref()
                };
                if let Some(prev) = prev {
                    return self.resolve_default_base(prev, v6, depth + 1);
                }
            }
        }
        route.clone()
    }

    pub(super) fn other_active_uses_route(&self, route: &RouteSpec, v6: bool) -> bool {
        self.other_active_uses_route_in(route, v6, &PathBuf::from(&self.run_dir), &self.sysfs_net)
    }

    pub(super) fn other_active_uses_route_in(
        &self,
        route: &RouteSpec,
        v6: bool,
        run_dir: &Path,
        sysfs_net: &Path,
    ) -> bool {
        self.active_other_states_in(run_dir, sysfs_net)
            .iter()
            .any(|st| {
                let routes = if v6 { &st.routes6 } else { &st.routes4 };
                routes.iter().any(|other| other.same_destination(route))
            })
    }
}

//! Transactional rollback journal and cleanup for `NetworkGuard`.

use super::*;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum RollbackStep {
    EndpointRoute {
        v6: bool,
        route: RouteSpec,
    },
    DefaultRoute {
        v6: bool,
        original: Option<RouteSpec>,
        fallback: Option<RouteSpec>,
    },
    NftTables {
        v4: bool,
        v6: bool,
    },
    Forwarding {
        v6: bool,
        old: String,
    },
    DnsResolv {
        backup: String,
        server: String,
        had_backup: bool,
    },
    DnsSystemd,
}

impl RollbackStep {
    pub(super) fn op_name(&self) -> &'static str {
        match self {
            RollbackStep::EndpointRoute { v6, .. } => {
                if *v6 {
                    "rollback_endpoint_route_v6"
                } else {
                    "rollback_endpoint_route_v4"
                }
            }
            RollbackStep::DefaultRoute { v6, .. } => {
                if *v6 {
                    "rollback_default_route_v6"
                } else {
                    "rollback_default_route_v4"
                }
            }
            RollbackStep::NftTables { .. } => "rollback_nft",
            RollbackStep::Forwarding { .. } => "rollback_forwarding",
            RollbackStep::DnsResolv { .. } => "rollback_resolv_dns",
            RollbackStep::DnsSystemd => "rollback_systemd_dns",
        }
    }
}

impl NetworkGuard {
    pub(super) fn rollback_default_route(
        &self,
        v6: bool,
        orig: Option<&RouteSpec>,
        fallback: Option<&RouteSpec>,
        owners: &ResourceOwners,
    ) -> Result<(), String> {
        let current = self.current_default_dev(v6);
        let is_current_or_missing =
            current.is_none() || current.as_deref() == Some(self.tun.as_str());
        if !is_current_or_missing {
            return Ok(());
        }
        let pred = |st: &NetworkState| if v6 { st.redirect6 } else { st.redirect4 };
        if let Some(next) = self.newest_other_state(pred, Some(self.order)) {
            self.restore_default_to_tun(v6, &next.tun)
        } else if current.is_none() {
            if let Some(next) = self.newest_other_state(pred, None) {
                self.restore_default_to_tun(v6, &next.tun)
            } else if let Some(orig) = orig {
                self.restore_saved_default(v6, orig, fallback)
            } else {
                Ok(())
            }
        } else if let Some(orig) = orig {
            self.restore_saved_default(v6, orig, fallback)
        } else {
            let owner_redirect = if v6 {
                owners.redirect6
            } else {
                owners.redirect4
            };
            if owner_redirect {
                Ok(())
            } else {
                self.backend.route_del(&RouteSpec::with_dev(v6, &self.tun))
            }
        }
    }

    pub(super) fn rollback_dns_resolv(
        &self,
        backup: &str,
        server: &str,
        had_backup: bool,
    ) -> Result<(), String> {
        let current = self.backend.read_file(&self.resolv_conf).ok();
        let is_current = current.as_deref() == Some(format!("nameserver {server}\n").as_str());
        if is_current {
            if let Some(next) = self.newest_other_state(|st| st.dns == "resolv", Some(self.order)) {
                if !next.dns_server.is_empty() {
                    self.backend.write_file(
                        &self.resolv_conf,
                        &format!("nameserver {}\n", next.dns_server),
                    )?;
                } else if had_backup && self.backend.path_exists(backup) {
                    self.backend.copy_file(backup, &self.resolv_conf)?;
                }
            } else if had_backup && self.backend.path_exists(backup) {
                self.backend.copy_file(backup, &self.resolv_conf)?;
            } else if !had_backup {
                self.backend.remove_file(&self.resolv_conf)?;
            }
        }
        self.backend.remove_file(backup)
    }

    pub(super) fn rollback_one(
        &self,
        step: &RollbackStep,
        owners: &ResourceOwners,
    ) -> Result<(), String> {
        match step {
            RollbackStep::EndpointRoute { v6, route } => {
                if self.other_active_uses_route(route, *v6) {
                    return Ok(());
                }
                self.backend.route_del(&route.prefix_only())
            }
            RollbackStep::DefaultRoute {
                v6,
                original,
                fallback,
            } => self.rollback_default_route(*v6, original.as_ref(), fallback.as_ref(), owners),
            RollbackStep::NftTables { v4, v6 } => {
                let mut errors: Vec<String> = Vec::new();
                if *v4 {
                    let table = self.nft_table_v4();
                    if let Err(e) = nft_delete_table_at(&*self.backend, "ip", &table) {
                        errors.push(e);
                    }
                }
                if *v6 {
                    let table = self.nft_table_v6();
                    if let Err(e) = nft_delete_table_at(&*self.backend, "ip6", &table) {
                        errors.push(e);
                    }
                }
                if errors.is_empty() {
                    Ok(())
                } else {
                    Err(errors.join("; "))
                }
            }
            RollbackStep::Forwarding { v6, old } => {
                if owners.gateway {
                    return Ok(());
                }
                let path = if *v6 {
                    &self.ipv6_forward_path
                } else {
                    &self.ipv4_forward_path
                };
                self.backend.write_file(path, old)
            }
            RollbackStep::DnsResolv {
                backup,
                server,
                had_backup,
            } => self.rollback_dns_resolv(backup, server, *had_backup),
            RollbackStep::DnsSystemd => self
                .backend
                .run_cmd("resolvectl", &["revert", &self.tun])
                .map(|_| ()),
        }
    }

    pub(super) fn rollback_all(&mut self) -> Result<(), String> {
        let steps = std::mem::take(&mut self.journal);
        if steps.is_empty() {
            if let Some(state) = self.state_file.take() {
                if let Err(e) = std::fs::remove_file(&state) {
                    if e.kind() != std::io::ErrorKind::NotFound {
                        log_cleanup_failure("state_remove", &e.to_string());
                    }
                }
            }
            return Ok(());
        }
        let owners = self.other_resource_owners();
        let mut failed = Vec::new();
        let mut errors = Vec::new();
        for step in steps.into_iter().rev() {
            if let Err(e) = self.rollback_one(&step, &owners) {
                log_cleanup_failure(step.op_name(), &e);
                errors.push(format!("{}: {e}", step.op_name()));
                failed.push(step);
            }
        }
        if failed.is_empty() {
            if let Some(state) = self.state_file.take() {
                if let Err(e) = std::fs::remove_file(&state) {
                    if e.kind() != std::io::ErrorKind::NotFound {
                        let msg = format!("remove network state {state}: {e}");
                        log_cleanup_failure("state_remove", &msg);
                        return Err(msg);
                    }
                }
            }
            Ok(())
        } else {
            failed.reverse();
            self.journal = failed;
            Err(errors.join("; "))
        }
    }

    pub(crate) fn cleanup(&mut self) {
        let _state_lock = match acquire_lock(&self.state_lock_path(), false) {
            Ok(lock) => Some(lock),
            Err(e) => {
                log_cleanup_failure("state_lock", &e);
                None
            }
        };
        if let Err(e) = self.rollback_all() {
            log_cleanup_failure("rollback_incomplete", &e);
        }
    }
}

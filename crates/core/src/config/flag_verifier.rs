use std::sync::OnceLock;

use crate::config::{ClientId, DisableStrategy, ParsedServer};
use crate::storage::audit_log::{AuditAction, AuditEntry, AuditLog};
use crate::storage::state_db::{FlagPendingRecord, StateDb};
use crate::Result;

pub const DEFAULT_FLOOR_TTL_SECS: i64 = 24 * 3600;
pub const DEFAULT_MAX_REARM_SECS: i64 = 7 * 24 * 3600;
pub const DEFAULT_SPAWN_GRACE_SECS: u64 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlagVerifierConfig {
    pub floor_ttl_secs: i64,
    pub max_rearm_secs: i64,
    pub spawn_grace_ticks: u64,
}

impl Default for FlagVerifierConfig {
    fn default() -> Self {
        Self {
            floor_ttl_secs: DEFAULT_FLOOR_TTL_SECS,
            max_rearm_secs: DEFAULT_MAX_REARM_SECS,
            spawn_grace_ticks: secs_to_mach_ticks(DEFAULT_SPAWN_GRACE_SECS),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveMcpObservation {
    pub client: Option<ClientId>,
    pub server_name: String,
    pub pid: u32,
    pub start_abstime: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlagIgnoredEvent {
    pub client: ClientId,
    pub server_name: String,
    pub pid: u32,
    pub start_abstime: u64,
    pub new_strategy: DisableStrategy,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FlagTickSummary {
    pub rearmed: usize,
    pub expired: usize,
}

#[derive(Debug, Clone, Default)]
pub struct FlagVerifier {
    config: FlagVerifierConfig,
}

impl FlagVerifier {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_config(config: FlagVerifierConfig) -> Self {
        Self { config }
    }

    pub fn record_flag_disable(
        &self,
        db: &StateDb,
        client: ClientId,
        server_name: &str,
        config_sha256: &str,
        now_epoch_secs: i64,
        edited_at_abstime: u64,
    ) -> Result<()> {
        let rec = FlagPendingRecord {
            client,
            server_name: server_name.to_string(),
            edited_at_epoch_secs: now_epoch_secs,
            edited_at_abstime,
            expires_at_epoch_secs: now_epoch_secs.saturating_add(self.config.floor_ttl_secs),
            first_armed_at_epoch_secs: now_epoch_secs,
            config_sha256: config_sha256.to_string(),
        };
        db.upsert_flag_pending(&rec)
    }

    pub fn on_external_config_reload(
        &self,
        db: &StateDb,
        client: ClientId,
        parsed_servers: &[ParsedServer],
    ) -> Result<Vec<String>> {
        let pending = db.list_flag_pending()?;
        let mut cleared = Vec::new();
        for rec in pending {
            if rec.client != client {
                continue;
            }
            let still_disabled = parsed_servers
                .iter()
                .find(|s| s.name == rec.server_name)
                .is_some_and(|s| !s.enabled);
            if !still_disabled {
                db.delete_flag_pending(client, &rec.server_name)?;
                cleared.push(rec.server_name);
            }
        }
        Ok(cleared)
    }

    pub fn tick_rearm_or_expire(
        &self,
        db: &StateDb,
        client_configs: &[(ClientId, Vec<ParsedServer>)],
        now_epoch_secs: i64,
    ) -> Result<FlagTickSummary> {
        let pending = db.list_flag_pending()?;
        let mut summary = FlagTickSummary::default();

        for mut rec in pending {
            if now_epoch_secs < rec.expires_at_epoch_secs {
                continue;
            }
            let elapsed_since_first = now_epoch_secs.saturating_sub(rec.first_armed_at_epoch_secs);
            if elapsed_since_first >= self.config.max_rearm_secs {
                db.delete_flag_pending(rec.client, &rec.server_name)?;
                summary.expired += 1;
                continue;
            }

            let still_disabled = client_configs
                .iter()
                .find(|(c, _)| *c == rec.client)
                .and_then(|(_, list)| list.iter().find(|s| s.name == rec.server_name))
                .is_some_and(|s| !s.enabled);

            if still_disabled {
                let max_deadline = rec
                    .first_armed_at_epoch_secs
                    .saturating_add(self.config.max_rearm_secs);
                rec.expires_at_epoch_secs = now_epoch_secs
                    .saturating_add(self.config.floor_ttl_secs)
                    .min(max_deadline);
                db.upsert_flag_pending(&rec)?;
                summary.rearmed += 1;
            } else {
                db.delete_flag_pending(rec.client, &rec.server_name)?;
                summary.expired += 1;
            }
        }

        Ok(summary)
    }

    pub fn on_live_snapshot(
        &self,
        db: &StateDb,
        audit: Option<&AuditLog>,
        live_mcps: &[LiveMcpObservation],
        now_epoch_secs: i64,
    ) -> Result<Vec<FlagIgnoredEvent>> {
        let pending = db.list_flag_pending()?;
        let mut events = Vec::new();

        for rec in pending {
            if now_epoch_secs > rec.expires_at_epoch_secs {
                continue;
            }
            let threshold = rec
                .edited_at_abstime
                .saturating_add(self.config.spawn_grace_ticks);
            let matched = live_mcps.iter().find(|obs| {
                obs.client == Some(rec.client)
                    && obs.server_name == rec.server_name
                    && obs.start_abstime > threshold
            });

            if let Some(obs) = matched {
                if rec.client == ClientId::Hermes {
                    // Hermes YAML is strictly toggle-only (`enabled: false`): never escalate to
                    // `StashAndRemove` so Hermes YAML blocks are never removed.
                    db.delete_flag_pending(rec.client, &rec.server_name)?;
                    if let Some(audit_log) = audit {
                        let entry = AuditEntry {
                            tx_id: format!(
                                "flag-ignored-{}-{}-{}",
                                rec.client.slug(),
                                rec.server_name,
                                obs.start_abstime
                            ),
                            timestamp_utc: AuditEntry::format_utc(now_epoch_secs),
                            epoch_secs: now_epoch_secs,
                            action: AuditAction::FlagIgnoredDetected,
                            client: Some(rec.client),
                            server_name: Some(rec.server_name.clone()),
                            caller_exe: "mcp-pulsed".to_string(),
                            pid: Some(obs.pid),
                            freed_bytes: None,
                            outcome: "FLAG_IGNORED_TOGGLE_ONLY".to_string(),
                            detail: Some(
                                "Hermes YAML is toggle-only; skipped StashAndRemove escalation"
                                    .to_string(),
                            ),
                        };
                        audit_log.append_idempotent(db, &entry)?;
                    }
                    continue;
                }
                db.set_strategy_override(
                    rec.client,
                    &rec.server_name,
                    DisableStrategy::StashAndRemove,
                    "FLAG_IGNORED",
                    now_epoch_secs,
                )?;
                db.delete_flag_pending(rec.client, &rec.server_name)?;

                if let Some(audit_log) = audit {
                    let entry = AuditEntry {
                        tx_id: format!(
                            "flag-ignored-{}-{}-{}",
                            rec.client.slug(),
                            rec.server_name,
                            obs.start_abstime
                        ),
                        timestamp_utc: AuditEntry::format_utc(now_epoch_secs),
                        epoch_secs: now_epoch_secs,
                        action: AuditAction::FlagIgnoredDetected,
                        client: Some(rec.client),
                        server_name: Some(rec.server_name.clone()),
                        caller_exe: "mcp-pulsed".to_string(),
                        pid: Some(obs.pid),
                        freed_bytes: None,
                        outcome: "FLAG_IGNORED".to_string(),
                        detail: Some("upgraded strategy to stash_and_remove".to_string()),
                    };
                    audit_log.append_idempotent(db, &entry)?;
                }

                events.push(FlagIgnoredEvent {
                    client: rec.client,
                    server_name: rec.server_name,
                    pid: obs.pid,
                    start_abstime: obs.start_abstime,
                    new_strategy: DisableStrategy::StashAndRemove,
                });
            }
        }

        Ok(events)
    }
}

pub fn current_mach_abstime() -> u64 {
    extern "C" {
        fn mach_absolute_time() -> u64;
    }
    unsafe { mach_absolute_time() }
}

pub fn secs_to_mach_ticks(secs: u64) -> u64 {
    #[repr(C)]
    struct MachTimebaseInfo {
        numer: u32,
        denom: u32,
    }
    extern "C" {
        fn mach_timebase_info(info: *mut MachTimebaseInfo) -> libc::c_int;
    }

    static TIMEBASE: OnceLock<(u64, u64)> = OnceLock::new();
    let &(numer, denom) = TIMEBASE.get_or_init(|| {
        let mut info = MachTimebaseInfo { numer: 1, denom: 1 };
        let rc = unsafe { mach_timebase_info(&mut info) };
        if rc == 0 && info.numer > 0 && info.denom > 0 {
            (info.numer as u64, info.denom as u64)
        } else {
            (1, 1)
        }
    });

    let ns = (secs as u128).saturating_mul(1_000_000_000);
    ((ns * denom as u128) / numer as u128) as u64
}

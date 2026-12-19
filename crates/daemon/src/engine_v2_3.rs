use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

use chrono::NaiveDate;
use mcp_pulse_core::config::stash::Plaintext0600Stash;
use mcp_pulse_core::config::wrap::{
    check_kill_switch_file, wrap_denylist_reason, WrapEngine, WrapOutcome,
};
use mcp_pulse_core::config::{
    adapter_for, parse_original_env_json_pairs, ClientId, ParsedServer, TransportKind,
};
use mcp_pulse_core::macos::bundle::identify_bundled_ai_host;
use mcp_pulse_core::macos::code_sign::{
    clock_monotonic_raw_secs, clock_uptime_raw_secs, read_boot_session_uuid,
};
use mcp_pulse_core::macos::proc_collect::RawProcess;
use mcp_pulse_core::model::classifier::match_host_signature;
use mcp_pulse_core::model::fingerprint::{
    compute_workspace_scoped_logical_id, normalize_cross_client_server_group, CwdState,
};
use mcp_pulse_core::model::orphan::LineageTracker;
use mcp_pulse_core::model::ConfiguredServer;
use mcp_pulse_core::policy::auto_wrap::{
    evaluate_auto_wrap_eligibility, AutoWrapCandidateInput, AutoWrapClassification,
    RedactedReviewPreview, AUTO_WRAP_SHARE_MODE,
};
use mcp_pulse_core::policy::path_probe::{
    build_deterministic_macos_path, resolve_executable_and_interpreter, validate_path_entries,
    PathSnapshot,
};
use mcp_pulse_core::storage::audit_log::{AuditAction, AuditEntry, AuditLog};
use mcp_pulse_core::storage::hmac::{canonicalize_json_jcs, HmacKey};
use mcp_pulse_core::storage::state_db::{
    AutoWrapDecisionRecord, AutoWrapPolicyRecord, ReviewQueueRecord, StateDb, WrappedServerRecord,
};
use mcp_pulse_core::CoreError;
use mcp_pulse_ipc::errors::{ApiError, ErrorCode};
use mcp_pulse_ipc::protocol::{
    AutoWrapClientPolicyDto, AutoWrapDecisionDto, AutoWrapSummaryDto, Command, PathSnapshotDto,
    ReviewQueueItemDto,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::reaper::ReapReason;
use crate::watcher::RecentWrites;

pub const SLEEP_GAP_THRESHOLD_SECS: u64 = 30;
pub const POST_WAKE_GRACE_SECS: u64 = 120;
pub const SLEEP_WAKE_PERSIST_INTERVAL_SECS: u64 = 60;
pub const PAUSE_AUTO_WRAP_24H_SECS: u64 = 86_400;
pub const AUTO_WRAP_CIRCUIT_BREAKER_THRESHOLD: u32 = 3;

/// Computes SHA-256 digests of file-path arguments so `mcp-pulse-broker` can revalidate
/// every approved script/entrypoint file prior to spawn (`SPEC_V2_3.md §4.4`).
pub fn compute_approved_arg_hashes_json(args: &[String]) -> String {
    let mut map = serde_json::Map::new();
    for arg in args {
        if arg.is_empty() || arg.starts_with('-') {
            continue;
        }
        let path = Path::new(arg);
        if path.is_absolute() && path.is_file() {
            if let Ok(bytes) = fs::read(path) {
                let sha = hex::encode(Sha256::digest(&bytes));
                let key = fs::canonicalize(path)
                    .unwrap_or_else(|_| path.to_path_buf())
                    .to_string_lossy()
                    .into_owned();
                map.insert(key, Value::String(sha));
            }
        }
    }
    Value::Object(map).to_string()
}
pub const STUB_TIMEOUT_SECS: u64 = 45;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SleepWakeClockMeta {
    pub boot_uuid: String,
    pub mono_secs: u64,
    pub uptime_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AutoWrapGlobalPauseMeta {
    pub paused_until_boot_uuid: Option<String>,
    pub paused_until_uptime_secs: Option<u64>,
    pub paused_until_wall_unix: Option<i64>,
}

#[derive(Debug, Default)]
pub struct SleepWakeTracker {
    pub boot_uuid: String,
    pub last_mono_secs: Option<u64>,
    pub last_uptime_secs: Option<u64>,
    pub post_wake_grace_until_uptime_secs: Option<u64>,
    pub post_wake_grace_until_unix_ms: Option<i64>,
    last_persisted_boot_uuid: Option<String>,
    last_persisted_mono_secs: Option<u64>,
}

impl SleepWakeTracker {
    pub fn load(db: &StateDb) -> Self {
        let mut tracker = Self {
            boot_uuid: read_boot_session_uuid().unwrap_or_default(),
            ..Default::default()
        };
        if let Ok(Some(raw)) = db.get_daemon_meta("sleep_wake_clock_pair") {
            if let Ok(meta) = serde_json::from_str::<SleepWakeClockMeta>(&raw) {
                if meta.boot_uuid == tracker.boot_uuid {
                    tracker.last_mono_secs = Some(meta.mono_secs);
                    tracker.last_uptime_secs = Some(meta.uptime_secs);
                    tracker.last_persisted_boot_uuid = Some(meta.boot_uuid);
                    tracker.last_persisted_mono_secs = Some(meta.mono_secs);
                }
            }
        }
        tracker
    }

    pub fn observe_tick(&mut self, db: &StateDb, now_secs: i64, now_unix_ms: u64) -> Option<u64> {
        let boot = read_boot_session_uuid().unwrap_or_default();
        let mono = clock_monotonic_raw_secs();
        let uptime = clock_uptime_raw_secs();
        self.observe_pair_values(db, boot, mono, uptime, now_secs, now_unix_ms)
    }

    pub fn observe_pair_values(
        &mut self,
        db: &StateDb,
        boot_uuid: String,
        mono_secs: u64,
        uptime_secs: u64,
        now_secs: i64,
        now_unix_ms: u64,
    ) -> Option<u64> {
        let mut newly_armed = None;

        if self.boot_uuid == boot_uuid {
            if let (Some(prev_mono), Some(prev_uptime)) =
                (self.last_mono_secs, self.last_uptime_secs)
            {
                let prev_gap = prev_mono.saturating_sub(prev_uptime);
                let cur_gap = mono_secs.saturating_sub(uptime_secs);
                if cur_gap.saturating_sub(prev_gap) > SLEEP_GAP_THRESHOLD_SECS {
                    let until_uptime = uptime_secs.saturating_add(POST_WAKE_GRACE_SECS);
                    self.post_wake_grace_until_uptime_secs = Some(until_uptime);
                    self.post_wake_grace_until_unix_ms = Some(
                        i64::try_from(now_unix_ms.saturating_add(POST_WAKE_GRACE_SECS * 1000))
                            .unwrap_or(i64::MAX),
                    );
                    newly_armed = Some(until_uptime);
                }
            }
        } else {
            self.post_wake_grace_until_uptime_secs = None;
            self.post_wake_grace_until_unix_ms = None;
        }

        if let Some(until) = self.post_wake_grace_until_uptime_secs {
            if uptime_secs >= until {
                self.post_wake_grace_until_uptime_secs = None;
                self.post_wake_grace_until_unix_ms = None;
            }
        }

        let is_initial = self.last_persisted_mono_secs.is_none();
        let boot_changed = self.last_persisted_boot_uuid.as_deref() != Some(boot_uuid.as_str());
        let persist_interval_elapsed = self
            .last_persisted_mono_secs
            .is_none_or(|prev| mono_secs.saturating_sub(prev) >= SLEEP_WAKE_PERSIST_INTERVAL_SECS);
        let should_persist =
            is_initial || boot_changed || newly_armed.is_some() || persist_interval_elapsed;

        self.boot_uuid = boot_uuid.clone();
        self.last_mono_secs = Some(mono_secs);
        self.last_uptime_secs = Some(uptime_secs);

        if should_persist {
            if let Ok(json_str) = serde_json::to_string(&SleepWakeClockMeta {
                boot_uuid: boot_uuid.clone(),
                mono_secs,
                uptime_secs,
            }) {
                if db
                    .set_daemon_meta("sleep_wake_clock_pair", &json_str, now_secs)
                    .is_ok()
                {
                    self.last_persisted_boot_uuid = Some(boot_uuid);
                    self.last_persisted_mono_secs = Some(mono_secs);
                }
            }
        }

        newly_armed
    }

    pub fn is_post_wake_grace_active(&self) -> bool {
        let Some(until) = self.post_wake_grace_until_uptime_secs else {
            return false;
        };
        let cur = self.last_uptime_secs.unwrap_or_else(clock_uptime_raw_secs);
        cur < until
    }
}

pub fn command_name_and_payload_hash(cmd: &Command) -> (String, String) {
    let val = serde_json::to_value(cmd).unwrap_or(Value::Null);
    let cmd_name = val
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown")
        .to_string();
    let canonical = canonicalize_json_jcs(&val).unwrap_or_else(|_| val.to_string());
    let sha = hex::encode(Sha256::digest(canonical.as_bytes()));
    (cmd_name, sha)
}

pub fn build_reconcile_summary_json(cmd_name: &str, cmd: &Command, created_at: i64) -> String {
    let val = serde_json::to_value(cmd).unwrap_or(Value::Null);
    let target_hint = match (
        val.get("client").and_then(|v| v.as_str()),
        val.get("server")
            .or_else(|| val.get("server_name"))
            .and_then(|v| v.as_str()),
        val.get("server_id").and_then(|v| v.as_str()),
        val.get("instance_key").and_then(|v| v.as_str()),
    ) {
        (Some(c), Some(s), _, _) => format!("{c}:{s}"),
        (_, _, Some(sid), _) => sid.to_string(),
        (_, _, _, Some(ik)) => ik.to_string(),
        _ => "global".to_string(),
    };
    json!({
        "op_hint": cmd_name,
        "target_hint": target_hint,
        "created_at": created_at,
    })
    .to_string()
}

pub fn compute_clean_plan_hash_v2(items: &[(u32, u64, &str, &ReapReason)]) -> String {
    let mut rows: Vec<(u32, u64, &str, &'static str)> = items
        .iter()
        .map(|(pid, st, skey, reason)| {
            let r = match reason {
                ReapReason::AutoOrphan => "auto_orphan",
                ReapReason::AutoIdle => "auto_idle",
            };
            (*pid, *st, *skey, r)
        })
        .collect();
    rows.sort_unstable_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)).then(a.3.cmp(b.3)));
    let canonical = json!({
        "schema": 2,
        "candidates": rows
            .into_iter()
            .map(|(pid, start_abstime, server_key, reason)| json!({
                "pid": pid,
                "start_abstime": start_abstime,
                "server_key": server_key,
                "reason": reason,
            }))
            .collect::<Vec<_>>(),
    });
    let canon_str = canonicalize_json_jcs(&canonical).unwrap_or_else(|_| canonical.to_string());
    hex::encode(Sha256::digest(canon_str.as_bytes()))
}

pub fn extract_config_env_pairs_checked(
    home: &Path,
    client: ClientId,
    server_name: &str,
) -> std::io::Result<Vec<(String, String)>> {
    if client == ClientId::Hermes {
        return Ok(Vec::new());
    }
    let path = client.default_config_path(home);
    let raw = fs::read_to_string(&path)?;
    let Ok(patch) = adapter_for(client).patch_replace_server_node(
        &raw,
        server_name,
        "inspect",
        "mcp-pulse",
        "inspect",
    ) else {
        return Ok(Vec::new());
    };
    use secrecy::ExposeSecret;
    Ok(parse_original_env_json_pairs(patch.original_env_json.expose_secret()).unwrap_or_default())
}

pub fn extract_config_env_pairs(
    home: &Path,
    client: ClientId,
    server_name: &str,
) -> Vec<(String, String)> {
    extract_config_env_pairs_checked(home, client, server_name).unwrap_or_default()
}

pub fn config_cwd_state(cfg: &ConfiguredServer) -> CwdState {
    for idx in 0..cfg.args.len() {
        let a = &cfg.args[idx];
        if let Some(rest) = a.strip_prefix("--cwd=") {
            if !rest.is_empty() {
                return CwdState::Known(rest.to_string());
            }
        } else if (a == "--cwd" || a == "-C") && idx + 1 < cfg.args.len() {
            let next = &cfg.args[idx + 1];
            if !next.is_empty() {
                return CwdState::Known(next.to_string());
            }
        }
    }
    CwdState::Global
}

pub fn compute_logical_and_group(
    hmac_key: &HmacKey,
    _client: Option<ClientId>,
    server_name: &str,
    command: Option<&str>,
    args: &[String],
    cwd_state: &CwdState,
    env_pairs: &[(String, String)],
) -> (String, Option<String>) {
    let secret_env: Vec<(String, secrecy::SecretString)> = env_pairs
        .iter()
        .map(|(k, v)| (k.clone(), secrecy::SecretString::from(v.clone())))
        .collect();
    let logical_id = if let Some(cmd) = command {
        compute_workspace_scoped_logical_id(hmac_key, cmd, args, cwd_state, &secret_env).0
    } else {
        let mut h = Sha256::new();
        h.update(b"remote_or_stashed:");
        h.update(server_name.as_bytes());
        hex::encode(h.finalize())
    };
    let group = normalize_cross_client_server_group(server_name, command, args).map(|g| g.0);
    (logical_id, group)
}

#[allow(clippy::too_many_arguments)]
pub fn compute_logical_and_group_cached(
    hmac_key: &HmacKey,
    lineage: &mut LineageTracker,
    _client: Option<ClientId>,
    server_name: &str,
    command: Option<&str>,
    args: &[String],
    cwd_state: &CwdState,
    env_pairs: &[(String, String)],
) -> (String, Option<String>) {
    let logical_id = if let Some(cmd) = command {
        let canonical_exe = lineage.canonicalize_path_cached(cmd);
        let canonical_cwd = match cwd_state {
            CwdState::Known(path) => CwdState::Known(lineage.canonicalize_path_cached(path)),
            CwdState::Global => CwdState::Global,
            CwdState::Unknown => CwdState::Unknown,
        };
        hmac_key.hmac_identity(&canonical_exe, args, &canonical_cwd, env_pairs)
    } else {
        let mut h = Sha256::new();
        h.update(b"remote_or_stashed:");
        h.update(server_name.as_bytes());
        hex::encode(h.finalize())
    };
    let group = normalize_cross_client_server_group(server_name, command, args).map(|g| g.0);
    (logical_id, group)
}

pub fn compute_wrap_eligibility_v2_3(
    client: Option<ClientId>,
    cfg: Option<&ConfiguredServer>,
    is_remote: bool,
    wrappable: bool,
    already_wrapped: bool,
    is_synced_stub: bool,
    kill_switch_active: bool,
) -> (bool, Option<String>, Option<String>) {
    let Some(c) = client else {
        return (
            false,
            Some("unknown_client".to_string()),
            Some("Unknown client config".to_string()),
        );
    };
    if c == ClientId::Hermes {
        return (
            false,
            Some("hermes_no_wrap_v2".to_string()),
            Some("Hermes uses YAML (NO_WRAP_V2 — safe toggle only)".to_string()),
        );
    }
    if is_synced_stub {
        return (
            false,
            Some("synced_stub".to_string()),
            Some("Synced proxy stub (cross-app link)".to_string()),
        );
    }
    if is_remote {
        return (
            false,
            Some("remote_transport_no_wrap".to_string()),
            Some("Remote HTTP/SSE server — no local process to wrap".to_string()),
        );
    }
    if !wrappable {
        return (
            false,
            Some("non_wrappable_entry".to_string()),
            Some("Non-standard server entry cannot be wrapped safely".to_string()),
        );
    }
    if let Some(cfg) = cfg {
        if !cfg.enabled {
            return (
                false,
                Some("disabled_before_wrap".to_string()),
                Some("Enable server before wrapping".to_string()),
            );
        }
        if cfg.command.is_some() {
            let pseudo = ParsedServer {
                name: cfg.server_name.clone(),
                enabled: cfg.enabled,
                command: cfg.command.clone(),
                args: cfg.args.clone(),
                url: cfg.url.clone(),
                has_env: false,
                env_refs: Vec::new(),
                transport: TransportKind::Stdio,
                wrappable,
                warning: None,
                ambiguous: false,
                project_scoped: false,
                blocked_reason_code: None,
                wrap_blocked_reason: None,
                remote_transport: None,
                remote_url_display: None,
                remote_has_headers: false,
            };
            if let Some(reason) = wrap_denylist_reason(&pseudo) {
                return (
                    false,
                    Some("denylist".to_string()),
                    Some(format!("Skipped by denylist: {reason}")),
                );
            }
        }
    }
    if kill_switch_active {
        return (
            false,
            Some("kill_switch_active".to_string()),
            Some("Kill-Switch v2 is active".to_string()),
        );
    }
    if already_wrapped {
        return (false, Some("already_wrapped".to_string()), None);
    }
    (true, None, None)
}

/// Static GUI allowlist (`G0-H8`): ONLY desktop GUI `.app` hosts emit `quit_and_relaunch` and
/// `restart_target_bundle_id`. CLI hosts (`claude_code`, `codex`, `opencode*`, `hermes`) emit
/// `cli_reload_hint` and `None` so restarting `claude_code` NEVER kills Claude Desktop.
pub fn compute_restart_action(client: Option<ClientId>) -> (String, Option<String>) {
    let Some(c) = client else {
        return ("cli_reload_hint".to_string(), None);
    };
    match c {
        ClientId::ClaudeDesktop => (
            "quit_and_relaunch".to_string(),
            Some("com.anthropic.claudefordesktop".to_string()),
        ),
        ClientId::Cursor => (
            "quit_and_relaunch".to_string(),
            Some("com.todesktop.230313mzl4w4u92".to_string()),
        ),
        ClientId::VsCode => (
            "quit_and_relaunch".to_string(),
            Some("com.microsoft.VSCode".to_string()),
        ),
        ClientId::VsCodeInsiders => (
            "quit_and_relaunch".to_string(),
            Some("com.microsoft.VSCodeInsiders".to_string()),
        ),
        ClientId::Windsurf => (
            "quit_and_relaunch".to_string(),
            Some("com.exafunction.windsurf".to_string()),
        ),
        ClientId::Antigravity => (
            "quit_and_relaunch".to_string(),
            Some("com.google.antigravity".to_string()),
        ),
        ClientId::ClaudeCode
        | ClientId::Codex
        | ClientId::OpenCodeJsonc
        | ClientId::OpenCodeJson
        | ClientId::Hermes
        | ClientId::GeminiCli
        | ClientId::Cline
        | ClientId::RooCode => ("cli_reload_hint".to_string(), None),
    }
}

pub fn compute_binary_health(
    wrapped: Option<&WrappedServerRecord>,
    path_entries: &[String],
) -> String {
    let Some(rec) = wrapped else {
        return "ok".to_string();
    };
    let Some(ref expected_sha) = rec.binary_sha256 else {
        return "ok".to_string();
    };
    let cmd_opt = serde_json::from_str::<Option<String>>(&rec.original_command_json)
        .ok()
        .flatten()
        .or_else(|| {
            (!rec.original_command_json.is_empty()).then_some(rec.original_command_json.clone())
        });
    let Some(cmd) = cmd_opt else {
        return "ok".to_string();
    };
    match resolve_executable_and_interpreter(&cmd, path_entries) {
        Ok(resolved) => {
            if &resolved.binary_sha256 == expected_sha {
                "ok".to_string()
            } else {
                "changed".to_string()
            }
        }
        Err(_) => "missing".to_string(),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostInstanceEntry {
    pub pid: u32,
    pub start_abstime: u64,
}

pub fn collect_client_host_instances(
    client: ClientId,
    procs: &[RawProcess],
) -> Vec<HostInstanceEntry> {
    let target_host = match client {
        ClientId::OpenCodeJsonc | ClientId::OpenCodeJson => "OpenCode",
        ClientId::Antigravity => "Antigravity",
        ClientId::Hermes => "Hermes",
        ClientId::ClaudeDesktop | ClientId::ClaudeCode => "Claude",
        ClientId::Codex => "Codex",
        ClientId::VsCode | ClientId::Cline | ClientId::RooCode => "VS Code",
        ClientId::VsCodeInsiders => "VS Code Insiders",
        ClientId::GeminiCli => "Gemini CLI",
        ClientId::Cursor => "Cursor",
        ClientId::Windsurf => "Windsurf",
    };

    let mut out = Vec::new();
    for p in procs {
        let exe_l = p.exe_path.to_ascii_lowercase();
        let comm_l = p.comm.to_ascii_lowercase();
        let is_helper = exe_l.contains("helper.app")
            || exe_l.contains(" helper (")
            || comm_l.contains("helper");
        if is_helper {
            continue;
        }
        let matches = identify_bundled_ai_host(&p.exe_path) == Some(target_host)
            || match_host_signature(p) == Some(target_host);
        if matches {
            out.push(HostInstanceEntry {
                pid: p.pid,
                start_abstime: p.start_abstime,
            });
        }
    }
    out
}

pub fn compute_effective_restart_state(
    rec: &WrappedServerRecord,
    configured_enabled: bool,
    active_stub_count: u32,
    legacy_direct_pid: Option<u32>,
    procs: &[RawProcess],
    boot_uuid: &str,
    uptime_secs: u64,
) -> String {
    if rec.restart_state == "restore_failed" {
        return "restore_failed".to_string();
    }
    if !configured_enabled {
        return "none".to_string();
    }
    if active_stub_count > 0 {
        if legacy_direct_pid.is_some() {
            return "duplicate_active".to_string();
        }
        return "stub_active".to_string();
    }
    if !rec.host_was_running_at_wrap {
        if let (Some(aw_boot), Some(aw_up)) = (
            rec.awaiting_since_boot_uuid.as_ref(),
            rec.awaiting_since_uptime_secs,
        ) {
            if aw_boot.as_str() == boot_uuid
                && uptime_secs.saturating_sub(aw_up) > STUB_TIMEOUT_SECS
            {
                return "stub_timeout".to_string();
            }
            return "awaiting_stub".to_string();
        }
        return if matches!(rec.restart_state.as_str(), "awaiting_stub" | "stub_timeout") {
            rec.restart_state.clone()
        } else {
            "none".to_string()
        };
    }

    // Check tracked host instances (`host_instances_json` or single `host_main_pid_at_wrap`).
    let mut tracked_still_alive = false;
    if let Some(ref json_str) = rec.host_instances_json {
        if let Ok(instances) = serde_json::from_str::<Vec<HostInstanceEntry>>(json_str) {
            tracked_still_alive = instances.iter().any(|inst| {
                procs
                    .iter()
                    .any(|p| p.pid == inst.pid && p.start_abstime == inst.start_abstime)
            });
        }
    } else if let (Some(pid), Some(st)) = (
        rec.host_main_pid_at_wrap,
        rec.host_main_start_abstime_at_wrap,
    ) {
        tracked_still_alive = procs.iter().any(|p| p.pid == pid && p.start_abstime == st);
    }

    if tracked_still_alive {
        "pending_restart".to_string()
    } else if let (Some(aw_boot), Some(aw_up)) = (
        rec.awaiting_since_boot_uuid.as_ref(),
        rec.awaiting_since_uptime_secs,
    ) {
        if aw_boot.as_str() == boot_uuid && uptime_secs.saturating_sub(aw_up) > STUB_TIMEOUT_SECS {
            "stub_timeout".to_string()
        } else {
            "awaiting_stub".to_string()
        }
    } else {
        "awaiting_stub".to_string()
    }
}

pub fn load_or_default_path_snapshot(home: &Path, db: &StateDb) -> PathSnapshotDto {
    if let Ok(Some(raw)) = db.get_daemon_meta("user_path_snapshot") {
        if let Ok(dto) = serde_json::from_str::<PathSnapshotDto>(&raw) {
            if !dto.entries.is_empty() {
                return dto;
            }
        }
    }
    let snap = build_deterministic_macos_path(home);
    path_snapshot_to_dto(&snap)
}

pub fn path_snapshot_to_dto(snap: &PathSnapshot) -> PathSnapshotDto {
    PathSnapshotDto {
        entries: snap.entries.clone(),
        source: snap.source.clone(),
        captured_at: snap.captured_at,
        path_sha256: snap.path_sha256.clone(),
    }
}

pub fn persist_path_snapshot(
    db: &StateDb,
    dto: &PathSnapshotDto,
    now_secs: i64,
) -> Result<(), CoreError> {
    let json_str = serde_json::to_string(dto)?;
    db.set_daemon_meta("user_path_snapshot", &json_str, now_secs)?;
    Ok(())
}

pub fn is_auto_wrap_globally_paused(
    db: &StateDb,
    boot_uuid: &str,
    uptime_secs: u64,
    now_secs: i64,
) -> Option<i64> {
    let raw = db
        .get_daemon_meta("auto_wrap_global_pause")
        .ok()
        .flatten()?;
    let meta = serde_json::from_str::<AutoWrapGlobalPauseMeta>(&raw).ok()?;
    let active_by_uptime = match (
        meta.paused_until_boot_uuid.as_deref(),
        meta.paused_until_uptime_secs,
    ) {
        (Some(b), Some(until)) if b == boot_uuid => uptime_secs < until,
        _ => false,
    };
    let active_by_wall = meta.paused_until_wall_unix.is_some_and(|w| now_secs < w);
    if active_by_uptime || active_by_wall {
        meta.paused_until_wall_unix
    } else {
        None
    }
}

pub fn build_auto_wrap_summary_dto(
    db: &StateDb,
    boot_uuid: &str,
    uptime_secs: u64,
    now_secs: i64,
) -> AutoWrapSummaryDto {
    let policies = db.list_auto_wrap_policies().unwrap_or_default();
    let policy_map: HashMap<ClientId, AutoWrapPolicyRecord> =
        policies.into_iter().map(|p| (p.client, p)).collect();

    let clients = ClientId::all()
        .iter()
        .map(|&c| {
            if let Some(p) = policy_map.get(&c) {
                let paused_wall = match (
                    p.pause_boot_uuid.as_deref(),
                    p.paused_until_uptime_secs,
                    p.paused_until_wall_unix,
                ) {
                    (Some(b), Some(u), w) if b == boot_uuid && uptime_secs < u => w,
                    (_, _, Some(w)) if now_secs < w => Some(w),
                    _ => None,
                };
                AutoWrapClientPolicyDto {
                    client: c.slug().to_string(),
                    enabled: p.enabled,
                    paused_until_wall_unix: paused_wall,
                    circuit_broken_reason: p.circuit_broken_reason.clone(),
                    consecutive_failures: p.consecutive_client_failures,
                }
            } else {
                AutoWrapClientPolicyDto {
                    client: c.slug().to_string(),
                    enabled: false,
                    paused_until_wall_unix: None,
                    circuit_broken_reason: None,
                    consecutive_failures: 0,
                }
            }
        })
        .collect();

    let rejected_decisions = db
        .list_auto_wrap_decisions()
        .unwrap_or_default()
        .into_iter()
        .filter(|d| d.decision == "rejected" || d.decision == "unwrapped_opt_out")
        .map(|d| AutoWrapDecisionDto {
            instance_key: d.instance_key,
            client: d.client.slug().to_string(),
            server_name: d.server_name,
            decision: d.decision,
            updated_at: d.updated_at,
        })
        .collect();

    AutoWrapSummaryDto {
        global_paused_until_wall_unix: is_auto_wrap_globally_paused(
            db,
            boot_uuid,
            uptime_secs,
            now_secs,
        ),
        clients,
        rejected_decisions,
    }
}

pub fn build_review_queue_dtos(db: &StateDb) -> Vec<ReviewQueueItemDto> {
    db.list_review_queue_items()
        .unwrap_or_default()
        .into_iter()
        .map(|r| {
            let reason_codes: Vec<String> =
                serde_json::from_str(&r.reason_codes_json).unwrap_or_default();
            let preview: RedactedReviewPreview = serde_json::from_str(&r.redacted_preview_json)
                .unwrap_or(RedactedReviewPreview {
                    share_mode: AUTO_WRAP_SHARE_MODE.to_string(),
                    redacted_command_preview: String::new(),
                    redacted_args_preview: Vec::new(),
                    redacted_env_keys: Vec::new(),
                });
            ReviewQueueItemDto {
                instance_key: r.instance_key,
                client: r.client.slug().to_string(),
                server_name: r.server_name,
                config_path: r.config_path,
                config_hmac: r.config_hmac,
                reason_codes,
                redacted_env_keys: preview.redacted_env_keys,
                redacted_args_preview: preview.redacted_args_preview,
                redacted_command_preview: preview.redacted_command_preview,
                created_at: r.created_at,
                updated_at: r.updated_at,
                kind: r.kind,
                drift_detail: r
                    .drift_detail_json
                    .as_deref()
                    .and_then(|s| serde_json::from_str(s).ok()),
            }
        })
        .collect()
}

pub enum AutoWrapPassOutcome {
    RetryParseLater,
    Processed {
        wrapped: Vec<WrapOutcome>,
        db_changed: bool,
    },
}

#[allow(clippy::too_many_arguments)]
pub fn run_auto_wrap_pass_for_client(
    home: &Path,
    paths: &mcp_pulse_core::paths::AppPaths,
    db: &StateDb,
    audit: &AuditLog,
    stash: &Plaintext0600Stash,
    hmac_key: &HmacKey,
    recent_writes: &RecentWrites,
    client: ClientId,
    path_entries: &[String],
    proxy_bin: &Path,
    lazy_idle_minutes: u32,
    boot_uuid: &str,
    uptime_secs: u64,
    now_secs: i64,
    tx_prefix: &str,
) -> AutoWrapPassOutcome {
    if client == ClientId::Hermes || check_kill_switch_file(paths) {
        return AutoWrapPassOutcome::Processed {
            wrapped: Vec::new(),
            db_changed: false,
        };
    }
    if is_auto_wrap_globally_paused(db, boot_uuid, uptime_secs, now_secs).is_some() {
        return AutoWrapPassOutcome::Processed {
            wrapped: Vec::new(),
            db_changed: false,
        };
    }

    let Some(mut policy) = db.get_auto_wrap_policy(client).ok().flatten() else {
        return AutoWrapPassOutcome::Processed {
            wrapped: Vec::new(),
            db_changed: false,
        };
    };
    if !policy.enabled || policy.circuit_broken_reason.is_some() {
        return AutoWrapPassOutcome::Processed {
            wrapped: Vec::new(),
            db_changed: false,
        };
    }
    let client_paused = match (
        policy.pause_boot_uuid.as_deref(),
        policy.paused_until_uptime_secs,
        policy.paused_until_wall_unix,
    ) {
        (Some(b), Some(u), _) if b == boot_uuid && uptime_secs < u => true,
        (_, _, Some(w)) if now_secs < w => true,
        _ => false,
    };
    if client_paused {
        return AutoWrapPassOutcome::Processed {
            wrapped: Vec::new(),
            db_changed: false,
        };
    }

    let cfg_path = client.default_config_path(home);
    if !cfg_path.is_file() {
        return AutoWrapPassOutcome::Processed {
            wrapped: Vec::new(),
            db_changed: false,
        };
    }
    let Ok(raw) = fs::read_to_string(&cfg_path) else {
        return AutoWrapPassOutcome::Processed {
            wrapped: Vec::new(),
            db_changed: false,
        };
    };
    let parsed_list = match adapter_for(client).list_servers(&raw) {
        Ok(list) => list,
        Err(_) => return AutoWrapPassOutcome::RetryParseLater,
    };

    let synced_targets: HashSet<(ClientId, String)> = db
        .list_synced_links()
        .unwrap_or_default()
        .into_iter()
        .map(|l| (l.target_client, l.target_server_name))
        .collect();

    let engine = WrapEngine::new(
        &paths.journal_path,
        stash,
        db,
        audit,
        proxy_bin.to_path_buf(),
    );
    let hmac_epoch = db
        .get_daemon_meta("hmac_key_epoch")
        .ok()
        .flatten()
        .or_else(|| db.get_daemon_meta("hmac_epoch").ok().flatten())
        .and_then(|s| s.trim().trim_matches('"').parse::<i64>().ok())
        .unwrap_or(1);
    let mut wrapped_outcomes = Vec::new();
    let mut db_changed = false;

    for (idx, parsed) in parsed_list.into_iter().enumerate() {
        let server_name = parsed.name.clone();
        let instance_key = format!("{}:{}", client.slug(), server_name);
        let already_wrapped = db
            .get_wrapped_server_by_client_server(client, &server_name)
            .ok()
            .flatten()
            .is_some();
        let is_synced_stub = synced_targets.contains(&(client, server_name.clone()));

        if already_wrapped || is_synced_stub || !parsed.enabled {
            if db
                .delete_review_queue_item_by_kind(&instance_key, "auto_wrap")
                .unwrap_or(false)
            {
                db_changed = true;
            }
            continue;
        }

        let env_pairs = extract_config_env_pairs(home, client, &server_name);
        let cfg_hmac = hmac_key
            .hmac_config(
                client.slug(),
                &server_name,
                parsed.command.as_deref(),
                &parsed.args,
                &env_pairs,
                None,
            )
            .unwrap_or_default();

        if let Ok(Some(dec)) = db.get_auto_wrap_decision(&instance_key) {
            if matches!(dec.decision.as_str(), "rejected" | "unwrapped_opt_out")
                && dec.config_hmac == cfg_hmac
            {
                continue;
            }
            if let (Some(rb), Some(ru)) = (
                dec.next_retry_boot_uuid.as_ref(),
                dec.next_retry_uptime_secs,
            ) {
                if rb.as_str() == boot_uuid && uptime_secs < ru {
                    continue;
                }
            }
        }

        let classification = evaluate_auto_wrap_eligibility(&AutoWrapCandidateInput {
            client,
            server_name: server_name.clone(),
            parsed: parsed.clone(),
            env_pairs: env_pairs.clone(),
            path_snapshot_entries: path_entries.to_vec(),
            live_host_path_entries: None,
            already_wrapped,
            is_synced_stub,
        });

        match classification {
            AutoWrapClassification::AutoEligibleLazyOnly {
                resolved_binary, ..
            } => {
                let tx_id = format!("{tx_prefix}-{idx}");
                let _in_flight = recent_writes.record_in_flight(&cfg_path);
                match engine.wrap_server_at(
                    &tx_id,
                    client,
                    &server_name,
                    &cfg_path,
                    Some(AUTO_WRAP_SHARE_MODE),
                    Some(lazy_idle_minutes),
                    false,
                    "auto_wrap",
                    now_secs,
                ) {
                    Ok(out) => {
                        recent_writes.record(&cfg_path, out.sha256_after.clone());
                        let _ = db.delete_review_queue_item_by_kind(&instance_key, "auto_wrap");
                        let approved_hashes_json = compute_approved_arg_hashes_json(&parsed.args);
                        let _ = db.update_wrapped_binary_metadata(
                            &out.server_id,
                            Some(resolved_binary.resolved_canonical_path.as_str()),
                            resolved_binary.resolved_interpreter_path.as_deref(),
                            Some(resolved_binary.binary_dev as i64),
                            Some(resolved_binary.binary_ino as i64),
                            Some(resolved_binary.binary_size as i64),
                            Some(resolved_binary.binary_mtime_ns),
                            Some(resolved_binary.binary_sha256.as_str()),
                            Some(approved_hashes_json.as_str()),
                            Some(cfg_hmac.as_str()),
                            Some(hmac_epoch),
                        );
                        let _ = db.upsert_auto_wrap_decision(&AutoWrapDecisionRecord {
                            instance_key,
                            client,
                            server_name,
                            decision: "approved".to_string(),
                            config_hmac: cfg_hmac,
                            hmac_epoch,
                            binary_sha256: Some(resolved_binary.binary_sha256),
                            approved_arg_hashes_json: Some(approved_hashes_json),
                            consecutive_failures: 0,
                            next_retry_boot_uuid: None,
                            next_retry_uptime_secs: None,
                            updated_at: now_secs,
                        });
                        policy.consecutive_client_failures = 0;
                        policy.circuit_broken_reason = None;
                        policy.updated_at = now_secs;
                        let _ = db.upsert_auto_wrap_policy(&policy);
                        wrapped_outcomes.push(out);
                    }
                    Err(err) => {
                        let prev_fails = db
                            .get_auto_wrap_decision(&instance_key)
                            .ok()
                            .flatten()
                            .map(|d| d.consecutive_failures)
                            .unwrap_or(0);
                        let new_fails = prev_fails.saturating_add(1);
                        let backoff_secs =
                            (30u64.saturating_mul(1u64 << new_fails.min(5))).min(960);
                        let _ = db.upsert_auto_wrap_decision(&AutoWrapDecisionRecord {
                            instance_key,
                            client,
                            server_name,
                            decision: "approved".to_string(),
                            config_hmac: cfg_hmac,
                            hmac_epoch,
                            binary_sha256: Some(resolved_binary.binary_sha256),
                            approved_arg_hashes_json: None,
                            consecutive_failures: new_fails,
                            next_retry_boot_uuid: Some(boot_uuid.to_string()),
                            next_retry_uptime_secs: Some(uptime_secs.saturating_add(backoff_secs)),
                            updated_at: now_secs,
                        });
                        policy.consecutive_client_failures =
                            policy.consecutive_client_failures.saturating_add(1);
                        if policy.consecutive_client_failures >= AUTO_WRAP_CIRCUIT_BREAKER_THRESHOLD
                        {
                            policy.circuit_broken_reason = Some(format!(
                                "auto-wrap circuit breaker tripped after {} failures: {}",
                                policy.consecutive_client_failures, err
                            ));
                        }
                        policy.updated_at = now_secs;
                        let _ = db.upsert_auto_wrap_policy(&policy);
                        db_changed = true;
                    }
                }
            }
            AutoWrapClassification::NeedsReview {
                reason_codes,
                redacted_preview,
            } => {
                let reason_codes_json =
                    serde_json::to_string(&reason_codes).unwrap_or_else(|_| "[]".to_string());
                let preview_json =
                    serde_json::to_string(&redacted_preview).unwrap_or_else(|_| "{}".to_string());
                let existing = db.get_review_queue_item(&instance_key).ok().flatten();
                let changed_item = existing.as_ref().is_none_or(|r| {
                    r.config_hmac != cfg_hmac
                        || r.reason_codes_json != reason_codes_json
                        || r.redacted_preview_json != preview_json
                });
                let created_at = existing.map(|r| r.created_at).unwrap_or(now_secs);
                if db
                    .upsert_review_queue_item(&ReviewQueueRecord {
                        instance_key,
                        client,
                        server_name,
                        config_path: cfg_path.display().to_string(),
                        config_hmac: cfg_hmac,
                        hmac_epoch,
                        reason_codes_json,
                        redacted_preview_json: preview_json,
                        created_at,
                        updated_at: now_secs,
                        kind: "auto_wrap".to_string(),
                        drift_detail_json: None,
                    })
                    .is_ok()
                    && changed_item
                {
                    db_changed = true;
                }
            }
            AutoWrapClassification::Excluded { .. } => {
                if db
                    .delete_review_queue_item_by_kind(&instance_key, "auto_wrap")
                    .unwrap_or(false)
                {
                    db_changed = true;
                }
            }
        }
    }

    AutoWrapPassOutcome::Processed {
        wrapped: wrapped_outcomes,
        db_changed,
    }
}

pub fn validated_entries_or_default(home: &Path, entries: Vec<String>) -> Vec<String> {
    let uid = unsafe { libc::geteuid() };
    let valid = validate_path_entries(&entries, uid);
    if valid.is_empty() {
        build_deterministic_macos_path(home).entries
    } else {
        valid
    }
}

pub fn extract_sha256_after_from_detail(detail: Option<&str>) -> Option<String> {
    let raw = detail?;
    for part in raw.split(|c: char| c == ';' || c.is_ascii_whitespace()) {
        if let Some(val) = part.strip_prefix("sha256_after=") {
            if !val.is_empty() {
                return Some(val.to_string());
            }
        }
    }
    None
}

pub fn derive_caller_kind_from_exe(caller_exe: &str) -> &'static str {
    match caller_exe {
        "ui" => "ui",
        "cli" => "cli",
        "auto_reaper" | "mcp-pulsed" => "auto_reaper",
        "auto_wrap" => "auto_wrap",
        "mcp-pulse-broker" => "broker",
        other if other.contains("MCPPulse.app") => "ui",
        _ => "cli",
    }
}

pub fn find_audit_entry_by_tx_id(
    audit_dir: &Path,
    audit: &AuditLog,
    tx_id: &str,
) -> Option<AuditEntry> {
    let read_dir = fs::read_dir(audit_dir).ok()?;
    let mut dates: Vec<String> = read_dir
        .filter_map(|e| e.ok())
        .filter_map(|e| {
            e.file_name()
                .to_str()
                .and_then(|s| s.strip_prefix("audit-"))
                .and_then(|s| s.strip_suffix(".jsonl"))
                .filter(|d| NaiveDate::parse_from_str(d, "%Y-%m-%d").is_ok())
                .map(String::from)
        })
        .collect();
    dates.sort();
    dates.reverse();

    for date in dates {
        if let Ok(entries) = audit.read_entries_for_date(&date) {
            if let Some(found) = entries.into_iter().rev().find(|e| e.tx_id == tx_id) {
                return Some(found);
            }
        }
    }
    None
}

#[allow(clippy::result_large_err)]
pub fn compute_file_sha256(path: &Path) -> Result<String, ApiError> {
    let bytes = fs::read(path).map_err(|e| {
        ApiError::new(
            ErrorCode::ErrNotFound,
            format!("failed reading {}: {e}", path.display()),
        )
    })?;
    Ok(hex::encode(Sha256::digest(&bytes)))
}

pub fn is_auto_pin_audit_outcome(outcome: &str) -> bool {
    matches!(outcome, "TOOL_PIN_AUTO_UPDATED" | "TOOL_PIN_AUTO_HEALED")
}

pub fn check_audit_entry_can_undo(home: &Path, entry: &AuditEntry) -> (bool, Option<String>) {
    if !matches!(
        entry.action,
        AuditAction::McpDisable | AuditAction::McpEnable
    ) || is_auto_pin_audit_outcome(&entry.outcome)
    {
        return (false, None);
    }
    let (Some(client), Some(_server)) = (entry.client, entry.server_name.as_deref()) else {
        return (false, None);
    };
    let expected_sha = extract_sha256_after_from_detail(entry.detail.as_deref());
    let cfg_path = client.default_config_path(home);
    let can_undo = match &expected_sha {
        Some(exp) => compute_file_sha256(&cfg_path).is_ok_and(|live| &live == exp),
        None => cfg_path.is_file(),
    };
    (can_undo, expected_sha)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_extract_config_env_pairs_preserves_number_and_bool_for_config_hmac_parity() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path();
        let cursor_dir = home.join(".cursor");
        fs::create_dir_all(&cursor_dir).unwrap();
        fs::write(
            cursor_dir.join("mcp.json"),
            serde_json::json!({
                "mcpServers": {
                    "num_srv": {
                        "command": "/bin/echo",
                        "args": ["ok"],
                        "env": { "PORT": 8080, "DEBUG": true }
                    }
                }
            })
            .to_string(),
        )
        .unwrap();

        let extracted = extract_config_env_pairs(home, ClientId::Cursor, "num_srv");
        assert_eq!(
            extracted,
            vec![
                ("DEBUG".to_string(), "true".to_string()),
                ("PORT".to_string(), "8080".to_string()),
            ]
        );
        let key = HmacKey::from_bytes([9u8; 32]);
        let daemon_hmac = key
            .hmac_config(
                "cursor",
                "num_srv",
                Some("/bin/echo"),
                &["ok".to_string()],
                &extracted,
                None,
            )
            .unwrap();
        let broker_pairs =
            parse_original_env_json_pairs(r#"{"PORT": 8080, "DEBUG": true}"#).unwrap();
        let broker_hmac = key
            .hmac_config(
                "cursor",
                "num_srv",
                Some("/bin/echo"),
                &["ok".to_string()],
                &broker_pairs,
                None,
            )
            .unwrap();
        assert_eq!(daemon_hmac, broker_hmac);
    }
}

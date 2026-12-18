use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::time::{SystemTime, UNIX_EPOCH};

use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::config::jsonc_adapter::{
    jsonc_node_has_keychain_env_ref, replace_json_stash_payload_raw_node,
};
use crate::config::stash::{sanitize_server_filename, Plaintext0600Stash, StashCodec};
use crate::config::toml_adapter::toml_node_has_keychain_env_ref;
use crate::config::wal::{
    atomic_write_target_bound, atomic_write_target_bound_staged, is_cancelled,
    read_resolved_target, sha256_hex, verify_target_cas_and_identity, AtomicWriteError,
    JournalWriteError, RecoveryOutcome, RecoveryReport, WalEngine, WalJournal, WalOpKind, WalState,
    EMPTY_NEW_FILE_SHA, JOURNAL_SCHEMA_VERSION,
};
use crate::config::{
    adapter_for, attach_config_path, detect_pulse_proxy_entry, detect_wrap_block_reason,
    extract_pulse_proxy_server_id, matches_canonical_proxy_stub_exact,
    matches_equivalent_proxy_stub, proxy_args_mention_server_id, wrap_block_reason_message,
    ClientId, ConfigFormat, ParsedServer, StubRemovalOutcome, TransportKind,
};
use crate::fs_sync::full_fsync_dir;
use crate::model::classifier::classify_safety_class;
use crate::paths::{validate_server_id, AppPaths, MAX_SERVER_ID_LEN};
use crate::storage::audit_log::{AuditAction, AuditEntry, AuditLog};
use crate::storage::state_db::{
    authoritative_remote_link_owner, RemoteSyncedLinkRecord, StateDb, SyncedLinkRecord,
    WrappedServerRecord,
};
use crate::{CoreError, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WrapMutationHookPoint {
    BeforeRename,
    AfterRenameBeforeCommit,
    AfterCommitted,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrapOutcome {
    pub server_id: String,
    pub client: ClientId,
    pub server_name: String,
    pub dry_run: bool,
    pub already_wrapped: bool,
    pub backup_path: Option<PathBuf>,
    pub sha256_before: String,
    pub sha256_after: String,
    pub wrapped_node_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnwrapOutcome {
    pub server_id: String,
    pub client: ClientId,
    pub server_name: String,
    pub status: String,
    pub dry_run: bool,
    pub backup_path: Option<PathBuf>,
    pub sha256_before: String,
    pub sha256_after: String,
    pub warning: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteSyncLinkOutcome {
    pub link: RemoteSyncedLinkRecord,
    pub dry_run: bool,
    pub already_synced: bool,
    pub backup_path: Option<PathBuf>,
    pub sha256_before: String,
    pub sha256_after: String,
    /// When `Some`, `WalState::Committed` was durably written (the target config and DB link
    /// committed), but post-commit audit/cleanup failed and immediate recovery did not clear the
    /// `Committed` journal. Callers should treat this target as committed and reconcile cleanup
    /// before admitting another writer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_commit_cleanup_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteUnsyncOutcome {
    pub source_client: ClientId,
    pub source_server_name: String,
    pub target_client: ClientId,
    pub target_server_name: String,
    pub dry_run: bool,
    pub removed_from_config: bool,
    pub skipped_user_modified: bool,
    pub skipped_not_found: bool,
    pub detail: Option<String>,
    pub backup_path: Option<PathBuf>,
    pub sha256_before: String,
    pub sha256_after: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncConflictInfo {
    pub target_client: ClientId,
    pub target_server_name: String,
    pub existing_kind: String,
    pub existing_source_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncLinkOutcome {
    pub link: SyncedLinkRecord,
    pub dry_run: bool,
    pub already_synced: bool,
    pub backup_path: Option<PathBuf>,
    pub sha256_before: String,
    pub sha256_after: String,
    /// When `Some`, `WalState::Committed` was durably written (the target config and DB link
    /// committed), but post-commit audit/cleanup failed and immediate recovery did not clear the
    /// `Committed` journal. Callers should treat this target as committed and reconcile cleanup
    /// before admitting another writer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_commit_cleanup_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnsyncOutcome {
    pub source_server_id: String,
    pub target_client: ClientId,
    pub target_server_name: String,
    pub dry_run: bool,
    pub removed_from_config: bool,
    pub skipped_user_modified: bool,
    pub skipped_not_found: bool,
    pub detail: Option<String>,
    pub backup_path: Option<PathBuf>,
    pub sha256_before: String,
    pub sha256_after: String,
}

/// Checks `~/.config/mcp-pulse/disable-v2` global v2 kill-switch file.
pub fn check_kill_switch_file(paths: &AppPaths) -> bool {
    paths.disable_v2_path().exists()
}

pub fn canonical_server_id(client: ClientId, server_name: &str) -> String {
    let base = format!(
        "{}__{}",
        client.slug(),
        sanitize_server_filename(server_name)
    );
    if base.len() <= MAX_SERVER_ID_LEN && validate_server_id(&base).is_ok() {
        return base;
    }
    append_hash8_suffix(&base, client, server_name)
}

/// Collision-free `server_id` resolution (`G0-H1`):
/// - Preserves any existing `wrapped_servers` `server_id` for `(client, server_name)`
/// - Appends deterministic 8-hex SHA-256 suffix of `(client, server_name)` if sanitized slug
///   collides in DB or with sibling server names in the same config (or exceeds 128 chars).
pub fn resolve_server_id_collision_free(
    db: &StateDb,
    client: ClientId,
    server_name: &str,
    sibling_server_names: &[&str],
) -> Result<String> {
    if let Some(existing) = db.get_wrapped_server_by_client_server(client, server_name)? {
        return Ok(existing.server_id);
    }

    let base_id = canonical_server_id(client, server_name);
    let db_collides = db
        .get_wrapped_server(&base_id)?
        .is_some_and(|other| other.client != client || other.server_name != server_name);
    let sibling_collides = sibling_server_names
        .iter()
        .any(|&other| other != server_name && canonical_server_id(client, other) == base_id);

    let candidate = if db_collides || sibling_collides {
        append_hash8_suffix(&base_id, client, server_name)
    } else {
        base_id
    };
    validate_server_id(&candidate)?;
    Ok(candidate)
}

fn append_hash8_suffix(base_id: &str, client: ClientId, server_name: &str) -> String {
    let mut seed = Vec::with_capacity(client.slug().len() + 1 + server_name.len());
    seed.extend_from_slice(client.slug().as_bytes());
    seed.push(0);
    seed.extend_from_slice(server_name.as_bytes());
    let hash8 = &sha256_hex(&seed)[..8];
    let max_prefix = MAX_SERVER_ID_LEN.saturating_sub(9);
    let prefix: String = base_id.chars().take(max_prefix).collect();
    format!("{prefix}_{hash8}")
}

pub fn client_cli_flag(client: ClientId) -> Result<&'static str> {
    match client {
        ClientId::OpenCodeJsonc | ClientId::OpenCodeJson => Ok("opencode"),
        ClientId::Antigravity => Ok("antigravity"),
        ClientId::ClaudeDesktop => Ok("claude_desktop"),
        ClientId::ClaudeCode => Ok("claude_code"),
        ClientId::VsCode => Ok("vscode"),
        ClientId::VsCodeInsiders => Ok("vscode_insiders"),
        ClientId::Codex => Ok("codex"),
        ClientId::Cursor => Ok("cursor"),
        ClientId::Windsurf => Ok("windsurf"),
        ClientId::GeminiCli => Ok("gemini_cli"),
        ClientId::Cline => Ok("cline"),
        ClientId::RooCode => Ok("roo_code"),
        ClientId::Hermes => Err(CoreError::UnsupportedOperation {
            client: ClientId::Hermes.slug().to_string(),
            detail: "Hermes YAML is NO_WRAP_V2".to_string(),
        }),
    }
}

/// Evaluates whether a parsed MCP config entry is disallowed from Lazy Proxy wrapping.
/// Returns a concise static reason when blocked.
pub fn wrap_denylist_reason(server: &ParsedServer) -> Option<&'static str> {
    if server.project_scoped {
        return Some("project-scoped entry is read-only");
    }
    if server.ambiguous {
        return Some("ambiguous OpenCode entry defined in multiple locations");
    }
    if server.transport == TransportKind::Remote {
        return Some("remote MCP entries are never wrapped");
    }
    if let Some(code) = server
        .wrap_blocked_reason
        .as_deref()
        .or(server.blocked_reason_code.as_deref())
    {
        if matches!(
            code,
            "unexpanded_host_vars" | "unsupported_env_file" | "unsupported_codex_env_vars"
        ) {
            return Some(wrap_block_reason_message(code));
        }
    }
    if let Some(code) =
        detect_wrap_block_reason(server.command.as_deref(), &server.args, &[], false, false)
    {
        return Some(wrap_block_reason_message(code));
    }
    if server.transport == TransportKind::InvalidOrEmpty || !server.wrappable {
        return Some("non-wrappable MCP entry (missing command or non-array args)");
    }
    if let Some(cmd) = server.command.as_deref() {
        let cmd_base = Path::new(cmd)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(cmd)
            .to_ascii_lowercase();
        if cmd_base == "mcp-pulse" || cmd_base == "mcp-pulse-broker" {
            return Some("self-wrap target (mcp-pulse / mcp-pulse-broker)");
        }
        if (cmd_base == "opencode" || cmd_base == "opencode-cli")
            && server.args.iter().any(|a| a == "serve")
        {
            return Some("opencode serve daemon target");
        }
        if server
            .args
            .iter()
            .any(|a| a.contains("opencode serve") || a.contains("opencode-cli serve"))
        {
            return Some("opencode serve daemon target");
        }
    }
    None
}

pub struct WrapEngine<'a> {
    journal_path: &'a Path,
    stash: &'a Plaintext0600Stash,
    db: &'a StateDb,
    audit: &'a AuditLog,
    proxy_bin: PathBuf,
    disable_v2_path: Option<PathBuf>,
    home_dir: Option<PathBuf>,
}

impl<'a> WrapEngine<'a> {
    pub fn new(
        journal_path: &'a Path,
        stash: &'a Plaintext0600Stash,
        db: &'a StateDb,
        audit: &'a AuditLog,
        proxy_bin: PathBuf,
    ) -> Self {
        let inferred_config_dir = stash
            .stash_dir_path()
            .parent()
            .filter(|_| {
                stash.stash_dir_path().file_name().and_then(|s| s.to_str()) == Some("stash")
            })
            .map(|p| p.to_path_buf());
        let inferred_disable_v2 = inferred_config_dir.as_ref().map(|c| c.join("disable-v2"));
        let inferred_home = inferred_config_dir
            .as_ref()
            .filter(|c| c.file_name().and_then(|s| s.to_str()) == Some("mcp-pulse"))
            .and_then(|c| c.parent())
            .filter(|cfg| cfg.file_name().and_then(|s| s.to_str()) == Some(".config"))
            .and_then(|cfg| cfg.parent())
            .map(|h| h.to_path_buf());

        Self {
            journal_path,
            stash,
            db,
            audit,
            proxy_bin,
            disable_v2_path: inferred_disable_v2,
            home_dir: inferred_home,
        }
    }

    pub fn with_disable_v2_path(mut self, path: PathBuf) -> Self {
        self.disable_v2_path = Some(path);
        self
    }

    pub fn with_home(mut self, home: PathBuf) -> Self {
        self.disable_v2_path = Some(home.join(".config").join("mcp-pulse").join("disable-v2"));
        self.home_dir = Some(home);
        self
    }

    fn is_kill_switch_active(&self) -> bool {
        self.disable_v2_path.as_ref().is_some_and(|p| p.exists())
    }

    pub fn wrap_server(
        &self,
        client: ClientId,
        server_name: &str,
        target_path: &Path,
        dry_run: bool,
    ) -> Result<WrapOutcome> {
        self.wrap_server_with_options(client, server_name, target_path, None, None, dry_run)
    }

    pub fn wrap_server_with_options(
        &self,
        client: ClientId,
        server_name: &str,
        target_path: &Path,
        share_mode: Option<&str>,
        idle_minutes: Option<u32>,
        dry_run: bool,
    ) -> Result<WrapOutcome> {
        let tx_id = format!("wrap-{}", Uuid::new_v4());
        self.wrap_server_at(
            &tx_id,
            client,
            server_name,
            target_path,
            share_mode,
            idle_minutes,
            dry_run,
            "mcp-pulse",
            now_epoch_secs(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn wrap_server_at(
        &self,
        tx_id: &str,
        client: ClientId,
        server_name: &str,
        target_path: &Path,
        share_mode: Option<&str>,
        idle_minutes: Option<u32>,
        dry_run: bool,
        caller_exe: &str,
        now_secs: i64,
    ) -> Result<WrapOutcome> {
        self.wrap_server_at_with_hooks(
            tx_id,
            client,
            server_name,
            target_path,
            share_mode,
            idle_minutes,
            dry_run,
            caller_exe,
            now_secs,
            None,
            |_| Ok(()),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn wrap_server_at_cancellable(
        &self,
        tx_id: &str,
        client: ClientId,
        server_name: &str,
        target_path: &Path,
        share_mode: Option<&str>,
        idle_minutes: Option<u32>,
        dry_run: bool,
        caller_exe: &str,
        now_secs: i64,
        cancel_flag: Option<&AtomicBool>,
    ) -> Result<WrapOutcome> {
        self.wrap_server_at_with_hooks(
            tx_id,
            client,
            server_name,
            target_path,
            share_mode,
            idle_minutes,
            dry_run,
            caller_exe,
            now_secs,
            cancel_flag,
            |_| Ok(()),
        )
    }

    #[allow(clippy::too_many_arguments)]
    #[doc(hidden)]
    pub fn wrap_server_at_with_hooks<F>(
        &self,
        tx_id: &str,
        client: ClientId,
        server_name: &str,
        target_path: &Path,
        share_mode: Option<&str>,
        idle_minutes: Option<u32>,
        dry_run: bool,
        caller_exe: &str,
        now_secs: i64,
        cancel_flag: Option<&AtomicBool>,
        mut hook: F,
    ) -> Result<WrapOutcome>
    where
        F: FnMut(WrapMutationHookPoint) -> Result<()>,
    {
        let client_flag = client_cli_flag(client)?;
        if !dry_run && self.is_kill_switch_active() {
            return Err(CoreError::UnsupportedOperation {
                client: client.slug().to_string(),
                detail:
                    "v2 kill-switch (disable-v2) is active; disable kill-switch before wrapping"
                        .to_string(),
            });
        }

        let adapter = adapter_for(client);
        let (resolved_target, raw_before_opt) = read_resolved_target(target_path, false)?;
        let raw_before_bytes = raw_before_opt.unwrap_or_default();
        let sha256_before = sha256_hex(&raw_before_bytes);
        let raw_before =
            String::from_utf8(raw_before_bytes.clone()).map_err(|e| CoreError::ConfigParse {
                client: client.slug().to_string(),
                detail: format!("{}: non-UTF-8 config file: {e}", target_path.display()),
            })?;
        let parsed_servers = adapter
            .list_servers(&raw_before)
            .map_err(|e| attach_config_path(e, target_path))?;

        let sibling_names: Vec<&str> = parsed_servers.iter().map(|s| s.name.as_str()).collect();
        let server_id =
            resolve_server_id_collision_free(self.db, client, server_name, &sibling_names)?;
        let proxy_bin_str = self.proxy_bin.to_string_lossy();

        // Idempotency check: if already wrapped with matching wrapped_node_sha256, no-op cleanly.
        if let Some(existing) = self.db.get_wrapped_server(&server_id)? {
            if let Some(current_node_sha) = adapter
                .extract_server_node_sha256(&raw_before, server_name)
                .map_err(|e| attach_config_path(e, target_path))?
            {
                if current_node_sha == existing.wrapped_node_sha256 {
                    return Ok(WrapOutcome {
                        server_id,
                        client,
                        server_name: server_name.to_string(),
                        dry_run,
                        already_wrapped: true,
                        backup_path: None,
                        sha256_before: sha256_before.clone(),
                        sha256_after: sha256_before,
                        wrapped_node_sha256: existing.wrapped_node_sha256,
                    });
                }
            }
            if is_pointing_to_proxy(
                &parsed_servers,
                server_name,
                &server_id,
                &proxy_bin_str,
                client_flag,
            ) {
                return Err(CoreError::InvalidState(format!(
                    "server '{server_name}' in {} is already wrapped with proxy; unwrap first before re-wrapping",
                    client.slug()
                )));
            }
        } else if is_pointing_to_proxy(
            &parsed_servers,
            server_name,
            &server_id,
            &proxy_bin_str,
            client_flag,
        ) {
            return Err(CoreError::InvalidState(format!(
                "server '{server_name}' already points to mcp-pulse proxy without a wrapped_servers record"
            )));
        }

        let matched_parsed = parsed_servers.iter().find(|s| s.name == server_name);
        if let Some(parsed) = matched_parsed {
            if let Some(reason) = wrap_denylist_reason(parsed) {
                return Err(CoreError::UnsupportedOperation {
                    client: client.slug().to_string(),
                    detail: format!("skipped: {reason}"),
                });
            }
        }
        let was_enabled_before_wrap = matched_parsed.map(|s| s.enabled);

        let patch = adapter
            .patch_replace_server_node(
                &raw_before,
                server_name,
                &server_id,
                &proxy_bin_str,
                client_flag,
            )
            .map_err(|e| attach_config_path(e, target_path))?;
        adapter
            .validate_syntax(&patch.patched_text)
            .map_err(|e| attach_config_path(e, target_path))?;
        let sha256_after = sha256_hex(patch.patched_text.as_bytes());

        if dry_run {
            return Ok(WrapOutcome {
                server_id,
                client,
                server_name: server_name.to_string(),
                dry_run: true,
                already_wrapped: false,
                backup_path: None,
                sha256_before,
                sha256_after,
                wrapped_node_sha256: patch.wrapped_node_sha256,
            });
        }

        let wal = WalEngine::new(self.journal_path, self.stash, self.db, self.audit);
        wal.ensure_no_active_tx()?;

        let backup_path =
            self.stash
                .create_backup(client, &resolved_target.resolved_path, &raw_before_bytes)?;

        let mut journal = WalJournal {
            schema_version: JOURNAL_SCHEMA_VERSION,
            tx_id: tx_id.to_string(),
            op: WalOpKind::WrapServer,
            state: WalState::Preparing,
            client,
            server_name: server_name.to_string(),
            target_path: resolved_target.resolved_path.clone(),
            backup_path: Some(backup_path.clone()),
            stash_path: None,
            sha256_before: sha256_before.clone(),
            sha256_after: sha256_after.clone(),
            expected_server_exists_after: true,
            expected_enabled_after: None,
            caller_exe: caller_exe.to_string(),
            created_at_epoch_secs: now_secs,
            wrap_server_id: Some(server_id.clone()),
            sync_link_id: None,
            previous_remote_links: Vec::new(),
            staged_path: None,
            staged_dev: None,
            staged_ino: None,
        };
        wal.write_journal_atomic(&journal)?;

        // Persist original raw node + env secrets to 0600 state.db BEFORE mutating config.
        let orig_cmd_parsed = serde_json::from_str::<Option<String>>(&patch.original_command_json)
            .unwrap_or_else(|_| {
                (!patch.original_command_json.is_empty())
                    .then_some(patch.original_command_json.clone())
            });
        let orig_args_parsed =
            serde_json::from_str::<Vec<String>>(&patch.original_args_json).unwrap_or_default();
        let orig_env_keys: Vec<String> = serde_json::from_str::<
            serde_json::Map<String, serde_json::Value>,
        >(patch.original_env_json.expose_secret())
        .map(|m| m.keys().cloned().collect())
        .unwrap_or_default();
        let safety_class = classify_safety_class(
            server_name,
            orig_cmd_parsed.as_deref(),
            &orig_args_parsed,
            &orig_env_keys,
        );

        let resolved_share_mode = normalize_share_mode(server_name, share_mode);
        let original_raw_node_for_rollback = patch.original_raw_node.clone();
        let rec = WrappedServerRecord {
            server_id: server_id.clone(),
            client,
            config_source: target_path.display().to_string(),
            server_name: server_name.to_string(),
            original_raw_node: patch.original_raw_node,
            original_command_json: patch.original_command_json,
            original_args_json: patch.original_args_json,
            original_env_json: patch.original_env_json,
            wrapped_node_sha256: patch.wrapped_node_sha256.clone(),
            config_version: 1,
            share_mode: resolved_share_mode,
            idle_minutes: idle_minutes.unwrap_or(10),
            call_timeout_secs: default_call_timeout_secs(server_name),
            wrapped_at: now_secs,
            wrapped_at_ms: now_secs.saturating_mul(1000),
            wrapped_config_version: 1,
            host_was_running_at_wrap: false,
            host_main_pid_at_wrap: None,
            host_main_start_abstime_at_wrap: None,
            restart_banner_dismissed: false,
            safety_class: safety_class.as_str().to_string(),
            resolved_command_path: None,
            resolved_interpreter_path: None,
            binary_dev: None,
            binary_ino: None,
            binary_size: None,
            binary_mtime_ns: None,
            binary_sha256: None,
            approved_arg_hashes_json: None,
            was_enabled_before_wrap,
            auto_sleep_eligible: None,
            shared_eligible: true,
            config_hmac: None,
            hmac_epoch: None,
            restart_state: "none".to_string(),
            unwrapping_tombstone: false,
            legacy_direct_pid: None,
            legacy_direct_start_abstime: None,
            pending_since_boot_uuid: None,
            pending_since_uptime_secs: None,
            pending_since_wall_unix: None,
            awaiting_since_boot_uuid: None,
            awaiting_since_uptime_secs: None,
            awaiting_since_wall_unix: None,
            host_instances_json: None,
        };
        self.db.upsert_wrapped_server(&rec)?;
        journal.state = WalState::StashWritten;
        wal.write_journal_atomic(&journal)?;

        hook(WrapMutationHookPoint::BeforeRename)?;

        // Pre-rename kill-switch, cancel_flag, and CAS check (`G0-C3`, `NEW-H5`).
        if is_cancelled(cancel_flag) || self.is_kill_switch_active() {
            let ks = self.is_kill_switch_active();
            let _ = self.db.delete_wrapped_server(&server_id);
            let _ = wal.unlink_journal();
            return Err(if ks {
                CoreError::UnsupportedOperation {
                    client: client.slug().to_string(),
                    detail: "v2 kill-switch (disable-v2) activated before wrap rename".to_string(),
                }
            } else {
                CoreError::InvalidState("wrap cancelled before target rename".into())
            });
        }
        if let Err(err) = verify_target_cas_and_identity(&resolved_target, &sha256_before) {
            let _ = self.db.delete_wrapped_server(&server_id);
            let _ = wal.unlink_journal();
            return Err(err);
        }

        let (dev_after, ino_after) = match atomic_write_target_bound(
            &resolved_target,
            patch.patched_text.as_bytes(),
            Some(adapter.as_ref()),
        ) {
            Ok(id) => id,
            Err(AtomicWriteError::PreRename(err)) => {
                let _ = self.db.delete_wrapped_server(&server_id);
                let _ = wal.unlink_journal();
                return Err(err);
            }
            Err(AtomicWriteError::RenameOrPost(err)) => return Err(err),
        };
        let after_target = resolved_target.with_identity(Some((dev_after, ino_after)));
        journal.state = WalState::TargetWritten;
        wal.write_journal_atomic(&journal)?;

        hook(WrapMutationHookPoint::AfterRenameBeforeCommit)?;

        // Post-rename kill-switch / cancel_flag race guard (`G0-C3`, `NEW-H5`):
        // Entry-level CAS + identity rollback verifying live hash & identity == after; if externally modified -> NeedsManualReview.
        if is_cancelled(cancel_flag) || self.is_kill_switch_active() {
            let ks = self.is_kill_switch_active();
            let live_bytes = match verify_target_cas_and_identity(&after_target, &sha256_after) {
                Ok(b) => b,
                Err(err) => {
                    let detail = format!(
                        "external modification detected during post-rename wrap rollback on {}: {err}",
                        after_target.resolved_path.display(),
                    );
                    let _ = wal.enter_manual_review(&mut journal, detail.clone())?;
                    return Err(CoreError::NeedsManualReview {
                        tx_id: tx_id.to_string(),
                        detail,
                    });
                }
            };
            let live_str = String::from_utf8(live_bytes).map_err(|e| CoreError::ConfigParse {
                client: client.slug().to_string(),
                detail: e.to_string(),
            })?;
            let rolled_back = adapter.patch_restore_raw_node(
                &live_str,
                server_name,
                &original_raw_node_for_rollback,
            )?;
            atomic_write_target_bound(
                &after_target,
                rolled_back.as_bytes(),
                Some(adapter.as_ref()),
            )
            .map_err(AtomicWriteError::into_core_error)?;
            let _ = self.db.delete_wrapped_server(&server_id);
            wal.unlink_journal()?;
            return Err(if ks {
                CoreError::UnsupportedOperation {
                    client: client.slug().to_string(),
                    detail: "v2 kill-switch (disable-v2) raced wrap rename; rolled back cleanly"
                        .to_string(),
                }
            } else {
                CoreError::InvalidState(
                    "wrap cancelled post-rename before commit; rolled back cleanly".into(),
                )
            });
        }

        // Persist COMMITTED strictly BEFORE audit (`NEW-02`).
        journal.state = WalState::Committed;
        wal.write_journal_atomic(&journal)?;
        hook(WrapMutationHookPoint::AfterCommitted)?;

        self.audit.append_idempotent(
            self.db,
            &AuditEntry {
                tx_id: tx_id.to_string(),
                timestamp_utc: AuditEntry::format_utc(now_secs),
                epoch_secs: now_secs,
                action: AuditAction::ProfileApply,
                client: Some(client),
                server_name: Some(server_name.to_string()),
                caller_exe: caller_exe.to_string(),
                pid: None,
                freed_bytes: None,
                outcome: "WRAPPED".to_string(),
                detail: Some(format!("server_id={server_id}")),
            },
        )?;
        wal.unlink_journal()?;

        Ok(WrapOutcome {
            server_id,
            client,
            server_name: server_name.to_string(),
            dry_run: false,
            already_wrapped: false,
            backup_path: Some(backup_path),
            sha256_before,
            sha256_after,
            wrapped_node_sha256: patch.wrapped_node_sha256,
        })
    }

    pub fn unwrap_server(
        &self,
        client: ClientId,
        server_name: &str,
        target_path: &Path,
        dry_run: bool,
    ) -> Result<UnwrapOutcome> {
        let tx_id = format!("unwrap-{}", Uuid::new_v4());
        self.unwrap_server_at(
            &tx_id,
            client,
            server_name,
            target_path,
            dry_run,
            "mcp-pulse",
            now_epoch_secs(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn unwrap_server_at(
        &self,
        tx_id: &str,
        client: ClientId,
        server_name: &str,
        target_path: &Path,
        dry_run: bool,
        caller_exe: &str,
        now_secs: i64,
    ) -> Result<UnwrapOutcome> {
        self.unwrap_server_at_with_hooks(
            tx_id,
            client,
            server_name,
            target_path,
            dry_run,
            caller_exe,
            now_secs,
            None,
            |_| Ok(()),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn unwrap_server_at_cancellable(
        &self,
        tx_id: &str,
        client: ClientId,
        server_name: &str,
        target_path: &Path,
        dry_run: bool,
        caller_exe: &str,
        now_secs: i64,
        cancel_flag: Option<&AtomicBool>,
    ) -> Result<UnwrapOutcome> {
        self.unwrap_server_at_with_hooks(
            tx_id,
            client,
            server_name,
            target_path,
            dry_run,
            caller_exe,
            now_secs,
            cancel_flag,
            |_| Ok(()),
        )
    }

    #[allow(clippy::too_many_arguments)]
    #[doc(hidden)]
    pub fn unwrap_server_at_with_hooks<F>(
        &self,
        tx_id: &str,
        client: ClientId,
        server_name: &str,
        target_path: &Path,
        dry_run: bool,
        caller_exe: &str,
        now_secs: i64,
        cancel_flag: Option<&AtomicBool>,
        mut hook: F,
    ) -> Result<UnwrapOutcome>
    where
        F: FnMut(WrapMutationHookPoint) -> Result<()>,
    {
        if client == ClientId::Hermes {
            return Err(CoreError::UnsupportedOperation {
                client: ClientId::Hermes.slug().to_string(),
                detail: "Hermes YAML is NO_WRAP_V2".to_string(),
            });
        }

        let rec = match self
            .db
            .get_wrapped_server_by_client_server(client, server_name)?
        {
            Some(r) => r,
            None => {
                let fallback_id = canonical_server_id(client, server_name);
                self.db.get_wrapped_server(&fallback_id)?.ok_or_else(|| {
                    CoreError::StashMissing {
                        client: client.slug().to_string(),
                        server: server_name.to_string(),
                    }
                })?
            }
        };
        let server_id = rec.server_id.clone();
        // Inspect the ACTUAL raw node that unwrap restores (comment-safe for JSONC, table-safe for TOML),
        // NOT `original_env_json`, and never claim restoration on `USER_MODIFIED_SKIPPED`.
        let restored_node_has_keychain =
            raw_node_has_keychain_env_ref(client, rec.original_raw_node.expose_secret());
        let audit_detail_for_restored_unwrap = |base: String| -> String {
            if restored_node_has_keychain {
                format!("{base}; keychain_refs_preserved=true")
            } else {
                base
            }
        };

        let adapter = adapter_for(client);
        let (resolved_target, raw_before_opt) = read_resolved_target(target_path, false)?;
        let raw_before_bytes = raw_before_opt.unwrap_or_default();
        let sha256_before = sha256_hex(&raw_before_bytes);
        let raw_before =
            String::from_utf8(raw_before_bytes.clone()).map_err(|e| CoreError::ConfigParse {
                client: client.slug().to_string(),
                detail: format!("{}: non-UTF-8 config file: {e}", target_path.display()),
            })?;

        // `F-10`: If currently disabled/stashed via StashAndRemove (entry absent from live config
        // and present in stash file), restore original upstream INSIDE stash and keep server disabled!
        let stashed_block = self.stash.read_stash(client, server_name)?;
        let live_entry_opt = adapter
            .inspect_server_entry(&raw_before, server_name)
            .map_err(|e| attach_config_path(e, target_path))?;

        if let (Some(mut block), None) = (stashed_block, &live_entry_opt) {
            let updated_payload = match client.format() {
                ConfigFormat::Json | ConfigFormat::Jsonc => replace_json_stash_payload_raw_node(
                    block.payload.expose_secret(),
                    rec.original_raw_node.expose_secret(),
                )?,
                ConfigFormat::Toml => rec.original_raw_node.expose_secret().to_string(),
                ConfigFormat::Yaml => {
                    return Err(CoreError::UnsupportedOperation {
                        client: client.slug().to_string(),
                        detail: "Hermes YAML is NO_WRAP_V2".to_string(),
                    });
                }
            };
            block.payload = SecretString::from(updated_payload);

            let stashed_warning = restored_node_has_keychain.then(|| {
                if dry_run {
                    "Dry-run preview: the stashed config entry to be restored contains keychain:// env references; direct MCP clients do not resolve keychain:// URIs without mcp-pulse proxy.".to_string()
                } else {
                    "Updated stashed config contains keychain:// env references; direct MCP clients do not resolve keychain:// URIs without mcp-pulse proxy.".to_string()
                }
            });

            if dry_run {
                return Ok(UnwrapOutcome {
                    server_id,
                    client,
                    server_name: server_name.to_string(),
                    status: "UNWRAPPED_STASHED".to_string(),
                    dry_run: true,
                    backup_path: None,
                    sha256_before: sha256_before.clone(),
                    sha256_after: sha256_before,
                    warning: stashed_warning,
                });
            }

            let wal = WalEngine::new(self.journal_path, self.stash, self.db, self.audit);
            wal.ensure_no_active_tx()?;
            if is_cancelled(cancel_flag) {
                return Err(CoreError::InvalidState(
                    "unwrap cancelled before updating stash".into(),
                ));
            }
            self.stash.write_stash(client, server_name, &block)?;
            self.db.delete_wrapped_server(&server_id)?;
            self.audit.append_idempotent(
                self.db,
                &AuditEntry {
                    tx_id: tx_id.to_string(),
                    timestamp_utc: AuditEntry::format_utc(now_secs),
                    epoch_secs: now_secs,
                    action: AuditAction::ProfileApply,
                    client: Some(client),
                    server_name: Some(server_name.to_string()),
                    caller_exe: caller_exe.to_string(),
                    pid: None,
                    freed_bytes: None,
                    outcome: "UNWRAPPED_STASHED".to_string(),
                    detail: Some(audit_detail_for_restored_unwrap(format!(
                        "server_id={server_id}"
                    ))),
                },
            )?;
            return Ok(UnwrapOutcome {
                server_id,
                client,
                server_name: server_name.to_string(),
                status: "UNWRAPPED_STASHED".to_string(),
                dry_run: false,
                backup_path: None,
                sha256_before: sha256_before.clone(),
                sha256_after: sha256_before,
                warning: stashed_warning,
            });
        }

        // Manual-edit guard: before overwriting a live server entry with `original_raw_node`,
        // verify it still matches `wrapped_node_sha256` OR is an equivalent `mcp-pulse proxy`
        // stub for this server (regardless of flag order or `--flag=value` syntax).
        // If the live entry still invokes this server's proxy with customized flags/binary,
        // retain the `wrapped_servers` record and return `ConfigConflict` so the live proxy is
        // never broken. Only when the live entry no longer invokes this server's proxy do we
        // skip overwriting, clean up the stale DB record, audit it, and return `USER_MODIFIED_SKIPPED`.
        if let Some((ref live_cmd, ref live_args)) = live_entry_opt {
            let live_node_sha = adapter
                .extract_server_node_sha256(&raw_before, server_name)
                .map_err(|e| attach_config_path(e, target_path))?;
            let matches_wrapped_sha =
                live_node_sha.as_deref() == Some(rec.wrapped_node_sha256.as_str());
            let client_flag = client_cli_flag(client)?;
            let proxy_bin_str = self.proxy_bin.to_string_lossy();
            let is_equivalent_stub = matches_equivalent_proxy_stub(
                live_cmd.as_deref(),
                live_args,
                &proxy_bin_str,
                &server_id,
                client_flag,
            );
            if !matches_wrapped_sha && !is_equivalent_stub {
                if proxy_args_mention_server_id(live_cmd.as_deref(), live_args, &server_id) {
                    return Err(CoreError::ConfigConflict {
                        detail: format!(
                            "live entry '{server_name}' in {} still invokes mcp-pulse proxy for '{server_id}' with customized arguments; retained wrapped_servers record to preserve upstream state",
                            client.slug()
                        ),
                    });
                }
                if !dry_run {
                    let wal = WalEngine::new(self.journal_path, self.stash, self.db, self.audit);
                    wal.ensure_no_active_tx()?;
                    if is_cancelled(cancel_flag) {
                        return Err(CoreError::InvalidState(
                            "unwrap cancelled before cleaning stale wrapped record".into(),
                        ));
                    }
                    self.db.delete_wrapped_server(&server_id)?;
                    self.audit.append_idempotent(
                        self.db,
                        &AuditEntry {
                            tx_id: tx_id.to_string(),
                            timestamp_utc: AuditEntry::format_utc(now_secs),
                            epoch_secs: now_secs,
                            action: AuditAction::ProfileApply,
                            client: Some(client),
                            server_name: Some(server_name.to_string()),
                            caller_exe: caller_exe.to_string(),
                            pid: None,
                            freed_bytes: None,
                            outcome: "USER_MODIFIED_SKIPPED".to_string(),
                            detail: Some(format!(
                                "server_id={server_id}; live entry was manually modified and no longer matches wrapped proxy stub"
                            )),
                        },
                    )?;
                }
                return Ok(UnwrapOutcome {
                    server_id,
                    client,
                    server_name: server_name.to_string(),
                    status: "USER_MODIFIED_SKIPPED".to_string(),
                    dry_run,
                    backup_path: None,
                    sha256_before: sha256_before.clone(),
                    sha256_after: sha256_before,
                    warning: None,
                });
            }
        }

        // Check live ToggleFlag disabled state (`F-10`): preserve disabled if wrapped stub was disabled.
        let currently_enabled_in_cfg = adapter
            .list_servers(&raw_before)
            .ok()
            .and_then(|list| list.into_iter().find(|s| s.name == server_name))
            .map(|s| s.enabled);

        let mut restored_text = adapter
            .patch_restore_raw_node(&raw_before, server_name, &rec.original_raw_node)
            .map_err(|e| attach_config_path(e, target_path))?;
        let keep_disabled = currently_enabled_in_cfg == Some(false)
            || (currently_enabled_in_cfg.is_none() && rec.was_enabled_before_wrap == Some(false));
        if keep_disabled {
            restored_text = adapter
                .patch_toggle_flag(&restored_text, server_name, false)
                .map_err(|e| attach_config_path(e, target_path))?;
        }
        adapter
            .validate_syntax(&restored_text)
            .map_err(|e| attach_config_path(e, target_path))?;
        let sha256_after = sha256_hex(restored_text.as_bytes());

        let live_restore_warning = restored_node_has_keychain.then(|| {
            if dry_run {
                "Dry-run preview: the config entry to be restored contains keychain:// env references; direct MCP clients do not resolve keychain:// URIs without mcp-pulse proxy.".to_string()
            } else {
                "Restored config contains keychain:// env references; direct MCP clients do not resolve keychain:// URIs without mcp-pulse proxy.".to_string()
            }
        });

        if dry_run {
            return Ok(UnwrapOutcome {
                server_id,
                client,
                server_name: server_name.to_string(),
                status: "UNWRAPPED".to_string(),
                dry_run: true,
                backup_path: None,
                sha256_before,
                sha256_after,
                warning: live_restore_warning,
            });
        }

        let wal = WalEngine::new(self.journal_path, self.stash, self.db, self.audit);
        wal.ensure_no_active_tx()?;

        let backup_path =
            self.stash
                .create_backup(client, &resolved_target.resolved_path, &raw_before_bytes)?;

        let mut journal = WalJournal {
            schema_version: JOURNAL_SCHEMA_VERSION,
            tx_id: tx_id.to_string(),
            op: WalOpKind::UnwrapServer,
            state: WalState::Preparing,
            client,
            server_name: server_name.to_string(),
            target_path: resolved_target.resolved_path.clone(),
            backup_path: Some(backup_path.clone()),
            stash_path: None,
            sha256_before: sha256_before.clone(),
            sha256_after: sha256_after.clone(),
            expected_server_exists_after: true,
            expected_enabled_after: if keep_disabled { Some(false) } else { None },
            caller_exe: caller_exe.to_string(),
            created_at_epoch_secs: now_secs,
            wrap_server_id: Some(server_id.clone()),
            sync_link_id: None,
            previous_remote_links: Vec::new(),
            staged_path: None,
            staged_dev: None,
            staged_ino: None,
        };
        wal.write_journal_atomic(&journal)?;

        hook(WrapMutationHookPoint::BeforeRename)?;

        if is_cancelled(cancel_flag) {
            let _ = wal.unlink_journal();
            return Err(CoreError::InvalidState(
                "unwrap cancelled before target rename".into(),
            ));
        }

        if let Err(err) = verify_target_cas_and_identity(&resolved_target, &sha256_before) {
            let _ = wal.unlink_journal();
            return Err(err);
        }

        let (dev_after, ino_after) = match atomic_write_target_bound(
            &resolved_target,
            restored_text.as_bytes(),
            Some(adapter.as_ref()),
        ) {
            Ok(id) => id,
            Err(AtomicWriteError::PreRename(err)) => {
                let _ = wal.unlink_journal();
                return Err(err);
            }
            Err(AtomicWriteError::RenameOrPost(err)) => return Err(err),
        };
        let after_target = resolved_target.with_identity(Some((dev_after, ino_after)));
        journal.state = WalState::TargetWritten;
        wal.write_journal_atomic(&journal)?;

        hook(WrapMutationHookPoint::AfterRenameBeforeCommit)?;

        if is_cancelled(cancel_flag) {
            if let Err(err) = verify_target_cas_and_identity(&after_target, &sha256_after) {
                let detail = format!(
                    "external modification detected during post-rename unwrap cancel on {}: {err}",
                    after_target.resolved_path.display(),
                );
                let _ = wal.enter_manual_review(&mut journal, detail.clone())?;
                return Err(CoreError::NeedsManualReview {
                    tx_id: tx_id.to_string(),
                    detail,
                });
            }
            atomic_write_target_bound(&after_target, &raw_before_bytes, None)
                .map_err(AtomicWriteError::into_core_error)?;
            wal.unlink_journal()?;
            return Err(CoreError::InvalidState(
                "unwrap cancelled post-rename before commit; rolled back cleanly".into(),
            ));
        }

        self.db.delete_wrapped_server(&server_id)?;
        journal.state = WalState::Committed;
        wal.write_journal_atomic(&journal)?;
        hook(WrapMutationHookPoint::AfterCommitted)?;

        self.audit.append_idempotent(
            self.db,
            &AuditEntry {
                tx_id: tx_id.to_string(),
                timestamp_utc: AuditEntry::format_utc(now_secs),
                epoch_secs: now_secs,
                action: AuditAction::ProfileApply,
                client: Some(client),
                server_name: Some(server_name.to_string()),
                caller_exe: caller_exe.to_string(),
                pid: None,
                freed_bytes: None,
                outcome: "UNWRAPPED".to_string(),
                detail: Some(audit_detail_for_restored_unwrap(format!(
                    "server_id={server_id}"
                ))),
            },
        )?;
        wal.unlink_journal()?;

        Ok(UnwrapOutcome {
            server_id,
            client,
            server_name: server_name.to_string(),
            status: "UNWRAPPED".to_string(),
            dry_run: false,
            backup_path: Some(backup_path),
            sha256_before,
            sha256_after,
            warning: live_restore_warning,
        })
    }

    /// Unsyncs all `synced_links` (`NEW-14`) and unwraps all `wrapped_servers`.
    pub fn unwrap_all(&self, dry_run: bool) -> Result<Vec<UnwrapOutcome>> {
        let mut first_err: Option<CoreError> = None;

        // `NEW-14`: Clean synced_links first (before deleting wrapped_servers which cascades FK).
        let links = self.db.list_synced_links()?;
        for (idx, link) in links.into_iter().enumerate() {
            if let Some(ref home) = self.home_dir {
                let target_path = link.target_client.default_config_path(home);
                let tx_id = format!("unwrap-all-unsync-{}-{}", idx, Uuid::new_v4());
                if let Err(err) = self.unsync_server(
                    &tx_id,
                    &link.source_server_id,
                    link.target_client,
                    &link.target_server_name,
                    &target_path,
                    dry_run,
                    "mcp-pulse",
                    now_epoch_secs(),
                ) {
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
            } else if !dry_run {
                if let Err(err) = self.db.delete_synced_link_by_id(&link.link_id) {
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
            }
        }

        let records = self.db.list_wrapped_servers()?;
        let mut outcomes = Vec::with_capacity(records.len());
        for rec in records {
            let target_path = PathBuf::from(&rec.config_source);
            match self.unwrap_server(rec.client, &rec.server_name, &target_path, dry_run) {
                Ok(out) => outcomes.push(out),
                Err(err) => {
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
            }
        }
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(outcomes)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn sync_server_to_client(
        &self,
        tx_id: &str,
        source_server_id: &str,
        source_server_name: &str,
        target_client: ClientId,
        target_path: &Path,
        conflict_policy: &str,
        dry_run: bool,
        caller_exe: &str,
        now_secs: i64,
    ) -> Result<std::result::Result<SyncLinkOutcome, SyncConflictInfo>> {
        self.sync_server_to_client_with_hooks(
            tx_id,
            source_server_id,
            source_server_name,
            target_client,
            target_path,
            conflict_policy,
            dry_run,
            caller_exe,
            now_secs,
            None,
            |_| Ok(()),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn sync_server_to_client_cancellable(
        &self,
        tx_id: &str,
        source_server_id: &str,
        source_server_name: &str,
        target_client: ClientId,
        target_path: &Path,
        conflict_policy: &str,
        dry_run: bool,
        caller_exe: &str,
        now_secs: i64,
        cancel_flag: Option<&AtomicBool>,
    ) -> Result<std::result::Result<SyncLinkOutcome, SyncConflictInfo>> {
        self.sync_server_to_client_with_hooks(
            tx_id,
            source_server_id,
            source_server_name,
            target_client,
            target_path,
            conflict_policy,
            dry_run,
            caller_exe,
            now_secs,
            cancel_flag,
            |_| Ok(()),
        )
    }

    #[allow(clippy::too_many_arguments)]
    #[doc(hidden)]
    pub fn sync_server_to_client_with_hooks<F>(
        &self,
        tx_id: &str,
        source_server_id: &str,
        source_server_name: &str,
        target_client: ClientId,
        target_path: &Path,
        conflict_policy: &str,
        dry_run: bool,
        caller_exe: &str,
        now_secs: i64,
        cancel_flag: Option<&AtomicBool>,
        mut hook: F,
    ) -> Result<std::result::Result<SyncLinkOutcome, SyncConflictInfo>>
    where
        F: FnMut(WrapMutationHookPoint) -> Result<()>,
    {
        if target_client == ClientId::Hermes {
            return Err(CoreError::UnsupportedOperation {
                client: ClientId::Hermes.slug().to_string(),
                detail: "Hermes YAML is NO_SYNC_V2".to_string(),
            });
        }
        let client_flag = client_cli_flag(target_client)?;
        if !matches!(conflict_policy, "skip" | "alias") {
            return Err(CoreError::InvalidState(format!(
                "invalid conflict_policy '{conflict_policy}' (expected 'skip' or 'alias')"
            )));
        }
        if !dry_run && self.is_kill_switch_active() {
            return Err(CoreError::UnsupportedOperation {
                client: target_client.slug().to_string(),
                detail: "v2 kill-switch (disable-v2) is active; disable kill-switch before syncing"
                    .to_string(),
            });
        }

        let adapter = adapter_for(target_client);
        let proxy_bin_str = self.proxy_bin.to_string_lossy();
        let (resolved_target, raw_before_opt) = read_resolved_target(target_path, true)?;
        let target_existed = raw_before_opt.is_some();
        let (raw_before_bytes, sha256_before, raw_before) = if let Some(bytes) = raw_before_opt {
            let sha = sha256_hex(&bytes);
            let txt = String::from_utf8(bytes.clone()).map_err(|e| CoreError::ConfigParse {
                client: target_client.slug().to_string(),
                detail: format!("{}: non-UTF-8 config file: {e}", target_path.display()),
            })?;
            if !txt.trim().is_empty() {
                adapter
                    .validate_syntax(&txt)
                    .map_err(|e| attach_config_path(e, target_path))?;
            }
            (bytes, sha, txt)
        } else {
            (Vec::new(), EMPTY_NEW_FILE_SHA.to_string(), String::new())
        };

        let existing_entry = adapter
            .inspect_server_entry(&raw_before, source_server_name)
            .map_err(|e| attach_config_path(e, target_path))?;

        let target_server_name = match existing_entry {
            None => source_server_name.to_string(),
            Some((cmd, args)) => {
                if matches_canonical_proxy_stub_exact(
                    cmd.as_deref(),
                    &args,
                    &proxy_bin_str,
                    source_server_id,
                    client_flag,
                ) {
                    return self.finish_idempotent_sync(
                        source_server_id,
                        target_client,
                        source_server_name,
                        &raw_before,
                        adapter.as_ref(),
                        &sha256_before,
                        dry_run,
                        now_secs,
                    );
                }

                let (existing_kind, existing_source_id) =
                    if let Some(other_id) = extract_pulse_proxy_server_id(cmd.as_deref(), &args) {
                        ("other_pulse_link".to_string(), Some(other_id))
                    } else if let Some(db_link) = self
                        .db
                        .find_synced_link_at_target(target_client, source_server_name)?
                    {
                        if db_link.source_server_id != source_server_id {
                            (
                                "other_pulse_link".to_string(),
                                Some(db_link.source_server_id),
                            )
                        } else {
                            ("user_server".to_string(), None)
                        }
                    } else {
                        ("user_server".to_string(), None)
                    };

                if conflict_policy == "skip" {
                    return Ok(Err(SyncConflictInfo {
                        target_client,
                        target_server_name: source_server_name.to_string(),
                        existing_kind,
                        existing_source_id,
                    }));
                }

                // Deterministic alias collision loop: `<name>-shared`, `<name>-shared-2`, ..., `<name>-shared-99`.
                let mut chosen: Option<String> = None;
                for idx in 1..=99u32 {
                    let cand = if idx == 1 {
                        format!("{source_server_name}-shared")
                    } else {
                        format!("{source_server_name}-shared-{idx}")
                    };
                    match adapter
                        .inspect_server_entry(&raw_before, &cand)
                        .map_err(|e| attach_config_path(e, target_path))?
                    {
                        None => {
                            chosen = Some(cand);
                            break;
                        }
                        Some((c_cmd, c_args))
                            if matches_canonical_proxy_stub_exact(
                                c_cmd.as_deref(),
                                &c_args,
                                &proxy_bin_str,
                                source_server_id,
                                client_flag,
                            ) =>
                        {
                            return self.finish_idempotent_sync(
                                source_server_id,
                                target_client,
                                &cand,
                                &raw_before,
                                adapter.as_ref(),
                                &sha256_before,
                                dry_run,
                                now_secs,
                            );
                        }
                        Some(_) => continue,
                    }
                }

                let Some(alias_name) = chosen else {
                    return Ok(Err(SyncConflictInfo {
                        target_client,
                        target_server_name: source_server_name.to_string(),
                        existing_kind,
                        existing_source_id,
                    }));
                };
                alias_name
            }
        };

        let (patched_text, injected_node_sha256) = adapter
            .patch_inject_proxy_stub(
                &raw_before,
                &target_server_name,
                source_server_id,
                &proxy_bin_str,
                client_flag,
            )
            .map_err(|e| attach_config_path(e, target_path))?;
        adapter
            .validate_syntax(&patched_text)
            .map_err(|e| attach_config_path(e, target_path))?;
        let sha256_after = sha256_hex(patched_text.as_bytes());

        let link_id = format!("link-{}", Uuid::new_v4());
        let link = SyncedLinkRecord {
            link_id: link_id.clone(),
            source_server_id: source_server_id.to_string(),
            target_client,
            target_server_name: target_server_name.clone(),
            injected_node_sha256,
            created_at: now_secs,
            suspended_by_profile: false,
            tombstoned_tx_id: None,
        };

        if dry_run {
            return Ok(Ok(SyncLinkOutcome {
                link,
                dry_run: true,
                already_synced: false,
                backup_path: None,
                sha256_before,
                sha256_after,
                post_commit_cleanup_error: None,
            }));
        }

        let wal = WalEngine::new(self.journal_path, self.stash, self.db, self.audit);
        wal.ensure_no_active_tx()?;

        if !target_existed {
            if let Some(parent) = resolved_target.resolved_path.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)?;
                }
            }
        }

        let backup_path = if target_existed {
            Some(self.stash.create_backup(
                target_client,
                &resolved_target.resolved_path,
                &raw_before_bytes,
            )?)
        } else {
            None
        };

        let mut journal = WalJournal {
            schema_version: JOURNAL_SCHEMA_VERSION,
            tx_id: tx_id.to_string(),
            op: WalOpKind::SyncLink,
            state: WalState::IntentWritten,
            client: target_client,
            server_name: target_server_name.clone(),
            target_path: resolved_target.resolved_path.clone(),
            backup_path: backup_path.clone(),
            stash_path: None,
            sha256_before: sha256_before.clone(),
            sha256_after: sha256_after.clone(),
            expected_server_exists_after: true,
            expected_enabled_after: None,
            caller_exe: caller_exe.to_string(),
            created_at_epoch_secs: now_secs,
            wrap_server_id: None,
            sync_link_id: Some(link_id.clone()),
            previous_remote_links: Vec::new(),
            staged_path: None,
            staged_dev: None,
            staged_ino: None,
        };
        wal.write_journal_atomic(&journal)?;

        hook(WrapMutationHookPoint::BeforeRename)?;

        // Pre-rename kill-switch, cancel_flag, and CAS + identity check (`G0-C3`, `NEW-H5`).
        if is_cancelled(cancel_flag) || self.is_kill_switch_active() {
            let ks = self.is_kill_switch_active();
            let _ = wal.unlink_journal();
            return Err(if ks {
                CoreError::UnsupportedOperation {
                    client: target_client.slug().to_string(),
                    detail: "v2 kill-switch (disable-v2) activated before sync rename".to_string(),
                }
            } else {
                CoreError::InvalidState("sync cancelled before target rename".into())
            });
        }

        if let Err(err) = verify_target_cas_and_identity(&resolved_target, &sha256_before) {
            let _ = wal.unlink_journal();
            return Err(err);
        }

        let (dev_after, ino_after) = match atomic_write_target_bound_staged(
            &resolved_target,
            &sha256_before,
            patched_text.as_bytes(),
            Some(adapter.as_ref()),
            |staged_path, dev, ino| {
                journal.staged_path = Some(staged_path.to_path_buf());
                journal.staged_dev = Some(dev);
                journal.staged_ino = Some(ino);
                wal.write_journal_atomic(&journal)
            },
        ) {
            Ok(id) => id,
            Err(AtomicWriteError::PreRename(err)) => {
                if wal.unlink_journal().is_ok() {
                    if let Some(ref sp) = journal.staged_path {
                        let _ = fs::remove_file(sp);
                    }
                }
                return Err(err);
            }
            Err(AtomicWriteError::RenameOrPost(err)) => return Err(err),
        };
        let after_target = resolved_target.with_identity(Some((dev_after, ino_after)));
        journal.state = WalState::TargetRenamed;
        wal.write_journal_atomic(&journal)?;

        self.db.insert_synced_link(&link)?;

        hook(WrapMutationHookPoint::AfterRenameBeforeCommit)?;

        // Post-rename kill-switch / cancel_flag race guard (`G0-C3`, `NEW-H5`).
        if is_cancelled(cancel_flag) || self.is_kill_switch_active() {
            let ks = self.is_kill_switch_active();
            if let Err(err) = verify_target_cas_and_identity(&after_target, &sha256_after) {
                let detail = format!(
                    "external modification detected during post-rename sync rollback on {}: {err}",
                    after_target.resolved_path.display(),
                );
                let _ = wal.enter_manual_review(&mut journal, detail.clone())?;
                return Err(CoreError::NeedsManualReview {
                    tx_id: tx_id.to_string(),
                    detail,
                });
            }
            if !target_existed {
                if after_target.resolved_path.exists() {
                    fs::remove_file(&after_target.resolved_path)?;
                    let parent = after_target
                        .resolved_path
                        .parent()
                        .filter(|p| !p.as_os_str().is_empty())
                        .unwrap_or_else(|| Path::new("."));
                    full_fsync_dir(parent)?;
                }
            } else {
                // Restore the exact pre-sync bytes captured before the transaction so newly
                // synthesized containers (e.g. empty `mcpServers: {}`) or formatting diffs are
                // completely reverted.
                atomic_write_target_bound(&after_target, &raw_before_bytes, None)
                    .map_err(AtomicWriteError::into_core_error)?;
            }
            if let Err(db_err) = self.db.delete_synced_link_by_id(&link_id) {
                journal.state = WalState::DbCleanupOnly;
                wal.write_journal_atomic(&journal)?;
                return Err(db_err);
            }
            wal.unlink_journal()?;
            return Err(if ks {
                CoreError::UnsupportedOperation {
                    client: target_client.slug().to_string(),
                    detail: "v2 kill-switch (disable-v2) raced sync rename; rolled back cleanly"
                        .to_string(),
                }
            } else {
                CoreError::InvalidState(
                    "sync cancelled post-rename before commit; rolled back cleanly".into(),
                )
            });
        }

        // `NEW-02`: Persist `WalState::Committed` STRICTLY BEFORE writing `"SYNCED"` audit!
        journal.state = WalState::Committed;
        match wal.write_journal_atomic_detailed(&journal) {
            Ok(()) => {}
            Err(JournalWriteError::PreRename(err)) => return Err(err),
            Err(JournalWriteError::PostRenameDirSync(dir_sync_err)) => {
                if let Err(retry_err) = wal.sync_journal_dir() {
                    return Err(CoreError::CommitDurabilityUncertain {
                        tx_id: tx_id.to_string(),
                        detail: format!(
                            "Committed journal installed on disk for sync tx '{tx_id}' but journal directory fsync failed ({dir_sync_err}; retry: {retry_err}); journal retained without confirming or auditing commit"
                        ),
                    });
                }
            }
        }
        hook(WrapMutationHookPoint::AfterCommitted)?;

        let entry = AuditEntry {
            tx_id: tx_id.to_string(),
            timestamp_utc: AuditEntry::format_utc(now_secs),
            epoch_secs: now_secs,
            action: AuditAction::CrossAppSync,
            client: Some(target_client),
            server_name: Some(target_server_name),
            caller_exe: caller_exe.to_string(),
            pid: None,
            freed_bytes: None,
            outcome: "SYNCED".to_string(),
            detail: Some(format!(
                "source_server_id={source_server_id};link_id={link_id}"
            )),
        };
        let post_commit_cleanup_error =
            finish_committed_sync_cleanup(&wal, self.db, self.audit, tx_id, &entry);

        Ok(Ok(SyncLinkOutcome {
            link,
            dry_run: false,
            already_synced: false,
            backup_path,
            sha256_before,
            sha256_after,
            post_commit_cleanup_error,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_idempotent_sync(
        &self,
        source_server_id: &str,
        target_client: ClientId,
        target_server_name: &str,
        raw_before: &str,
        adapter: &dyn crate::config::ConfigAdapter,
        sha256_before: &str,
        dry_run: bool,
        now_secs: i64,
    ) -> Result<std::result::Result<SyncLinkOutcome, SyncConflictInfo>> {
        let link = if let Some(existing) = self
            .db
            .find_synced_link_at_target(target_client, target_server_name)?
            .filter(|l| l.source_server_id == source_server_id)
        {
            existing
        } else {
            let node_sha = adapter
                .extract_server_node_sha256(raw_before, target_server_name)?
                .unwrap_or_default();
            let rec = SyncedLinkRecord {
                link_id: format!("link-{}", Uuid::new_v4()),
                source_server_id: source_server_id.to_string(),
                target_client,
                target_server_name: target_server_name.to_string(),
                injected_node_sha256: node_sha,
                created_at: now_secs,
                suspended_by_profile: false,
                tombstoned_tx_id: None,
            };
            if !dry_run {
                self.db.insert_synced_link(&rec)?;
            }
            rec
        };

        Ok(Ok(SyncLinkOutcome {
            link,
            dry_run,
            already_synced: true,
            backup_path: None,
            sha256_before: sha256_before.to_string(),
            sha256_after: sha256_before.to_string(),
            post_commit_cleanup_error: None,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn unsync_server(
        &self,
        tx_id: &str,
        source_server_id: &str,
        target_client: ClientId,
        target_server_name: &str,
        target_path: &Path,
        dry_run: bool,
        caller_exe: &str,
        now_secs: i64,
    ) -> Result<UnsyncOutcome> {
        self.unsync_server_with_hooks(
            tx_id,
            source_server_id,
            target_client,
            target_server_name,
            target_path,
            dry_run,
            caller_exe,
            now_secs,
            None,
            |_| Ok(()),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn unsync_server_cancellable(
        &self,
        tx_id: &str,
        source_server_id: &str,
        target_client: ClientId,
        target_server_name: &str,
        target_path: &Path,
        dry_run: bool,
        caller_exe: &str,
        now_secs: i64,
        cancel_flag: Option<&AtomicBool>,
    ) -> Result<UnsyncOutcome> {
        self.unsync_server_with_hooks(
            tx_id,
            source_server_id,
            target_client,
            target_server_name,
            target_path,
            dry_run,
            caller_exe,
            now_secs,
            cancel_flag,
            |_| Ok(()),
        )
    }

    #[allow(clippy::too_many_arguments)]
    #[doc(hidden)]
    pub fn unsync_server_with_hooks<F>(
        &self,
        tx_id: &str,
        source_server_id: &str,
        target_client: ClientId,
        target_server_name: &str,
        target_path: &Path,
        dry_run: bool,
        caller_exe: &str,
        now_secs: i64,
        cancel_flag: Option<&AtomicBool>,
        mut hook: F,
    ) -> Result<UnsyncOutcome>
    where
        F: FnMut(WrapMutationHookPoint) -> Result<()>,
    {
        if target_client == ClientId::Hermes {
            return Err(CoreError::UnsupportedOperation {
                client: ClientId::Hermes.slug().to_string(),
                detail: "Hermes YAML is NO_SYNC_V2".to_string(),
            });
        }
        let client_flag = client_cli_flag(target_client)?;

        let (resolved_target, raw_before_opt) = read_resolved_target(target_path, true)?;
        let Some(raw_before_bytes) = raw_before_opt else {
            if !dry_run {
                if is_cancelled(cancel_flag) {
                    return Err(CoreError::InvalidState(
                        "unsync cancelled before deleting link metadata".into(),
                    ));
                }
                self.db
                    .delete_synced_link(source_server_id, target_client, target_server_name)?;
            }
            return Ok(UnsyncOutcome {
                source_server_id: source_server_id.to_string(),
                target_client,
                target_server_name: target_server_name.to_string(),
                dry_run,
                removed_from_config: false,
                skipped_user_modified: false,
                skipped_not_found: true,
                detail: Some("target config file not found".to_string()),
                backup_path: None,
                sha256_before: EMPTY_NEW_FILE_SHA.to_string(),
                sha256_after: EMPTY_NEW_FILE_SHA.to_string(),
            });
        };

        let adapter = adapter_for(target_client);
        let proxy_bin_str = self.proxy_bin.to_string_lossy();
        let sha256_before = sha256_hex(&raw_before_bytes);
        let raw_before =
            String::from_utf8(raw_before_bytes.clone()).map_err(|e| CoreError::ConfigParse {
                client: target_client.slug().to_string(),
                detail: format!("{}: non-UTF-8 config file: {e}", target_path.display()),
            })?;

        let patched_text = match adapter
            .patch_remove_proxy_stub_if_canonical_for(
                &raw_before,
                target_server_name,
                source_server_id,
                &proxy_bin_str,
                client_flag,
            )
            .map_err(|e| attach_config_path(e, target_path))?
        {
            StubRemovalOutcome::NotFound => {
                if !dry_run {
                    if is_cancelled(cancel_flag) {
                        return Err(CoreError::InvalidState(
                            "unsync cancelled before deleting link metadata".into(),
                        ));
                    }
                    self.db.delete_synced_link(
                        source_server_id,
                        target_client,
                        target_server_name,
                    )?;
                }
                return Ok(UnsyncOutcome {
                    source_server_id: source_server_id.to_string(),
                    target_client,
                    target_server_name: target_server_name.to_string(),
                    dry_run,
                    removed_from_config: false,
                    skipped_user_modified: false,
                    skipped_not_found: true,
                    detail: Some(format!(
                        "server '{target_server_name}' not found in {}",
                        target_client.slug()
                    )),
                    backup_path: None,
                    sha256_before: sha256_before.clone(),
                    sha256_after: sha256_before,
                });
            }
            StubRemovalOutcome::UserModifiedSkipped { detail } => {
                if !dry_run {
                    if is_cancelled(cancel_flag) {
                        return Err(CoreError::InvalidState(
                            "unsync cancelled before deleting link metadata".into(),
                        ));
                    }
                    self.db.delete_synced_link(
                        source_server_id,
                        target_client,
                        target_server_name,
                    )?;
                    self.audit.append_idempotent(
                        self.db,
                        &AuditEntry {
                            tx_id: tx_id.to_string(),
                            timestamp_utc: AuditEntry::format_utc(now_secs),
                            epoch_secs: now_secs,
                            action: AuditAction::CrossAppUnsync,
                            client: Some(target_client),
                            server_name: Some(target_server_name.to_string()),
                            caller_exe: caller_exe.to_string(),
                            pid: None,
                            freed_bytes: None,
                            outcome: "SKIPPED_USER_MODIFIED".to_string(),
                            detail: Some(detail.clone()),
                        },
                    )?;
                }
                return Ok(UnsyncOutcome {
                    source_server_id: source_server_id.to_string(),
                    target_client,
                    target_server_name: target_server_name.to_string(),
                    dry_run,
                    removed_from_config: false,
                    skipped_user_modified: true,
                    skipped_not_found: false,
                    detail: Some(detail),
                    backup_path: None,
                    sha256_before: sha256_before.clone(),
                    sha256_after: sha256_before,
                });
            }
            StubRemovalOutcome::Removed { patched_text } => patched_text,
        };

        adapter
            .validate_syntax(&patched_text)
            .map_err(|e| attach_config_path(e, target_path))?;
        let sha256_after = sha256_hex(patched_text.as_bytes());

        if dry_run {
            return Ok(UnsyncOutcome {
                source_server_id: source_server_id.to_string(),
                target_client,
                target_server_name: target_server_name.to_string(),
                dry_run: true,
                removed_from_config: true,
                skipped_user_modified: false,
                skipped_not_found: false,
                detail: None,
                backup_path: None,
                sha256_before,
                sha256_after,
            });
        }

        let wal = WalEngine::new(self.journal_path, self.stash, self.db, self.audit);
        wal.ensure_no_active_tx()?;

        let backup_path = self.stash.create_backup(
            target_client,
            &resolved_target.resolved_path,
            &raw_before_bytes,
        )?;
        let sync_link_id = self
            .db
            .find_synced_link_at_target(target_client, target_server_name)?
            .filter(|l| l.source_server_id == source_server_id)
            .map(|l| l.link_id);

        // Persist `DbCleanupOnly` BEFORE tombstoning the link so any pre-rename crash, cancel,
        // CAS mismatch, or PreRename error leaves a durable DB-only cleanup journal on disk
        // (never `IntentWritten`). Advance to `IntentWritten` only atomically with staged
        // `(dev, ino)` right before `rename(2)`.
        let mut journal = WalJournal {
            schema_version: JOURNAL_SCHEMA_VERSION,
            tx_id: tx_id.to_string(),
            op: WalOpKind::UnsyncLink,
            state: WalState::DbCleanupOnly,
            client: target_client,
            server_name: target_server_name.to_string(),
            target_path: resolved_target.resolved_path.clone(),
            backup_path: Some(backup_path.clone()),
            stash_path: None,
            sha256_before: sha256_before.clone(),
            sha256_after: sha256_after.clone(),
            expected_server_exists_after: false,
            expected_enabled_after: None,
            caller_exe: caller_exe.to_string(),
            created_at_epoch_secs: now_secs,
            wrap_server_id: None,
            sync_link_id: sync_link_id.clone(),
            previous_remote_links: Vec::new(),
            staged_path: None,
            staged_dev: None,
            staged_ino: None,
        };
        wal.write_journal_atomic(&journal)?;

        // `NEW-02` / `G0-H2`: Tombstone synced_links row BEFORE target rename rather than deleting
        // prematurely; rollback untombstones it cleanly, commit deletes it permanently.
        if let Some(ref lid) = sync_link_id {
            self.db.tombstone_synced_link(lid, tx_id)?;
        }

        hook(WrapMutationHookPoint::BeforeRename)?;

        if is_cancelled(cancel_flag) {
            // `DbCleanupOnly` is already durable on disk if untombstone fails.
            self.db.untombstone_synced_links_for_tx(tx_id)?;
            wal.unlink_journal()?;
            return Err(CoreError::InvalidState(
                "unsync cancelled before target rename".into(),
            ));
        }

        if let Err(err) = verify_target_cas_and_identity(&resolved_target, &sha256_before) {
            // `DbCleanupOnly` is already durable on disk if untombstone fails.
            if self.db.untombstone_synced_links_for_tx(tx_id).is_ok() {
                let _ = wal.unlink_journal();
            }
            return Err(err);
        }

        let mut intent_may_be_visible = false;
        let (dev_after, ino_after) = match atomic_write_target_bound_staged(
            &resolved_target,
            &sha256_before,
            patched_text.as_bytes(),
            Some(adapter.as_ref()),
            |staged_path, dev, ino| {
                journal.state = WalState::IntentWritten;
                journal.staged_path = Some(staged_path.to_path_buf());
                journal.staged_dev = Some(dev);
                journal.staged_ino = Some(ino);
                match wal.write_journal_atomic_detailed(&journal) {
                    Ok(()) => {
                        intent_may_be_visible = true;
                        Ok(())
                    }
                    Err(JournalWriteError::PreRename(e)) => Err(e),
                    Err(JournalWriteError::PostRenameDirSync(e)) => {
                        // Journal rename succeeded (`IntentWritten` IS visible on disk) even
                        // though dir fsync failed: restore `DbCleanupOnly` on pre-rename failure.
                        intent_may_be_visible = true;
                        Err(e)
                    }
                }
            },
        ) {
            Ok(id) => id,
            Err(AtomicWriteError::PreRename(err)) => {
                if self.db.untombstone_synced_links_for_tx(tx_id).is_ok() {
                    if wal.unlink_journal().is_ok() {
                        if let Some(ref sp) = journal.staged_path {
                            let _ = fs::remove_file(sp);
                        }
                    }
                } else if intent_may_be_visible {
                    let prev_staged = journal.staged_path.take();
                    journal.state = WalState::DbCleanupOnly;
                    journal.staged_dev = None;
                    journal.staged_ino = None;
                    wal.write_journal_atomic(&journal)?;
                    if let Some(sp) = prev_staged {
                        let _ = fs::remove_file(sp);
                    }
                } else if let Some(ref sp) = journal.staged_path {
                    let _ = fs::remove_file(sp);
                }
                return Err(err);
            }
            Err(AtomicWriteError::RenameOrPost(err)) => return Err(err),
        };
        let after_target = resolved_target.with_identity(Some((dev_after, ino_after)));
        journal.state = WalState::TargetRenamed;
        wal.write_journal_atomic(&journal)?;

        hook(WrapMutationHookPoint::AfterRenameBeforeCommit)?;

        if is_cancelled(cancel_flag) {
            if let Err(err) = verify_target_cas_and_identity(&after_target, &sha256_after) {
                let detail = format!(
                    "external modification detected during post-rename unsync cancel on {}: {err}",
                    after_target.resolved_path.display(),
                );
                let _ = wal.enter_manual_review(&mut journal, detail.clone())?;
                return Err(CoreError::NeedsManualReview {
                    tx_id: tx_id.to_string(),
                    detail,
                });
            }
            atomic_write_target_bound(&after_target, &raw_before_bytes, None)
                .map_err(AtomicWriteError::into_core_error)?;
            if let Err(db_err) = self.db.untombstone_synced_links_for_tx(tx_id) {
                journal.state = WalState::DbCleanupOnly;
                wal.write_journal_atomic(&journal)?;
                return Err(db_err);
            }
            wal.unlink_journal()?;
            return Err(CoreError::InvalidState(
                "unsync cancelled post-rename before commit; rolled back cleanly".into(),
            ));
        }

        // Persist COMMITTED strictly BEFORE permanent delete & audit (`NEW-02` / `G0-H2`).
        journal.state = WalState::Committed;
        wal.write_journal_atomic(&journal)?;
        hook(WrapMutationHookPoint::AfterCommitted)?;

        self.db.delete_tombstoned_synced_links_for_tx(tx_id)?;
        self.db
            .delete_synced_link(source_server_id, target_client, target_server_name)?;

        self.audit.append_idempotent(
            self.db,
            &AuditEntry {
                tx_id: tx_id.to_string(),
                timestamp_utc: AuditEntry::format_utc(now_secs),
                epoch_secs: now_secs,
                action: AuditAction::CrossAppUnsync,
                client: Some(target_client),
                server_name: Some(target_server_name.to_string()),
                caller_exe: caller_exe.to_string(),
                pid: None,
                freed_bytes: None,
                outcome: "UNSYNCED".to_string(),
                detail: Some(format!("source_server_id={source_server_id}")),
            },
        )?;
        wal.unlink_journal()?;

        Ok(UnsyncOutcome {
            source_server_id: source_server_id.to_string(),
            target_client,
            target_server_name: target_server_name.to_string(),
            dry_run: false,
            removed_from_config: true,
            skipped_user_modified: false,
            skipped_not_found: false,
            detail: None,
            backup_path: Some(backup_path),
            sha256_before,
            sha256_after,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn sync_remote_server_to_client(
        &self,
        tx_id: &str,
        source_client: ClientId,
        source_server_name: &str,
        source_path: &Path,
        target_client: ClientId,
        target_path: &Path,
        conflict_policy: &str,
        dry_run: bool,
        caller_exe: &str,
        now_secs: i64,
    ) -> Result<std::result::Result<RemoteSyncLinkOutcome, SyncConflictInfo>> {
        self.sync_remote_server_to_client_with_hooks(
            tx_id,
            source_client,
            source_server_name,
            source_path,
            target_client,
            target_path,
            conflict_policy,
            dry_run,
            caller_exe,
            now_secs,
            None,
            |_| Ok(()),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn sync_remote_server_to_client_cancellable(
        &self,
        tx_id: &str,
        source_client: ClientId,
        source_server_name: &str,
        source_path: &Path,
        target_client: ClientId,
        target_path: &Path,
        conflict_policy: &str,
        dry_run: bool,
        caller_exe: &str,
        now_secs: i64,
        cancel_flag: Option<&AtomicBool>,
    ) -> Result<std::result::Result<RemoteSyncLinkOutcome, SyncConflictInfo>> {
        self.sync_remote_server_to_client_with_hooks(
            tx_id,
            source_client,
            source_server_name,
            source_path,
            target_client,
            target_path,
            conflict_policy,
            dry_run,
            caller_exe,
            now_secs,
            cancel_flag,
            |_| Ok(()),
        )
    }

    #[allow(clippy::too_many_arguments)]
    #[doc(hidden)]
    pub fn sync_remote_server_to_client_with_hooks<F>(
        &self,
        tx_id: &str,
        source_client: ClientId,
        source_server_name: &str,
        source_path: &Path,
        target_client: ClientId,
        target_path: &Path,
        conflict_policy: &str,
        dry_run: bool,
        caller_exe: &str,
        now_secs: i64,
        cancel_flag: Option<&AtomicBool>,
        mut hook: F,
    ) -> Result<std::result::Result<RemoteSyncLinkOutcome, SyncConflictInfo>>
    where
        F: FnMut(WrapMutationHookPoint) -> Result<()>,
    {
        if source_client == ClientId::Hermes {
            return Err(CoreError::UnsupportedOperation {
                client: ClientId::Hermes.slug().to_string(),
                detail: "Hermes YAML is NO_SYNC_V2".to_string(),
            });
        }
        if target_client == ClientId::Hermes {
            return Err(CoreError::UnsupportedOperation {
                client: ClientId::Hermes.slug().to_string(),
                detail: "Hermes YAML is NO_SYNC_V2".to_string(),
            });
        }
        if target_client == ClientId::ClaudeDesktop {
            return Err(CoreError::UnsupportedOperation {
                client: ClientId::ClaudeDesktop.slug().to_string(),
                detail: "Claude Desktop local config is stdio-only; remote MCP servers cannot be synced into claude_desktop_config.json".to_string(),
            });
        }
        if !matches!(conflict_policy, "skip" | "alias") {
            return Err(CoreError::InvalidState(format!(
                "invalid conflict_policy '{conflict_policy}' (expected 'skip' or 'alias')"
            )));
        }

        let source_adapter = adapter_for(source_client);
        let (_, source_bytes_opt) = read_resolved_target(source_path, false)?;
        let source_raw = String::from_utf8(source_bytes_opt.unwrap_or_default()).map_err(|e| {
            CoreError::ConfigParse {
                client: source_client.slug().to_string(),
                detail: format!("{}: non-UTF-8 config file: {e}", source_path.display()),
            }
        })?;
        let spec = source_adapter
            .extract_remote_server_spec(&source_raw, source_server_name)
            .map_err(|e| attach_config_path(e, source_path))?
            .ok_or_else(|| CoreError::UnsupportedOperation {
                client: source_client.slug().to_string(),
                detail: format!(
                    "server '{source_server_name}' in {} is not a remote MCP server",
                    source_client.slug()
                ),
            })?;
        if !spec.enabled {
            return Err(CoreError::UnsupportedOperation {
                client: source_client.slug().to_string(),
                detail: format!(
                    "remote MCP server '{source_server_name}' in {} is disabled; enable it before syncing",
                    source_client.slug()
                ),
            });
        }

        let target_adapter = adapter_for(target_client);
        let (resolved_target, raw_before_opt) = read_resolved_target(target_path, true)?;
        let target_existed = raw_before_opt.is_some();
        let (raw_before_bytes, sha256_before, raw_before) = if let Some(bytes) = raw_before_opt {
            let sha = sha256_hex(&bytes);
            let txt = String::from_utf8(bytes.clone()).map_err(|e| CoreError::ConfigParse {
                client: target_client.slug().to_string(),
                detail: format!("{}: non-UTF-8 config file: {e}", target_path.display()),
            })?;
            if !txt.trim().is_empty() {
                target_adapter
                    .validate_syntax(&txt)
                    .map_err(|e| attach_config_path(e, target_path))?;
            }
            (bytes, sha, txt)
        } else {
            (Vec::new(), EMPTY_NEW_FILE_SHA.to_string(), String::new())
        };

        let existing_remote_links = self.db.list_remote_synced_links()?;
        let is_authoritative_owner_at_target = |cand_link: &RemoteSyncedLinkRecord| -> bool {
            authoritative_remote_link_owner(
                &existing_remote_links,
                cand_link.target_client,
                &cand_link.target_server_name,
            )
            .is_some_and(|owner| owner.link_id == cand_link.link_id)
        };
        let find_other_owner_at_target = |name: &str| -> Option<RemoteSyncedLinkRecord> {
            authoritative_remote_link_owner(&existing_remote_links, target_client, name)
                .filter(|l| {
                    !(l.source_client == source_client
                        && l.source_server_name == source_server_name)
                })
                .cloned()
        };

        // Check existing unchanged link (primary name OR alias) from this same source BEFORE
        // allocating a vacant name so removing an unrelated conflict never duplicates an alias.
        if !raw_before.trim().is_empty() {
            let mut same_source_links: Vec<RemoteSyncedLinkRecord> = existing_remote_links
                .iter()
                .filter(|l| {
                    l.source_client == source_client
                        && l.source_server_name == source_server_name
                        && l.target_client == target_client
                        && is_authoritative_owner_at_target(l)
                })
                .cloned()
                .collect();
            same_source_links.sort_by_key(|l| l.target_server_name != source_server_name);
            for existing_link in same_source_links {
                let live_sha = target_adapter
                    .extract_server_node_sha256(&raw_before, &existing_link.target_server_name)
                    .map_err(|e| attach_config_path(e, target_path))?;
                if live_sha.as_deref() == Some(existing_link.injected_node_sha256.as_str()) {
                    return Ok(Ok(RemoteSyncLinkOutcome {
                        link: existing_link,
                        dry_run,
                        already_synced: true,
                        backup_path: None,
                        sha256_before: sha256_before.clone(),
                        sha256_after: sha256_before,
                        post_commit_cleanup_error: None,
                    }));
                }
            }
        }

        let existing_sha = if raw_before.trim().is_empty() {
            None
        } else {
            target_adapter
                .extract_server_node_sha256(&raw_before, source_server_name)
                .map_err(|e| attach_config_path(e, target_path))?
        };

        let target_server_name = match existing_sha {
            None => source_server_name.to_string(),
            Some(_) => {
                let (existing_kind, existing_source_id) =
                    if let Some(other) = find_other_owner_at_target(source_server_name) {
                        (
                            "other_pulse_link".to_string(),
                            Some(format!(
                                "{}:{}",
                                other.source_client.slug(),
                                other.source_server_name
                            )),
                        )
                    } else {
                        ("user_server".to_string(), None)
                    };

                if conflict_policy == "skip" {
                    return Ok(Err(SyncConflictInfo {
                        target_client,
                        target_server_name: source_server_name.to_string(),
                        existing_kind,
                        existing_source_id,
                    }));
                }

                let mut chosen: Option<String> = None;
                for idx in 1..=99u32 {
                    let cand = if idx == 1 {
                        format!("{source_server_name}-shared")
                    } else {
                        format!("{source_server_name}-shared-{idx}")
                    };
                    if target_adapter
                        .extract_server_node_sha256(&raw_before, &cand)
                        .map_err(|e| attach_config_path(e, target_path))?
                        .is_none()
                    {
                        chosen = Some(cand);
                        break;
                    }
                }

                let Some(alias_name) = chosen else {
                    return Ok(Err(SyncConflictInfo {
                        target_client,
                        target_server_name: source_server_name.to_string(),
                        existing_kind,
                        existing_source_id,
                    }));
                };
                alias_name
            }
        };

        let previous_remote_links: Vec<RemoteSyncedLinkRecord> = existing_remote_links
            .iter()
            .filter(|l| {
                l.target_client == target_client && l.target_server_name == target_server_name
            })
            .cloned()
            .collect();

        let (patched_text, injected_node_sha256) = target_adapter
            .patch_inject_remote_server(&raw_before, &target_server_name, &spec)
            .map_err(|e| attach_config_path(e, target_path))?;
        target_adapter
            .validate_syntax(&patched_text)
            .map_err(|e| attach_config_path(e, target_path))?;
        let sha256_after = sha256_hex(patched_text.as_bytes());

        let link_id = format!("rlink-{}", Uuid::new_v4());
        let link = RemoteSyncedLinkRecord {
            link_id: link_id.clone(),
            source_client,
            source_server_name: source_server_name.to_string(),
            target_client,
            target_server_name: target_server_name.clone(),
            injected_node_sha256: injected_node_sha256.clone(),
            created_at: now_secs,
            tombstoned_tx_id: None,
        };

        if dry_run {
            return Ok(Ok(RemoteSyncLinkOutcome {
                link,
                dry_run: true,
                already_synced: false,
                backup_path: None,
                sha256_before,
                sha256_after,
                post_commit_cleanup_error: None,
            }));
        }

        let wal = WalEngine::new(self.journal_path, self.stash, self.db, self.audit);
        wal.ensure_no_active_tx()?;

        if !target_existed {
            if let Some(parent) = resolved_target.resolved_path.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)?;
                }
            }
        }

        let backup_path = if target_existed {
            Some(self.stash.create_backup(
                target_client,
                &resolved_target.resolved_path,
                &raw_before_bytes,
            )?)
        } else {
            None
        };

        let mut journal = WalJournal {
            schema_version: JOURNAL_SCHEMA_VERSION,
            tx_id: tx_id.to_string(),
            op: WalOpKind::SyncLink,
            state: WalState::IntentWritten,
            client: target_client,
            server_name: target_server_name.clone(),
            target_path: resolved_target.resolved_path.clone(),
            backup_path: backup_path.clone(),
            stash_path: None,
            sha256_before: sha256_before.clone(),
            sha256_after: sha256_after.clone(),
            expected_server_exists_after: true,
            expected_enabled_after: None,
            caller_exe: caller_exe.to_string(),
            created_at_epoch_secs: now_secs,
            wrap_server_id: None,
            sync_link_id: Some(link_id.clone()),
            previous_remote_links,
            staged_path: None,
            staged_dev: None,
            staged_ino: None,
        };
        wal.write_journal_atomic(&journal)?;

        hook(WrapMutationHookPoint::BeforeRename)?;

        if is_cancelled(cancel_flag) {
            let _ = wal.unlink_journal();
            return Err(CoreError::InvalidState(
                "remote sync cancelled before target rename".into(),
            ));
        }

        if let Err(err) = verify_target_cas_and_identity(&resolved_target, &sha256_before) {
            let _ = wal.unlink_journal();
            return Err(err);
        }

        let (dev_after, ino_after) = match atomic_write_target_bound_staged(
            &resolved_target,
            &sha256_before,
            patched_text.as_bytes(),
            Some(target_adapter.as_ref()),
            |staged_path, dev, ino| {
                journal.staged_path = Some(staged_path.to_path_buf());
                journal.staged_dev = Some(dev);
                journal.staged_ino = Some(ino);
                wal.write_journal_atomic(&journal)
            },
        ) {
            Ok(id) => id,
            Err(AtomicWriteError::PreRename(err)) => {
                if wal.unlink_journal().is_ok() {
                    if let Some(ref sp) = journal.staged_path {
                        let _ = fs::remove_file(sp);
                    }
                }
                return Err(err);
            }
            Err(AtomicWriteError::RenameOrPost(err)) => return Err(err),
        };
        let after_target = resolved_target.with_identity(Some((dev_after, ino_after)));
        journal.state = WalState::TargetRenamed;
        wal.write_journal_atomic(&journal)?;

        hook(WrapMutationHookPoint::AfterRenameBeforeCommit)?;

        if is_cancelled(cancel_flag) {
            if let Err(err) = verify_target_cas_and_identity(&after_target, &sha256_after) {
                let detail = format!(
                    "external modification detected during post-rename remote sync rollback on {}: {err}",
                    after_target.resolved_path.display(),
                );
                let _ = wal.enter_manual_review(&mut journal, detail.clone())?;
                return Err(CoreError::NeedsManualReview {
                    tx_id: tx_id.to_string(),
                    detail,
                });
            }
            if !target_existed {
                if after_target.resolved_path.exists() {
                    fs::remove_file(&after_target.resolved_path)?;
                    let parent = after_target
                        .resolved_path
                        .parent()
                        .filter(|p| !p.as_os_str().is_empty())
                        .unwrap_or_else(|| Path::new("."));
                    full_fsync_dir(parent)?;
                }
            } else {
                // Restore the exact pre-sync bytes captured before the transaction so newly
                // synthesized containers (e.g. empty `mcpServers: {}`) or formatting diffs are
                // completely reverted.
                atomic_write_target_bound(&after_target, &raw_before_bytes, None)
                    .map_err(AtomicWriteError::into_core_error)?;
            }
            // Propagate any SQLite cleanup error BEFORE unlinking WAL, marking `DbCleanupOnly`
            // so recovery retries DB restoration without touching the already-rolled-back file.
            let db_cleanup_res = (|| -> Result<()> {
                self.db.delete_remote_synced_link(&link_id)?;
                for prior in &journal.previous_remote_links {
                    self.db.upsert_remote_synced_link(prior)?;
                }
                Ok(())
            })();
            if let Err(db_err) = db_cleanup_res {
                journal.state = WalState::DbCleanupOnly;
                wal.write_journal_atomic(&journal)?;
                return Err(db_err);
            }
            wal.unlink_journal()?;
            return Err(CoreError::InvalidState(
                "remote sync cancelled post-rename before commit; rolled back cleanly".into(),
            ));
        }

        // Claim authoritative single ownership for `(target_client, target_server_name)` ONLY
        // when committing (reconciling any superseded/stale link on this target tuple).
        // If a crash occurs before `Committed` hits disk, `journal.previous_remote_links`
        // lets startup recovery restore the displaced row cleanly after rolling back the file.
        self.db.replace_remote_synced_link_for_target(&link)?;

        journal.state = WalState::Committed;
        match wal.write_journal_atomic_detailed(&journal) {
            Ok(()) => {}
            Err(JournalWriteError::PreRename(err)) => return Err(err),
            Err(JournalWriteError::PostRenameDirSync(dir_sync_err)) => {
                if let Err(retry_err) = wal.sync_journal_dir() {
                    return Err(CoreError::CommitDurabilityUncertain {
                        tx_id: tx_id.to_string(),
                        detail: format!(
                            "Committed journal installed on disk for remote sync tx '{tx_id}' but journal directory fsync failed ({dir_sync_err}; retry: {retry_err}); journal retained without confirming or auditing commit"
                        ),
                    });
                }
            }
        }
        hook(WrapMutationHookPoint::AfterCommitted)?;

        let entry = AuditEntry {
            tx_id: tx_id.to_string(),
            timestamp_utc: AuditEntry::format_utc(now_secs),
            epoch_secs: now_secs,
            action: AuditAction::CrossAppSync,
            client: Some(target_client),
            server_name: Some(target_server_name),
            caller_exe: caller_exe.to_string(),
            pid: None,
            freed_bytes: None,
            outcome: "REMOTE_SYNCED".to_string(),
            detail: Some(format!(
                "source={}:{};link_id={link_id}",
                source_client.slug(),
                source_server_name
            )),
        };
        let post_commit_cleanup_error =
            finish_committed_sync_cleanup(&wal, self.db, self.audit, tx_id, &entry);

        Ok(Ok(RemoteSyncLinkOutcome {
            link,
            dry_run: false,
            already_synced: false,
            backup_path,
            sha256_before,
            sha256_after,
            post_commit_cleanup_error,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn unsync_remote_server(
        &self,
        tx_id: &str,
        source_client: ClientId,
        source_server_name: &str,
        target_client: ClientId,
        target_server_name: &str,
        target_path: &Path,
        dry_run: bool,
        caller_exe: &str,
        now_secs: i64,
    ) -> Result<RemoteUnsyncOutcome> {
        self.unsync_remote_server_with_hooks(
            tx_id,
            source_client,
            source_server_name,
            target_client,
            target_server_name,
            target_path,
            dry_run,
            caller_exe,
            now_secs,
            None,
            |_| Ok(()),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn unsync_remote_server_cancellable(
        &self,
        tx_id: &str,
        source_client: ClientId,
        source_server_name: &str,
        target_client: ClientId,
        target_server_name: &str,
        target_path: &Path,
        dry_run: bool,
        caller_exe: &str,
        now_secs: i64,
        cancel_flag: Option<&AtomicBool>,
    ) -> Result<RemoteUnsyncOutcome> {
        self.unsync_remote_server_with_hooks(
            tx_id,
            source_client,
            source_server_name,
            target_client,
            target_server_name,
            target_path,
            dry_run,
            caller_exe,
            now_secs,
            cancel_flag,
            |_| Ok(()),
        )
    }

    #[allow(clippy::too_many_arguments)]
    #[doc(hidden)]
    pub fn unsync_remote_server_with_hooks<F>(
        &self,
        tx_id: &str,
        source_client: ClientId,
        source_server_name: &str,
        target_client: ClientId,
        target_server_name: &str,
        target_path: &Path,
        dry_run: bool,
        caller_exe: &str,
        now_secs: i64,
        cancel_flag: Option<&AtomicBool>,
        mut hook: F,
    ) -> Result<RemoteUnsyncOutcome>
    where
        F: FnMut(WrapMutationHookPoint) -> Result<()>,
    {
        if target_client == ClientId::Hermes {
            return Err(CoreError::UnsupportedOperation {
                client: ClientId::Hermes.slug().to_string(),
                detail: "Hermes YAML is NO_SYNC_V2".to_string(),
            });
        }

        let target_links = self
            .db
            .list_remote_synced_links_for_target(target_client, target_server_name)?;
        let Some(link) = target_links
            .iter()
            .rfind(|l| {
                l.source_client == source_client && l.source_server_name == source_server_name
            })
            .cloned()
        else {
            return Ok(RemoteUnsyncOutcome {
                source_client,
                source_server_name: source_server_name.to_string(),
                target_client,
                target_server_name: target_server_name.to_string(),
                dry_run,
                removed_from_config: false,
                skipped_user_modified: false,
                skipped_not_found: true,
                detail: Some("remote synced link record not found".to_string()),
                backup_path: None,
                sha256_before: EMPTY_NEW_FILE_SHA.to_string(),
                sha256_after: EMPTY_NEW_FILE_SHA.to_string(),
            });
        };

        // Verify authoritative target ownership before touching the config file so a stale link
        // from an earlier owner cannot match hashes and delete a newer owner's synced node.
        if let Some(current_owner) =
            authoritative_remote_link_owner(&target_links, target_client, target_server_name)
        {
            if current_owner.link_id != link.link_id {
                if !dry_run {
                    if is_cancelled(cancel_flag) {
                        return Err(CoreError::InvalidState(
                            "remote unsync cancelled before deleting link metadata".into(),
                        ));
                    }
                    self.db.delete_remote_synced_link(&link.link_id)?;
                }
                return Ok(RemoteUnsyncOutcome {
                    source_client,
                    source_server_name: source_server_name.to_string(),
                    target_client,
                    target_server_name: target_server_name.to_string(),
                    dry_run,
                    removed_from_config: false,
                    skipped_user_modified: false,
                    skipped_not_found: true,
                    detail: Some(format!(
                        "remote synced link '{}' was superseded by current owner '{}:{}'",
                        link.link_id,
                        current_owner.source_client.slug(),
                        current_owner.source_server_name
                    )),
                    backup_path: None,
                    sha256_before: EMPTY_NEW_FILE_SHA.to_string(),
                    sha256_after: EMPTY_NEW_FILE_SHA.to_string(),
                });
            }
        }

        let (resolved_target, raw_before_opt) = read_resolved_target(target_path, true)?;
        let Some(raw_before_bytes) = raw_before_opt else {
            if !dry_run {
                if is_cancelled(cancel_flag) {
                    return Err(CoreError::InvalidState(
                        "remote unsync cancelled before deleting link metadata".into(),
                    ));
                }
                self.db.delete_remote_synced_link(&link.link_id)?;
            }
            return Ok(RemoteUnsyncOutcome {
                source_client,
                source_server_name: source_server_name.to_string(),
                target_client,
                target_server_name: target_server_name.to_string(),
                dry_run,
                removed_from_config: false,
                skipped_user_modified: false,
                skipped_not_found: true,
                detail: Some("target config file not found".to_string()),
                backup_path: None,
                sha256_before: EMPTY_NEW_FILE_SHA.to_string(),
                sha256_after: EMPTY_NEW_FILE_SHA.to_string(),
            });
        };

        let adapter = adapter_for(target_client);
        let sha256_before = sha256_hex(&raw_before_bytes);
        let raw_before =
            String::from_utf8(raw_before_bytes.clone()).map_err(|e| CoreError::ConfigParse {
                client: target_client.slug().to_string(),
                detail: format!("{}: non-UTF-8 config file: {e}", target_path.display()),
            })?;

        let patched_text = match adapter
            .patch_remove_node_if_sha256(
                &raw_before,
                target_server_name,
                &link.injected_node_sha256,
            )
            .map_err(|e| attach_config_path(e, target_path))?
        {
            StubRemovalOutcome::NotFound => {
                if !dry_run {
                    if is_cancelled(cancel_flag) {
                        return Err(CoreError::InvalidState(
                            "remote unsync cancelled before deleting link metadata".into(),
                        ));
                    }
                    self.db.delete_remote_synced_link(&link.link_id)?;
                }
                return Ok(RemoteUnsyncOutcome {
                    source_client,
                    source_server_name: source_server_name.to_string(),
                    target_client,
                    target_server_name: target_server_name.to_string(),
                    dry_run,
                    removed_from_config: false,
                    skipped_user_modified: false,
                    skipped_not_found: true,
                    detail: Some(format!(
                        "server '{target_server_name}' not found in {}",
                        target_client.slug()
                    )),
                    backup_path: None,
                    sha256_before: sha256_before.clone(),
                    sha256_after: sha256_before,
                });
            }
            StubRemovalOutcome::UserModifiedSkipped { detail } => {
                if !dry_run {
                    if is_cancelled(cancel_flag) {
                        return Err(CoreError::InvalidState(
                            "remote unsync cancelled before deleting link metadata".into(),
                        ));
                    }
                    self.db.delete_remote_synced_link(&link.link_id)?;
                    self.audit.append_idempotent(
                        self.db,
                        &AuditEntry {
                            tx_id: tx_id.to_string(),
                            timestamp_utc: AuditEntry::format_utc(now_secs),
                            epoch_secs: now_secs,
                            action: AuditAction::CrossAppUnsync,
                            client: Some(target_client),
                            server_name: Some(target_server_name.to_string()),
                            caller_exe: caller_exe.to_string(),
                            pid: None,
                            freed_bytes: None,
                            outcome: "SKIPPED_USER_MODIFIED".to_string(),
                            detail: Some(detail.clone()),
                        },
                    )?;
                }
                return Ok(RemoteUnsyncOutcome {
                    source_client,
                    source_server_name: source_server_name.to_string(),
                    target_client,
                    target_server_name: target_server_name.to_string(),
                    dry_run,
                    removed_from_config: false,
                    skipped_user_modified: true,
                    skipped_not_found: false,
                    detail: Some(detail),
                    backup_path: None,
                    sha256_before: sha256_before.clone(),
                    sha256_after: sha256_before,
                });
            }
            StubRemovalOutcome::Removed { patched_text } => patched_text,
        };

        adapter
            .validate_syntax(&patched_text)
            .map_err(|e| attach_config_path(e, target_path))?;
        let sha256_after = sha256_hex(patched_text.as_bytes());

        if dry_run {
            return Ok(RemoteUnsyncOutcome {
                source_client,
                source_server_name: source_server_name.to_string(),
                target_client,
                target_server_name: target_server_name.to_string(),
                dry_run: true,
                removed_from_config: true,
                skipped_user_modified: false,
                skipped_not_found: false,
                detail: None,
                backup_path: None,
                sha256_before,
                sha256_after,
            });
        }

        let wal = WalEngine::new(self.journal_path, self.stash, self.db, self.audit);
        wal.ensure_no_active_tx()?;

        let backup_path = self.stash.create_backup(
            target_client,
            &resolved_target.resolved_path,
            &raw_before_bytes,
        )?;

        // Persist `DbCleanupOnly` BEFORE tombstoning the remote link so any pre-rename crash,
        // cancel, CAS mismatch, or PreRename error leaves a durable DB-only cleanup journal on
        // disk (never `IntentWritten`). Advance to `IntentWritten` only atomically with staged
        // `(dev, ino)` right before `rename(2)`.
        let mut journal = WalJournal {
            schema_version: JOURNAL_SCHEMA_VERSION,
            tx_id: tx_id.to_string(),
            op: WalOpKind::UnsyncLink,
            state: WalState::DbCleanupOnly,
            client: target_client,
            server_name: target_server_name.to_string(),
            target_path: resolved_target.resolved_path.clone(),
            backup_path: Some(backup_path.clone()),
            stash_path: None,
            sha256_before: sha256_before.clone(),
            sha256_after: sha256_after.clone(),
            expected_server_exists_after: false,
            expected_enabled_after: None,
            caller_exe: caller_exe.to_string(),
            created_at_epoch_secs: now_secs,
            wrap_server_id: None,
            sync_link_id: Some(link.link_id.clone()),
            previous_remote_links: Vec::new(),
            staged_path: None,
            staged_dev: None,
            staged_ino: None,
        };
        wal.write_journal_atomic(&journal)?;

        self.db.tombstone_remote_synced_link(&link.link_id, tx_id)?;

        hook(WrapMutationHookPoint::BeforeRename)?;

        if is_cancelled(cancel_flag) {
            // `DbCleanupOnly` is already durable on disk if untombstone fails.
            self.db.untombstone_remote_synced_links_for_tx(tx_id)?;
            wal.unlink_journal()?;
            return Err(CoreError::InvalidState(
                "remote unsync cancelled before target rename".into(),
            ));
        }

        if let Err(err) = verify_target_cas_and_identity(&resolved_target, &sha256_before) {
            // `DbCleanupOnly` is already durable on disk if untombstone fails.
            if self
                .db
                .untombstone_remote_synced_links_for_tx(tx_id)
                .is_ok()
            {
                let _ = wal.unlink_journal();
            }
            return Err(err);
        }

        let mut intent_may_be_visible = false;
        let (dev_after, ino_after) = match atomic_write_target_bound_staged(
            &resolved_target,
            &sha256_before,
            patched_text.as_bytes(),
            Some(adapter.as_ref()),
            |staged_path, dev, ino| {
                journal.state = WalState::IntentWritten;
                journal.staged_path = Some(staged_path.to_path_buf());
                journal.staged_dev = Some(dev);
                journal.staged_ino = Some(ino);
                match wal.write_journal_atomic_detailed(&journal) {
                    Ok(()) => {
                        intent_may_be_visible = true;
                        Ok(())
                    }
                    Err(JournalWriteError::PreRename(e)) => Err(e),
                    Err(JournalWriteError::PostRenameDirSync(e)) => {
                        // Journal rename succeeded (`IntentWritten` IS visible on disk) even
                        // though dir fsync failed: restore `DbCleanupOnly` on pre-rename failure.
                        intent_may_be_visible = true;
                        Err(e)
                    }
                }
            },
        ) {
            Ok(id) => id,
            Err(AtomicWriteError::PreRename(err)) => {
                if self
                    .db
                    .untombstone_remote_synced_links_for_tx(tx_id)
                    .is_ok()
                {
                    if wal.unlink_journal().is_ok() {
                        if let Some(ref sp) = journal.staged_path {
                            let _ = fs::remove_file(sp);
                        }
                    }
                } else if intent_may_be_visible {
                    let prev_staged = journal.staged_path.take();
                    journal.state = WalState::DbCleanupOnly;
                    journal.staged_dev = None;
                    journal.staged_ino = None;
                    wal.write_journal_atomic(&journal)?;
                    if let Some(sp) = prev_staged {
                        let _ = fs::remove_file(sp);
                    }
                } else if let Some(ref sp) = journal.staged_path {
                    let _ = fs::remove_file(sp);
                }
                return Err(err);
            }
            Err(AtomicWriteError::RenameOrPost(err)) => return Err(err),
        };
        let after_target = resolved_target.with_identity(Some((dev_after, ino_after)));
        journal.state = WalState::TargetRenamed;
        wal.write_journal_atomic(&journal)?;

        hook(WrapMutationHookPoint::AfterRenameBeforeCommit)?;

        if is_cancelled(cancel_flag) {
            if let Err(err) = verify_target_cas_and_identity(&after_target, &sha256_after) {
                let detail = format!(
                    "external modification detected during post-rename remote unsync cancel on {}: {err}",
                    after_target.resolved_path.display(),
                );
                let _ = wal.enter_manual_review(&mut journal, detail.clone())?;
                return Err(CoreError::NeedsManualReview {
                    tx_id: tx_id.to_string(),
                    detail,
                });
            }
            atomic_write_target_bound(&after_target, &raw_before_bytes, None)
                .map_err(AtomicWriteError::into_core_error)?;
            // Propagate SQLite untombstone failure BEFORE unlinking WAL, marking `DbCleanupOnly`
            // so recovery retries untombstone without touching the already-rolled-back file.
            if let Err(db_err) = self.db.untombstone_remote_synced_links_for_tx(tx_id) {
                journal.state = WalState::DbCleanupOnly;
                wal.write_journal_atomic(&journal)?;
                return Err(db_err);
            }
            wal.unlink_journal()?;
            return Err(CoreError::InvalidState(
                "remote unsync cancelled post-rename before commit; rolled back cleanly".into(),
            ));
        }

        journal.state = WalState::Committed;
        wal.write_journal_atomic(&journal)?;
        hook(WrapMutationHookPoint::AfterCommitted)?;

        self.db
            .delete_tombstoned_remote_synced_links_for_tx(tx_id)?;
        self.db.delete_remote_synced_link(&link.link_id)?;

        self.audit.append_idempotent(
            self.db,
            &AuditEntry {
                tx_id: tx_id.to_string(),
                timestamp_utc: AuditEntry::format_utc(now_secs),
                epoch_secs: now_secs,
                action: AuditAction::CrossAppUnsync,
                client: Some(target_client),
                server_name: Some(target_server_name.to_string()),
                caller_exe: caller_exe.to_string(),
                pid: None,
                freed_bytes: None,
                outcome: "REMOTE_UNSYNCED".to_string(),
                detail: Some(format!(
                    "source={}:{};link_id={}",
                    source_client.slug(),
                    source_server_name,
                    link.link_id
                )),
            },
        )?;
        wal.unlink_journal()?;

        Ok(RemoteUnsyncOutcome {
            source_client,
            source_server_name: source_server_name.to_string(),
            target_client,
            target_server_name: target_server_name.to_string(),
            dry_run: false,
            removed_from_config: true,
            skipped_user_modified: false,
            skipped_not_found: false,
            detail: None,
            backup_path: Some(backup_path),
            sha256_before,
            sha256_after,
        })
    }
}

fn raw_node_has_keychain_env_ref(client: ClientId, raw_node: &str) -> bool {
    match client.format() {
        ConfigFormat::Json | ConfigFormat::Jsonc => jsonc_node_has_keychain_env_ref(raw_node),
        ConfigFormat::Toml => toml_node_has_keychain_env_ref(raw_node),
        ConfigFormat::Yaml => false,
    }
}

pub fn scan_dangling_proxy_entries(home: &Path) -> Vec<(ClientId, String, String)> {
    let mut out = Vec::new();
    for &client in ClientId::all() {
        if client == ClientId::Hermes {
            continue;
        }
        let path = client.default_config_path(home);
        if !path.is_file() {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        let Ok(servers) = adapter_for(client).list_servers(&raw) else {
            continue;
        };
        for srv in servers {
            if let Some(sid) = detect_pulse_proxy_entry(srv.command.as_deref(), &srv.args) {
                out.push((client, srv.name, sid));
            }
        }
    }
    out
}

fn is_pointing_to_proxy(
    servers: &[crate::config::ParsedServer],
    server_name: &str,
    server_id: &str,
    proxy_bin: &str,
    client_flag: &str,
) -> bool {
    servers.iter().any(|s| {
        s.name == server_name
            && matches_canonical_proxy_stub_exact(
                s.command.as_deref(),
                &s.args,
                proxy_bin,
                server_id,
                client_flag,
            )
    })
}

fn normalize_share_mode(server_name: &str, requested: Option<&str>) -> String {
    if let Some(raw) = requested {
        let lower = raw.trim().to_ascii_lowercase();
        return match lower.as_str() {
            "isolate_per_cwd" | "isolate" => "ISOLATE_PER_CWD".to_string(),
            "lazy_only" | "lazy_only_no_share" | "no_share" => "LAZY_ONLY_NO_SHARE".to_string(),
            "shared_global" | "shared" => "SHARED_GLOBAL".to_string(),
            _ => "ISOLATE_PER_CWD".to_string(),
        };
    }
    let lower = server_name.to_ascii_lowercase();
    if lower.contains("playwright")
        || lower.contains("puppeteer")
        || lower.contains("chrome-devtools")
        || lower.contains("browser-use")
        || lower.contains("chatgpt")
    {
        "LAZY_ONLY_NO_SHARE".to_string()
    } else {
        "ISOLATE_PER_CWD".to_string()
    }
}

fn default_call_timeout_secs(server_name: &str) -> u32 {
    let lower = server_name.to_ascii_lowercase();
    if lower.contains("playwright")
        || lower.contains("puppeteer")
        || lower.contains("chrome-devtools")
        || lower.contains("browser-use")
    {
        300
    } else {
        120
    }
}

fn finish_committed_sync_cleanup(
    wal: &WalEngine<'_>,
    db: &StateDb,
    audit: &AuditLog,
    tx_id: &str,
    entry: &AuditEntry,
) -> Option<String> {
    if let Err(audit_err) = audit.append_idempotent(db, entry) {
        match wal.recover_on_startup() {
            Ok(RecoveryReport {
                outcome: RecoveryOutcome::CompletedCommit,
                ..
            }) => None,
            Ok(RecoveryReport {
                outcome: RecoveryOutcome::NoJournal,
                ..
            }) => wal.finish_post_unlink_dir_sync(tx_id, "sync tx", &audit_err),
            Ok(other) => Some(format!(
                "committed sync tx '{tx_id}' but audit write failed ({audit_err}) and immediate reconciliation returned {:?}",
                other.outcome
            )),
            Err(rec_err) if !wal.journal_exists() => {
                wal.finish_post_unlink_dir_sync(tx_id, "sync tx", &rec_err)
            }
            Err(rec_err) => Some(format!(
                "committed sync tx '{tx_id}' but audit write failed ({audit_err}) and immediate reconciliation failed ({rec_err}); Committed journal retained for recovery"
            )),
        }
    } else if let Err(unlink_err) = wal.unlink_journal() {
        if !wal.journal_exists() {
            // Removal succeeded; only the parent-directory fsync failed.
            return wal.finish_post_unlink_dir_sync(tx_id, "sync tx", &unlink_err);
        }
        match wal.recover_on_startup() {
            Ok(RecoveryReport {
                outcome: RecoveryOutcome::CompletedCommit,
                ..
            }) => None,
            Ok(RecoveryReport {
                outcome: RecoveryOutcome::NoJournal,
                ..
            }) => wal.finish_post_unlink_dir_sync(tx_id, "sync tx", &unlink_err),
            Ok(other) => Some(format!(
                "committed sync tx '{tx_id}' but journal unlink failed ({unlink_err}) and immediate reconciliation returned {:?}",
                other.outcome
            )),
            Err(rec_err) if !wal.journal_exists() => {
                wal.finish_post_unlink_dir_sync(tx_id, "sync tx", &rec_err)
            }
            Err(rec_err) => Some(format!(
                "committed sync tx '{tx_id}' but journal unlink failed ({unlink_err}) and immediate reconciliation failed ({rec_err}); Committed journal retained for recovery"
            )),
        }
    } else {
        None
    }
}

fn now_epoch_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

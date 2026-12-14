use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use secrecy::ExposeSecret;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::config::stash::sanitize_server_filename;
use crate::config::stash::Plaintext0600Stash;
use crate::config::wal::{
    atomic_write_target_validated, sha256_hex, WalEngine, WalJournal, WalOpKind, WalState,
    EMPTY_NEW_FILE_SHA, JOURNAL_SCHEMA_VERSION,
};
use crate::config::{
    adapter_for, attach_config_path, detect_pulse_proxy_entry, extract_pulse_proxy_server_id,
    matches_canonical_proxy_stub, ClientId, ParsedServer, StubRemovalOutcome, TransportKind,
};
use crate::model::classifier::classify_safety_class;
use crate::paths::AppPaths;
use crate::storage::audit_log::{AuditAction, AuditEntry, AuditLog};
use crate::storage::state_db::{StateDb, SyncedLinkRecord, WrappedServerRecord};
use crate::{CoreError, Result};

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
    pub dry_run: bool,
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
    format!(
        "{}__{}",
        client.slug(),
        sanitize_server_filename(server_name)
    )
}

pub fn client_cli_flag(client: ClientId) -> Result<&'static str> {
    match client {
        ClientId::OpenCodeJsonc | ClientId::OpenCodeJson => Ok("opencode"),
        ClientId::Antigravity => Ok("antigravity"),
        ClientId::ClaudeDesktop => Ok("claude_desktop"),
        ClientId::ClaudeCode => Ok("claude_code"),
        ClientId::VsCode => Ok("vscode"),
        ClientId::Codex => Ok("codex"),
        ClientId::Cursor => Ok("cursor"),
        ClientId::Windsurf => Ok("windsurf"),
        ClientId::Hermes => Err(CoreError::UnsupportedOperation {
            client: ClientId::Hermes.slug().to_string(),
            detail: "Hermes YAML is NO_WRAP_V2".to_string(),
        }),
    }
}

/// Evaluates whether a parsed MCP config entry is disallowed from Lazy Proxy wrapping.
/// Returns a concise static reason when blocked.
pub fn wrap_denylist_reason(server: &ParsedServer) -> Option<&'static str> {
    if server.transport == TransportKind::Remote {
        return Some("remote MCP entries are never wrapped");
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
}

impl<'a> WrapEngine<'a> {
    pub fn new(
        journal_path: &'a Path,
        stash: &'a Plaintext0600Stash,
        db: &'a StateDb,
        audit: &'a AuditLog,
        proxy_bin: PathBuf,
    ) -> Self {
        Self {
            journal_path,
            stash,
            db,
            audit,
            proxy_bin,
        }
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
        let client_flag = client_cli_flag(client)?;
        let adapter = adapter_for(client);
        let server_id = canonical_server_id(client, server_name);

        let raw_before_bytes = fs::read(target_path)?;
        let sha256_before = sha256_hex(&raw_before_bytes);
        let raw_before =
            String::from_utf8(raw_before_bytes.clone()).map_err(|e| CoreError::ConfigParse {
                client: client.slug().to_string(),
                detail: format!("{}: non-UTF-8 config file: {e}", target_path.display()),
            })?;
        let parsed_servers = adapter
            .list_servers(&raw_before)
            .map_err(|e| attach_config_path(e, target_path))?;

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
            if is_pointing_to_proxy(&parsed_servers, server_name, &server_id) {
                return Err(CoreError::InvalidState(format!(
                    "server '{server_name}' in {} is already wrapped with proxy; unwrap first before re-wrapping",
                    client.slug()
                )));
            }
        } else if is_pointing_to_proxy(&parsed_servers, server_name, &server_id) {
            return Err(CoreError::InvalidState(format!(
                "server '{server_name}' already points to mcp-pulse proxy without a wrapped_servers record"
            )));
        }

        if let Some(parsed) = parsed_servers.iter().find(|s| s.name == server_name) {
            if let Some(reason) = wrap_denylist_reason(parsed) {
                return Err(CoreError::UnsupportedOperation {
                    client: client.slug().to_string(),
                    detail: format!("skipped: {reason}"),
                });
            }
        }

        let proxy_bin_str = self.proxy_bin.to_string_lossy();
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

        let backup_path = self
            .stash
            .create_backup(client, target_path, &raw_before_bytes)?;

        let mut journal = WalJournal {
            schema_version: JOURNAL_SCHEMA_VERSION,
            tx_id: tx_id.to_string(),
            op: WalOpKind::WrapServer,
            state: WalState::Preparing,
            client,
            server_name: server_name.to_string(),
            target_path: target_path.to_path_buf(),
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
        };
        self.db.upsert_wrapped_server(&rec)?;
        journal.state = WalState::StashWritten;
        wal.write_journal_atomic(&journal)?;

        // CAS check before writing target config.
        let current_hash = sha256_hex(&fs::read(target_path)?);
        if current_hash != sha256_before {
            let _ = self.db.delete_wrapped_server(&server_id);
            let _ = wal.unlink_journal();
            return Err(CoreError::CasMismatch {
                path: target_path.display().to_string(),
                expected: sha256_before,
                actual: current_hash,
            });
        }

        atomic_write_target_validated(
            target_path,
            patch.patched_text.as_bytes(),
            adapter.as_ref(),
        )?;
        journal.state = WalState::TargetWritten;
        wal.write_journal_atomic(&journal)?;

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
        journal.state = WalState::Committed;
        wal.write_journal_atomic(&journal)?;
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
        if client == ClientId::Hermes {
            return Err(CoreError::UnsupportedOperation {
                client: ClientId::Hermes.slug().to_string(),
                detail: "Hermes YAML is NO_WRAP_V2".to_string(),
            });
        }

        let server_id = canonical_server_id(client, server_name);
        let rec =
            self.db
                .get_wrapped_server(&server_id)?
                .ok_or_else(|| CoreError::StashMissing {
                    client: client.slug().to_string(),
                    server: server_name.to_string(),
                })?;

        let adapter = adapter_for(client);
        let raw_before_bytes = fs::read(target_path)?;
        let sha256_before = sha256_hex(&raw_before_bytes);
        let raw_before =
            String::from_utf8(raw_before_bytes.clone()).map_err(|e| CoreError::ConfigParse {
                client: client.slug().to_string(),
                detail: format!("{}: non-UTF-8 config file: {e}", target_path.display()),
            })?;

        let restored_text = adapter
            .patch_restore_raw_node(&raw_before, server_name, &rec.original_raw_node)
            .map_err(|e| attach_config_path(e, target_path))?;
        adapter
            .validate_syntax(&restored_text)
            .map_err(|e| attach_config_path(e, target_path))?;
        let sha256_after = sha256_hex(restored_text.as_bytes());

        if dry_run {
            return Ok(UnwrapOutcome {
                server_id,
                client,
                server_name: server_name.to_string(),
                dry_run: true,
                backup_path: None,
                sha256_before,
                sha256_after,
            });
        }

        let wal = WalEngine::new(self.journal_path, self.stash, self.db, self.audit);
        wal.ensure_no_active_tx()?;

        let backup_path = self
            .stash
            .create_backup(client, target_path, &raw_before_bytes)?;

        let mut journal = WalJournal {
            schema_version: JOURNAL_SCHEMA_VERSION,
            tx_id: tx_id.to_string(),
            op: WalOpKind::UnwrapServer,
            state: WalState::Preparing,
            client,
            server_name: server_name.to_string(),
            target_path: target_path.to_path_buf(),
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
        };
        wal.write_journal_atomic(&journal)?;

        let current_hash = sha256_hex(&fs::read(target_path)?);
        if current_hash != sha256_before {
            let _ = wal.unlink_journal();
            return Err(CoreError::CasMismatch {
                path: target_path.display().to_string(),
                expected: sha256_before,
                actual: current_hash,
            });
        }

        atomic_write_target_validated(target_path, restored_text.as_bytes(), adapter.as_ref())?;
        journal.state = WalState::TargetWritten;
        wal.write_journal_atomic(&journal)?;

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
                outcome: "UNWRAPPED".to_string(),
                detail: Some(format!("server_id={server_id}")),
            },
        )?;
        journal.state = WalState::Committed;
        wal.write_journal_atomic(&journal)?;
        wal.unlink_journal()?;

        Ok(UnwrapOutcome {
            server_id,
            client,
            server_name: server_name.to_string(),
            dry_run: false,
            backup_path: Some(backup_path),
            sha256_before,
            sha256_after,
        })
    }

    pub fn unwrap_all(&self, dry_run: bool) -> Result<Vec<UnwrapOutcome>> {
        let records = self.db.list_wrapped_servers()?;
        let mut outcomes = Vec::with_capacity(records.len());
        let mut first_err: Option<CoreError> = None;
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

        let adapter = adapter_for(target_client);
        let target_existed = target_path.exists();
        let (raw_before_bytes, sha256_before, raw_before) = if target_existed {
            let bytes = fs::read(target_path)?;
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
                if matches_canonical_proxy_stub(cmd.as_deref(), &args, source_server_id) {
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
                            if matches_canonical_proxy_stub(
                                c_cmd.as_deref(),
                                &c_args,
                                source_server_id,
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

        let proxy_bin_str = self.proxy_bin.to_string_lossy();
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
        };

        if dry_run {
            return Ok(Ok(SyncLinkOutcome {
                link,
                dry_run: true,
                already_synced: false,
                backup_path: None,
                sha256_before,
                sha256_after,
            }));
        }

        let wal = WalEngine::new(self.journal_path, self.stash, self.db, self.audit);
        wal.ensure_no_active_tx()?;

        if !target_existed {
            if let Some(parent) = target_path.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)?;
                }
            }
        }

        let backup_path = if target_existed {
            Some(
                self.stash
                    .create_backup(target_client, target_path, &raw_before_bytes)?,
            )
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
            target_path: target_path.to_path_buf(),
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
        };
        wal.write_journal_atomic(&journal)?;

        let current_hash = if target_path.exists() {
            sha256_hex(&fs::read(target_path)?)
        } else {
            EMPTY_NEW_FILE_SHA.to_string()
        };
        if current_hash != sha256_before {
            let _ = wal.unlink_journal();
            return Err(CoreError::CasMismatch {
                path: target_path.display().to_string(),
                expected: sha256_before,
                actual: current_hash,
            });
        }

        atomic_write_target_validated(target_path, patched_text.as_bytes(), adapter.as_ref())?;
        journal.state = WalState::TargetRenamed;
        wal.write_journal_atomic(&journal)?;

        self.db.insert_synced_link(&link)?;

        self.audit.append_idempotent(
            self.db,
            &AuditEntry {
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
            },
        )?;
        journal.state = WalState::Committed;
        wal.write_journal_atomic(&journal)?;
        wal.unlink_journal()?;

        Ok(Ok(SyncLinkOutcome {
            link,
            dry_run: false,
            already_synced: false,
            backup_path,
            sha256_before,
            sha256_after,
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
        if target_client == ClientId::Hermes {
            return Err(CoreError::UnsupportedOperation {
                client: ClientId::Hermes.slug().to_string(),
                detail: "Hermes YAML is NO_SYNC_V2".to_string(),
            });
        }

        if !target_path.exists() {
            if !dry_run {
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
        }

        let adapter = adapter_for(target_client);
        let raw_before_bytes = fs::read(target_path)?;
        let sha256_before = sha256_hex(&raw_before_bytes);
        let raw_before =
            String::from_utf8(raw_before_bytes.clone()).map_err(|e| CoreError::ConfigParse {
                client: target_client.slug().to_string(),
                detail: format!("{}: non-UTF-8 config file: {e}", target_path.display()),
            })?;

        let patched_text = match adapter
            .patch_remove_proxy_stub_if_canonical(&raw_before, target_server_name, source_server_id)
            .map_err(|e| attach_config_path(e, target_path))?
        {
            StubRemovalOutcome::NotFound => {
                if !dry_run {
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

        let backup_path =
            self.stash
                .create_backup(target_client, target_path, &raw_before_bytes)?;
        let sync_link_id = self
            .db
            .find_synced_link_at_target(target_client, target_server_name)?
            .filter(|l| l.source_server_id == source_server_id)
            .map(|l| l.link_id);

        let mut journal = WalJournal {
            schema_version: JOURNAL_SCHEMA_VERSION,
            tx_id: tx_id.to_string(),
            op: WalOpKind::UnsyncLink,
            state: WalState::IntentWritten,
            client: target_client,
            server_name: target_server_name.to_string(),
            target_path: target_path.to_path_buf(),
            backup_path: Some(backup_path.clone()),
            stash_path: None,
            sha256_before: sha256_before.clone(),
            sha256_after: sha256_after.clone(),
            expected_server_exists_after: false,
            expected_enabled_after: None,
            caller_exe: caller_exe.to_string(),
            created_at_epoch_secs: now_secs,
            wrap_server_id: None,
            sync_link_id,
        };
        wal.write_journal_atomic(&journal)?;

        let current_hash = sha256_hex(&fs::read(target_path)?);
        if current_hash != sha256_before {
            let _ = wal.unlink_journal();
            return Err(CoreError::CasMismatch {
                path: target_path.display().to_string(),
                expected: sha256_before,
                actual: current_hash,
            });
        }

        atomic_write_target_validated(target_path, patched_text.as_bytes(), adapter.as_ref())?;
        journal.state = WalState::TargetRenamed;
        wal.write_journal_atomic(&journal)?;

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
        journal.state = WalState::Committed;
        wal.write_journal_atomic(&journal)?;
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
) -> bool {
    servers.iter().any(|s| {
        s.name == server_name
            && s.command
                .as_deref()
                .is_some_and(|c| c.ends_with("mcp-pulse"))
            && s.args.iter().any(|a| a == "proxy")
            && s.args.iter().any(|a| a == server_id)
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

fn now_epoch_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

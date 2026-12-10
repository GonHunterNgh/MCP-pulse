use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use uuid::Uuid;

use crate::config::stash::sanitize_server_filename;
use crate::config::stash::Plaintext0600Stash;
use crate::config::wal::{
    atomic_write_target_validated, sha256_hex, WalEngine, WalJournal, WalOpKind, WalState,
    JOURNAL_SCHEMA_VERSION,
};
use crate::config::{adapter_for, attach_config_path, ClientId, ParsedServer, TransportKind};
use crate::paths::AppPaths;
use crate::storage::audit_log::{AuditAction, AuditEntry, AuditLog};
use crate::storage::state_db::{StateDb, WrappedServerRecord};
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
        };
        wal.write_journal_atomic(&journal)?;

        // Persist original raw node + env secrets to 0600 state.db BEFORE mutating config.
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

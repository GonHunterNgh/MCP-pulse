use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::config::stash::{Plaintext0600Stash, StashCodec};
use crate::config::{adapter_for, attach_config_path, ClientId, ConfigAdapter, DisableStrategy};
use crate::fs_sync::{atomic_write_0600, full_fsync_dir, full_fsync_file};
use crate::storage::audit_log::{AuditAction, AuditEntry, AuditLog};
use crate::storage::state_db::StateDb;
use crate::{CoreError, Result};

static TARGET_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

pub const EMPTY_NEW_FILE_SHA: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum WalOpKind {
    DisableStash,
    DisableFlag,
    EnableRestore,
    EnableFlag,
    WrapServer,
    UnwrapServer,
    SyncLink,
    UnsyncLink,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum WalState {
    Preparing,
    StashWritten,
    TargetWritten,
    StashRemoved,
    IntentWritten,
    TargetRenamed,
    Committed,
    NeedsManualReview,
}

pub const JOURNAL_SCHEMA_VERSION: u32 = 1;

fn default_journal_schema_version() -> u32 {
    JOURNAL_SCHEMA_VERSION
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WalJournal {
    #[serde(default = "default_journal_schema_version")]
    pub schema_version: u32,
    pub tx_id: String,
    pub op: WalOpKind,
    pub state: WalState,
    pub client: ClientId,
    pub server_name: String,
    pub target_path: PathBuf,
    pub backup_path: Option<PathBuf>,
    pub stash_path: Option<PathBuf>,
    pub sha256_before: String,
    pub sha256_after: String,
    pub expected_server_exists_after: bool,
    pub expected_enabled_after: Option<bool>,
    pub caller_exe: String,
    pub created_at_epoch_secs: i64,
    #[serde(default)]
    pub wrap_server_id: Option<String>,
    #[serde(default)]
    pub sync_link_id: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalCrashPoint {
    AfterPreparing,
    AfterStashWritten,
    BeforeTargetCas,
    AfterTargetWritten,
    AfterStashRemoved,
    AfterCommitted,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxOutcome {
    pub tx_id: String,
    pub client: ClientId,
    pub server_name: String,
    pub strategy_used: DisableStrategy,
    pub backup_path: PathBuf,
    pub sha256_before: String,
    pub sha256_after: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoveryOutcome {
    NoJournal,
    RolledBack,
    CompletedCommit,
    NeedsManualReview { tx_id: String, detail: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryReport {
    pub tx_id: Option<String>,
    pub outcome: RecoveryOutcome,
}

pub struct WalEngine<'a> {
    journal_path: &'a Path,
    stash: &'a Plaintext0600Stash,
    db: &'a StateDb,
    audit: &'a AuditLog,
}

impl<'a> WalEngine<'a> {
    pub fn new(
        journal_path: &'a Path,
        stash: &'a Plaintext0600Stash,
        db: &'a StateDb,
        audit: &'a AuditLog,
    ) -> Self {
        Self {
            journal_path,
            stash,
            db,
            audit,
        }
    }

    pub fn execute_disable(
        &self,
        tx_id: &str,
        client: ClientId,
        server_name: &str,
        target_path: &Path,
        caller_exe: &str,
        now_epoch_secs: i64,
    ) -> Result<TxOutcome> {
        self.execute_disable_with_hook(
            tx_id,
            client,
            server_name,
            target_path,
            caller_exe,
            now_epoch_secs,
            |_, _| Ok(()),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn execute_disable_cancellable(
        &self,
        tx_id: &str,
        client: ClientId,
        server_name: &str,
        target_path: &Path,
        caller_exe: &str,
        now_epoch_secs: i64,
        cancel_flag: Option<&AtomicBool>,
    ) -> Result<TxOutcome> {
        self.execute_disable_with_hook_and_cancel(
            tx_id,
            client,
            server_name,
            target_path,
            caller_exe,
            now_epoch_secs,
            cancel_flag,
            |_, _| Ok(()),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn execute_disable_with_hook<F>(
        &self,
        tx_id: &str,
        client: ClientId,
        server_name: &str,
        target_path: &Path,
        caller_exe: &str,
        now_epoch_secs: i64,
        hook: F,
    ) -> Result<TxOutcome>
    where
        F: FnMut(WalCrashPoint, &WalJournal) -> Result<()>,
    {
        self.execute_disable_with_hook_and_cancel(
            tx_id,
            client,
            server_name,
            target_path,
            caller_exe,
            now_epoch_secs,
            None,
            hook,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn execute_disable_with_hook_and_cancel<F>(
        &self,
        tx_id: &str,
        client: ClientId,
        server_name: &str,
        target_path: &Path,
        caller_exe: &str,
        now_epoch_secs: i64,
        cancel_flag: Option<&AtomicBool>,
        mut hook: F,
    ) -> Result<TxOutcome>
    where
        F: FnMut(WalCrashPoint, &WalJournal) -> Result<()>,
    {
        self.ensure_no_active_tx()?;

        let strategy = if client == ClientId::Hermes {
            DisableStrategy::ToggleFlag
        } else {
            self.db
                .get_strategy_override(client, server_name)?
                .unwrap_or_else(|| client.default_strategy())
        };
        let adapter = adapter_for(client);

        let raw_before_bytes = fs::read(target_path)?;
        let sha256_before = sha256_hex(&raw_before_bytes);
        let raw_before =
            String::from_utf8(raw_before_bytes.clone()).map_err(|e| CoreError::ConfigParse {
                client: client.slug().to_string(),
                detail: format!("non-UTF-8 config file: {e}"),
            })?;

        // Step 0: Pre-validate patch in RAM before touching stash/target.
        let (patched_text, stashed_block, op, expected_exists, expected_enabled) = match strategy {
            DisableStrategy::StashAndRemove => {
                let (patched, block) = adapter
                    .patch_remove_for_stash(&raw_before, server_name)
                    .map_err(|e| attach_config_path(e, target_path))?;
                adapter
                    .validate_syntax(&patched)
                    .map_err(|e| attach_config_path(e, target_path))?;
                (patched, Some(block), WalOpKind::DisableStash, false, None)
            }
            DisableStrategy::ToggleFlag => {
                let patched = adapter
                    .patch_toggle_flag(&raw_before, server_name, false)
                    .map_err(|e| attach_config_path(e, target_path))?;
                adapter
                    .validate_syntax(&patched)
                    .map_err(|e| attach_config_path(e, target_path))?;
                (patched, None, WalOpKind::DisableFlag, true, Some(false))
            }
        };
        let sha256_after = sha256_hex(patched_text.as_bytes());

        // Step 1: Atomic rolling backup + F_FULLFSYNC -> journal PREPARING.
        let backup_path = self
            .stash
            .create_backup(client, target_path, &raw_before_bytes)?;

        let mut journal = WalJournal {
            schema_version: JOURNAL_SCHEMA_VERSION,
            tx_id: tx_id.to_string(),
            op,
            state: WalState::Preparing,
            client,
            server_name: server_name.to_string(),
            target_path: target_path.to_path_buf(),
            backup_path: Some(backup_path.clone()),
            stash_path: None,
            sha256_before: sha256_before.clone(),
            sha256_after: sha256_after.clone(),
            expected_server_exists_after: expected_exists,
            expected_enabled_after: expected_enabled,
            caller_exe: caller_exe.to_string(),
            created_at_epoch_secs: now_epoch_secs,
            wrap_server_id: None,
            sync_link_id: None,
        };
        self.write_journal_atomic(&journal)?;
        hook(WalCrashPoint::AfterPreparing, &journal)?;

        // Step 2: If StashAndRemove, write stash + F_FULLFSYNC -> journal STASH_WRITTEN.
        if let Some(ref block) = stashed_block {
            let stash_path = self.stash.write_stash(client, server_name, block)?;
            journal.stash_path = Some(stash_path);
            journal.state = WalState::StashWritten;
            self.write_journal_atomic(&journal)?;
            hook(WalCrashPoint::AfterStashWritten, &journal)?;
        }

        // Step 3: Poll cancel_flag & CAS check `sha256(target) == sha256_before` before touching target.
        hook(WalCrashPoint::BeforeTargetCas, &journal)?;
        if is_cancelled(cancel_flag) {
            if stashed_block.is_some() {
                let _ = self.stash.remove_stash(client, server_name);
            }
            let _ = self.unlink_journal();
            return Err(CoreError::InvalidState(
                "transaction cancelled before target rename".into(),
            ));
        }
        let current_hash = sha256_hex(&fs::read(target_path)?);
        if current_hash != sha256_before {
            if stashed_block.is_some() {
                let _ = self.stash.remove_stash(client, server_name);
            }
            let _ = self.unlink_journal();
            return Err(CoreError::CasMismatch {
                path: target_path.display().to_string(),
                expected: sha256_before,
                actual: current_hash,
            });
        }

        // Step 4: target.tmp + F_FULLFSYNC + re-parse validate + rename + F_FULLFSYNC(dir) -> TARGET_WRITTEN.
        atomic_write_target_validated(target_path, patched_text.as_bytes(), adapter.as_ref())?;
        journal.state = WalState::TargetWritten;
        self.write_journal_atomic(&journal)?;
        hook(WalCrashPoint::AfterTargetWritten, &journal)?;

        if is_cancelled(cancel_flag) {
            self.rollback_post_rename_or_manual_review(&mut journal, &raw_before_bytes)?;
            if stashed_block.is_some() {
                let _ = self.stash.remove_stash(client, server_name);
            }
            self.unlink_journal()?;
            return Err(CoreError::InvalidState(
                "transaction cancelled before commit; target rolled back".into(),
            ));
        }

        // Step 5: Persist COMMITTED strictly BEFORE audit -> idempotent audit -> unlink journal.
        journal.state = WalState::Committed;
        self.write_journal_atomic(&journal)?;
        self.write_commit_audit(&journal, AuditAction::McpDisable)?;
        hook(WalCrashPoint::AfterCommitted, &journal)?;

        self.unlink_journal()?;

        Ok(TxOutcome {
            tx_id: tx_id.to_string(),
            client,
            server_name: server_name.to_string(),
            strategy_used: strategy,
            backup_path,
            sha256_before,
            sha256_after,
        })
    }

    pub fn execute_enable(
        &self,
        tx_id: &str,
        client: ClientId,
        server_name: &str,
        target_path: &Path,
        caller_exe: &str,
        now_epoch_secs: i64,
    ) -> Result<TxOutcome> {
        self.execute_enable_with_hook(
            tx_id,
            client,
            server_name,
            target_path,
            caller_exe,
            now_epoch_secs,
            |_, _| Ok(()),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn execute_enable_cancellable(
        &self,
        tx_id: &str,
        client: ClientId,
        server_name: &str,
        target_path: &Path,
        caller_exe: &str,
        now_epoch_secs: i64,
        cancel_flag: Option<&AtomicBool>,
    ) -> Result<TxOutcome> {
        self.execute_enable_with_hook_and_cancel(
            tx_id,
            client,
            server_name,
            target_path,
            caller_exe,
            now_epoch_secs,
            cancel_flag,
            |_, _| Ok(()),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn execute_enable_with_hook<F>(
        &self,
        tx_id: &str,
        client: ClientId,
        server_name: &str,
        target_path: &Path,
        caller_exe: &str,
        now_epoch_secs: i64,
        hook: F,
    ) -> Result<TxOutcome>
    where
        F: FnMut(WalCrashPoint, &WalJournal) -> Result<()>,
    {
        self.execute_enable_with_hook_and_cancel(
            tx_id,
            client,
            server_name,
            target_path,
            caller_exe,
            now_epoch_secs,
            None,
            hook,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn execute_enable_with_hook_and_cancel<F>(
        &self,
        tx_id: &str,
        client: ClientId,
        server_name: &str,
        target_path: &Path,
        caller_exe: &str,
        now_epoch_secs: i64,
        cancel_flag: Option<&AtomicBool>,
        mut hook: F,
    ) -> Result<TxOutcome>
    where
        F: FnMut(WalCrashPoint, &WalJournal) -> Result<()>,
    {
        self.ensure_no_active_tx()?;

        let adapter = adapter_for(client);
        let raw_before_bytes = fs::read(target_path)?;
        let sha256_before = sha256_hex(&raw_before_bytes);
        let raw_before =
            String::from_utf8(raw_before_bytes.clone()).map_err(|e| CoreError::ConfigParse {
                client: client.slug().to_string(),
                detail: format!("non-UTF-8 config file: {e}"),
            })?;

        let stashed = self.stash.read_stash(client, server_name)?;
        let (patched_text, strategy, op, stash_path) = if let Some(ref block) = stashed {
            let patched = adapter
                .patch_restore_from_stash(&raw_before, server_name, block)
                .map_err(|e| attach_config_path(e, target_path))?;
            adapter
                .validate_syntax(&patched)
                .map_err(|e| attach_config_path(e, target_path))?;
            (
                patched,
                DisableStrategy::StashAndRemove,
                WalOpKind::EnableRestore,
                Some(self.stash.stash_path(client, server_name)),
            )
        } else {
            let patched = adapter
                .patch_toggle_flag(&raw_before, server_name, true)
                .map_err(|e| attach_config_path(e, target_path))?;
            adapter
                .validate_syntax(&patched)
                .map_err(|e| attach_config_path(e, target_path))?;
            (
                patched,
                DisableStrategy::ToggleFlag,
                WalOpKind::EnableFlag,
                None,
            )
        };
        let sha256_after = sha256_hex(patched_text.as_bytes());

        // Step 1: Backup + sync -> PREPARING.
        let backup_path = self
            .stash
            .create_backup(client, target_path, &raw_before_bytes)?;

        let mut journal = WalJournal {
            schema_version: JOURNAL_SCHEMA_VERSION,
            tx_id: tx_id.to_string(),
            op,
            state: WalState::Preparing,
            client,
            server_name: server_name.to_string(),
            target_path: target_path.to_path_buf(),
            backup_path: Some(backup_path.clone()),
            stash_path,
            sha256_before: sha256_before.clone(),
            sha256_after: sha256_after.clone(),
            expected_server_exists_after: true,
            expected_enabled_after: if op == WalOpKind::EnableFlag {
                Some(true)
            } else {
                None
            },
            caller_exe: caller_exe.to_string(),
            created_at_epoch_secs: now_epoch_secs,
            wrap_server_id: None,
            sync_link_id: None,
        };
        self.write_journal_atomic(&journal)?;
        hook(WalCrashPoint::AfterPreparing, &journal)?;

        // Step 2: Poll cancel_flag & CAS check before writing target.
        hook(WalCrashPoint::BeforeTargetCas, &journal)?;
        if is_cancelled(cancel_flag) {
            let _ = self.unlink_journal();
            return Err(CoreError::InvalidState(
                "transaction cancelled before target rename".into(),
            ));
        }
        let current_hash = sha256_hex(&fs::read(target_path)?);
        if current_hash != sha256_before {
            let _ = self.unlink_journal();
            return Err(CoreError::CasMismatch {
                path: target_path.display().to_string(),
                expected: sha256_before,
                actual: current_hash,
            });
        }

        // Step 3: Write target validated -> TARGET_WRITTEN.
        atomic_write_target_validated(target_path, patched_text.as_bytes(), adapter.as_ref())?;
        journal.state = WalState::TargetWritten;
        self.write_journal_atomic(&journal)?;
        hook(WalCrashPoint::AfterTargetWritten, &journal)?;

        if is_cancelled(cancel_flag) {
            self.rollback_post_rename_or_manual_review(&mut journal, &raw_before_bytes)?;
            self.unlink_journal()?;
            return Err(CoreError::InvalidState(
                "transaction cancelled before commit; target rolled back".into(),
            ));
        }

        // Step 4: If EnableRestore, zero-and-unlink stash -> STASH_REMOVED.
        if op == WalOpKind::EnableRestore {
            self.stash.remove_stash(client, server_name)?;
            journal.state = WalState::StashRemoved;
            self.write_journal_atomic(&journal)?;
            hook(WalCrashPoint::AfterStashRemoved, &journal)?;
        }

        // Step 5: Persist COMMITTED strictly BEFORE audit -> idempotent audit -> unlink journal.
        journal.state = WalState::Committed;
        self.write_journal_atomic(&journal)?;
        self.write_commit_audit(&journal, AuditAction::McpEnable)?;
        hook(WalCrashPoint::AfterCommitted, &journal)?;

        self.unlink_journal()?;

        Ok(TxOutcome {
            tx_id: tx_id.to_string(),
            client,
            server_name: server_name.to_string(),
            strategy_used: strategy,
            backup_path,
            sha256_before,
            sha256_after,
        })
    }

    pub fn recover_on_startup(&self) -> Result<RecoveryReport> {
        if !self.journal_path.exists() {
            return Ok(RecoveryReport {
                tx_id: None,
                outcome: RecoveryOutcome::NoJournal,
            });
        }

        let raw_journal = fs::read_to_string(self.journal_path)?;
        let mut journal: WalJournal = serde_json::from_str(&raw_journal)?;
        let tx_id = journal.tx_id.clone();

        if journal.state == WalState::NeedsManualReview {
            return Ok(RecoveryReport {
                tx_id: Some(tx_id.clone()),
                outcome: RecoveryOutcome::NeedsManualReview {
                    tx_id,
                    detail: "journal already marked NEEDS_MANUAL_REVIEW".to_string(),
                },
            });
        }

        if journal.state == WalState::Committed {
            if journal.op == WalOpKind::UnsyncLink {
                let _ = self
                    .db
                    .delete_tombstoned_synced_links_for_tx(&journal.tx_id);
                if let Some(ref lid) = journal.sync_link_id {
                    let _ = self.db.delete_synced_link_by_id(lid);
                }
            }
            let action = audit_action_for_op(journal.op);
            self.write_commit_audit(&journal, action)?;
            self.unlink_journal()?;
            return Ok(RecoveryReport {
                tx_id: Some(tx_id),
                outcome: RecoveryOutcome::CompletedCommit,
            });
        }

        if journal.state == WalState::IntentWritten {
            let (matches_before, live_desc) = if journal.target_path.exists() {
                let target_bytes = fs::read(&journal.target_path)?;
                let live_sha = sha256_hex(&target_bytes);
                (live_sha == journal.sha256_before, live_sha)
            } else {
                (
                    journal.sha256_before == EMPTY_NEW_FILE_SHA,
                    "<missing>".to_string(),
                )
            };

            if matches_before {
                cleanup_leftover_tmp_files(&journal.target_path);
                self.cleanup_partial_db_rows(&journal);
                self.unlink_journal()?;
                return Ok(RecoveryReport {
                    tx_id: Some(tx_id),
                    outcome: RecoveryOutcome::RolledBack,
                });
            }

            let detail = format!(
                "external modification detected on {} during IntentWritten (live {} != before {})",
                journal.target_path.display(),
                live_desc,
                journal.sha256_before,
            );
            return self.enter_manual_review(&mut journal, detail);
        }

        if journal.state == WalState::TargetRenamed {
            let current_hash_opt = if journal.target_path.exists() {
                Some(sha256_hex(&fs::read(&journal.target_path)?))
            } else {
                None
            };

            if current_hash_opt.as_deref() == Some(journal.sha256_after.as_str()) {
                if let Some(ref bak_path) = journal.backup_path {
                    if !bak_path.exists() {
                        let detail = format!(
                            "backup missing at {} while rolling back TargetRenamed for {}",
                            bak_path.display(),
                            journal.target_path.display()
                        );
                        return self.enter_manual_review(&mut journal, detail);
                    }
                    let bak_bytes = fs::read(bak_path)?;
                    atomic_write_target_raw(&journal.target_path, &bak_bytes)?;
                } else if journal.sha256_before == EMPTY_NEW_FILE_SHA {
                    if journal.target_path.exists() {
                        fs::remove_file(&journal.target_path)?;
                        let parent = journal
                            .target_path
                            .parent()
                            .filter(|p| !p.as_os_str().is_empty())
                            .unwrap_or_else(|| Path::new("."));
                        full_fsync_dir(parent)?;
                    }
                } else {
                    let detail = format!(
                        "missing backup_path while rolling back TargetRenamed for {}",
                        journal.target_path.display()
                    );
                    return self.enter_manual_review(&mut journal, detail);
                }

                cleanup_leftover_tmp_files(&journal.target_path);
                self.cleanup_partial_db_rows(&journal);
                self.unlink_journal()?;
                return Ok(RecoveryReport {
                    tx_id: Some(tx_id),
                    outcome: RecoveryOutcome::RolledBack,
                });
            }

            let already_before = current_hash_opt.as_deref()
                == Some(journal.sha256_before.as_str())
                || (current_hash_opt.is_none()
                    && journal.sha256_before == EMPTY_NEW_FILE_SHA
                    && journal.backup_path.is_none());
            if already_before {
                cleanup_leftover_tmp_files(&journal.target_path);
                self.cleanup_partial_db_rows(&journal);
                self.unlink_journal()?;
                return Ok(RecoveryReport {
                    tx_id: Some(tx_id),
                    outcome: RecoveryOutcome::RolledBack,
                });
            }

            let live_desc = current_hash_opt.unwrap_or_else(|| "<missing>".to_string());
            let detail = format!(
                "external modification detected on {} during TargetRenamed (hash {} matches neither before {} nor after {})",
                journal.target_path.display(),
                live_desc,
                journal.sha256_before,
                journal.sha256_after
            );
            return self.enter_manual_review(&mut journal, detail);
        }

        if !journal.target_path.exists() {
            let detail = format!(
                "target config {} missing during recovery of state {:?}",
                journal.target_path.display(),
                journal.state
            );
            return self.enter_manual_review(&mut journal, detail);
        }

        let target_bytes = fs::read(&journal.target_path)?;
        let current_hash = sha256_hex(&target_bytes);

        if current_hash != journal.sha256_before && current_hash != journal.sha256_after {
            let detail = format!(
                "external modification detected on {} (hash {} matches neither before {} nor after {})",
                journal.target_path.display(),
                current_hash,
                journal.sha256_before,
                journal.sha256_after
            );
            return self.enter_manual_review(&mut journal, detail);
        }

        if journal.state == WalState::StashRemoved {
            if current_hash == journal.sha256_after
                && semantic_postcondition_ok(&journal, &target_bytes)
            {
                journal.state = WalState::Committed;
                self.write_journal_atomic(&journal)?;
                self.write_commit_audit(&journal, AuditAction::McpEnable)?;
                self.unlink_journal()?;
                return Ok(RecoveryReport {
                    tx_id: Some(tx_id),
                    outcome: RecoveryOutcome::CompletedCommit,
                });
            }
            let detail = "STASH_REMOVED state inconsistent with target file".to_string();
            journal.state = WalState::NeedsManualReview;
            self.write_journal_atomic(&journal)?;
            return Ok(RecoveryReport {
                tx_id: Some(tx_id.clone()),
                outcome: RecoveryOutcome::NeedsManualReview { tx_id, detail },
            });
        }

        // States: Preparing, StashWritten, TargetWritten
        if current_hash == journal.sha256_before {
            // Rollback cleanly. On DisableStash, remove orphan stash we wrote;
            // on WrapServer, delete orphan wrapped_servers row we inserted.
            if journal.op == WalOpKind::DisableStash {
                self.stash
                    .remove_stash(journal.client, &journal.server_name)?;
            } else if journal.op == WalOpKind::WrapServer {
                if let Some(ref sid) = journal.wrap_server_id {
                    let _ = self.db.delete_wrapped_server(sid);
                }
            }
            self.unlink_journal()?;
            return Ok(RecoveryReport {
                tx_id: Some(tx_id),
                outcome: RecoveryOutcome::RolledBack,
            });
        }

        // current_hash == journal.sha256_after: verify semantic parse postcondition!
        if !semantic_postcondition_ok(&journal, &target_bytes) {
            let detail = "target hash matched sha256_after but parsed server postcondition failed"
                .to_string();
            journal.state = WalState::NeedsManualReview;
            self.write_journal_atomic(&journal)?;
            return Ok(RecoveryReport {
                tx_id: Some(tx_id.clone()),
                outcome: RecoveryOutcome::NeedsManualReview { tx_id, detail },
            });
        }

        if journal.op == WalOpKind::EnableRestore {
            self.stash
                .remove_stash(journal.client, &journal.server_name)?;
            journal.state = WalState::StashRemoved;
            self.write_journal_atomic(&journal)?;
        } else if journal.op == WalOpKind::UnwrapServer {
            if let Some(ref sid) = journal.wrap_server_id {
                let _ = self.db.delete_wrapped_server(sid);
            }
        }

        let action = audit_action_for_op(journal.op);
        journal.state = WalState::Committed;
        self.write_journal_atomic(&journal)?;
        self.write_commit_audit(&journal, action)?;
        self.unlink_journal()?;

        Ok(RecoveryReport {
            tx_id: Some(tx_id),
            outcome: RecoveryOutcome::CompletedCommit,
        })
    }

    fn cleanup_partial_db_rows(&self, journal: &WalJournal) {
        if journal.op == WalOpKind::SyncLink {
            if let Some(ref lid) = journal.sync_link_id {
                let _ = self.db.delete_synced_link_by_id(lid);
            }
        } else if journal.op == WalOpKind::WrapServer {
            if let Some(ref sid) = journal.wrap_server_id {
                let _ = self.db.delete_wrapped_server(sid);
            }
        } else if journal.op == WalOpKind::UnsyncLink {
            let _ = self.db.untombstone_synced_links_for_tx(&journal.tx_id);
        }
    }

    fn rollback_post_rename_or_manual_review(
        &self,
        journal: &mut WalJournal,
        raw_before_bytes: &[u8],
    ) -> Result<()> {
        let live_sha = if journal.target_path.exists() {
            sha256_hex(&fs::read(&journal.target_path)?)
        } else {
            "<missing>".to_string()
        };
        if live_sha == journal.sha256_after {
            atomic_write_target_raw(&journal.target_path, raw_before_bytes)?;
            return Ok(());
        }
        let detail = format!(
            "external modification detected during post-rename cancel rollback on {} (live {} != after {})",
            journal.target_path.display(),
            live_sha,
            journal.sha256_after
        );
        let _ = self.enter_manual_review(journal, detail.clone())?;
        Err(CoreError::NeedsManualReview {
            tx_id: journal.tx_id.clone(),
            detail,
        })
    }

    pub(crate) fn enter_manual_review(
        &self,
        journal: &mut WalJournal,
        detail: String,
    ) -> Result<RecoveryReport> {
        let tx_id = journal.tx_id.clone();
        journal.state = WalState::NeedsManualReview;
        self.write_journal_atomic(journal)?;
        let _ = self.write_recovery_audit(
            journal,
            AuditAction::WalManualReviewRequired,
            "NEEDS_MANUAL_REVIEW",
            Some(detail.clone()),
        );
        Ok(RecoveryReport {
            tx_id: Some(tx_id.clone()),
            outcome: RecoveryOutcome::NeedsManualReview { tx_id, detail },
        })
    }

    pub(crate) fn ensure_no_active_tx(&self) -> Result<()> {
        if !self.journal_path.exists() {
            return Ok(());
        }
        let raw = fs::read_to_string(self.journal_path)?;
        if let Ok(j) = serde_json::from_str::<WalJournal>(&raw) {
            if j.state == WalState::NeedsManualReview {
                return Err(CoreError::NeedsManualReview {
                    tx_id: j.tx_id,
                    detail: "pending manual review blocks config writes".to_string(),
                });
            }
            return Err(CoreError::TxInProgress(j.tx_id));
        }
        Err(CoreError::TxInProgress(
            "active journal present".to_string(),
        ))
    }

    pub(crate) fn write_journal_atomic(&self, journal: &WalJournal) -> Result<()> {
        if let Some(parent) = self.journal_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let bytes = serde_json::to_vec_pretty(journal)?;
        atomic_write_0600(self.journal_path, &bytes)?;
        Ok(())
    }

    pub(crate) fn unlink_journal(&self) -> Result<()> {
        if self.journal_path.exists() {
            fs::remove_file(self.journal_path)?;
            let parent = self
                .journal_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            full_fsync_dir(parent)?;
        }
        Ok(())
    }

    fn write_commit_audit(&self, journal: &WalJournal, action: AuditAction) -> Result<()> {
        let entry = AuditEntry {
            tx_id: journal.tx_id.clone(),
            timestamp_utc: AuditEntry::format_utc(journal.created_at_epoch_secs),
            epoch_secs: journal.created_at_epoch_secs,
            action,
            client: Some(journal.client),
            server_name: Some(journal.server_name.clone()),
            caller_exe: journal.caller_exe.clone(),
            pid: None,
            freed_bytes: None,
            outcome: "COMMITTED".to_string(),
            detail: None,
        };
        self.audit.append_idempotent(self.db, &entry)?;
        Ok(())
    }

    fn write_recovery_audit(
        &self,
        journal: &WalJournal,
        action: AuditAction,
        outcome: &str,
        detail: Option<String>,
    ) -> Result<()> {
        let entry = AuditEntry {
            tx_id: format!("recovery-{}", journal.tx_id),
            timestamp_utc: AuditEntry::format_utc(journal.created_at_epoch_secs),
            epoch_secs: journal.created_at_epoch_secs,
            action,
            client: Some(journal.client),
            server_name: Some(journal.server_name.clone()),
            caller_exe: journal.caller_exe.clone(),
            pid: None,
            freed_bytes: None,
            outcome: outcome.to_string(),
            detail,
        };
        self.audit.append_idempotent(self.db, &entry)?;
        Ok(())
    }
}

fn semantic_postcondition_ok(journal: &WalJournal, target_bytes: &[u8]) -> bool {
    let Ok(raw) = std::str::from_utf8(target_bytes) else {
        return false;
    };
    let adapter = adapter_for(journal.client);
    let Ok(servers) = adapter.list_servers(raw) else {
        return false;
    };
    let found = servers.into_iter().find(|s| s.name == journal.server_name);
    let exists = found.is_some();
    if exists != journal.expected_server_exists_after {
        return false;
    }
    if let Some(expected_en) = journal.expected_enabled_after {
        return found.is_some_and(|s| s.enabled == expected_en);
    }
    true
}

fn audit_action_for_op(op: WalOpKind) -> AuditAction {
    match op {
        WalOpKind::DisableStash | WalOpKind::DisableFlag => AuditAction::McpDisable,
        WalOpKind::EnableRestore | WalOpKind::EnableFlag => AuditAction::McpEnable,
        WalOpKind::WrapServer | WalOpKind::UnwrapServer => AuditAction::ProfileApply,
        WalOpKind::SyncLink => AuditAction::CrossAppSync,
        WalOpKind::UnsyncLink => AuditAction::CrossAppUnsync,
    }
}

fn cleanup_leftover_tmp_files_in_dir(target_path: &Path) {
    let parent = target_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let Some(file_name) = target_path.file_name().and_then(|s| s.to_str()) else {
        return;
    };
    let prefix = format!(".{file_name}.tmp.");
    if let Ok(entries) = fs::read_dir(parent) {
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str() {
                if name.starts_with(&prefix) {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }
    }
}

fn cleanup_leftover_tmp_files(target_path: &Path) {
    cleanup_leftover_tmp_files_in_dir(target_path);
    if fs::symlink_metadata(target_path).is_ok_and(|m| m.file_type().is_symlink()) {
        if let Ok(resolved) = fs::canonicalize(target_path) {
            if resolved != target_path {
                cleanup_leftover_tmp_files_in_dir(&resolved);
            }
        }
    }
}

pub(crate) fn atomic_write_target_raw(target_path: &Path, bytes: &[u8]) -> Result<()> {
    atomic_write_target_inner(target_path, bytes, None)
}

pub(crate) fn atomic_write_target_validated(
    target_path: &Path,
    bytes: &[u8],
    adapter: &dyn ConfigAdapter,
) -> Result<()> {
    atomic_write_target_inner(target_path, bytes, Some(adapter))
}

fn atomic_write_target_inner(
    target_path: &Path,
    bytes: &[u8],
    adapter: Option<&dyn ConfigAdapter>,
) -> Result<()> {
    let resolved_path: std::borrow::Cow<'_, Path> = match fs::symlink_metadata(target_path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            let real = fs::canonicalize(target_path).map_err(|e| {
                CoreError::Io(std::io::Error::new(
                    e.kind(),
                    format!(
                        "failed to resolve symlink target for {}: {e}",
                        target_path.display()
                    ),
                ))
            })?;
            std::borrow::Cow::Owned(real)
        }
        Ok(_) => std::borrow::Cow::Borrowed(target_path),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::borrow::Cow::Borrowed(target_path)
        }
        Err(e) => return Err(e.into()),
    };
    let effective_target = resolved_path.as_ref();
    let parent = effective_target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = effective_target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("config");
    let mode = fs::metadata(effective_target)
        .map(|m| m.permissions().mode() & 0o777)
        .unwrap_or(0o600);
    let seq = TARGET_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));

    let res = (|| -> Result<()> {
        let mut tmp_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&tmp_path)?;
        let rc = unsafe { libc::fchmod(tmp_file.as_raw_fd(), mode as libc::mode_t) };
        if rc == -1 {
            return Err(std::io::Error::last_os_error().into());
        }
        tmp_file.write_all(bytes)?;
        full_fsync_file(&tmp_file)?;
        drop(tmp_file);

        if let Some(ad) = adapter {
            let verify_raw = fs::read_to_string(&tmp_path)?;
            ad.validate_syntax(&verify_raw)?;
        }

        fs::rename(&tmp_path, effective_target)?;
        full_fsync_dir(parent)?;
        Ok(())
    })();

    if res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    res
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub(crate) fn is_cancelled(cancel_flag: Option<&AtomicBool>) -> bool {
    cancel_flag.is_some_and(|f| f.load(Ordering::Acquire))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use tempfile::TempDir;

    #[test]
    fn atomic_write_preserves_symlink_and_fails_cleanly_on_dangling_symlink() {
        let tmp = TempDir::new().unwrap();
        let dotfiles_dir = tmp.path().join("dotfiles");
        let client_dir = tmp.path().join("client");
        fs::create_dir_all(&dotfiles_dir).unwrap();
        fs::create_dir_all(&client_dir).unwrap();

        let real_target = dotfiles_dir.join("mcp_config.json");
        fs::write(&real_target, b"{\"mcpServers\":{}}\n").unwrap();
        fs::set_permissions(&real_target, fs::Permissions::from_mode(0o640)).unwrap();

        let link_path = client_dir.join("mcp_config.json");
        symlink(&real_target, &link_path).unwrap();

        let updated = b"{\"mcpServers\":{\"a\":{\"command\":\"node\"}}}\n";
        atomic_write_target_raw(&link_path, updated).unwrap();

        assert!(
            fs::symlink_metadata(&link_path)
                .unwrap()
                .file_type()
                .is_symlink(),
            "symlink itself must remain a symlink"
        );
        assert_eq!(fs::read_link(&link_path).unwrap(), real_target);
        assert_eq!(fs::read(&real_target).unwrap(), updated);
        assert_eq!(fs::read(&link_path).unwrap(), updated);
        assert_eq!(
            fs::metadata(&real_target).unwrap().permissions().mode() & 0o777,
            0o640
        );

        let missing_target = dotfiles_dir.join("does-not-exist.json");
        let dangling_link = client_dir.join("dangling.json");
        symlink(&missing_target, &dangling_link).unwrap();

        let err = atomic_write_target_raw(&dangling_link, b"{}").unwrap_err();
        assert!(matches!(err, CoreError::Io(_)));
        assert!(
            fs::symlink_metadata(&dangling_link)
                .unwrap()
                .file_type()
                .is_symlink(),
            "dangling symlink must not be replaced by a regular file"
        );
        assert!(!missing_target.exists());
    }
}

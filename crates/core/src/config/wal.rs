use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::config::stash::{Plaintext0600Stash, StashCodec};
use crate::config::{adapter_for, attach_config_path, ClientId, ConfigAdapter, DisableStrategy};
use crate::fs_sync::{
    atomic_write_0600_staged, full_fsync_dir, full_fsync_file, AtomicWrite0600Error,
};
use crate::storage::audit_log::{AuditAction, AuditEntry, AuditLog};
use crate::storage::state_db::{RemoteSyncedLinkRecord, StateDb};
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
    PatchConfig,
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
    DbCleanupOnly,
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub previous_remote_links: Vec<RemoteSyncedLinkRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staged_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staged_dev: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staged_ino: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigPatchHookPoint {
    BeforeRename,
    AfterRenameBeforeTargetRenamed,
    AfterRenameBeforeCommit,
    AfterCommittedBeforeAudit,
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
pub struct ConfigPatchOutcome {
    pub tx_id: String,
    pub client: ClientId,
    pub server_name: String,
    pub resolved_path: PathBuf,
    pub dry_run: bool,
    pub backup_path: Option<PathBuf>,
    pub sha256_before: String,
    pub sha256_after: String,
    /// When `Some`, `WalState::Committed` was durably written (the config patch took effect),
    /// but post-commit audit append or journal cleanup failed and immediate reconciliation did
    /// not clear the `Committed` journal. Callers should report the bind as committed with `tx_id`
    /// and reconcile the remaining `Committed` journal without reapplying the config edit.
    pub post_commit_cleanup_error: Option<String>,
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

        let (resolved_target, raw_before_opt) = read_resolved_target(target_path, false)?;
        let raw_before_bytes = raw_before_opt.unwrap_or_default();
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
        let backup_path =
            self.stash
                .create_backup(client, &resolved_target.resolved_path, &raw_before_bytes)?;

        let mut journal = WalJournal {
            schema_version: JOURNAL_SCHEMA_VERSION,
            tx_id: tx_id.to_string(),
            op,
            state: WalState::Preparing,
            client,
            server_name: server_name.to_string(),
            target_path: resolved_target.resolved_path.clone(),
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
            previous_remote_links: Vec::new(),
            staged_path: None,
            staged_dev: None,
            staged_ino: None,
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

        // Step 3: Poll cancel_flag & CAS + identity check before touching target.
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
        if let Err(err) = verify_target_cas_and_identity(&resolved_target, &sha256_before) {
            if stashed_block.is_some() {
                let _ = self.stash.remove_stash(client, server_name);
            }
            let _ = self.unlink_journal();
            return Err(err);
        }

        // Step 4: target.tmp + F_FULLFSYNC + re-parse validate + rename + F_FULLFSYNC(dir) -> TARGET_WRITTEN.
        let (dev_after, ino_after) = match atomic_write_target_bound(
            &resolved_target,
            patched_text.as_bytes(),
            Some(adapter.as_ref()),
        ) {
            Ok(id) => id,
            Err(AtomicWriteError::PreRename(err)) => {
                if stashed_block.is_some() {
                    let _ = self.stash.remove_stash(client, server_name);
                }
                let _ = self.unlink_journal();
                return Err(err);
            }
            Err(AtomicWriteError::RenameOrPost(err)) => return Err(err),
        };
        let after_target = resolved_target.with_identity(Some((dev_after, ino_after)));
        journal.state = WalState::TargetWritten;
        self.write_journal_atomic(&journal)?;
        hook(WalCrashPoint::AfterTargetWritten, &journal)?;

        if is_cancelled(cancel_flag) {
            self.rollback_post_rename_or_manual_review(
                &mut journal,
                &after_target,
                &raw_before_bytes,
            )?;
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
        let (resolved_target, raw_before_opt) = read_resolved_target(target_path, false)?;
        let raw_before_bytes = raw_before_opt.unwrap_or_default();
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
        let backup_path =
            self.stash
                .create_backup(client, &resolved_target.resolved_path, &raw_before_bytes)?;

        let mut journal = WalJournal {
            schema_version: JOURNAL_SCHEMA_VERSION,
            tx_id: tx_id.to_string(),
            op,
            state: WalState::Preparing,
            client,
            server_name: server_name.to_string(),
            target_path: resolved_target.resolved_path.clone(),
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
            previous_remote_links: Vec::new(),
            staged_path: None,
            staged_dev: None,
            staged_ino: None,
        };
        self.write_journal_atomic(&journal)?;
        hook(WalCrashPoint::AfterPreparing, &journal)?;

        // Step 2: Poll cancel_flag & CAS + identity check before writing target.
        hook(WalCrashPoint::BeforeTargetCas, &journal)?;
        if is_cancelled(cancel_flag) {
            let _ = self.unlink_journal();
            return Err(CoreError::InvalidState(
                "transaction cancelled before target rename".into(),
            ));
        }
        if let Err(err) = verify_target_cas_and_identity(&resolved_target, &sha256_before) {
            let _ = self.unlink_journal();
            return Err(err);
        }

        // Step 3: Write target validated -> TARGET_WRITTEN.
        let (dev_after, ino_after) = match atomic_write_target_bound(
            &resolved_target,
            patched_text.as_bytes(),
            Some(adapter.as_ref()),
        ) {
            Ok(id) => id,
            Err(AtomicWriteError::PreRename(err)) => {
                let _ = self.unlink_journal();
                return Err(err);
            }
            Err(AtomicWriteError::RenameOrPost(err)) => return Err(err),
        };
        let after_target = resolved_target.with_identity(Some((dev_after, ino_after)));
        journal.state = WalState::TargetWritten;
        self.write_journal_atomic(&journal)?;
        hook(WalCrashPoint::AfterTargetWritten, &journal)?;

        if is_cancelled(cancel_flag) {
            self.rollback_post_rename_or_manual_review(
                &mut journal,
                &after_target,
                &raw_before_bytes,
            )?;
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

    /// Executes an in-place config patch (e.g., unwrapped `BindKeychainEnv`) under the full
    /// crash-recoverable WAL protocol (`IntentWritten` -> staged `(dev, ino)` -> CAS + identity
    /// check -> symlink-preserving `atomic_write_target_bound_staged` -> `TargetRenamed` ->
    /// `Committed` -> idempotent audit -> unlink journal).
    ///
    /// Resolves `target_path` once (preserving symlink targets by writing atomically to the
    /// resolved file), verifies `server_name` exists, validates syntax via `adapter_for(client)`,
    /// and returns `ConfigPatchOutcome` including `resolved_path` and `sha256_after`.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_config_patch<F>(
        &self,
        tx_id: &str,
        client: ClientId,
        server_name: &str,
        target_path: &Path,
        dry_run: bool,
        caller_exe: &str,
        now_epoch_secs: i64,
        patch_fn: F,
    ) -> Result<ConfigPatchOutcome>
    where
        F: FnOnce(&str) -> Result<String>,
    {
        self.execute_config_patch_cancellable(
            tx_id,
            client,
            server_name,
            target_path,
            dry_run,
            caller_exe,
            now_epoch_secs,
            None,
            patch_fn,
        )
    }

    /// Cancellable variant of [`Self::execute_config_patch`]: honors `cancel_flag` before
    /// starting WAL mutations, before `rename(2)`, and after `rename(2)` before `Committed`
    /// (rolling back cleanly to `raw_before_bytes` or escalating to `NeedsManualReview` on
    /// concurrent external modification).
    #[allow(clippy::too_many_arguments)]
    pub fn execute_config_patch_cancellable<F>(
        &self,
        tx_id: &str,
        client: ClientId,
        server_name: &str,
        target_path: &Path,
        dry_run: bool,
        caller_exe: &str,
        now_epoch_secs: i64,
        cancel_flag: Option<&AtomicBool>,
        patch_fn: F,
    ) -> Result<ConfigPatchOutcome>
    where
        F: FnOnce(&str) -> Result<String>,
    {
        self.execute_config_patch_with_hooks(
            tx_id,
            client,
            server_name,
            target_path,
            dry_run,
            caller_exe,
            now_epoch_secs,
            cancel_flag,
            patch_fn,
            |_| Ok(()),
        )
    }

    #[allow(clippy::too_many_arguments)]
    #[doc(hidden)]
    pub fn execute_config_patch_with_hooks<F, H>(
        &self,
        tx_id: &str,
        client: ClientId,
        server_name: &str,
        target_path: &Path,
        dry_run: bool,
        caller_exe: &str,
        now_epoch_secs: i64,
        cancel_flag: Option<&AtomicBool>,
        patch_fn: F,
        mut hook: H,
    ) -> Result<ConfigPatchOutcome>
    where
        F: FnOnce(&str) -> Result<String>,
        H: FnMut(ConfigPatchHookPoint) -> Result<()>,
    {
        let adapter = adapter_for(client);
        let (resolved_target, raw_before_opt) = read_resolved_target(target_path, false)?;
        let raw_before_bytes = raw_before_opt.unwrap_or_default();
        let sha256_before = sha256_hex(&raw_before_bytes);
        let raw_before =
            String::from_utf8(raw_before_bytes.clone()).map_err(|e| CoreError::ConfigParse {
                client: client.slug().to_string(),
                detail: format!("{}: non-UTF-8 config file: {e}", target_path.display()),
            })?;

        let servers = adapter
            .list_servers(&raw_before)
            .map_err(|e| attach_config_path(e, target_path))?;
        if !servers.iter().any(|s| s.name == server_name) {
            return Err(CoreError::ServerNotFound {
                client: client.slug().to_string(),
                server: server_name.to_string(),
            });
        }

        let patched_text = patch_fn(&raw_before).map_err(|e| attach_config_path(e, target_path))?;
        adapter
            .validate_syntax(&patched_text)
            .map_err(|e| attach_config_path(e, target_path))?;
        let sha256_after = sha256_hex(patched_text.as_bytes());

        if dry_run {
            return Ok(ConfigPatchOutcome {
                tx_id: tx_id.to_string(),
                client,
                server_name: server_name.to_string(),
                resolved_path: resolved_target.resolved_path,
                dry_run: true,
                backup_path: None,
                sha256_before,
                sha256_after,
                post_commit_cleanup_error: None,
            });
        }

        if is_cancelled(cancel_flag) {
            return Err(CoreError::InvalidState(
                "config patch cancelled before WAL start".into(),
            ));
        }

        self.ensure_no_active_tx()?;
        let backup_path =
            self.stash
                .create_backup(client, &resolved_target.resolved_path, &raw_before_bytes)?;

        let mut journal = WalJournal {
            schema_version: JOURNAL_SCHEMA_VERSION,
            tx_id: tx_id.to_string(),
            op: WalOpKind::PatchConfig,
            state: WalState::IntentWritten,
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
            created_at_epoch_secs: now_epoch_secs,
            wrap_server_id: None,
            sync_link_id: None,
            previous_remote_links: Vec::new(),
            staged_path: None,
            staged_dev: None,
            staged_ino: None,
        };
        self.write_journal_atomic(&journal)?;

        hook(ConfigPatchHookPoint::BeforeRename)?;

        if is_cancelled(cancel_flag) {
            let _ = self.unlink_journal();
            return Err(CoreError::InvalidState(
                "config patch cancelled before target rename".into(),
            ));
        }

        if let Err(err) = verify_target_cas_and_identity(&resolved_target, &sha256_before) {
            let _ = self.unlink_journal();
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
                self.write_journal_atomic(&journal)
            },
        ) {
            Ok(id) => id,
            Err(AtomicWriteError::PreRename(err)) => {
                let _ = self.cleanup_pre_rename_staged_failure(&mut journal, true, || Ok(()));
                return Err(err);
            }
            Err(AtomicWriteError::RenameOrPost(err)) => {
                return Err(self
                    .reconcile_post_rename_failure(
                        tx_id,
                        "post-rename failure during config patch",
                        err,
                    )
                    .into_err(tx_id));
            }
        };
        let after_target = resolved_target.with_identity(Some((dev_after, ino_after)));
        hook(ConfigPatchHookPoint::AfterRenameBeforeTargetRenamed)?;
        journal.state = WalState::TargetRenamed;
        if let Err(err) = self.write_journal_atomic(&journal) {
            return Err(self
                .reconcile_post_rename_failure(
                    tx_id,
                    "failed to persist TargetRenamed journal after config rename",
                    err,
                )
                .into_err(tx_id));
        }

        hook(ConfigPatchHookPoint::AfterRenameBeforeCommit)?;

        if is_cancelled(cancel_flag) {
            self.rollback_post_rename_or_manual_review(
                &mut journal,
                &after_target,
                &raw_before_bytes,
            )?;
            self.unlink_journal()?;
            return Err(CoreError::InvalidState(
                "config patch cancelled before commit; target rolled back".into(),
            ));
        }

        journal.state = WalState::Committed;
        match self.write_journal_atomic_detailed(&journal) {
            Ok(()) => {}
            Err(JournalWriteError::PreRename(err)) => {
                match self.reconcile_post_rename_failure(
                    tx_id,
                    "failed to persist Committed journal after config rename",
                    err,
                ) {
                    PostRenameReconcile::CompletedCommit => {
                        return Ok(ConfigPatchOutcome {
                            tx_id: tx_id.to_string(),
                            client,
                            server_name: server_name.to_string(),
                            resolved_path: resolved_target.resolved_path,
                            dry_run: false,
                            backup_path: Some(backup_path),
                            sha256_before,
                            sha256_after,
                            post_commit_cleanup_error: None,
                        });
                    }
                    PostRenameReconcile::Failed(e) => return Err(e),
                }
            }
            Err(JournalWriteError::PostRenameDirSync(dir_sync_err)) => {
                // `Committed` journal rename succeeded so the commit record IS visible on disk,
                // but visibility is not durability: retry the parent-directory fsync before
                // confirming, auditing, or unlinking the journal.
                if let Err(retry_sync_err) = self.sync_journal_dir() {
                    return Err(CoreError::CommitDurabilityUncertain {
                        tx_id: tx_id.to_string(),
                        detail: format!(
                            "Committed journal installed on disk but journal directory fsync failed ({dir_sync_err}; retry: {retry_sync_err}); journal retained without confirming or auditing commit"
                        ),
                    });
                }
            }
        }
        hook(ConfigPatchHookPoint::AfterCommittedBeforeAudit)?;

        let post_commit_cleanup_error =
            self.finish_committed_patch_cleanup(tx_id, &journal, AuditAction::ProfileApply);

        Ok(ConfigPatchOutcome {
            tx_id: tx_id.to_string(),
            client,
            server_name: server_name.to_string(),
            resolved_path: resolved_target.resolved_path,
            dry_run: false,
            backup_path: Some(backup_path),
            sha256_before,
            sha256_after,
            post_commit_cleanup_error,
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
            // Establish `Committed` journal durability in its parent directory BEFORE deleting
            // tombstones, writing the commit audit, or unlinking the journal.
            if let Err(sync_err) = self.sync_journal_dir() {
                return Err(CoreError::CommitDurabilityUncertain {
                    tx_id,
                    detail: format!(
                        "Committed journal present on disk but journal directory fsync failed ({sync_err}); deferring tombstone cleanup, audit, and journal unlink until durability barrier succeeds"
                    ),
                });
            }
            if journal.op == WalOpKind::UnsyncLink {
                self.db
                    .delete_tombstoned_synced_links_for_tx(&journal.tx_id)?;
                self.db
                    .delete_tombstoned_remote_synced_links_for_tx(&journal.tx_id)?;
                if let Some(ref lid) = journal.sync_link_id {
                    self.db.delete_synced_link_by_id(lid)?;
                    self.db.delete_remote_synced_link(lid)?;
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

        if journal.state == WalState::DbCleanupOnly {
            if let Some(ref sp) = journal.staged_path {
                remove_staged_file_durable(sp)?;
            }
            cleanup_leftover_tmp_files(&journal.target_path);
            self.cleanup_partial_db_rows(&journal)?;
            self.unlink_journal()?;
            return Ok(RecoveryReport {
                tx_id: Some(tx_id),
                outcome: RecoveryOutcome::RolledBack,
            });
        }

        if journal.state == WalState::IntentWritten {
            let (rec_target, current_hash_opt) =
                match read_resolved_target(&journal.target_path, true) {
                    Ok((target, Some(bytes))) => (target, Some(sha256_hex(&bytes))),
                    Ok((target, None)) => (target, None),
                    Err(err) => {
                        let detail = format!(
                            "unable to resolve target {} during IntentWritten recovery: {err}",
                            journal.target_path.display()
                        );
                        return self.enter_manual_review(&mut journal, detail);
                    }
                };

            let matches_before = current_hash_opt.as_deref()
                == Some(journal.sha256_before.as_str())
                || (current_hash_opt.is_none() && journal.sha256_before == EMPTY_NEW_FILE_SHA);
            if matches_before {
                // Ensure any prior rollback (restore or unlink of a newly created target) is
                // durable in the target's parent directory BEFORE clearing DB rows or the journal.
                sync_parent_dir(&rec_target.resolved_path)?;
                if journal.staged_path.is_some() {
                    journal.state = WalState::DbCleanupOnly;
                    self.write_journal_atomic(&journal)?;
                    if let Some(ref sp) = journal.staged_path {
                        remove_staged_file_durable(sp)?;
                    }
                }
                cleanup_leftover_tmp_files(&rec_target.resolved_path);
                self.cleanup_partial_db_rows(&journal)?;
                self.unlink_journal()?;
                return Ok(RecoveryReport {
                    tx_id: Some(tx_id),
                    outcome: RecoveryOutcome::RolledBack,
                });
            }

            let staged_still_uninstalled = journal
                .staged_path
                .as_ref()
                .zip(journal.staged_dev.zip(journal.staged_ino))
                .is_some_and(|(sp, (sdev, sino))| {
                    fs::symlink_metadata(sp).is_ok_and(|m| {
                        !m.file_type().is_symlink()
                            && m.is_file()
                            && (m.dev(), m.ino()) == (sdev, sino)
                            && rec_target.identity != Some((sdev, sino))
                    })
                });
            if staged_still_uninstalled {
                // Proven that `rename(2)` never installed the staged file onto `target_path`:
                // persist `DbCleanupOnly` (retaining `staged_path`) so recovery no longer relies
                // on `staged_path` as proof, durably remove `staged_path`, clean up partial DB
                // rows, and unlink the journal ONLY AFTER cleanup succeeds (never touching
                // `target_path`, preserving any concurrent external edit).
                journal.state = WalState::DbCleanupOnly;
                self.write_journal_atomic(&journal)?;
                if let Some(ref sp) = journal.staged_path {
                    remove_staged_file_durable(sp)?;
                }
                cleanup_leftover_tmp_files(&rec_target.resolved_path);
                self.cleanup_partial_db_rows(&journal)?;
                self.unlink_journal()?;
                return Ok(RecoveryReport {
                    tx_id: Some(tx_id),
                    outcome: RecoveryOutcome::RolledBack,
                });
            }

            if current_hash_opt.as_deref() == Some(journal.sha256_after.as_str()) {
                let staged_matches = journal
                    .staged_dev
                    .zip(journal.staged_ino)
                    .is_some_and(|staged| rec_target.identity == Some(staged));
                if staged_matches {
                    return self.rollback_uncommitted_after_image(
                        &mut journal,
                        &rec_target,
                        "IntentWritten",
                    );
                }
                let detail = format!(
                    "external modification matching sha256_after detected on {} during IntentWritten without matching staged inode identity (expected {:?}, live {:?})",
                    journal.target_path.display(),
                    journal.staged_dev.zip(journal.staged_ino),
                    rec_target.identity,
                );
                return self.enter_manual_review(&mut journal, detail);
            }

            let live_desc = current_hash_opt.unwrap_or_else(|| "<missing>".to_string());
            let detail = format!(
                "external modification detected on {} during IntentWritten (live {} matches neither before {} nor after {})",
                journal.target_path.display(),
                live_desc,
                journal.sha256_before,
                journal.sha256_after,
            );
            return self.enter_manual_review(&mut journal, detail);
        }

        if journal.state == WalState::TargetRenamed {
            let (rec_target, current_hash_opt) =
                match read_resolved_target(&journal.target_path, true) {
                    Ok((target, Some(bytes))) => (target, Some(sha256_hex(&bytes))),
                    Ok((target, None)) => (target, None),
                    Err(err) => {
                        let detail = format!(
                            "unable to resolve target {} during TargetRenamed recovery: {err}",
                            journal.target_path.display()
                        );
                        return self.enter_manual_review(&mut journal, detail);
                    }
                };

            if current_hash_opt.as_deref() == Some(journal.sha256_after.as_str()) {
                match journal.staged_dev.zip(journal.staged_ino) {
                    Some(staged) if rec_target.identity == Some(staged) => {
                        return self.rollback_uncommitted_after_image(
                            &mut journal,
                            &rec_target,
                            "TargetRenamed",
                        );
                    }
                    Some(staged) => {
                        let detail = format!(
                            "external modification matching sha256_after detected on {} during TargetRenamed at different inode (expected {:?}, live {:?})",
                            journal.target_path.display(),
                            Some(staged),
                            rec_target.identity,
                        );
                        return self.enter_manual_review(&mut journal, detail);
                    }
                    None => {
                        let detail = format!(
                            "legacy TargetRenamed journal for {} lacks staged inode identity; manual review required before rolling back matching after-image",
                            journal.target_path.display(),
                        );
                        return self.enter_manual_review(&mut journal, detail);
                    }
                }
            }

            let already_before = current_hash_opt.as_deref()
                == Some(journal.sha256_before.as_str())
                || (current_hash_opt.is_none()
                    && journal.sha256_before == EMPTY_NEW_FILE_SHA
                    && journal.backup_path.is_none());
            if already_before {
                // Ensure any prior rollback (restore or unlink of a newly created target) is
                // durable in the target's parent directory BEFORE clearing DB rows or the journal.
                sync_parent_dir(&rec_target.resolved_path)?;
                if journal.staged_path.is_some() {
                    journal.state = WalState::DbCleanupOnly;
                    self.write_journal_atomic(&journal)?;
                    if let Some(ref sp) = journal.staged_path {
                        remove_staged_file_durable(sp)?;
                    }
                }
                cleanup_leftover_tmp_files(&rec_target.resolved_path);
                self.cleanup_partial_db_rows(&journal)?;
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

        let target_bytes = match read_resolved_target(&journal.target_path, true) {
            Ok((_, Some(bytes))) => bytes,
            Ok((_, None)) => {
                let detail = format!(
                    "target config {} missing during recovery of state {:?}",
                    journal.target_path.display(),
                    journal.state
                );
                return self.enter_manual_review(&mut journal, detail);
            }
            Err(err) => {
                let detail = format!(
                    "unable to resolve target {} during recovery of state {:?}: {err}",
                    journal.target_path.display(),
                    journal.state
                );
                return self.enter_manual_review(&mut journal, detail);
            }
        };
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

    fn rollback_uncommitted_after_image(
        &self,
        journal: &mut WalJournal,
        rec_target: &ResolvedTarget,
        state_label: &str,
    ) -> Result<RecoveryReport> {
        let tx_id = journal.tx_id.clone();
        if let Some(ref bak_path) = journal.backup_path {
            if !bak_path.exists() {
                let detail = format!(
                    "backup missing at {} while rolling back {state_label} for {}",
                    bak_path.display(),
                    journal.target_path.display()
                );
                return self.enter_manual_review(journal, detail);
            }
            let bak_bytes = fs::read(bak_path)?;
            let actual_bak_sha = sha256_hex(&bak_bytes);
            if actual_bak_sha != journal.sha256_before {
                let detail = format!(
                    "backup integrity check failed at {} while rolling back {state_label} for {} (expected sha256 {}, actual {})",
                    bak_path.display(),
                    journal.target_path.display(),
                    journal.sha256_before,
                    actual_bak_sha,
                );
                return self.enter_manual_review(journal, detail);
            }
            atomic_write_target_bound(rec_target, &bak_bytes, None)
                .map_err(AtomicWriteError::into_core_error)?;
        } else if journal.sha256_before == EMPTY_NEW_FILE_SHA {
            if rec_target.resolved_path.exists() {
                fs::remove_file(&rec_target.resolved_path)?;
                let parent = rec_target
                    .resolved_path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."));
                full_fsync_dir(parent)?;
            }
        } else {
            let detail = format!(
                "missing backup_path while rolling back {state_label} for {}",
                journal.target_path.display()
            );
            return self.enter_manual_review(journal, detail);
        }

        cleanup_leftover_tmp_files(&rec_target.resolved_path);
        if let Err(db_err) = self.cleanup_partial_db_rows(journal) {
            journal.state = WalState::DbCleanupOnly;
            let _ = self.write_journal_atomic(journal);
            return Err(db_err);
        }
        self.unlink_journal()?;
        Ok(RecoveryReport {
            tx_id: Some(tx_id),
            outcome: RecoveryOutcome::RolledBack,
        })
    }

    fn cleanup_partial_db_rows(&self, journal: &WalJournal) -> Result<()> {
        if journal.op == WalOpKind::SyncLink {
            if let Some(ref lid) = journal.sync_link_id {
                self.db.delete_synced_link_by_id(lid)?;
                self.db.delete_remote_synced_link(lid)?;
            }
            for prior in &journal.previous_remote_links {
                self.db.upsert_remote_synced_link(prior)?;
            }
        } else if journal.op == WalOpKind::WrapServer {
            if let Some(ref sid) = journal.wrap_server_id {
                self.db.delete_wrapped_server(sid)?;
            }
        } else if journal.op == WalOpKind::UnsyncLink {
            self.db.untombstone_synced_links_for_tx(&journal.tx_id)?;
            self.db
                .untombstone_remote_synced_links_for_tx(&journal.tx_id)?;
        }
        Ok(())
    }

    fn reconcile_post_rename_failure(
        &self,
        tx_id: &str,
        context: &str,
        err: CoreError,
    ) -> PostRenameReconcile {
        match self.recover_on_startup() {
            Ok(RecoveryReport {
                outcome: RecoveryOutcome::CompletedCommit,
                ..
            }) => PostRenameReconcile::CompletedCommit,
            Ok(RecoveryReport {
                outcome: RecoveryOutcome::RolledBack,
                ..
            }) => PostRenameReconcile::Failed(err),
            Ok(RecoveryReport {
                outcome: RecoveryOutcome::NeedsManualReview { tx_id, detail },
                ..
            }) => PostRenameReconcile::Failed(CoreError::NeedsManualReview { tx_id, detail }),
            Ok(RecoveryReport { outcome, .. }) => {
                PostRenameReconcile::Failed(CoreError::NeedsManualReview {
                    tx_id: tx_id.to_string(),
                    detail: format!(
                        "{context} ({err}); immediate WAL recovery returned unexpected outcome {outcome:?}"
                    ),
                })
            }
            Err(rec_err @ CoreError::CommitDurabilityUncertain { .. }) => {
                PostRenameReconcile::Failed(rec_err)
            }
            Err(rec_err) => PostRenameReconcile::Failed(CoreError::NeedsManualReview {
                tx_id: tx_id.to_string(),
                detail: format!(
                    "{context} ({err}) and immediate WAL recovery failed ({rec_err}); journal retained for manual recovery"
                ),
            }),
        }
    }

    fn rollback_post_rename_or_manual_review(
        &self,
        journal: &mut WalJournal,
        after_target: &ResolvedTarget,
        raw_before_bytes: &[u8],
    ) -> Result<()> {
        match verify_target_cas_and_identity(after_target, &journal.sha256_after) {
            Ok(_) => {
                atomic_write_target_bound(after_target, raw_before_bytes, None)
                    .map_err(AtomicWriteError::into_core_error)?;
                Ok(())
            }
            Err(err) => {
                let detail = format!(
                    "external modification detected during post-rename cancel rollback on {}: {err}",
                    after_target.resolved_path.display(),
                );
                let _ = self.enter_manual_review(journal, detail.clone())?;
                Err(CoreError::NeedsManualReview {
                    tx_id: journal.tx_id.clone(),
                    detail,
                })
            }
        }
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

    fn finish_committed_patch_cleanup(
        &self,
        tx_id: &str,
        journal: &WalJournal,
        action: AuditAction,
    ) -> Option<String> {
        if let Err(audit_err) = self.write_commit_audit(journal, action) {
            match self.recover_on_startup() {
                Ok(RecoveryReport {
                    outcome: RecoveryOutcome::CompletedCommit,
                    ..
                }) => None,
                Ok(RecoveryReport {
                    outcome: RecoveryOutcome::NoJournal,
                    ..
                }) => self.finish_post_unlink_dir_sync(tx_id, "tx", &audit_err),
                Ok(other) => Some(format!(
                    "committed tx '{tx_id}' but audit write failed ({audit_err}) and immediate reconciliation returned {:?}",
                    other.outcome
                )),
                Err(rec_err) if !self.journal_exists() => {
                    self.finish_post_unlink_dir_sync(tx_id, "tx", &rec_err)
                }
                Err(rec_err) => Some(format!(
                    "committed tx '{tx_id}' but audit write failed ({audit_err}) and immediate reconciliation failed ({rec_err}); Committed journal retained for recovery"
                )),
            }
        } else if let Err(unlink_err) = self.unlink_journal() {
            if !self.journal_exists() {
                // Removal succeeded; only the parent-directory fsync failed.
                return self.finish_post_unlink_dir_sync(tx_id, "tx", &unlink_err);
            }
            match self.recover_on_startup() {
                Ok(RecoveryReport {
                    outcome: RecoveryOutcome::CompletedCommit,
                    ..
                }) => None,
                Ok(RecoveryReport {
                    outcome: RecoveryOutcome::NoJournal,
                    ..
                }) => self.finish_post_unlink_dir_sync(tx_id, "tx", &unlink_err),
                Ok(other) => Some(format!(
                    "committed tx '{tx_id}' but journal unlink failed ({unlink_err}) and immediate reconciliation returned {:?}",
                    other.outcome
                )),
                Err(rec_err) if !self.journal_exists() => {
                    self.finish_post_unlink_dir_sync(tx_id, "tx", &rec_err)
                }
                Err(rec_err) => Some(format!(
                    "committed tx '{tx_id}' but journal unlink failed ({unlink_err}) and immediate reconciliation failed ({rec_err}); Committed journal retained for recovery"
                )),
            }
        } else {
            None
        }
    }

    pub(crate) fn journal_exists(&self) -> bool {
        self.journal_path.exists()
    }

    /// Cleans up a confirmed pre-rename failure where `journal.staged_path` may exist on disk:
    /// transitions to `DbCleanupOnly` (retaining `staged_path`) before removing the staged file
    /// durably, running `cleanup_db`, and unlinking the journal only after cleanup succeeds.
    pub(crate) fn cleanup_pre_rename_staged_failure<F>(
        &self,
        journal: &mut WalJournal,
        journal_may_hold_intent: bool,
        cleanup_db: F,
    ) -> Result<()>
    where
        F: FnOnce() -> Result<()>,
    {
        if journal.staged_path.is_some() && journal_may_hold_intent {
            journal.state = WalState::DbCleanupOnly;
            self.write_journal_atomic(journal)?;
        }
        if let Some(ref sp) = journal.staged_path {
            remove_staged_file_durable(sp)?;
        }
        cleanup_db()?;
        self.unlink_journal()?;
        Ok(())
    }

    pub(crate) fn finish_post_unlink_dir_sync(
        &self,
        tx_id: &str,
        context: &str,
        prior_err: &CoreError,
    ) -> Option<String> {
        match self.sync_journal_dir() {
            Ok(()) => None,
            Err(sync_err) => Some(format!(
                "committed {context} '{tx_id}' and removed Committed journal, but journal directory fsync failed ({prior_err}; retry: {sync_err}); Committed journal removal is not confirmed durable"
            )),
        }
    }

    pub(crate) fn write_journal_atomic_detailed(
        &self,
        journal: &WalJournal,
    ) -> std::result::Result<(), JournalWriteError> {
        if let Some(parent) = self.journal_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| JournalWriteError::PreRename(e.into()))?;
            }
        }
        let bytes = serde_json::to_vec_pretty(journal)
            .map_err(|e| JournalWriteError::PreRename(e.into()))?;
        atomic_write_0600_staged(self.journal_path, &bytes).map_err(|e| match e {
            AtomicWrite0600Error::PreRename(io_err) => JournalWriteError::PreRename(io_err.into()),
            AtomicWrite0600Error::PostRenameDirSync(io_err) => {
                JournalWriteError::PostRenameDirSync(io_err.into())
            }
        })
    }

    pub(crate) fn write_journal_atomic(&self, journal: &WalJournal) -> Result<()> {
        self.write_journal_atomic_detailed(journal)
            .map_err(JournalWriteError::into_core_error)
    }

    pub(crate) fn sync_journal_dir(&self) -> Result<()> {
        let parent = self
            .journal_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        full_fsync_dir(parent)?;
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
        WalOpKind::WrapServer | WalOpKind::UnwrapServer | WalOpKind::PatchConfig => {
            AuditAction::ProfileApply
        }
        WalOpKind::SyncLink => AuditAction::CrossAppSync,
        WalOpKind::UnsyncLink => AuditAction::CrossAppUnsync,
    }
}

fn sync_parent_dir(path: &Path) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    full_fsync_dir(parent)?;
    Ok(())
}

fn remove_staged_file_durable(staged_path: &Path) -> Result<()> {
    match fs::remove_file(staged_path) {
        Ok(()) => sync_parent_dir(staged_path),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let parent = staged_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            if parent.exists() {
                full_fsync_dir(parent)?;
            }
            Ok(())
        }
        Err(e) => Err(e.into()),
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ResolvedTarget {
    pub requested_path: PathBuf,
    pub resolved_path: PathBuf,
    pub was_symlink: bool,
    pub identity: Option<(u64, u64)>,
}

impl ResolvedTarget {
    pub(crate) fn with_identity(&self, identity: Option<(u64, u64)>) -> Self {
        Self {
            requested_path: self.requested_path.clone(),
            resolved_path: self.resolved_path.clone(),
            was_symlink: self.was_symlink,
            identity,
        }
    }
}

#[derive(Debug)]
enum PostRenameReconcile {
    CompletedCommit,
    Failed(CoreError),
}

impl PostRenameReconcile {
    fn into_err(self, tx_id: &str) -> CoreError {
        match self {
            PostRenameReconcile::Failed(e) => e,
            PostRenameReconcile::CompletedCommit => CoreError::NeedsManualReview {
                tx_id: tx_id.to_string(),
                detail: "unexpected CompletedCommit during pre-commit recovery".to_string(),
            },
        }
    }
}

#[derive(Debug)]
pub(crate) enum JournalWriteError {
    /// Confirmed `rename(2)` did NOT occur — previous journal state remains on disk.
    PreRename(CoreError),
    /// `rename(2)` succeeded (new journal state IS visible on disk), but parent-dir `F_FULLFSYNC` failed.
    PostRenameDirSync(CoreError),
}

impl JournalWriteError {
    pub(crate) fn into_core_error(self) -> CoreError {
        match self {
            JournalWriteError::PreRename(e) | JournalWriteError::PostRenameDirSync(e) => e,
        }
    }
}

#[derive(Debug)]
pub(crate) enum AtomicWriteError {
    /// Confirmed that `rename(2)` did NOT occur — target file was never modified.
    PreRename(CoreError),
    /// Error occurred after `rename(2)` succeeded (e.g., parent dir `F_FULLFSYNC`).
    RenameOrPost(CoreError),
}

impl AtomicWriteError {
    pub(crate) fn into_core_error(self) -> CoreError {
        match self {
            AtomicWriteError::PreRename(e) | AtomicWriteError::RenameOrPost(e) => e,
        }
    }
}

fn validate_parent_for_new_file(target_path: &Path) -> Result<()> {
    let mut cur = target_path.parent();
    while let Some(ancestor) = cur {
        if ancestor.as_os_str().is_empty() {
            break;
        }
        match fs::symlink_metadata(ancestor) {
            Ok(meta) if meta.file_type().is_symlink() => {
                let real = fs::canonicalize(ancestor).map_err(|e| {
                    CoreError::Io(std::io::Error::new(
                        e.kind(),
                        format!(
                            "failed to resolve symlink ancestor {} for {}: {e}",
                            ancestor.display(),
                            target_path.display()
                        ),
                    ))
                })?;
                if !fs::metadata(&real)?.is_dir() {
                    return Err(CoreError::Io(std::io::Error::new(
                        std::io::ErrorKind::NotADirectory,
                        format!(
                            "resolved parent {} for {} is not a directory",
                            real.display(),
                            target_path.display()
                        ),
                    )));
                }
                return Ok(());
            }
            Ok(meta) => {
                if !meta.is_dir() {
                    return Err(CoreError::Io(std::io::Error::new(
                        std::io::ErrorKind::NotADirectory,
                        format!(
                            "parent path {} for {} is not a directory",
                            ancestor.display(),
                            target_path.display()
                        ),
                    )));
                }
                return Ok(());
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                cur = ancestor.parent();
            }
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

/// Resolves `target_path` BEFORE reading/hashing and binds the concrete target's `(path, dev, ino)`.
/// Dangling symlinks and non-regular targets always fail cleanly (even when `allow_missing == true`).
pub(crate) fn read_resolved_target(
    target_path: &Path,
    allow_missing: bool,
) -> Result<(ResolvedTarget, Option<Vec<u8>>)> {
    match fs::symlink_metadata(target_path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            let canonical = fs::canonicalize(target_path).map_err(|e| {
                CoreError::Io(std::io::Error::new(
                    e.kind(),
                    format!(
                        "failed to resolve symlink target for {}: {e}",
                        target_path.display()
                    ),
                ))
            })?;
            let mut file = File::open(&canonical)?;
            let fmeta = file.metadata()?;
            if !fmeta.is_file() {
                return Err(CoreError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "resolved symlink target {} is not a regular file",
                        canonical.display()
                    ),
                )));
            }
            let mut bytes = Vec::new();
            file.read_to_end(&mut bytes)?;
            Ok((
                ResolvedTarget {
                    requested_path: target_path.to_path_buf(),
                    resolved_path: canonical,
                    was_symlink: true,
                    identity: Some((fmeta.dev(), fmeta.ino())),
                },
                Some(bytes),
            ))
        }
        Ok(_) => {
            let mut file = File::open(target_path)?;
            let fmeta = file.metadata()?;
            if !fmeta.is_file() {
                return Err(CoreError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("target {} is not a regular file", target_path.display()),
                )));
            }
            let mut bytes = Vec::new();
            file.read_to_end(&mut bytes)?;
            Ok((
                ResolvedTarget {
                    requested_path: target_path.to_path_buf(),
                    resolved_path: target_path.to_path_buf(),
                    was_symlink: false,
                    identity: Some((fmeta.dev(), fmeta.ino())),
                },
                Some(bytes),
            ))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && allow_missing => {
            validate_parent_for_new_file(target_path)?;
            Ok((
                ResolvedTarget {
                    requested_path: target_path.to_path_buf(),
                    resolved_path: target_path.to_path_buf(),
                    was_symlink: false,
                    identity: None,
                },
                None,
            ))
        }
        Err(e) => Err(e.into()),
    }
}

fn verify_target_identity_unchanged(target: &ResolvedTarget) -> Result<()> {
    if target.was_symlink {
        let link_meta =
            fs::symlink_metadata(&target.requested_path).map_err(|_| CoreError::CasMismatch {
                path: target.requested_path.display().to_string(),
                expected: format!("symlink->{}", target.resolved_path.display()),
                actual: "<missing>".to_string(),
            })?;
        if !link_meta.file_type().is_symlink() {
            return Err(CoreError::CasMismatch {
                path: target.requested_path.display().to_string(),
                expected: format!("symlink->{}", target.resolved_path.display()),
                actual: "<non-symlink>".to_string(),
            });
        }
        let current_canon =
            fs::canonicalize(&target.requested_path).map_err(|_| CoreError::CasMismatch {
                path: target.requested_path.display().to_string(),
                expected: format!("symlink->{}", target.resolved_path.display()),
                actual: "<dangling-symlink>".to_string(),
            })?;
        if current_canon != target.resolved_path {
            return Err(CoreError::CasMismatch {
                path: target.requested_path.display().to_string(),
                expected: format!("symlink->{}", target.resolved_path.display()),
                actual: format!("symlink->{}", current_canon.display()),
            });
        }
    }

    match target.identity {
        Some((expected_dev, expected_ino)) => {
            let meta = fs::symlink_metadata(&target.resolved_path).map_err(|_| {
                CoreError::CasMismatch {
                    path: target.resolved_path.display().to_string(),
                    expected: format!("{expected_dev}:{expected_ino}"),
                    actual: "<missing>".to_string(),
                }
            })?;
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(CoreError::CasMismatch {
                    path: target.resolved_path.display().to_string(),
                    expected: format!("{expected_dev}:{expected_ino}"),
                    actual: "<non-regular-file>".to_string(),
                });
            }
            if (meta.dev(), meta.ino()) != (expected_dev, expected_ino) {
                return Err(CoreError::CasMismatch {
                    path: target.resolved_path.display().to_string(),
                    expected: format!("{expected_dev}:{expected_ino}"),
                    actual: format!("{}:{}", meta.dev(), meta.ino()),
                });
            }
        }
        None => match fs::symlink_metadata(&target.resolved_path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Ok(meta) => {
                return Err(CoreError::CasMismatch {
                    path: target.resolved_path.display().to_string(),
                    expected: EMPTY_NEW_FILE_SHA.to_string(),
                    actual: if meta.file_type().is_symlink() {
                        "<symlink-created>".to_string()
                    } else {
                        "<file-created>".to_string()
                    },
                });
            }
            Err(e) => return Err(e.into()),
        },
    }
    Ok(())
}

/// Revalidates symlink binding, `(dev, ino)` identity, and content SHA-256 atomically against
/// the same opened file descriptor.
pub(crate) fn verify_target_cas_and_identity(
    target: &ResolvedTarget,
    expected_sha: &str,
) -> Result<Vec<u8>> {
    verify_target_identity_unchanged(target)?;
    let Some((expected_dev, expected_ino)) = target.identity else {
        if expected_sha != EMPTY_NEW_FILE_SHA {
            return Err(CoreError::CasMismatch {
                path: target.resolved_path.display().to_string(),
                expected: expected_sha.to_string(),
                actual: EMPTY_NEW_FILE_SHA.to_string(),
            });
        }
        return Ok(Vec::new());
    };

    let mut file = File::open(&target.resolved_path)?;
    let fmeta = file.metadata()?;
    if (fmeta.dev(), fmeta.ino()) != (expected_dev, expected_ino) {
        return Err(CoreError::CasMismatch {
            path: target.resolved_path.display().to_string(),
            expected: format!("{expected_dev}:{expected_ino}"),
            actual: format!("{}:{}", fmeta.dev(), fmeta.ino()),
        });
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    let actual_sha = sha256_hex(&bytes);
    if actual_sha != expected_sha {
        return Err(CoreError::CasMismatch {
            path: target.resolved_path.display().to_string(),
            expected: expected_sha.to_string(),
            actual: actual_sha,
        });
    }
    Ok(bytes)
}

#[cfg(test)]
pub(crate) fn atomic_write_target_raw(target_path: &Path, bytes: &[u8]) -> Result<()> {
    let (resolved, _) = read_resolved_target(target_path, true)?;
    atomic_write_target_bound(&resolved, bytes, None)
        .map(|_| ())
        .map_err(AtomicWriteError::into_core_error)
}

/// Performs temp creation + `F_FULLFSYNC` + optional syntax validation + final identity check +
/// `rename(2)` + parent dir `F_FULLFSYNC` strictly bound to `target.resolved_path`.
/// Returns the new `(dev, ino)` of the written file upon success.
pub(crate) fn atomic_write_target_bound(
    target: &ResolvedTarget,
    bytes: &[u8],
    adapter: Option<&dyn ConfigAdapter>,
) -> std::result::Result<(u64, u64), AtomicWriteError> {
    atomic_write_target_bound_inner(target, None, bytes, adapter, false, |_, _, _| Ok(()))
}

/// Same as [`atomic_write_target_bound`], invoking `on_staged(staged_path, dev, ino)` after the
/// staged temp file and its parent directory entry are `F_FULLFSYNC`'d and validated, and
/// re-verifying BOTH target `(dev, ino)` identity AND `expected_sha_before` content SHA-256 after
/// `on_staged` immediately prior to `rename(2)` so even an in-place editor save preserving the
/// same inode cannot be overwritten.
///
/// Once `on_staged` is invoked, the staged temp file is intentionally left on disk on `PreRename`
/// errors so callers retain crash-safe proof until the WAL journal is unlinked or downgraded.
pub(crate) fn atomic_write_target_bound_staged<F>(
    target: &ResolvedTarget,
    expected_sha_before: &str,
    bytes: &[u8],
    adapter: Option<&dyn ConfigAdapter>,
    on_staged: F,
) -> std::result::Result<(u64, u64), AtomicWriteError>
where
    F: FnOnce(&Path, u64, u64) -> Result<()>,
{
    atomic_write_target_bound_inner(
        target,
        Some(expected_sha_before),
        bytes,
        adapter,
        true,
        on_staged,
    )
}

fn atomic_write_target_bound_inner<F>(
    target: &ResolvedTarget,
    expected_sha_before: Option<&str>,
    bytes: &[u8],
    adapter: Option<&dyn ConfigAdapter>,
    preserve_staged_after_hook: bool,
    on_staged: F,
) -> std::result::Result<(u64, u64), AtomicWriteError>
where
    F: FnOnce(&Path, u64, u64) -> Result<()>,
{
    let effective_target = target.resolved_path.as_path();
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

    let mut staged_hook_invoked = false;
    let pre_rename_res = (|| -> Result<(u64, u64)> {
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
        let tmp_meta = tmp_file.metadata()?;
        let new_id = (tmp_meta.dev(), tmp_meta.ino());
        drop(tmp_file);

        if let Some(ad) = adapter {
            let verify_raw = fs::read_to_string(&tmp_path)?;
            ad.validate_syntax(&verify_raw)?;
        }

        if preserve_staged_after_hook {
            // Make the staged temp file's directory entry durable BEFORE persisting its
            // `(staged_path, staged_dev, staged_ino)` into the WAL journal so a power loss
            // prior to `rename(2)` preserves the staged file as proof on disk.
            full_fsync_dir(parent)?;
        }

        // Re-validate symlink, `(dev, ino)` identity, and (when provided) target content SHA-256
        // before persisting staged identity AND once more immediately prior to `rename(2)` so
        // neither an external symlink retarget nor an in-place edit during `on_staged` can be
        // overwritten.
        if let Some(sha) = expected_sha_before {
            verify_target_cas_and_identity(target, sha)?;
        } else {
            verify_target_identity_unchanged(target)?;
        }
        staged_hook_invoked = true;
        on_staged(&tmp_path, new_id.0, new_id.1)?;
        if let Some(sha) = expected_sha_before {
            verify_target_cas_and_identity(target, sha)?;
        } else {
            verify_target_identity_unchanged(target)?;
        }

        fs::rename(&tmp_path, effective_target)?;
        Ok(new_id)
    })();

    let new_id = match pre_rename_res {
        Ok(id) => id,
        Err(err) => {
            if !(preserve_staged_after_hook && staged_hook_invoked) {
                let _ = fs::remove_file(&tmp_path);
            }
            return Err(AtomicWriteError::PreRename(err));
        }
    };

    if let Err(err) = full_fsync_dir(parent) {
        return Err(AtomicWriteError::RenameOrPost(err.into()));
    }
    Ok(new_id)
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

    #[test]
    fn atomic_write_bound_rejects_mid_tx_symlink_retarget_without_touching_new_target() {
        let tmp = TempDir::new().unwrap();
        let dotfiles_dir = tmp.path().join("dotfiles");
        let client_dir = tmp.path().join("client");
        fs::create_dir_all(&dotfiles_dir).unwrap();
        fs::create_dir_all(&client_dir).unwrap();

        let file_a = dotfiles_dir.join("a.json");
        let file_b = dotfiles_dir.join("b.json");
        fs::write(&file_a, b"{\"mcpServers\":{\"a\":{\"command\":\"a\"}}}\n").unwrap();
        fs::write(&file_b, b"{\"mcpServers\":{\"b\":{\"command\":\"b\"}}}\n").unwrap();

        let link_path = client_dir.join("mcp_config.json");
        symlink(&file_a, &link_path).unwrap();

        let (resolved, _) = read_resolved_target(&link_path, false).unwrap();
        assert!(resolved.was_symlink);
        assert_eq!(resolved.resolved_path, fs::canonicalize(&file_a).unwrap());

        // Externally retarget symlink A -> B before write commits.
        fs::remove_file(&link_path).unwrap();
        symlink(&file_b, &link_path).unwrap();

        let err = atomic_write_target_bound(&resolved, b"{\"overwritten\":true}", None)
            .expect_err("retargeted symlink must fail pre-rename identity check");
        assert!(matches!(
            err,
            AtomicWriteError::PreRename(CoreError::CasMismatch { .. })
        ));
        assert_eq!(
            fs::read_to_string(&file_a).unwrap(),
            "{\"mcpServers\":{\"a\":{\"command\":\"a\"}}}\n"
        );
        assert_eq!(
            fs::read_to_string(&file_b).unwrap(),
            "{\"mcpServers\":{\"b\":{\"command\":\"b\"}}}\n"
        );
    }

    #[test]
    fn atomic_write_bound_staged_rejects_in_place_edit_during_on_staged_keeping_same_inode() {
        let tmp = TempDir::new().unwrap();
        let target_path = tmp.path().join("mcp.json");
        let orig = b"{\"mcpServers\":{\"a\":{\"command\":\"node\"}}}\n";
        fs::write(&target_path, orig).unwrap();

        let (resolved, _) = read_resolved_target(&target_path, false).unwrap();
        let sha_before = sha256_hex(orig);
        let orig_id = resolved.identity.unwrap();

        let in_place_edit = b"{\"mcpServers\":{\"a\":{\"command\":\"python3\"}}}\n";
        let err = atomic_write_target_bound_staged(
            &resolved,
            &sha_before,
            b"{\"mcpServers\":{\"a\":{\"command\":\"patched\"}}}\n",
            None,
            |_, _, _| {
                // Simulate an editor saving in-place (truncate+write on the same inode!).
                let mut f = OpenOptions::new()
                    .write(true)
                    .truncate(true)
                    .open(&target_path)?;
                f.write_all(in_place_edit)?;
                f.flush()?;
                let meta = fs::metadata(&target_path)?;
                assert_eq!((meta.dev(), meta.ino()), orig_id);
                Ok(())
            },
        )
        .expect_err("in-place edit during on_staged must fail post-stage CAS recheck");
        assert!(matches!(
            err,
            AtomicWriteError::PreRename(CoreError::CasMismatch { .. })
        ));
        assert_eq!(
            fs::read(&target_path).unwrap(),
            in_place_edit,
            "in-place edit MUST NOT be overwritten by rename"
        );
    }
}

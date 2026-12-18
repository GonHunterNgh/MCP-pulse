use std::fs::{self, OpenOptions, Permissions};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;

use chrono::{DateTime, NaiveDate};
use serde::{Deserialize, Serialize};

use crate::config::ClientId;
use crate::fs_sync::{full_fsync_dir, full_fsync_file};
use crate::storage::state_db::StateDb;
use crate::Result;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditAction {
    McpDisable,
    McpEnable,
    ProcessKill,
    AutoOrphanKill,
    AutoIdleKill,
    ProfileApply,
    FlagIgnoredDetected,
    WalRecovered,
    WalManualReviewRequired,
    BreakLock,
    TxTimeout,
    CrossAppSync,
    CrossAppUnsync,
    ProfileSave,
    ProfileDelete,
}

/// Compile-time secret-free audit entry: carries only allowlisted metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub tx_id: String,
    pub timestamp_utc: String,
    pub epoch_secs: i64,
    pub action: AuditAction,
    pub client: Option<ClientId>,
    pub server_name: Option<String>,
    pub caller_exe: String,
    pub pid: Option<u32>,
    pub freed_bytes: Option<u64>,
    pub outcome: String,
    pub detail: Option<String>,
}

impl AuditEntry {
    pub fn format_utc(epoch_secs: i64) -> String {
        DateTime::from_timestamp(epoch_secs, 0)
            .map(|dt| dt.format("%Y-%m-%dT%H:%M:%SZ").to_string())
            .unwrap_or_else(|| "1970-01-01T00:00:00Z".to_string())
    }
}

#[derive(Debug, Clone)]
pub struct AuditLog {
    audit_dir: PathBuf,
}

impl AuditLog {
    pub fn new(audit_dir: PathBuf) -> Self {
        Self { audit_dir }
    }

    pub fn append_redacted(&self, entry: &AuditEntry) -> Result<()> {
        fs::create_dir_all(&self.audit_dir)?;
        fs::set_permissions(&self.audit_dir, Permissions::from_mode(0o700))?;
        let date_str = date_str_from_epoch(entry.epoch_secs);
        let file_path = self.audit_dir.join(format!("audit-{date_str}.jsonl"));
        let newly_created = !file_path.exists();

        let mut line = serde_json::to_string(entry)?;
        line.push('\n');

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&file_path)?;
        let rc = unsafe { libc::fchmod(file.as_raw_fd(), 0o600) };
        if rc == -1 {
            return Err(std::io::Error::last_os_error().into());
        }
        file.write_all(line.as_bytes())?;
        full_fsync_file(&file)?;
        drop(file);

        if newly_created {
            full_fsync_dir(&self.audit_dir)?;
        }
        Ok(())
    }

    pub fn append_idempotent(&self, db: &StateDb, entry: &AuditEntry) -> Result<bool> {
        if db.is_tx_processed(&entry.tx_id)? {
            return Ok(false);
        }
        // Check whether a prior attempt already appended this `tx_id` to the JSONL file before
        // `mark_tx_processed` failed, so replay/recovery finishes the SQLite marker WITHOUT
        // appending a duplicate audit entry.
        let already_in_file = self.has_entry_with_tx_id(&entry.tx_id, entry.epoch_secs)?;
        if !already_in_file {
            self.append_redacted(entry)?;
        }
        db.mark_tx_processed(&entry.tx_id, entry.epoch_secs)?;
        Ok(!already_in_file)
    }

    fn has_entry_with_tx_id(&self, tx_id: &str, epoch_secs: i64) -> Result<bool> {
        let date_str = date_str_from_epoch(epoch_secs);
        let file_path = self.audit_dir.join(format!("audit-{date_str}.jsonl"));
        if !file_path.exists() {
            return Ok(false);
        }
        let raw = fs::read_to_string(&file_path)?;
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(parsed) = serde_json::from_str::<AuditEntry>(trimmed) {
                if parsed.tx_id == tx_id {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    pub fn prune_older_than_days(&self, retention_days: i64, now_epoch_secs: i64) -> Result<usize> {
        if !self.audit_dir.exists() {
            return Ok(0);
        }
        let today = DateTime::from_timestamp(now_epoch_secs, 0)
            .map(|dt| dt.date_naive())
            .unwrap_or_else(|| NaiveDate::from_ymd_opt(1970, 1, 1).unwrap());

        let mut removed = 0usize;
        for entry in fs::read_dir(&self.audit_dir)? {
            let entry = entry?;
            let fname = entry.file_name();
            let Some(name_str) = fname.to_str() else {
                continue;
            };
            let Some(date_part) = name_str
                .strip_prefix("audit-")
                .and_then(|s| s.strip_suffix(".jsonl"))
            else {
                continue;
            };
            let Ok(file_date) = NaiveDate::parse_from_str(date_part, "%Y-%m-%d") else {
                continue;
            };
            if (today - file_date).num_days() > retention_days {
                fs::remove_file(entry.path())?;
                removed += 1;
            }
        }
        if removed > 0 {
            full_fsync_dir(&self.audit_dir)?;
        }
        Ok(removed)
    }

    pub fn read_entries_for_date(&self, date: &str) -> Result<Vec<AuditEntry>> {
        let file_path = self.audit_dir.join(format!("audit-{date}.jsonl"));
        if !file_path.exists() {
            return Ok(Vec::new());
        }
        let raw = fs::read_to_string(&file_path)?;
        let mut out = Vec::new();
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            out.push(serde_json::from_str(trimmed)?);
        }
        Ok(out)
    }
}

fn date_str_from_epoch(epoch_secs: i64) -> String {
    DateTime::from_timestamp(epoch_secs, 0)
        .map(|dt| dt.format("%Y-%m-%d").to_string())
        .unwrap_or_else(|| "1970-01-01".to_string())
}

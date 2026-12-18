use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use chrono::{DateTime, NaiveDate};
use serde::{Deserialize, Serialize};

use crate::config::ClientId;
use crate::fs_sync::{full_fsync_dir, full_fsync_file};
use crate::storage::state_db::StateDb;
use crate::{CoreError, Result};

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

    fn open_locked_daily_file(&self, date_str: &str) -> Result<(File, PathBuf, bool)> {
        fs::create_dir_all(&self.audit_dir)?;
        fs::set_permissions(&self.audit_dir, Permissions::from_mode(0o700))?;
        let file_path = self.audit_dir.join(format!("audit-{date_str}.jsonl"));
        let newly_created = !file_path.exists();

        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .mode(0o600)
            .open(&file_path)?;
        loop {
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
            if rc == 0 {
                break;
            }
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err.into());
        }
        let rc = unsafe { libc::fchmod(file.as_raw_fd(), 0o600) };
        if rc == -1 {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok((file, file_path, newly_created))
    }

    /// Inspects a locked daily audit JSONL file, validates all complete newline-terminated lines,
    /// repairs an incomplete final JSONL record (never truncating a complete valid record), and
    /// returns whether `match_tx_id` is already present as a complete record.
    ///
    /// Returns an error without truncating or appending if non-final lines are corrupt or the
    /// trailing bytes are not safely recognizable as a JSON object fragment.
    fn inspect_and_repair_locked_file(
        &self,
        file: &mut File,
        file_path: &Path,
        match_tx_id: Option<&str>,
    ) -> Result<bool> {
        file.seek(SeekFrom::Start(0))?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        if bytes.is_empty() {
            return Ok(false);
        }

        let (prefix, tail) = match bytes.iter().rposition(|&b| b == b'\n') {
            Some(pos) => (&bytes[..=pos], &bytes[pos + 1..]),
            None => (&bytes[..0], &bytes[..]),
        };

        let mut already_in_file = false;
        for line in prefix.split(|&b| b == b'\n') {
            let trimmed = line.trim_ascii();
            if trimmed.is_empty() {
                continue;
            }
            let parsed = serde_json::from_slice::<AuditEntry>(trimmed).map_err(|e| {
                CoreError::InvalidState(format!(
                    "audit log {} contains corrupt non-final record; refusing unsafe repair: {e}",
                    file_path.display()
                ))
            })?;
            if match_tx_id.is_some_and(|want| parsed.tx_id == want) {
                already_in_file = true;
            }
        }

        if !tail.is_empty() {
            let tail_trimmed = tail.trim_ascii();
            if tail_trimmed.is_empty() {
                file.set_len(prefix.len() as u64)?;
                full_fsync_file(file)?;
                full_fsync_dir(&self.audit_dir)?;
            } else if let Ok(parsed) = serde_json::from_slice::<AuditEntry>(tail_trimmed) {
                // Complete valid record missing only its trailing newline: finish the newline
                // without truncating or duplicating the entry.
                file.seek(SeekFrom::End(0))?;
                file.write_all(b"\n")?;
                full_fsync_file(file)?;
                full_fsync_dir(&self.audit_dir)?;
                if match_tx_id.is_some_and(|want| parsed.tx_id == want) {
                    already_in_file = true;
                }
            } else if tail_trimmed.starts_with(b"{") && !tail.contains(&0) {
                // Incomplete JSONL tail from a partial write before crash/I/O error: truncate
                // back to the last complete newline boundary and sync before appending.
                file.set_len(prefix.len() as u64)?;
                full_fsync_file(file)?;
                full_fsync_dir(&self.audit_dir)?;
            } else {
                return Err(CoreError::InvalidState(format!(
                    "audit log {} has irreparable trailing bytes; refusing unsafe repair",
                    file_path.display()
                )));
            }
        }

        Ok(already_in_file)
    }

    pub fn append_redacted(&self, entry: &AuditEntry) -> Result<()> {
        let date_str = date_str_from_epoch(entry.epoch_secs);
        let (mut file, file_path, newly_created) = self.open_locked_daily_file(&date_str)?;
        let _ = self.inspect_and_repair_locked_file(&mut file, &file_path, None)?;

        let mut line = serde_json::to_string(entry)?;
        line.push('\n');

        let start_offset = file.seek(SeekFrom::End(0))?;
        if let Err(err) = file.write_all(line.as_bytes()) {
            let _ = file.set_len(start_offset);
            return Err(err.into());
        }
        full_fsync_file(&file)?;
        if newly_created {
            full_fsync_dir(&self.audit_dir)?;
        }
        drop(file);
        Ok(())
    }

    pub fn append_idempotent(&self, db: &StateDb, entry: &AuditEntry) -> Result<bool> {
        if db.is_tx_processed(&entry.tx_id)? {
            return Ok(false);
        }
        let date_str = date_str_from_epoch(entry.epoch_secs);
        let (mut file, file_path, _newly_created) = self.open_locked_daily_file(&date_str)?;
        // Check under the exclusive file lock whether a prior attempt left an incomplete tail
        // (repairing it before appending) or already wrote this `tx_id` before durability
        // barriers / SQLite marker completed.
        let already_in_file =
            self.inspect_and_repair_locked_file(&mut file, &file_path, Some(&entry.tx_id))?;
        if already_in_file {
            // Complete both file and containing-directory fsync barriers before marking
            // processed in SQLite, without appending a duplicate line.
            full_fsync_file(&file)?;
            full_fsync_dir(&self.audit_dir)?;
        } else {
            let mut line = serde_json::to_string(entry)?;
            line.push('\n');
            let start_offset = file.seek(SeekFrom::End(0))?;
            if let Err(err) = file.write_all(line.as_bytes()) {
                let _ = file.set_len(start_offset);
                return Err(err.into());
            }
            full_fsync_file(&file)?;
            // Always fsync the containing directory so a file created by a prior failed
            // attempt before its directory fsync cannot survive without a durable dirent.
            full_fsync_dir(&self.audit_dir)?;
        }
        drop(file);
        db.mark_tx_processed(&entry.tx_id, entry.epoch_secs)?;
        Ok(!already_in_file)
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

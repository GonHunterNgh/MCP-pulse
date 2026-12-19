use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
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
    ToolPinUpdate,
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

    /// Inspects ONLY the trailing non-newline-terminated fragment of a locked daily audit file
    /// (O(1) when the file is empty or already ends with `\n`).
    ///
    /// - Complete valid `AuditEntry` missing only `\n`: appends `\n` + fsyncs without truncating.
    /// - Truncated incomplete JSON object (`is_eof` / mid-UTF-8 EOF): truncates to `tail_start` + fsyncs.
    /// - Complete JSON value incompatible with `AuditEntry` schema or non-JSON corruption:
    ///   preserves the file untouched and returns an error so the caller retains the journal.
    fn repair_unterminated_tail(&self, file: &mut File, file_path: &Path) -> Result<()> {
        let Some((tail_start, tail)) = read_unterminated_tail(file)? else {
            return Ok(());
        };

        let tail_trimmed = tail.trim_ascii();
        if tail_trimmed.is_empty() {
            file.set_len(tail_start)?;
            full_fsync_file(file)?;
            full_fsync_dir(&self.audit_dir)?;
            return Ok(());
        }

        if serde_json::from_slice::<AuditEntry>(tail_trimmed).is_ok() {
            // Complete valid record missing only its trailing newline: finish the newline
            // without truncating or duplicating the entry.
            file.seek(SeekFrom::End(0))?;
            file.write_all(b"\n")?;
            full_fsync_file(file)?;
            full_fsync_dir(&self.audit_dir)?;
            return Ok(());
        }

        if is_truncated_json_object_tail(&tail, tail_trimmed) {
            // Incomplete JSONL tail from a partial write before crash/I/O error: truncate
            // back to the last complete newline boundary and sync before appending.
            file.set_len(tail_start)?;
            full_fsync_file(file)?;
            full_fsync_dir(&self.audit_dir)?;
            return Ok(());
        }

        if serde_json::from_slice::<serde_json::Value>(tail_trimmed).is_ok() {
            return Err(CoreError::InvalidState(format!(
                "audit log {} ends with a complete JSON record incompatible with current AuditEntry schema; refusing to truncate",
                file_path.display()
            )));
        }

        Err(CoreError::InvalidState(format!(
            "audit log {} has irreparable trailing bytes; refusing unsafe repair",
            file_path.display()
        )))
    }

    fn locked_file_has_matching_event(&self, file: &mut File, entry: &AuditEntry) -> Result<bool> {
        let tx_needle = serde_json::to_string(&entry.tx_id)?;
        file.seek(SeekFrom::Start(0))?;
        let mut reader = BufReader::new(&mut *file);
        let mut line = String::new();
        loop {
            line.clear();
            let n = reader.read_line(&mut line)?;
            if n == 0 {
                break;
            }
            if !line.contains(&tx_needle) {
                continue;
            }
            let trimmed = line.trim();
            if let Ok(parsed) = serde_json::from_str::<AuditEntry>(trimmed) {
                if audit_entries_match_event(&parsed, entry) {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    pub fn append_redacted(&self, entry: &AuditEntry) -> Result<()> {
        let date_str = date_str_from_epoch(entry.epoch_secs);
        let (mut file, file_path, newly_created) = self.open_locked_daily_file(&date_str)?;
        self.repair_unterminated_tail(&mut file, &file_path)?;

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
        // Repair an incomplete trailing fragment (never truncating complete valid or
        // schema-incompatible JSON records), then check whether the same logical audit event
        // (matching `tx_id` + `action` + compatible outcome, so `TxTimeout` never suppresses a
        // commit audit while `SYNCED` and recovery `COMMITTED` deduplicate cleanly) is already
        // present in the file.
        self.repair_unterminated_tail(&mut file, &file_path)?;
        let already_in_file = self.locked_file_has_matching_event(&mut file, entry)?;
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

fn read_unterminated_tail(file: &mut File) -> Result<Option<(u64, Vec<u8>)>> {
    let len = file.seek(SeekFrom::End(0))?;
    if len == 0 {
        return Ok(None);
    }
    file.seek(SeekFrom::Start(len - 1))?;
    let mut last_byte = [0u8; 1];
    file.read_exact(&mut last_byte)?;
    if last_byte[0] == b'\n' {
        return Ok(None);
    }

    const CHUNK_SIZE: u64 = 8192;
    let mut scan_end = len;
    let mut tail_start = 0u64;
    let mut buf = vec![0u8; CHUNK_SIZE as usize];
    while scan_end > 0 {
        let chunk_start = scan_end.saturating_sub(CHUNK_SIZE);
        let to_read = (scan_end - chunk_start) as usize;
        file.seek(SeekFrom::Start(chunk_start))?;
        file.read_exact(&mut buf[..to_read])?;
        if let Some(pos) = buf[..to_read].iter().rposition(|&b| b == b'\n') {
            tail_start = chunk_start + (pos as u64) + 1;
            break;
        }
        scan_end = chunk_start;
    }

    let tail_len = (len - tail_start) as usize;
    let mut tail = vec![0u8; tail_len];
    file.seek(SeekFrom::Start(tail_start))?;
    file.read_exact(&mut tail)?;
    Ok(Some((tail_start, tail)))
}

fn is_truncated_json_object_tail(tail: &[u8], tail_trimmed: &[u8]) -> bool {
    if !tail_trimmed.starts_with(b"{") || tail.contains(&0) {
        return false;
    }
    match serde_json::from_slice::<serde_json::Value>(tail_trimmed) {
        Ok(_) => false,
        Err(e) if e.is_eof() => true,
        Err(_) => {
            if let Err(utf8_err) = std::str::from_utf8(tail_trimmed) {
                if utf8_err.error_len().is_none() {
                    let valid_prefix = &tail_trimmed[..utf8_err.valid_up_to()];
                    return matches!(
                        serde_json::from_slice::<serde_json::Value>(valid_prefix),
                        Err(e) if e.is_eof()
                    );
                }
            }
            false
        }
    }
}

fn is_commit_outcome(outcome: &str) -> bool {
    matches!(
        outcome,
        "COMMITTED"
            | "SYNCED"
            | "REMOTE_SYNCED"
            | "UNSYNCED"
            | "REMOTE_UNSYNCED"
            | "WRAPPED"
            | "UNWRAPPED"
    )
}

fn audit_entries_match_event(existing: &AuditEntry, incoming: &AuditEntry) -> bool {
    existing.tx_id == incoming.tx_id
        && existing.action == incoming.action
        && (existing.outcome == incoming.outcome
            || (is_commit_outcome(&existing.outcome) && is_commit_outcome(&incoming.outcome)))
}

fn date_str_from_epoch(epoch_secs: i64) -> String {
    DateTime::from_timestamp(epoch_secs, 0)
        .map(|dt| dt.format("%Y-%m-%d").to_string())
        .unwrap_or_else(|| "1970-01-01".to_string())
}

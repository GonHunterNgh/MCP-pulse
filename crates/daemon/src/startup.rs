use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{ErrorKind, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use chrono::DateTime;
use mcp_pulse_core::config::parse_original_env_json_pairs;
use mcp_pulse_core::config::stash::Plaintext0600Stash;
use mcp_pulse_core::config::wal::{RecoveryOutcome, RecoveryReport, WalEngine};
use mcp_pulse_core::fs_sync::atomic_write_0600;
use mcp_pulse_core::macos::code_sign::{verify_self_code_signature, verify_socket_dir_0700};
use mcp_pulse_core::paths::AppPaths;
use mcp_pulse_core::policy::path_probe::{
    build_deterministic_macos_path, resolve_executable_and_interpreter, validate_path_entries,
};
use mcp_pulse_core::storage::audit_log::AuditLog;
use mcp_pulse_core::storage::hmac::HmacKey;
use mcp_pulse_core::storage::state_db::StateDb;
use mcp_pulse_core::CoreError;
use serde_json::{json, Value};
use tokio::net::UnixListener;

#[derive(Debug)]
pub enum DaemonStartupError {
    AlreadyRunning,
    Quarantined {
        code: String,
        message: String,
        quarantine_path: Option<PathBuf>,
    },
    Core(CoreError),
    Io(std::io::Error),
}

impl std::fmt::Display for DaemonStartupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AlreadyRunning => write!(f, "ALREADY_RUNNING"),
            Self::Quarantined { code, message, .. } => {
                write!(f, "QUARANTINED ({code}): {message}")
            }
            Self::Core(e) => write!(f, "core error: {e}"),
            Self::Io(e) => write!(f, "I/O error: {e}"),
        }
    }
}

impl std::error::Error for DaemonStartupError {}

impl From<CoreError> for DaemonStartupError {
    fn from(err: CoreError) -> Self {
        Self::Core(err)
    }
}

impl From<std::io::Error> for DaemonStartupError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

pub struct AcquiredDaemonRuntime {
    pub paths: AppPaths,
    pub lock_file: File,
    pub listener: UnixListener,
    pub db: StateDb,
    pub audit: AuditLog,
    pub stash: Plaintext0600Stash,
    pub recovery_report: RecoveryReport,
}

fn acquire_lock_file_strict(lock_path: &Path) -> Result<File, DaemonStartupError> {
    for attempt in 0..2 {
        let mut lock_file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(lock_path)
            .map_err(|err| {
                if err.raw_os_error() == Some(libc::ELOOP) {
                    DaemonStartupError::Core(CoreError::InvalidState(format!(
                        "daemon.lock must not be a symlink: {}",
                        lock_path.display()
                    )))
                } else {
                    DaemonStartupError::Io(err)
                }
            })?;

        let fd = lock_file.as_raw_fd();
        let mut f_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(fd, &mut f_st) } != 0 {
            return Err(DaemonStartupError::Io(std::io::Error::last_os_error()));
        }
        if (f_st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            return Err(DaemonStartupError::Core(CoreError::InvalidState(format!(
                "daemon.lock must be a regular file: {}",
                lock_path.display()
            ))));
        }

        if unsafe { libc::fchmod(fd, 0o600) } != 0 {
            return Err(DaemonStartupError::Io(std::io::Error::last_os_error()));
        }

        let flock_rc = unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) };
        if flock_rc == -1 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EWOULDBLOCK)
                || err.raw_os_error() == Some(libc::EAGAIN)
            {
                return Err(DaemonStartupError::AlreadyRunning);
            }
            return Err(DaemonStartupError::Io(err));
        }

        let c_path =
            std::ffi::CString::new(lock_path.as_os_str().as_encoded_bytes()).map_err(|_| {
                DaemonStartupError::Core(CoreError::InvalidState("invalid lock_path NUL".into()))
            })?;
        let mut l_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::lstat(c_path.as_ptr(), &mut l_st) } != 0 {
            if attempt == 0 {
                continue;
            }
            return Err(DaemonStartupError::Io(std::io::Error::last_os_error()));
        }
        if (l_st.st_mode & libc::S_IFMT) != libc::S_IFREG
            || l_st.st_dev != f_st.st_dev
            || l_st.st_ino != f_st.st_ino
        {
            if attempt == 0 {
                continue;
            }
            return Err(DaemonStartupError::Core(CoreError::InvalidState(
                "daemon.lock failed post-flock fstat == lstat identity verification".into(),
            )));
        }

        let _ = lock_file.set_len(0);
        let _ = writeln!(lock_file, "{}", std::process::id());
        let _ = lock_file.flush();
        return Ok(lock_file);
    }

    Err(DaemonStartupError::Core(CoreError::InvalidState(
        "failed to acquire verified daemon.lock".into(),
    )))
}

fn now_epoch_secs_startup() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn format_utc_timestamp(epoch_secs: i64) -> String {
    DateTime::from_timestamp(epoch_secs, 0)
        .map(|dt| dt.format("%Y-%m-%dT%H:%M:%SZ").to_string())
        .unwrap_or_else(|| "1970-01-01T00:00:00Z".to_string())
}

fn record_startup_quarantine(paths: &AppPaths, err: &CoreError) -> DaemonStartupError {
    let now_secs = now_epoch_secs_startup();
    let mut existing_obj = fs::read(&paths.startup_error_path)
        .ok()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default();

    let (default_code, msg) = match err {
        CoreError::SchemaVersionTooNew { found, supported } => (
            "SCHEMA_VERSION_TOO_NEW".to_string(),
            format!(
                "SQLite schema version {found} is newer than supported v{supported}; upgrade mcp-pulsed"
            ),
        ),
        CoreError::MigrationContended(detail) => (
            "MIGRATION_CONTENDED".to_string(),
            format!("SQLite v5 migration contended: {detail}"),
        ),
        CoreError::NeedsManualReview { tx_id, detail } => (
            "NEEDS_MANUAL_REVIEW".to_string(),
            format!("SQLite startup halted for manual review ({tx_id}): {detail}"),
        ),
        other => ("STARTUP_QUARANTINE".to_string(), other.to_string()),
    };

    let code = existing_obj
        .get("code")
        .and_then(|v| v.as_str())
        .map(String::from)
        .unwrap_or(default_code);

    let quarantine_path = existing_obj
        .get("quarantine_path")
        .or_else(|| existing_obj.get("quarantine_file"))
        .and_then(|v| v.as_str())
        .map(PathBuf::from)
        .or_else(|| {
            if matches!(err, CoreError::NeedsManualReview { .. }) {
                let marker = paths
                    .data_dir
                    .join("migration-quarantine-manual-review.json");
                let note = json!({
                    "schema": 1,
                    "code": code,
                    "message": msg,
                    "timestamp_unix": now_secs,
                    "timestamp_utc": format_utc_timestamp(now_secs),
                });
                if let Ok(bytes) = serde_json::to_vec_pretty(&note) {
                    let _ = atomic_write_0600(&marker, &bytes);
                }
                Some(marker)
            } else {
                None
            }
        });

    existing_obj.insert("schema".into(), json!(1));
    existing_obj.insert("code".into(), json!(code));
    existing_obj.insert("message".into(), json!(msg));
    existing_obj.insert("timestamp_unix".into(), json!(now_secs));
    existing_obj.insert(
        "timestamp_utc".into(),
        json!(format_utc_timestamp(now_secs)),
    );
    if let Some(ref qp) = quarantine_path {
        existing_obj.insert("quarantine_path".into(), json!(qp.display().to_string()));
        existing_obj
            .entry("quarantine_file".to_string())
            .or_insert_with(|| json!(qp.display().to_string()));
    }

    if let Ok(bytes) = serde_json::to_vec_pretty(&Value::Object(existing_obj)) {
        let _ = atomic_write_0600(&paths.startup_error_path, &bytes);
    }

    DaemonStartupError::Quarantined {
        code,
        message: msg,
        quarantine_path,
    }
}

pub fn reconcile_v4_to_v5_first_boot(
    home: &Path,
    paths: &AppPaths,
    db: &StateDb,
) -> Result<(), CoreError> {
    let now_secs = now_epoch_secs_startup();
    let already_verified = db
        .get_daemon_meta("v5_boot_verified")?
        .is_some_and(|raw| raw.trim().trim_matches('"') == "1");
    if already_verified {
        return Ok(());
    }

    let hmac_key = HmacKey::load_or_create(&paths.hmac_key_path)?;
    let path_entries =
        validate_path_entries(&build_deterministic_macos_path(home).entries, unsafe {
            libc::geteuid()
        });
    let wrapped = db.list_wrapped_servers()?;
    for rec in wrapped {
        let missing_v5_meta =
            rec.binary_sha256.is_none() || rec.config_hmac.is_none() || rec.hmac_epoch.is_none();
        if missing_v5_meta {
            let cmd_opt = serde_json::from_str::<Option<String>>(&rec.original_command_json)
                .ok()
                .flatten()
                .or_else(|| {
                    (!rec.original_command_json.is_empty())
                        .then_some(rec.original_command_json.clone())
                });
            let args: Vec<String> =
                serde_json::from_str(&rec.original_args_json).unwrap_or_default();
            let env_pairs: Vec<(String, String)> = {
                use secrecy::ExposeSecret;
                parse_original_env_json_pairs(rec.original_env_json.expose_secret())
                    .unwrap_or_default()
            };
            let cfg_hmac = hmac_key.hmac_config(
                rec.client.slug(),
                &rec.server_name,
                cmd_opt.as_deref(),
                &args,
                &env_pairs,
                None,
            )?;
            let approved_hashes_json = crate::engine_v2_3::compute_approved_arg_hashes_json(&args);
            let resolved = cmd_opt
                .as_deref()
                .and_then(|cmd| resolve_executable_and_interpreter(cmd, &path_entries).ok());
            let _ = db.update_wrapped_binary_metadata(
                &rec.server_id,
                resolved
                    .as_ref()
                    .map(|r| r.resolved_canonical_path.as_str()),
                resolved
                    .as_ref()
                    .and_then(|r| r.resolved_interpreter_path.as_deref()),
                resolved.as_ref().map(|r| r.binary_dev as i64),
                resolved.as_ref().map(|r| r.binary_ino as i64),
                resolved.as_ref().map(|r| r.binary_size as i64),
                resolved.as_ref().map(|r| r.binary_mtime_ns),
                resolved.as_ref().map(|r| r.binary_sha256.as_str()),
                Some(approved_hashes_json.as_str()),
                Some(cfg_hmac.as_str()),
                Some(rec.hmac_epoch.unwrap_or(1)),
            );
        }
        if rec.host_was_running_at_wrap && rec.restart_state == "none" {
            let _ = db.set_wrapped_restart_state(&rec.server_id, "pending_restart");
        }
    }

    db.set_daemon_meta("v5_boot_verified", "\"1\"", now_secs)?;
    Ok(())
}

/// Lock-then-probe startup sequence:
/// 1. `verify_self_code_signature("daemon")`
/// 2. `AppPaths::resolve_with_home` + `verify_socket_dir_0700`
/// 3. `daemon.lock` (`O_CREAT | O_NOFOLLOW | O_CLOEXEC`, `S_ISREG`, `flock`, post-`flock` `fstat == lstat`)
/// 4. `StateDb::open` (on `SchemaVersionTooNew` / `MigrationContended` / `NeedsManualReview`, writes `0600` `daemon-startup-error.json` & returns `Quarantined` so `main` exits `0`)
/// 5. `WalEngine::recover_on_startup()` + v4->v5 first-boot reconcile
/// 6. Probe existing socket & `UnixListener::bind` + `chmod(0600)`
pub fn acquire_and_bind(home: &Path) -> Result<AcquiredDaemonRuntime, DaemonStartupError> {
    verify_self_code_signature("daemon")?;
    let paths = AppPaths::resolve_with_home(home)?;
    if let Some(sock_dir) = paths.socket_path.parent() {
        verify_socket_dir_0700(sock_dir)?;
    }
    if let Some(ctl_dir) = paths.broker_ctl_socket_path.parent() {
        verify_socket_dir_0700(ctl_dir)?;
    }

    let lock_file = acquire_lock_file_strict(&paths.lock_path)?;

    let db = match StateDb::open(&paths.state_db_path) {
        Ok(db) => {
            if paths.startup_error_path.exists() {
                let _ = fs::remove_file(&paths.startup_error_path);
            }
            db
        }
        Err(err @ CoreError::SchemaVersionTooNew { .. })
        | Err(err @ CoreError::MigrationContended(_))
        | Err(err @ CoreError::NeedsManualReview { .. }) => {
            return Err(record_startup_quarantine(&paths, &err));
        }
        Err(err) => return Err(DaemonStartupError::Core(err)),
    };

    if let Err(err) = reconcile_v4_to_v5_first_boot(home, &paths, &db) {
        tracing::warn!(error = %err, "v4->v5 first-boot reconcile warning");
    }

    let audit = AuditLog::new(paths.audit_dir.clone());
    let stash = Plaintext0600Stash::new(paths.stash_dir.clone(), paths.backups_dir.clone());

    let wal = WalEngine::new(&paths.journal_path, &stash, &db, &audit);
    let recovery_report = wal.recover_on_startup()?;
    if let RecoveryOutcome::NeedsManualReview {
        ref tx_id,
        ref detail,
    } = recovery_report.outcome
    {
        tracing::warn!(
            tx_id = %tx_id,
            detail = %detail,
            "WAL recovery detected external modification; entering NEEDS_MANUAL_REVIEW mode"
        );
    }

    // Probe existing socket path cleanly AFTER holding exclusive daemon.lock.
    if paths.socket_path.exists() {
        match StdUnixStream::connect(&paths.socket_path) {
            Ok(_) => return Err(DaemonStartupError::AlreadyRunning),
            Err(err)
                if err.kind() == ErrorKind::ConnectionRefused
                    || err.kind() == ErrorKind::NotFound =>
            {
                let _ = fs::remove_file(&paths.socket_path);
            }
            Err(err) => {
                // On macOS, stale unix sockets or invalid socket files can yield ECONNREFUSED or ENOTSOCK.
                tracing::warn!(error = %err, "unlinking stale socket path after failed probe");
                let _ = fs::remove_file(&paths.socket_path);
            }
        }
    }

    let listener = UnixListener::bind(&paths.socket_path)?;
    fs::set_permissions(&paths.socket_path, Permissions::from_mode(0o600))?;

    Ok(AcquiredDaemonRuntime {
        paths,
        lock_file,
        listener,
        db,
        audit,
        stash,
        recovery_report,
    })
}

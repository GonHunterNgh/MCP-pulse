use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{ErrorKind, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::Path;

use mcp_pulse_core::config::stash::Plaintext0600Stash;
use mcp_pulse_core::config::wal::{RecoveryOutcome, RecoveryReport, WalEngine};
use mcp_pulse_core::paths::AppPaths;
use mcp_pulse_core::storage::audit_log::AuditLog;
use mcp_pulse_core::storage::state_db::StateDb;
use mcp_pulse_core::CoreError;
use tokio::net::UnixListener;

#[derive(Debug)]
pub enum DaemonStartupError {
    AlreadyRunning,
    Core(CoreError),
    Io(std::io::Error),
}

impl std::fmt::Display for DaemonStartupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AlreadyRunning => write!(f, "ALREADY_RUNNING"),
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

/// Lock-then-probe startup sequence:
/// 1. `AppPaths::resolve_with_home` (repairs `0700` + TM xattr + `sun_path <= 103`)
/// 2. Exclusive `flock(daemon.lock)` (`EWOULDBLOCK` -> `AlreadyRunning`)
/// 3. `WalEngine::recover_on_startup()`
/// 4. Probe existing socket (`connect` ok -> `AlreadyRunning`; `ECONNREFUSED` -> `unlink`)
/// 5. `UnixListener::bind` + `chmod(0600)`
pub fn acquire_and_bind(home: &Path) -> Result<AcquiredDaemonRuntime, DaemonStartupError> {
    let paths = AppPaths::resolve_with_home(home)?;

    let mut lock_file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(&paths.lock_path)?;
    unsafe {
        libc::fchmod(lock_file.as_raw_fd(), 0o600);
    }

    let flock_rc = unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if flock_rc == -1 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EWOULDBLOCK) || err.raw_os_error() == Some(libc::EAGAIN)
        {
            return Err(DaemonStartupError::AlreadyRunning);
        }
        return Err(DaemonStartupError::Io(err));
    }

    let _ = lock_file.set_len(0);
    let _ = writeln!(lock_file, "{}", std::process::id());
    let _ = lock_file.flush();

    let db = StateDb::open(&paths.state_db_path)?;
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

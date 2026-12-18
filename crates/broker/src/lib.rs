pub mod auth;
pub mod child;
pub mod control;
pub mod epoch;
pub mod pool;
pub mod router;

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions, Permissions};
use std::future::Future;
use std::io::{ErrorKind, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use mcp_pulse_core::fs_sync::RotatingLogWriter;
use mcp_pulse_core::macos::code_sign::{verify_self_code_signature, verify_socket_dir_0700};
use mcp_pulse_core::macos::proc_collect::verify_pid_identity;
use mcp_pulse_core::paths::AppPaths;
use mcp_pulse_ipc::errors::{ApiError, ErrorCode};
use mcp_pulse_ipc::framing_v2::{write_chunked_message, FLAG_CONTROL};
use tokio::net::UnixListener;
use tokio::sync::{oneshot, watch};
use uuid::Uuid;

use crate::auth::{authenticate_stub_connection, read_peer_pid_best_effort};
pub use crate::child::{KeychainResolverHook, KeychainSecretResolver};
use crate::control::{run_control_task, CtlToken};
use crate::epoch::BrokerEpochFile;
use crate::router::{handle_stub_connection, run_idle_and_timeout_loop, BrokerCore};

#[derive(Debug, Clone)]
pub struct BrokerConfig {
    pub home: PathBuf,
    pub allowed_stub_exes: Vec<PathBuf>,
    pub require_proxy_argv: bool,
    pub strict_peer_auth: bool,
    pub ctl_token: Option<CtlToken>,
    pub expected_daemon_pid: Option<u32>,
    pub expected_daemon_start_abstime: Option<u64>,
    pub path_snapshot: Option<String>,
    pub default_idle_timeout: Duration,
    pub idle_check_interval: Duration,
    pub wake_timeout: Duration,
    pub client_wake_wait_timeout: Duration,
    pub upstream_init_hard_timeout: Duration,
    pub manifest_pagination_timeout: Duration,
    pub liveness_sweep_interval: Duration,
    pub default_call_timeout: Duration,
    pub progress_extend_step: Duration,
    pub max_progress_timeout: Duration,
    pub dirty_drain_normal_timeout: Duration,
    pub circuit_breaker_cooldown: Duration,
    pub soft_stdout_limit: usize,
    pub metrics_push_interval: Duration,
    pub contended_idle_release: Duration,
    pub keychain_resolver: Option<KeychainResolverHook>,
}

impl BrokerConfig {
    pub fn for_home(home: impl Into<PathBuf>) -> Self {
        Self {
            home: home.into(),
            allowed_stub_exes: Vec::new(),
            require_proxy_argv: true,
            strict_peer_auth: true,
            ctl_token: None,
            expected_daemon_pid: None,
            expected_daemon_start_abstime: None,
            path_snapshot: None,
            default_idle_timeout: Duration::from_secs(600),
            idle_check_interval: Duration::from_secs(5),
            wake_timeout: Duration::from_secs(30),
            client_wake_wait_timeout: Duration::from_secs(25),
            upstream_init_hard_timeout: Duration::from_secs(60),
            manifest_pagination_timeout: Duration::from_secs(15),
            liveness_sweep_interval: Duration::from_secs(15),
            default_call_timeout: Duration::from_secs(120),
            progress_extend_step: Duration::from_secs(60),
            max_progress_timeout: Duration::from_secs(600),
            dirty_drain_normal_timeout: Duration::from_secs(30),
            circuit_breaker_cooldown: Duration::from_secs(60),
            soft_stdout_limit: mcp_pulse_ipc::DEFAULT_MAX_MESSAGE_SIZE,
            metrics_push_interval: Duration::from_secs(2),
            contended_idle_release: Duration::from_secs(60),
            keychain_resolver: None,
        }
    }

    pub fn is_strict_peer_auth(&self) -> bool {
        #[cfg(feature = "release-codesign")]
        {
            true
        }
        #[cfg(not(feature = "release-codesign"))]
        {
            mcp_pulse_core::macos::code_sign::STRICT_PEER_AUTH_COMPILE_TIME || self.strict_peer_auth
        }
    }

    pub fn effective_allowed_stub_exes(&self) -> Vec<PathBuf> {
        let mut out = self.allowed_stub_exes.clone();
        out.push(self.home.join(".local/bin/mcp-pulse"));
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                out.push(dir.join("mcp-pulse"));
            }
        }
        #[cfg(not(feature = "release-codesign"))]
        if let Some(env_val) = std::env::var_os("MCP_PULSE_ALLOW_STUB_EXE") {
            for p in std::env::split_paths(&env_val) {
                if !p.as_os_str().is_empty() {
                    out.push(p);
                }
            }
        }
        out
    }
}

#[derive(Debug)]
pub enum BrokerError {
    AlreadyRunning,
    Core(mcp_pulse_core::CoreError),
    Io(std::io::Error),
    Other(String),
}

impl std::fmt::Display for BrokerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AlreadyRunning => write!(f, "mcp-pulse-broker is already running"),
            Self::Core(e) => write!(f, "core error: {e}"),
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::Other(s) => write!(f, "{s}"),
        }
    }
}

impl std::error::Error for BrokerError {}

impl From<mcp_pulse_core::CoreError> for BrokerError {
    fn from(e: mcp_pulse_core::CoreError) -> Self {
        Self::Core(e)
    }
}

impl From<std::io::Error> for BrokerError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

pub struct TestBrokerHandle {
    pub paths: AppPaths,
    pub broker_socket_path: PathBuf,
    pub epoch: String,
    pub core: Arc<BrokerCore>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    join: Option<tokio::task::JoinHandle<()>>,
}

impl TestBrokerHandle {
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(join) = self.join.take() {
            let _ = join.await;
        }
        let _ = fs::remove_file(&self.broker_socket_path);
    }
}

struct AcquiredBroker {
    paths: AppPaths,
    lock_file: File,
    listener: UnixListener,
    epoch: String,
    epoch_file: BrokerEpochFile,
    stderr_logger: RotatingLogWriter,
}

pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub(crate) fn sha256_hex(input: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(input.len() + 72);
    msg.extend_from_slice(input);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    #[allow(clippy::chunks_exact_to_as_chunks)]
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (i, word) in w[..16].iter_mut().enumerate() {
            *word = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = String::with_capacity(64);
    for word in h {
        out.push_str(&format!("{word:08x}"));
    }
    out
}

/// Opens `lock_path` with `O_CREAT | O_NOFOLLOW | O_CLOEXEC`, verifies `S_ISREG` and owner UID,
/// acquires non-blocking `flock(LOCK_EX | LOCK_NB)`, and verifies post-`flock` `fstat == lstat`
/// (retrying once on inode race).
fn acquire_lockfile_0600(lock_path: &Path) -> Result<File, BrokerError> {
    let expected_uid = unsafe { libc::geteuid() };
    for attempt in 0..2 {
        let mut lock_file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .mode(0o600)
            .open(lock_path)?;

        let fmeta = lock_file.metadata()?;
        if !fmeta.is_file() || fmeta.uid() != expected_uid {
            return Err(BrokerError::Other(format!(
                "unsafe lockfile type or ownership at {}",
                lock_path.display()
            )));
        }
        if unsafe { libc::fchmod(lock_file.as_raw_fd(), 0o600) } == -1 {
            return Err(BrokerError::Io(std::io::Error::last_os_error()));
        }

        let flock_rc = unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if flock_rc == -1 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EWOULDBLOCK)
                || err.raw_os_error() == Some(libc::EAGAIN)
            {
                return Err(BrokerError::AlreadyRunning);
            }
            return Err(BrokerError::Io(err));
        }

        let lmeta = fs::symlink_metadata(lock_path)?;
        let same_inode = !lmeta.file_type().is_symlink()
            && lmeta.is_file()
            && fmeta.dev() == lmeta.dev()
            && fmeta.ino() == lmeta.ino();
        if !same_inode {
            if attempt == 0 {
                drop(lock_file);
                continue;
            }
            return Err(BrokerError::Other(format!(
                "lockfile inode mismatch after flock at {}",
                lock_path.display()
            )));
        }

        let _ = lock_file.set_len(0);
        let _ = writeln!(lock_file, "{}", std::process::id());
        let _ = lock_file.flush();
        return Ok(lock_file);
    }

    Err(BrokerError::Other(format!(
        "failed to acquire lockfile at {}",
        lock_path.display()
    )))
}

fn acquire_and_bind_broker(config: &BrokerConfig) -> Result<AcquiredBroker, BrokerError> {
    verify_self_code_signature("broker")?;
    let paths = AppPaths::resolve_with_home(&config.home)?;

    let socket_dir = paths.broker_socket_path.parent().ok_or_else(|| {
        BrokerError::Other("broker_socket_path missing parent directory".to_string())
    })?;
    verify_socket_dir_0700(socket_dir)?;

    let lock_file = acquire_lockfile_0600(&paths.broker_lock_path)?;

    if paths.broker_socket_path.exists() {
        match StdUnixStream::connect(&paths.broker_socket_path) {
            Ok(_) => return Err(BrokerError::AlreadyRunning),
            Err(err)
                if err.kind() == ErrorKind::ConnectionRefused
                    || err.kind() == ErrorKind::NotFound =>
            {
                let _ = fs::remove_file(&paths.broker_socket_path);
            }
            Err(_) => {
                let _ = fs::remove_file(&paths.broker_socket_path);
            }
        }
    }

    let listener = UnixListener::bind(&paths.broker_socket_path)?;
    fs::set_permissions(&paths.broker_socket_path, Permissions::from_mode(0o600))?;

    let broker_pid = std::process::id();
    let broker_start_abstime = verify_pid_identity(broker_pid)
        .ok()
        .flatten()
        .map(|i| i.start_abstime)
        .unwrap_or(0);
    let epoch = Uuid::new_v4().to_string();
    let epoch_file = BrokerEpochFile::new(
        &paths.epochs_dir(),
        epoch.clone(),
        broker_pid,
        broker_start_abstime,
    )?;
    epoch_file.write_initial()?;

    let stderr_logger = RotatingLogWriter::new(paths.logs_dir.join("broker-stderr.log"))?;

    Ok(AcquiredBroker {
        paths,
        lock_file,
        listener,
        epoch,
        epoch_file,
        stderr_logger,
    })
}

pub fn init_broker_logging(logs_dir: &std::path::Path) -> std::io::Result<()> {
    let writer = RotatingLogWriter::new(logs_dir.join("broker.log"))?;
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .try_init();
    Ok(())
}

const PEER_REJECT_LOG_WINDOW: Duration = Duration::from_secs(60);
const PEER_REJECT_LOG_MAX_PIDS: usize = 512;

#[derive(Debug, Clone, Copy)]
struct PeerRejectLogState {
    last_logged_at: Instant,
    suppressed: u64,
}

#[derive(Debug, Default)]
struct PeerRejectLogLimiter {
    entries: HashMap<Option<u32>, PeerRejectLogState>,
}

impl PeerRejectLogLimiter {
    /// Returns `Some(suppressed_count)` when a warning should be emitted for `peer_pid`,
    /// or `None` if suppressed within the 60s per-PID window.
    fn should_log(&mut self, peer_pid: Option<u32>, now: Instant) -> Option<u64> {
        if let Some(entry) = self.entries.get_mut(&peer_pid) {
            if now.duration_since(entry.last_logged_at) < PEER_REJECT_LOG_WINDOW {
                entry.suppressed = entry.suppressed.saturating_add(1);
                return None;
            }
            let suppressed = entry.suppressed;
            entry.last_logged_at = now;
            entry.suppressed = 0;
            return Some(suppressed);
        }

        if self.entries.len() >= PEER_REJECT_LOG_MAX_PIDS {
            self.entries
                .retain(|_, v| now.duration_since(v.last_logged_at) < PEER_REJECT_LOG_WINDOW);
            if self.entries.len() >= PEER_REJECT_LOG_MAX_PIDS {
                if let Some((&oldest_key, _)) =
                    self.entries.iter().min_by_key(|(_, v)| v.last_logged_at)
                {
                    self.entries.remove(&oldest_key);
                }
            }
        }

        self.entries.insert(
            peer_pid,
            PeerRejectLogState {
                last_logged_at: now,
                suppressed: 0,
            },
        );
        Some(0)
    }
}

pub async fn run_broker(
    config: BrokerConfig,
    shutdown: impl Future<Output = ()>,
) -> Result<(), BrokerError> {
    let acquired = acquire_and_bind_broker(&config)?;
    let _ = init_broker_logging(&acquired.paths.logs_dir);
    let _lock_guard = acquired.lock_file;

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let allowed_exes = config.effective_allowed_stub_exes();
    let require_argv = config.require_proxy_argv;
    let strict_peer_auth = config.is_strict_peer_auth();
    let sock_path = acquired.paths.broker_socket_path.clone();

    let core = Arc::new(BrokerCore::new(
        config,
        acquired.paths,
        acquired.epoch,
        std::process::id(),
        acquired.epoch_file,
        acquired.stderr_logger,
        shutdown_tx.clone(),
    ));

    let ctl_task = tokio::spawn(run_control_task(Arc::clone(&core)));
    let idle_task = tokio::spawn(run_idle_and_timeout_loop(Arc::clone(&core)));

    let core_accept = Arc::clone(&core);
    let reject_log_limiter = Arc::new(Mutex::new(PeerRejectLogLimiter::default()));
    let listener = acquired.listener;
    let accept_task = tokio::spawn(async move {
        let mut s_rx = core_accept.shutdown_tx.subscribe();
        loop {
            tokio::select! {
                _ = s_rx.changed() => {
                    if *s_rx.borrow() { break; }
                }
                res = listener.accept() => {
                    match res {
                        Ok((mut stream, _)) => {
                            let core_conn = Arc::clone(&core_accept);
                            let allowed = allowed_exes.clone();
                            let limiter = Arc::clone(&reject_log_limiter);
                            tokio::spawn(async move {
                                if core_conn.drain_mode.load(Ordering::Acquire) {
                                    let err = ApiError::new(
                                        ErrorCode::ErrBrokerUnavailable,
                                        "Broker is draining for shutdown",
                                    );
                                    if let Ok(bytes) = serde_json::to_vec(&err) {
                                        let _ = write_chunked_message(
                                            &mut stream,
                                            0,
                                            FLAG_CONTROL,
                                            &bytes,
                                        )
                                        .await;
                                    }
                                    return;
                                }
                                let peer_pid = read_peer_pid_best_effort(stream.as_raw_fd());
                                match authenticate_stub_connection(
                                    &mut stream,
                                    &core_conn.budget,
                                    &allowed,
                                    require_argv,
                                    strict_peer_auth,
                                    &core_conn.epoch,
                                    &core_conn.paths,
                                ).await {
                                    Ok(auth) => {
                                        handle_stub_connection(core_conn, stream, auth).await;
                                    }
                                    Err(err) => {
                                        let suppressed = limiter
                                            .lock()
                                            .unwrap_or_else(|e| e.into_inner())
                                            .should_log(peer_pid, Instant::now());
                                        if let Some(suppressed) = suppressed {
                                            tracing::warn!(
                                                peer_pid = ?peer_pid,
                                                suppressed,
                                                error = %err,
                                                "rejected broker.sock peer"
                                            );
                                        }
                                    }
                                }
                            });
                        }
                        Err(e) => {
                            tracing::error!(error = %e, "broker.sock accept error");
                            tokio::time::sleep(Duration::from_millis(25)).await;
                        }
                    }
                }
            }
        }
    });

    tokio::select! {
        _ = shutdown => {
            let _ = shutdown_tx.send(true);
        }
        _ = shutdown_rx.changed() => {}
    }

    core.terminate_all_children().await;
    accept_task.abort();
    ctl_task.abort();
    idle_task.abort();
    let _ = fs::remove_file(&sock_path);
    Ok(())
}

pub async fn spawn_broker_for_test(config: BrokerConfig) -> Result<TestBrokerHandle, BrokerError> {
    let acquired = acquire_and_bind_broker(&config)?;
    let paths = acquired.paths.clone();
    let sock_path = paths.broker_socket_path.clone();
    let epoch = acquired.epoch.clone();

    let (ext_shutdown_tx, ext_shutdown_rx) = oneshot::channel::<()>();
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let allowed_exes = config.effective_allowed_stub_exes();
    let require_argv = config.require_proxy_argv;
    let strict_peer_auth = config.is_strict_peer_auth();

    let core = Arc::new(BrokerCore::new(
        config,
        acquired.paths,
        acquired.epoch,
        std::process::id(),
        acquired.epoch_file,
        acquired.stderr_logger,
        shutdown_tx.clone(),
    ));

    let ctl_task = tokio::spawn(run_control_task(Arc::clone(&core)));
    let idle_task = tokio::spawn(run_idle_and_timeout_loop(Arc::clone(&core)));
    let listener = acquired.listener;
    let lock_file = acquired.lock_file;

    let core_accept = Arc::clone(&core);
    let accept_task = tokio::spawn(async move {
        let mut s_rx = core_accept.shutdown_tx.subscribe();
        loop {
            tokio::select! {
                _ = s_rx.changed() => {
                    if *s_rx.borrow() { break; }
                }
                res = listener.accept() => {
                    if let Ok((mut stream, _)) = res {
                        let core_conn = Arc::clone(&core_accept);
                        let allowed = allowed_exes.clone();
                        tokio::spawn(async move {
                            if core_conn.drain_mode.load(Ordering::Acquire) {
                                let err = ApiError::new(
                                    ErrorCode::ErrBrokerUnavailable,
                                    "Broker is draining for shutdown",
                                );
                                if let Ok(bytes) = serde_json::to_vec(&err) {
                                    let _ =
                                        write_chunked_message(&mut stream, 0, FLAG_CONTROL, &bytes)
                                            .await;
                                }
                                return;
                            }
                            if let Ok(auth) = authenticate_stub_connection(
                                &mut stream,
                                &core_conn.budget,
                                &allowed,
                                require_argv,
                                strict_peer_auth,
                                &core_conn.epoch,
                                &core_conn.paths,
                            ).await {
                                handle_stub_connection(core_conn, stream, auth).await;
                            }
                        });
                    }
                }
            }
        }
    });

    let core_ret = Arc::clone(&core);
    let join = tokio::spawn(async move {
        let _lock = lock_file;
        tokio::select! {
            _ = ext_shutdown_rx => {
                let _ = shutdown_tx.send(true);
            }
            _ = shutdown_rx.changed() => {}
        }
        core.terminate_all_children().await;
        accept_task.abort();
        ctl_task.abort();
        idle_task.abort();
        let _ = accept_task.await;
        drop(_lock);
    });

    Ok(TestBrokerHandle {
        paths,
        broker_socket_path: sock_path,
        epoch,
        core: core_ret,
        shutdown_tx: Some(ext_shutdown_tx),
        join: Some(join),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sha256_hex_matches_nist_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn test_broker_lockfile_rejects_symlink() {
        let tmp = tempfile::TempDir::new().unwrap();
        let target = tmp.path().join("real.txt");
        fs::write(&target, b"keep").unwrap();
        let sym_lock = tmp.path().join("broker.lock");
        std::os::unix::fs::symlink(&target, &sym_lock).unwrap();

        let err = acquire_lockfile_0600(&sym_lock).unwrap_err();
        assert!(matches!(err, BrokerError::Io(_)));
        assert_eq!(fs::read_to_string(&target).unwrap(), "keep");
    }

    #[test]
    fn test_peer_reject_log_limiter_rate_limits_and_bounds_pids() {
        let mut limiter = PeerRejectLogLimiter::default();
        let t0 = Instant::now();

        assert_eq!(limiter.should_log(Some(4242), t0), Some(0));
        assert_eq!(
            limiter.should_log(Some(4242), t0 + Duration::from_secs(1)),
            None
        );
        assert_eq!(
            limiter.should_log(Some(4242), t0 + Duration::from_secs(30)),
            None
        );
        assert_eq!(
            limiter.should_log(Some(4242), t0 + PEER_REJECT_LOG_WINDOW),
            Some(2)
        );
        assert_eq!(
            limiter.should_log(
                Some(4242),
                t0 + PEER_REJECT_LOG_WINDOW + Duration::from_secs(1)
            ),
            None
        );

        for pid in 1..=(PEER_REJECT_LOG_MAX_PIDS as u32 + 32) {
            let _ = limiter.should_log(Some(pid), t0 + Duration::from_millis(u64::from(pid)));
        }
        assert!(limiter.entries.len() <= PEER_REJECT_LOG_MAX_PIDS);
    }
}

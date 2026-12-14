pub mod auth;
pub mod child;
pub mod control;
pub mod epoch;
pub mod pool;
pub mod router;

use std::fs::{self, File, OpenOptions, Permissions};
use std::future::Future;
use std::io::{ErrorKind, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use mcp_pulse_core::fs_sync::RotatingLogWriter;
use mcp_pulse_core::macos::proc_collect::verify_pid_identity;
use mcp_pulse_core::paths::AppPaths;
use mcp_pulse_ipc::errors::{ApiError, ErrorCode};
use mcp_pulse_ipc::framing_v2::{write_chunked_message, FLAG_CONTROL};
use tokio::net::UnixListener;
use tokio::sync::{oneshot, watch};
use uuid::Uuid;

use crate::auth::authenticate_stub_connection;
use crate::control::run_control_task;
use crate::epoch::BrokerEpochFile;
use crate::router::{handle_stub_connection, run_idle_and_timeout_loop, BrokerCore};

#[derive(Debug, Clone)]
pub struct BrokerConfig {
    pub home: PathBuf,
    pub allowed_stub_exes: Vec<PathBuf>,
    pub require_proxy_argv: bool,
    pub default_idle_timeout: Duration,
    pub idle_check_interval: Duration,
    pub wake_timeout: Duration,
    pub default_call_timeout: Duration,
    pub progress_extend_step: Duration,
    pub max_progress_timeout: Duration,
    pub dirty_drain_normal_timeout: Duration,
    pub circuit_breaker_cooldown: Duration,
    pub soft_stdout_limit: usize,
    pub metrics_push_interval: Duration,
    pub contended_idle_release: Duration,
}

impl BrokerConfig {
    pub fn for_home(home: impl Into<PathBuf>) -> Self {
        Self {
            home: home.into(),
            allowed_stub_exes: Vec::new(),
            require_proxy_argv: true,
            default_idle_timeout: Duration::from_secs(600),
            idle_check_interval: Duration::from_secs(5),
            wake_timeout: Duration::from_secs(30),
            default_call_timeout: Duration::from_secs(120),
            progress_extend_step: Duration::from_secs(60),
            max_progress_timeout: Duration::from_secs(600),
            dirty_drain_normal_timeout: Duration::from_secs(30),
            circuit_breaker_cooldown: Duration::from_secs(60),
            soft_stdout_limit: mcp_pulse_ipc::DEFAULT_MAX_MESSAGE_SIZE,
            metrics_push_interval: Duration::from_secs(2),
            contended_idle_release: Duration::from_secs(60),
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

fn acquire_and_bind_broker(config: &BrokerConfig) -> Result<AcquiredBroker, BrokerError> {
    let paths = AppPaths::resolve_with_home(&config.home)?;

    let mut lock_file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(&paths.broker_lock_path)?;
    unsafe {
        libc::fchmod(lock_file.as_raw_fd(), 0o600);
    }

    let flock_rc = unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if flock_rc == -1 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EWOULDBLOCK) || err.raw_os_error() == Some(libc::EAGAIN)
        {
            return Err(BrokerError::AlreadyRunning);
        }
        return Err(BrokerError::Io(err));
    }

    let _ = lock_file.set_len(0);
    let _ = writeln!(lock_file, "{}", std::process::id());
    let _ = lock_file.flush();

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
                                match authenticate_stub_connection(
                                    &mut stream,
                                    &core_conn.budget,
                                    &allowed,
                                    require_argv,
                                    &core_conn.epoch,
                                    &core_conn.paths,
                                ).await {
                                    Ok(auth) => {
                                        handle_stub_connection(core_conn, stream, auth).await;
                                    }
                                    Err(err) => {
                                        tracing::warn!(error = %err, "rejected broker.sock peer");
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
    });

    Ok(TestBrokerHandle {
        paths,
        broker_socket_path: sock_path,
        epoch,
        shutdown_tx: Some(ext_shutdown_tx),
        join: Some(join),
    })
}

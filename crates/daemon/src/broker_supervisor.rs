use std::collections::{HashMap, HashSet};
use std::fs::{self, File, Permissions};
use std::io::{self, ErrorKind, Read};
use std::mem::size_of;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::{Path, PathBuf};
use std::process::Child;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use mcp_pulse_core::config::wrap::check_kill_switch_file;
use mcp_pulse_core::macos::code_sign::{
    read_proc_start_abstime, verify_peer_audit_token_strict, verify_socket_dir_0700, PeerAuditToken,
};
use mcp_pulse_core::macos::proc_collect::{
    collect_all_processes, collect_descendants_via_proc_listchildpids, kill_pgid_and_descendants,
    verify_pid_identity, RawProcess,
};
use mcp_pulse_core::macos::spawn::{spawn_clean, CleanSpawnSpec, CleanStdio};
use mcp_pulse_core::model::classifier::{
    is_mcp_pulse_self, is_persistent_chromium, is_reapable_mcp_fingerprint, is_system_process,
};
use mcp_pulse_core::model::fingerprint::{compute_logical_fingerprint, load_or_create_salt};
use mcp_pulse_core::paths::{AppPaths, MAX_SUN_PATH_BYTES};
use mcp_pulse_core::policy::denylist::is_protected_ai_host_fields;
use mcp_pulse_core::policy::killer::execute_leaf_first_kill;
use mcp_pulse_core::policy::path_probe::build_deterministic_macos_path;
use mcp_pulse_core::storage::hmac::hmac_domain_parts;
use mcp_pulse_core::storage::state_db::StateDb;
use mcp_pulse_ipc::broker_protocol::{
    BrokerControlCommand, BrokerControlReply, BrokerPoolStatsDto, BrokerReport,
};
use mcp_pulse_ipc::errors::{ApiError, ErrorCode};
use mcp_pulse_ipc::framing_v2::{
    read_chunked_message, write_chunked_message, GlobalByteBudget, DEFAULT_MAX_MESSAGE_SIZE,
    FLAG_CONTROL, GLOBAL_BROKER_BUDGET_BYTES, STREAM_FIN_TIMEOUT_SECS,
};
use secrecy::ExposeSecret;
use serde::{Deserialize, Serialize};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{mpsc, oneshot};

use crate::actor::{DaemonConfig, InternalMsg};

const SOL_LOCAL: libc::c_int = 0;
const LOCAL_PEERPID: libc::c_int = 0x002;
const LOCAL_PEERTOKEN: libc::c_int = 0x006;
const CTL_DOMAIN_DAEMON: &[u8] = b"mcpp.v5.ctl.daemon\0";
const CTL_DOMAIN_BROKER: &[u8] = b"mcpp.v5.ctl.broker\0";
const CTL_AUTH_TIMEOUT: Duration = Duration::from_secs(5);
const ZOMBIE_AUDIT_INTERVAL: Duration = Duration::from_secs(60);
const DRAIN_FORCE_KILL_TIMEOUT: Duration = Duration::from_secs(35);

#[derive(Clone, PartialEq, Eq)]
struct CtlToken([u8; 32]);

impl Drop for CtlToken {
    fn drop(&mut self) {
        for b in &mut self.0 {
            unsafe {
                std::ptr::write_volatile(b, 0);
            }
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
struct CtlAuthInit {
    broker_nonce: String,
    broker_pid: u32,
    #[allow(dead_code)]
    broker_epoch: String,
}

#[derive(Debug, Clone, Serialize)]
struct CtlAuthResponse {
    daemon_nonce: String,
    daemon_mac: String,
}

#[derive(Debug, Clone, Deserialize)]
struct CtlAuthConfirm {
    broker_mac: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BrokerEpochRecord {
    pub epoch: String,
    pub broker_pid: u32,
    pub broker_start_abstime: u64,
    #[serde(default)]
    pub expected_servers: Vec<ExpectedServerRecord>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ExpectedServerRecord {
    pub server_id: String,
    pub exe_path: String,
    pub logical_fingerprint: String,
}

#[derive(Clone)]
pub struct BrokerSupervisorHandle {
    cmd_tx: mpsc::UnboundedSender<SupervisorCmd>,
}

enum SupervisorCmd {
    SendControl {
        cmd: BrokerControlCommand,
        reply_tx: oneshot::Sender<Result<BrokerControlReply, ApiError>>,
    },
    Shutdown(oneshot::Sender<()>),
    KillSwitchChanged(bool),
}

impl BrokerSupervisorHandle {
    pub fn disconnected() -> Self {
        let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<SupervisorCmd>();
        tokio::spawn(async move {
            while let Some(msg) = cmd_rx.recv().await {
                match msg {
                    SupervisorCmd::SendControl { reply_tx, .. } => {
                        let _ = reply_tx.send(Err(ApiError::new(
                            ErrorCode::ErrDaemonDown,
                            "broker supervisor is disabled",
                        )));
                    }
                    SupervisorCmd::Shutdown(done) => {
                        let _ = done.send(());
                        break;
                    }
                    SupervisorCmd::KillSwitchChanged(_) => {}
                }
            }
        });
        Self { cmd_tx }
    }

    #[doc(hidden)]
    pub fn mock_for_test<F>(handler: F) -> Self
    where
        F: Fn(BrokerControlCommand) -> Result<BrokerControlReply, Box<ApiError>> + Send + 'static,
    {
        let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<SupervisorCmd>();
        let handler = std::sync::Arc::new(std::sync::Mutex::new(handler));
        tokio::spawn(async move {
            while let Some(msg) = cmd_rx.recv().await {
                match msg {
                    SupervisorCmd::SendControl { cmd, reply_tx } => {
                        let handler = std::sync::Arc::clone(&handler);
                        tokio::spawn(async move {
                            let res = tokio::task::spawn_blocking(move || {
                                let guard = handler
                                    .lock()
                                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                                let outcome =
                                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                        (guard)(cmd)
                                    }));
                                drop(guard);
                                match outcome {
                                    Ok(res) => res,
                                    Err(_) => Err(Box::new(ApiError::new(
                                        ErrorCode::ErrInternal,
                                        "mock broker handler panicked",
                                    ))),
                                }
                            })
                            .await
                            .unwrap_or_else(|e| {
                                Err(Box::new(ApiError::new(
                                    ErrorCode::ErrInternal,
                                    format!("mock broker worker failed: {e}"),
                                )))
                            });
                            let _ = reply_tx.send(res.map_err(|e| *e));
                        });
                    }
                    SupervisorCmd::Shutdown(done) => {
                        let _ = done.send(());
                        break;
                    }
                    SupervisorCmd::KillSwitchChanged(_) => {}
                }
            }
        });
        Self { cmd_tx }
    }

    #[allow(clippy::result_large_err)]
    pub async fn send_control(
        &self,
        cmd: BrokerControlCommand,
    ) -> Result<BrokerControlReply, ApiError> {
        self.send_control_with_timeout(cmd, Duration::from_secs(2))
            .await
    }

    #[allow(clippy::result_large_err)]
    pub async fn send_control_with_timeout(
        &self,
        cmd: BrokerControlCommand,
        timeout: Duration,
    ) -> Result<BrokerControlReply, ApiError> {
        let (tx, rx) = oneshot::channel();
        if self
            .cmd_tx
            .send(SupervisorCmd::SendControl { cmd, reply_tx: tx })
            .is_err()
        {
            return Err(ApiError::new(
                ErrorCode::ErrDaemonDown,
                "broker supervisor offline",
            ));
        }
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(res)) => res,
            Ok(Err(_)) => Err(ApiError::new(
                ErrorCode::ErrDaemonDown,
                "broker control reply dropped",
            )),
            Err(_) => Err(ApiError::new(
                ErrorCode::ErrDaemonDown,
                "broker control reply timed out",
            )),
        }
    }

    pub fn trigger_invalidate(&self, server_id: String, config_version: u64) {
        let handle = self.clone();
        tokio::spawn(async move {
            let _ = handle
                .send_control(BrokerControlCommand::InvalidateConfig {
                    server_id,
                    config_version,
                })
                .await;
        });
    }

    pub async fn shutdown(&self) {
        let (tx, rx) = oneshot::channel();
        if self.cmd_tx.send(SupervisorCmd::Shutdown(tx)).is_ok() {
            let _ =
                tokio::time::timeout(DRAIN_FORCE_KILL_TIMEOUT + Duration::from_secs(2), rx).await;
        }
    }
}

pub fn resolve_binary_for_daemon(
    home: &Path,
    explicit: Option<&Path>,
    name: &str,
) -> Option<PathBuf> {
    if let Some(p) = explicit {
        if p.is_file() {
            return Some(p.to_path_buf());
        }
    }
    let env_key = match name {
        "mcp-pulse-broker" => "MCP_PULSE_BROKER_BIN",
        "mcp-pulse" => "MCP_PULSE_BIN",
        _ => "",
    };
    if !env_key.is_empty() {
        if let Some(val) = std::env::var_os(env_key).filter(|v| !v.is_empty()) {
            let p = PathBuf::from(val);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        for ancestor in exe.ancestors().skip(1).take(6) {
            let cand = ancestor.join(name);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    let local = home.join(".local/bin").join(name);
    if local.is_file() {
        return Some(local);
    }
    if let Some(path_env) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_env) {
            let cand = dir.join(name);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

pub fn bind_broker_ctl_listener(paths: &AppPaths) -> io::Result<UnixListener> {
    let sock = &paths.broker_ctl_socket_path;
    let sock_len = sock.as_os_str().as_encoded_bytes().len();
    if sock_len > MAX_SUN_PATH_BYTES {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("broker-ctl.sock exceeds {MAX_SUN_PATH_BYTES} bytes: {sock_len}"),
        ));
    }
    if let Some(parent) = sock.parent() {
        fs::create_dir_all(parent)?;
        fs::set_permissions(parent, Permissions::from_mode(0o700))?;
        verify_socket_dir_0700(parent).map_err(|e| io::Error::other(e.to_string()))?;
    }
    if sock.exists() {
        match StdUnixStream::connect(sock) {
            Ok(_) => {
                // Previous socket already handled by startup lock; replace only if stale.
                let _ = fs::remove_file(sock);
            }
            Err(_) => {
                let _ = fs::remove_file(sock);
            }
        }
    }
    let listener = UnixListener::bind(sock)?;
    fs::set_permissions(sock, Permissions::from_mode(0o600))?;
    Ok(listener)
}

/// Scans `epochs/broker-epoch-*.json` and reaps orphaned upstream MCP trees whose broker
/// epoch is stale (daemon startup VF6 + broker respawn RC1 + 60s fallback audit M4).
/// Kills ONLY processes matching:
/// - primary: `(MCP_PULSE_BROKER_EPOCH == epoch)` AND `(reapable MCP fingerprint OR expected server, never AI hosts / persistent Chrome)`
/// - fallback: `(logical_fingerprint matches expected server)` AND `(start_abstime >= broker_start_abstime)` AND `(ppid == 1)`
///
/// Removes each processed epoch file ONLY AFTER reaping completes.
pub fn reap_stale_broker_epochs(paths: &AppPaths, skip_live_broker: Option<(u32, u64)>) -> usize {
    let epochs_dir = paths.epochs_dir();
    let Ok(entries) = fs::read_dir(&epochs_dir) else {
        return 0;
    };

    let mut epoch_files: Vec<(PathBuf, BrokerEpochRecord)> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if !name.starts_with("broker-epoch-") || !name.ends_with(".json") {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        let Ok(bytes) = fs::read(&path) else {
            continue;
        };
        let Ok(rec) = serde_json::from_slice::<BrokerEpochRecord>(&bytes) else {
            let _ = fs::remove_file(&path);
            continue;
        };
        if skip_live_broker == Some((rec.broker_pid, rec.broker_start_abstime)) {
            continue;
        }
        epoch_files.push((path, rec));
    }

    if epoch_files.is_empty() {
        return 0;
    }

    // If an old broker from a prior daemon run is somehow still alive, stop it first.
    for (_, rec) in &epoch_files {
        if rec.broker_pid > 1 && rec.broker_pid != std::process::id() {
            if let Ok(Some(ident)) = verify_pid_identity(rec.broker_pid) {
                if ident.start_abstime == rec.broker_start_abstime
                    && ident.exe_path.contains("mcp-pulse-broker")
                {
                    let _ = execute_leaf_first_kill(&[ident], false, false);
                }
            }
        }
    }

    let procs = collect_all_processes().unwrap_or_default();
    let proc_by_pid: HashMap<u32, &RawProcess> = procs.iter().map(|p| (p.pid, p)).collect();
    let salt = load_or_create_salt(&paths.salt_path).unwrap_or([0u8; 32]);
    let self_uid = unsafe { libc::getuid() };
    let mut total_reaped = 0usize;

    for (path, rec) in epoch_files {
        let expected_fps: HashSet<&str> = rec
            .expected_servers
            .iter()
            .map(|s| s.logical_fingerprint.as_str())
            .collect();

        let mut target_pids = Vec::new();
        for proc in &procs {
            if !is_safe_reap_candidate(proc, self_uid) {
                continue;
            }

            let proc_epoch = proc
                .env_pairs_redacted_handle
                .iter()
                .find(|(k, _)| k == "MCP_PULSE_BROKER_EPOCH")
                .map(|(_, v)| v.expose_secret());
            let exe_real = fs::canonicalize(&proc.exe_path)
                .unwrap_or_else(|_| PathBuf::from(&proc.exe_path))
                .to_string_lossy()
                .into_owned();
            let proc_fp = if proc_epoch == Some(rec.epoch.as_str())
                || (proc.ppid == 1 && proc.start_abstime >= rec.broker_start_abstime)
            {
                Some(compute_logical_fingerprint(
                    &exe_real,
                    &proc.args,
                    &proc.env_pairs_redacted_handle,
                    &salt,
                ))
            } else {
                None
            };

            let primary_match = proc_epoch == Some(rec.epoch.as_str())
                && (proc_fp
                    .as_deref()
                    .is_some_and(|fp| expected_fps.contains(fp))
                    || is_reapable_mcp_fingerprint(proc));

            let fallback_match = proc.ppid == 1
                && proc.start_abstime >= rec.broker_start_abstime
                && proc_fp
                    .as_deref()
                    .is_some_and(|fp| expected_fps.contains(fp));

            if primary_match || fallback_match {
                target_pids.push(proc.pid);
            }
        }

        let mut all_pids = HashSet::new();
        for pid in target_pids {
            all_pids.insert(pid);
            for desc in collect_descendants_via_proc_listchildpids(pid) {
                if let Some(desc_proc) = proc_by_pid.get(&desc) {
                    if is_safe_reap_descendant(desc_proc, self_uid) {
                        all_pids.insert(desc);
                    }
                }
            }
        }

        let mut identities = Vec::new();
        for pid in all_pids {
            if let Ok(Some(ident)) = verify_pid_identity(pid) {
                identities.push(ident);
            }
        }
        if !identities.is_empty() {
            let report = execute_leaf_first_kill(&identities, false, false);
            total_reaped += report.killed_pids.len();
        }

        let _ = fs::remove_file(&path);
    }

    total_reaped
}

pub fn spawn_broker_supervisor(
    config: DaemonConfig,
    paths: AppPaths,
    internal_tx: mpsc::UnboundedSender<InternalMsg>,
) -> io::Result<BrokerSupervisorHandle> {
    let listener = bind_broker_ctl_listener(&paths)?;
    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel::<SupervisorCmd>();

    // Monitor ~/.config/mcp-pulse/disable-v2 kill-switch file -> auto-unwrap_all.
    let ks_paths = paths.clone();
    let ks_tx = internal_tx.clone();
    let ks_sup_tx = cmd_tx.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut was_active = false;
        loop {
            tick.tick().await;
            let active = check_kill_switch_file(&ks_paths);
            if active && !was_active {
                let _ = ks_tx.send(InternalMsg::DisableV2Detected);
                let _ = ks_sup_tx.send(SupervisorCmd::KillSwitchChanged(true));
            } else if !active && was_active {
                let _ = ks_tx.send(InternalMsg::DisableV2Cleared);
                let _ = ks_sup_tx.send(SupervisorCmd::KillSwitchChanged(false));
            }
            was_active = active;
        }
    });

    tokio::spawn(supervisor_loop(
        config,
        paths,
        listener,
        internal_tx,
        cmd_rx,
    ));
    Ok(BrokerSupervisorHandle { cmd_tx })
}

struct ActiveControlConn {
    id: u64,
    tx: mpsc::UnboundedSender<(
        BrokerControlCommand,
        oneshot::Sender<Result<BrokerControlReply, ApiError>>,
    )>,
    writer_task: tokio::task::JoinHandle<()>,
    reader_task: tokio::task::JoinHandle<()>,
}

fn generate_random_bytes<const N: usize>() -> io::Result<[u8; N]> {
    let mut f = File::open("/dev/urandom")?;
    let mut buf = [0u8; N];
    f.read_exact(&mut buf)?;
    Ok(buf)
}

fn initial_path_snapshot(home: &Path, db_path: &Path) -> String {
    if let Ok(db) = StateDb::open_readonly(db_path) {
        if let Ok(Some(raw)) = db.get_daemon_meta("user_path_snapshot") {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) {
                if let Some(entries) = val.get("entries").and_then(|v| v.as_array()) {
                    let joined: Vec<&str> = entries.iter().filter_map(|e| e.as_str()).collect();
                    if !joined.is_empty() {
                        return joined.join(":");
                    }
                }
            }
        }
    }
    build_deterministic_macos_path(home).joined_path()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn spawn_broker_with_ctl_token(
    bin: &Path,
    config: &DaemonConfig,
    proxy_bin: Option<&Path>,
    path_snapshot: &str,
) -> io::Result<(Child, CtlToken, u64)> {
    let token_bytes: [u8; 32] = generate_random_bytes()?;
    let ctl_token = CtlToken(token_bytes);

    let mut fds = [0 as libc::c_int; 2];
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    unsafe {
        let _ = libc::fcntl(fds[0], libc::F_SETFD, libc::FD_CLOEXEC);
        let _ = libc::fcntl(fds[1], libc::F_SETFD, libc::FD_CLOEXEC);
    }
    let read_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let write_raw = fds[1];

    let mut written = 0usize;
    while written < ctl_token.0.len() {
        let n = unsafe {
            libc::write(
                write_raw,
                ctl_token.0[written..].as_ptr() as *const libc::c_void,
                ctl_token.0.len() - written,
            )
        };
        if n > 0 {
            written += n as usize;
        } else if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == ErrorKind::Interrupted {
                continue;
            }
            unsafe {
                libc::close(write_raw);
            }
            return Err(err);
        } else {
            unsafe {
                libc::close(write_raw);
            }
            return Err(io::Error::new(
                ErrorKind::WriteZero,
                "failed writing ctl_token to pipe",
            ));
        }
    }
    unsafe {
        libc::close(write_raw);
    }

    let self_pid = std::process::id();
    let self_abstime = read_proc_start_abstime(self_pid).unwrap_or(0);
    let home_str = config.home.to_string_lossy().into_owned();
    let mut args = vec![
        "--home".to_string(),
        home_str.clone(),
        "--ctl-token-fd".to_string(),
        "3".to_string(),
        "--daemon-pid".to_string(),
        self_pid.to_string(),
        "--daemon-start-abstime".to_string(),
        self_abstime.to_string(),
        "--path-snapshot".to_string(),
        path_snapshot.to_string(),
    ];
    if let Some(pbin) = proxy_bin {
        args.push("--allow-stub-exe".to_string());
        args.push(pbin.to_string_lossy().into_owned());
    }

    let mut env = vec![
        ("HOME".to_string(), home_str.clone()),
        ("MCP_PULSE_HOME".to_string(), home_str),
    ];
    if let Some(tmpdir) = std::env::var_os("TMPDIR").filter(|v| !v.is_empty()) {
        env.push(("TMPDIR".to_string(), tmpdir.to_string_lossy().into_owned()));
    }
    #[cfg(not(feature = "release-codesign"))]
    if let Some(allow_stubs) =
        std::env::var_os("MCP_PULSE_ALLOW_STUB_EXE").filter(|v| !v.is_empty())
    {
        env.push((
            "MCP_PULSE_ALLOW_STUB_EXE".to_string(),
            allow_stubs.to_string_lossy().into_owned(),
        ));
    }

    let spec = CleanSpawnSpec {
        program: bin.to_path_buf(),
        args,
        cwd: None,
        env,
        clear_env: true,
        path_env: Some(path_snapshot.to_string()),
        stdin: CleanStdio::Null,
        stdout: CleanStdio::Null,
        stderr: CleanStdio::Null,
        new_process_group: true,
    };

    let child = spawn_clean(&spec, &[(read_fd.as_raw_fd(), 3)])?;
    drop(read_fd);
    let abstime = read_proc_start_abstime(child.id()).unwrap_or(0);
    Ok((child, ctl_token, abstime))
}

async fn supervisor_loop(
    config: DaemonConfig,
    paths: AppPaths,
    listener: UnixListener,
    internal_tx: mpsc::UnboundedSender<InternalMsg>,
    mut cmd_rx: mpsc::UnboundedReceiver<SupervisorCmd>,
) {
    // Reap stale broker epochs on daemon startup (VF6).
    let reap_paths = paths.clone();
    let _ = tokio::task::spawn_blocking(move || reap_stale_broker_epochs(&reap_paths, None)).await;

    let broker_bin = resolve_binary_for_daemon(
        &config.home,
        config.broker_bin.as_deref(),
        "mcp-pulse-broker",
    );
    let proxy_bin =
        resolve_binary_for_daemon(&config.home, config.proxy_bin.as_deref(), "mcp-pulse");
    let strict_peer_auth = config.is_strict_peer_auth();

    let mut latest_path_snapshot = initial_path_snapshot(&config.home, &paths.state_db_path);
    let mut post_wake_grace_until_uptime: Option<u64> = None;
    let mut backoff_ms: u64 = 50;
    let mut shutting_down = false;
    let mut next_conn_id: u64 = 1;
    let mut skip_first_respawn_reap = true;

    let (auth_tx, mut auth_rx) = mpsc::unbounded_channel::<(UnixStream, CtlAuthInit)>();
    let (conn_closed_tx, mut conn_closed_rx) = mpsc::unbounded_channel::<u64>();

    loop {
        if shutting_down {
            break;
        }

        let mut child: Option<Child> = None;
        let mut expected_pid: Option<u32> = None;
        let mut expected_abstime: Option<u64> = None;
        let mut current_ctl_token: Option<Arc<CtlToken>> = None;
        let mut active_conn: Option<ActiveControlConn> = None;

        if config.enable_broker && !check_kill_switch_file(&paths) {
            if let Some(ref bin) = broker_bin {
                if skip_first_respawn_reap {
                    skip_first_respawn_reap = false;
                } else {
                    // Reap stale epochs before EVERY broker respawn (RC1).
                    let rp = paths.clone();
                    let _ =
                        tokio::task::spawn_blocking(move || reap_stale_broker_epochs(&rp, None))
                            .await;
                }

                // Avoid spawning a broker if Shutdown arrived during startup epoch reaping.
                while let Ok(pending_cmd) = cmd_rx.try_recv() {
                    match pending_cmd {
                        SupervisorCmd::Shutdown(done) => {
                            let _ = fs::remove_file(&paths.broker_ctl_socket_path);
                            let _ = done.send(());
                            return;
                        }
                        SupervisorCmd::SendControl { cmd, reply_tx } => match cmd {
                            BrokerControlCommand::UpdatePathSnapshot { path_env } => {
                                latest_path_snapshot = path_env;
                                let _ = reply_tx.send(Ok(BrokerControlReply::Ack {
                                    config_version: None,
                                }));
                            }
                            BrokerControlCommand::SetPostWakeGrace {
                                grace_until_uptime_secs,
                            } => {
                                post_wake_grace_until_uptime = Some(grace_until_uptime_secs);
                                let _ = reply_tx.send(Ok(BrokerControlReply::Ack {
                                    config_version: None,
                                }));
                            }
                            _ => {
                                let _ = reply_tx.send(Err(ApiError::new(
                                    ErrorCode::ErrDaemonDown,
                                    "mcp-pulse-broker is starting",
                                )));
                            }
                        },
                        SupervisorCmd::KillSwitchChanged(_) => {}
                    }
                }

                match spawn_broker_with_ctl_token(
                    bin,
                    &config,
                    proxy_bin.as_deref(),
                    &latest_path_snapshot,
                ) {
                    Ok((c, tok, abs)) => {
                        expected_pid = Some(c.id());
                        expected_abstime = (abs > 0).then_some(abs);
                        current_ctl_token = Some(Arc::new(tok));
                        child = Some(c);
                        tracing::info!(pid = ?expected_pid, "spawned supervised mcp-pulse-broker via spawn_clean + fd 3 ctl_token");
                    }
                    Err(e) => {
                        tracing::error!(error = %e, "failed to spawn mcp-pulse-broker");
                    }
                }
            }
        }

        let spawned_at = Instant::now();
        let mut audit_tick = tokio::time::interval(ZOMBIE_AUDIT_INTERVAL);
        audit_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut child_poll = tokio::time::interval(Duration::from_millis(250));
        child_poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut respawn_at: Option<Instant> =
            if config.enable_broker && child.is_none() && !check_kill_switch_file(&paths) {
                Some(Instant::now() + Duration::from_millis(backoff_ms))
            } else {
                None
            };

        loop {
            let sleep_until =
                respawn_at.unwrap_or_else(|| Instant::now() + Duration::from_secs(3600));
            tokio::select! {
                _ = audit_tick.tick() => {
                    if active_conn.is_none() {
                        // M4 fallback zombie audit every 60s while broker is down.
                        let rp = paths.clone();
                        let _ = tokio::task::spawn_blocking(move || reap_stale_broker_epochs(&rp, None)).await;
                    }
                }
                _ = tokio::time::sleep_until(tokio::time::Instant::from_std(sleep_until)), if respawn_at.is_some() => {
                    break;
                }
                accept_res = listener.accept() => {
                    match accept_res {
                        Ok((mut stream, _)) => {
                            let allow_mock_ctl = {
                                #[cfg(feature = "release-codesign")]
                                {
                                    false
                                }
                                #[cfg(not(feature = "release-codesign"))]
                                {
                                    !config.enable_broker && !strict_peer_auth
                                }
                            };
                            if let Some(ctl_tok) = current_ctl_token.clone() {
                                let exp_pid = expected_pid;
                                let exp_abs = expected_abstime;
                                let tx = auth_tx.clone();
                                tokio::spawn(async move {
                                    let budget = GlobalByteBudget::new(GLOBAL_BROKER_BUDGET_BYTES);
                                    match authenticate_ctl_peer(
                                        &mut stream,
                                        &ctl_tok,
                                        &budget,
                                        exp_pid,
                                        exp_abs,
                                        strict_peer_auth,
                                    )
                                    .await
                                    {
                                        Ok(init) => {
                                            let _ = tx.send((stream, init));
                                        }
                                        Err(err) => {
                                            tracing::warn!(error = %err, "rejected unauthorized peer on broker-ctl.sock");
                                        }
                                    }
                                });
                            } else if allow_mock_ctl {
                                match read_ctl_peer_token_and_pid(&stream) {
                                    Ok((peer_pid, _)) => {
                                        let _ = auth_tx.send((
                                            stream,
                                            CtlAuthInit {
                                                broker_nonce: String::new(),
                                                broker_pid: peer_pid,
                                                broker_epoch: String::new(),
                                            },
                                        ));
                                    }
                                    Err(err) => {
                                        tracing::warn!(error = %err, "rejected unauthorized mock peer on broker-ctl.sock");
                                    }
                                }
                            } else {
                                tracing::warn!("rejected broker-ctl.sock peer without active ctl_token");
                                continue;
                            }
                        }
                        Err(e) => {
                            tracing::error!(error = %e, "broker-ctl.sock accept error");
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                }
                Some((stream, init)) = auth_rx.recv() => {
                    if expected_pid.is_some_and(|p| p != init.broker_pid) {
                        tracing::warn!(
                            expected_pid = ?expected_pid,
                            actual_pid = init.broker_pid,
                            "ignoring stale broker-ctl connection after respawn"
                        );
                        continue;
                    }
                    if let Some(prev) = active_conn.take() {
                        prev.writer_task.abort();
                        prev.reader_task.abort();
                    }
                    let cid = next_conn_id;
                    next_conn_id = next_conn_id.saturating_add(1);
                    let conn = attach_control_conn(
                        cid,
                        stream,
                        expected_pid,
                        internal_tx.clone(),
                        conn_closed_tx.clone(),
                    );
                    if let Some(grace_until) = post_wake_grace_until_uptime {
                        let (ack_tx, _ack_rx) = oneshot::channel();
                        let _ = conn.tx.send((
                            BrokerControlCommand::SetPostWakeGrace {
                                grace_until_uptime_secs: grace_until,
                            },
                            ack_tx,
                        ));
                    }
                    active_conn = Some(conn);
                    let _ = internal_tx.send(InternalMsg::BrokerStatsUpdated {
                        alive: true,
                        pid: expected_pid,
                        stats: None,
                    });
                }
                Some(closed_id) = conn_closed_rx.recv() => {
                    if active_conn.as_ref().is_some_and(|c| c.id == closed_id) {
                        if let Some(prev) = active_conn.take() {
                            prev.writer_task.abort();
                            prev.reader_task.abort();
                        }
                        tracing::warn!(conn_id = closed_id, "broker-ctl connection closed; reset active_conn");
                        let _ = internal_tx.send(InternalMsg::BrokerStatsUpdated {
                            alive: false,
                            pid: expected_pid,
                            stats: None,
                        });
                        child_poll.reset_immediately();
                    }
                }
                _ = child_poll.tick(), if child.is_some() => {
                    let exited = match child.as_mut() {
                        Some(c) => match c.try_wait() {
                            Ok(Some(st)) => Some(Ok(st)),
                            Ok(None) => None,
                            Err(e) => Some(Err(e)),
                        },
                        None => None,
                    };
                    if let Some(status) = exited {
                        tracing::warn!(pid = ?expected_pid, status = ?status, "supervised mcp-pulse-broker exited");
                        child = None;
                        expected_pid = None;
                        expected_abstime = None;
                        current_ctl_token = None;
                        if let Some(prev) = active_conn.take() {
                            prev.writer_task.abort();
                            prev.reader_task.abort();
                        }
                        let _ = internal_tx.send(InternalMsg::BrokerStatsUpdated {
                            alive: false,
                            pid: None,
                            stats: Some(BrokerPoolStatsDto::default()),
                        });
                        if spawned_at.elapsed() > Duration::from_secs(5) {
                            backoff_ms = 50;
                        } else {
                            backoff_ms = (backoff_ms * 2).min(2000);
                        }
                        if shutting_down {
                            return;
                        }
                        respawn_at = if !check_kill_switch_file(&paths) {
                            Some(Instant::now() + Duration::from_millis(backoff_ms))
                        } else {
                            None
                        };
                    }
                }
                maybe_cmd = cmd_rx.recv() => {
                    let Some(cmd) = maybe_cmd else {
                        shutting_down = true;
                        if let Some(mut c) = child.take() {
                            let pid = c.id();
                            kill_pgid_and_descendants(pid);
                            let _ = c.kill();
                            let _ = c.wait();
                        }
                        break;
                    };
                    match cmd {
                        SupervisorCmd::SendControl { cmd, reply_tx } => {
                            match &cmd {
                                BrokerControlCommand::UpdatePathSnapshot { path_env } => {
                                    latest_path_snapshot = path_env.clone();
                                }
                                BrokerControlCommand::SetPostWakeGrace {
                                    grace_until_uptime_secs,
                                } => {
                                    post_wake_grace_until_uptime = Some(*grace_until_uptime_secs);
                                }
                                _ => {}
                            }
                            if let Some(ref conn) = active_conn {
                                if conn.tx.send((cmd, reply_tx)).is_err() {
                                    // Connection dropped mid-send; race will recover on reconnect.
                                }
                            } else {
                                let _ = reply_tx.send(Err(ApiError::new(
                                    ErrorCode::ErrDaemonDown,
                                    "mcp-pulse-broker is not connected",
                                )));
                            }
                        }
                        SupervisorCmd::Shutdown(done) => {
                            let mut drain_timeout = Duration::from_millis(500);
                            if let Some(ref conn) = active_conn {
                                let (drain_tx, drain_rx) = oneshot::channel();
                                let _ = conn.tx.send((
                                    BrokerControlCommand::EnterDrainMode { timeout_secs: 30 },
                                    drain_tx,
                                ));
                                let _ = tokio::time::timeout(Duration::from_millis(500), drain_rx).await;
                                let (ack_tx, ack_rx) = oneshot::channel();
                                let _ = conn.tx.send((BrokerControlCommand::Shutdown, ack_tx));
                                let _ = tokio::time::timeout(Duration::from_millis(500), ack_rx).await;
                                drain_timeout = DRAIN_FORCE_KILL_TIMEOUT;
                            } else if let Some(pid) = child.as_ref().map(|c| c.id()) {
                                unsafe {
                                    libc::kill(pid as libc::pid_t, libc::SIGTERM);
                                }
                            }

                            if let Some(mut c) = child.take() {
                                let pid = c.id();
                                let deadline = Instant::now() + drain_timeout;
                                let mut exited = false;
                                while Instant::now() < deadline {
                                    match c.try_wait() {
                                        Ok(Some(_)) => {
                                            exited = true;
                                            break;
                                        }
                                        Ok(None) => tokio::time::sleep(Duration::from_millis(25)).await,
                                        Err(_) => break,
                                    }
                                }
                                if !exited {
                                    tracing::warn!(
                                        pid,
                                        "broker exceeded 35s drain timeout; force-killing broker PGID"
                                    );
                                    kill_pgid_and_descendants(pid);
                                    let _ = c.kill();
                                    let _ = c.wait();
                                }
                            }
                            if let Some(mut prev) = active_conn.take() {
                                drop(prev.tx);
                                prev.writer_task.abort();
                                let _ = prev.writer_task.await;
                                // Join the broker report reader so any ToolCallBatch frames
                                // already read from the exiting broker are forwarded to the actor
                                // before actor shutdown drains and flushes pending activity.
                                if tokio::time::timeout(
                                    Duration::from_millis(500),
                                    &mut prev.reader_task,
                                )
                                .await
                                .is_err()
                                {
                                    prev.reader_task.abort();
                                    let _ = prev.reader_task.await;
                                }
                            }
                            let _ = fs::remove_file(&paths.broker_ctl_socket_path);
                            let _ = done.send(());
                            return;
                        }
                        SupervisorCmd::KillSwitchChanged(active) => {
                            if active {
                                respawn_at = None;
                            } else if config.enable_broker && child.is_none() {
                                respawn_at = Some(Instant::now() + Duration::from_millis(50));
                            }
                        }
                    }
                }
            }
        }
    }
}

fn read_ctl_peer_token_and_pid(stream: &UnixStream) -> Result<(u32, PeerAuditToken), String> {
    let fd = stream.as_raw_fd();
    let mut euid: libc::uid_t = u32::MAX;
    let mut egid: libc::gid_t = u32::MAX;
    if unsafe { libc::getpeereid(fd, &mut euid, &mut egid) } != 0 {
        return Err(format!(
            "getpeereid failed on broker-ctl.sock: {}",
            io::Error::last_os_error()
        ));
    }
    let self_euid = unsafe { libc::geteuid() };
    if euid != self_euid {
        return Err(format!(
            "broker-ctl peer euid {euid} != daemon euid {self_euid}"
        ));
    }

    let mut peer_pid: libc::pid_t = 0;
    let mut pid_len = size_of::<libc::pid_t>() as libc::socklen_t;
    if unsafe {
        libc::getsockopt(
            fd,
            SOL_LOCAL,
            LOCAL_PEERPID,
            (&mut peer_pid as *mut libc::pid_t) as *mut libc::c_void,
            &mut pid_len,
        )
    } != 0
        || peer_pid <= 0
    {
        return Err("missing LOCAL_PEERPID on broker-ctl.sock".into());
    }

    let mut token = PeerAuditToken([0u32; 8]);
    let mut tok_len = size_of::<PeerAuditToken>() as libc::socklen_t;
    if unsafe {
        libc::getsockopt(
            fd,
            SOL_LOCAL,
            LOCAL_PEERTOKEN,
            token.0.as_mut_ptr() as *mut libc::c_void,
            &mut tok_len,
        )
    } != 0
        || tok_len as usize != size_of::<PeerAuditToken>()
    {
        return Err("missing LOCAL_PEERTOKEN on broker-ctl.sock".into());
    }

    Ok((peer_pid as u32, token))
}

async fn authenticate_ctl_peer(
    stream: &mut UnixStream,
    ctl_token: &CtlToken,
    budget: &GlobalByteBudget,
    expected_pid: Option<u32>,
    expected_start_abstime: Option<u64>,
    strict_peer_auth: bool,
) -> Result<CtlAuthInit, String> {
    let (peer_pid, initial_token) = read_ctl_peer_token_and_pid(stream)?;
    if let Some(exp_pid) = expected_pid {
        if peer_pid != exp_pid {
            return Err(format!("broker peer pid {peer_pid} != expected {exp_pid}"));
        }
    }
    if let Some(exp_abs) = expected_start_abstime {
        let actual_abs = read_proc_start_abstime(peer_pid);
        if actual_abs != Some(exp_abs) {
            return Err(format!(
                "broker start_abstime {actual_abs:?} != expected {exp_abs}"
            ));
        }
    }
    verify_peer_audit_token_strict(initial_token, "broker", strict_peer_auth)
        .map_err(|e| format!("broker peer code signature rejected: {e}"))?;

    let init_msg = read_chunked_message(stream, budget, DEFAULT_MAX_MESSAGE_SIZE, CTL_AUTH_TIMEOUT)
        .await
        .map_err(|e| format!("failed reading CtlAuthInit: {e}"))?;
    if (init_msg.flags & FLAG_CONTROL) == 0 {
        return Err("expected FLAG_CONTROL on CtlAuthInit".into());
    }
    let init: CtlAuthInit = serde_json::from_slice(&init_msg.payload)
        .map_err(|e| format!("invalid CtlAuthInit: {e}"))?;
    if init.broker_nonce.len() < 16 {
        return Err("broker_nonce too short".into());
    }
    if init.broker_pid != peer_pid {
        return Err(format!(
            "CtlAuthInit broker_pid {} != LOCAL_PEERPID {peer_pid}",
            init.broker_pid
        ));
    }

    let raw_nonce = generate_random_bytes::<16>().map_err(|e| e.to_string())?;
    let daemon_nonce = hex::encode(raw_nonce);
    let daemon_mac = hmac_domain_parts(
        &ctl_token.0,
        CTL_DOMAIN_DAEMON,
        &[init.broker_nonce.as_bytes(), daemon_nonce.as_bytes()],
    );
    let resp = CtlAuthResponse {
        daemon_nonce: daemon_nonce.clone(),
        daemon_mac,
    };
    let resp_bytes = serde_json::to_vec(&resp).map_err(|e| e.to_string())?;
    write_chunked_message(stream, 0, FLAG_CONTROL, &resp_bytes)
        .await
        .map_err(|e| format!("failed sending CtlAuthResponse: {e}"))?;

    let confirm_msg =
        read_chunked_message(stream, budget, DEFAULT_MAX_MESSAGE_SIZE, CTL_AUTH_TIMEOUT)
            .await
            .map_err(|e| format!("failed reading CtlAuthConfirm: {e}"))?;
    if (confirm_msg.flags & FLAG_CONTROL) == 0 {
        return Err("expected FLAG_CONTROL on CtlAuthConfirm".into());
    }
    let confirm: CtlAuthConfirm = serde_json::from_slice(&confirm_msg.payload)
        .map_err(|e| format!("invalid CtlAuthConfirm: {e}"))?;
    let expected_broker_mac = hmac_domain_parts(
        &ctl_token.0,
        CTL_DOMAIN_BROKER,
        &[daemon_nonce.as_bytes(), init.broker_nonce.as_bytes()],
    );
    if !constant_time_eq(
        confirm.broker_mac.as_bytes(),
        expected_broker_mac.as_bytes(),
    ) {
        return Err("broker mutual HMAC verification failed on broker-ctl.sock".into());
    }

    let (_, post_token) = read_ctl_peer_token_and_pid(stream)?;
    if post_token != initial_token {
        return Err("broker peer audit_token_t changed during handshake".into());
    }

    Ok(init)
}

fn attach_control_conn(
    conn_id: u64,
    stream: UnixStream,
    broker_pid: Option<u32>,
    internal_tx: mpsc::UnboundedSender<InternalMsg>,
    conn_closed_tx: mpsc::UnboundedSender<u64>,
) -> ActiveControlConn {
    let (mut reader, mut writer) = stream.into_split();
    let (tx, mut rx) = mpsc::unbounded_channel::<(
        BrokerControlCommand,
        oneshot::Sender<Result<BrokerControlReply, ApiError>>,
    )>();
    type PendingControlMap =
        Arc<Mutex<HashMap<u32, oneshot::Sender<Result<BrokerControlReply, ApiError>>>>>;
    let pending: PendingControlMap = Arc::new(Mutex::new(HashMap::new()));
    let pending_writer = Arc::clone(&pending);
    let closed_writer = conn_closed_tx.clone();

    let writer_task = tokio::spawn(async move {
        let mut next_stream_id: u32 = 1;
        while let Some((cmd, reply_tx)) = rx.recv().await {
            let sid = next_stream_id;
            next_stream_id = (next_stream_id + 1) % 0x7FFF_FFFF;
            if next_stream_id == 0 {
                next_stream_id = 1;
            }
            let Ok(bytes) = serde_json::to_vec(&cmd) else {
                let _ = reply_tx.send(Err(ApiError::new(
                    ErrorCode::ErrInternal,
                    "failed to encode broker command",
                )));
                continue;
            };
            pending_writer
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(sid, reply_tx);
            if write_chunked_message(&mut writer, sid, FLAG_CONTROL, &bytes)
                .await
                .is_err()
            {
                if let Some(cb) = pending_writer
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&sid)
                {
                    let _ = cb.send(Err(ApiError::new(
                        ErrorCode::ErrDaemonDown,
                        "broker-ctl.sock write failed",
                    )));
                }
                break;
            }
        }
        let leftovers: Vec<_> = pending_writer
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain()
            .map(|(_, cb)| cb)
            .collect();
        for cb in leftovers {
            let _ = cb.send(Err(ApiError::new(
                ErrorCode::ErrDaemonDown,
                "broker control writer exited",
            )));
        }
        let _ = closed_writer.send(conn_id);
    });

    let closed_reader = conn_closed_tx;
    let reader_task = tokio::spawn(async move {
        let budget = GlobalByteBudget::new(GLOBAL_BROKER_BUDGET_BYTES);
        while let Ok(msg) = read_chunked_message(
            &mut reader,
            &budget,
            DEFAULT_MAX_MESSAGE_SIZE,
            Duration::from_secs(STREAM_FIN_TIMEOUT_SECS),
        )
        .await
        {
            if (msg.flags & FLAG_CONTROL) != 0 && msg.stream_id < 0x8000_0000 {
                let cb = pending
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&msg.stream_id);
                if let Some(tx) = cb {
                    let parsed = match serde_json::from_slice::<BrokerControlReply>(&msg.payload) {
                        Ok(BrokerControlReply::Error(err)) => Err(err),
                        Ok(reply) => Ok(reply),
                        Err(_) => match serde_json::from_slice::<ApiError>(&msg.payload) {
                            Ok(err) => Err(err),
                            Err(e) => Err(ApiError::new(ErrorCode::ErrInvalidJson, e.to_string())),
                        },
                    };
                    let _ = tx.send(parsed);
                }
            } else if let Ok(report) = serde_json::from_slice::<BrokerReport>(&msg.payload) {
                let _ = internal_tx.send(InternalMsg::BrokerReportReceived(report));
            }
        }

        let leftovers: Vec<_> = pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain()
            .map(|(_, tx)| tx)
            .collect();
        for tx in leftovers {
            let _ = tx.send(Err(ApiError::new(
                ErrorCode::ErrDaemonDown,
                "broker control connection closed",
            )));
        }
        let _ = closed_reader.send(conn_id);
        let _ = internal_tx.send(InternalMsg::BrokerStatsUpdated {
            alive: false,
            pid: broker_pid,
            stats: None,
        });
    });

    ActiveControlConn {
        id: conn_id,
        tx,
        writer_task,
        reader_task,
    }
}

fn is_safe_reap_candidate(proc: &RawProcess, self_uid: u32) -> bool {
    proc.uid == self_uid
        && proc.pid > 1
        && !is_mcp_pulse_self(proc)
        && !is_system_process(proc)
        && !is_protected_ai_host_fields(&proc.exe_path, &proc.comm, &proc.args)
        && !is_persistent_chromium(proc)
}

fn is_ephemeral_headless_chromium_descendant(proc: &RawProcess) -> bool {
    let exe_l = proc.exe_path.to_ascii_lowercase();
    let comm_l = proc.comm.to_ascii_lowercase();
    let is_chromium = exe_l.contains("chrome")
        || exe_l.contains("chromium")
        || exe_l.contains("msedge")
        || exe_l.contains("brave")
        || comm_l.contains("chrome")
        || comm_l.contains("chromium");
    if !is_chromium || is_persistent_chromium(proc) {
        return false;
    }
    proc.args
        .iter()
        .any(|a| a == "--headless" || a.starts_with("--headless="))
}

/// Descendant guard for `reap_stale_broker_epochs`:
/// Must satisfy all base protection guards AND either match an MCP fingerprint
/// (excluding inherited `MCP_PULSE_BROKER_EPOCH` alone) OR be an ephemeral headless Chromium worker.
fn is_safe_reap_descendant(proc: &RawProcess, self_uid: u32) -> bool {
    is_safe_reap_candidate(proc, self_uid)
        && (is_reapable_mcp_fingerprint(proc) || is_ephemeral_headless_chromium_descendant(proc))
}

#[cfg(test)]
mod tests {
    use super::*;
    use secrecy::SecretString;

    fn mock_proc(
        pid: u32,
        ppid: u32,
        exe: &str,
        comm: &str,
        args: &[&str],
        env: &[(&str, &str)],
    ) -> RawProcess {
        RawProcess {
            pid,
            ppid,
            pgid: pid,
            uid: 501,
            start_abstime: 1000,
            exe_path: exe.to_string(),
            comm: comm.to_string(),
            args: args.iter().map(|s| s.to_string()).collect(),
            cwd: Some("/tmp".to_string()),
            env_pairs_redacted_handle: env
                .iter()
                .map(|(k, v)| (k.to_string(), SecretString::from((*v).to_string())))
                .collect(),
            phys_footprint_bytes: 1024 * 1024,
            resident_bytes: 1024 * 1024,
            user_time_ns: 0,
            sys_time_ns: 0,
            disk_read_bytes: 0,
            disk_write_bytes: 0,
            has_controlling_tty: false,
        }
    }

    #[test]
    fn test_reap_descendant_blocks_persistent_chrome_ai_host_and_non_mcp_grandchild() {
        let persistent_chrome = mock_proc(
            200,
            100,
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "Google Chrome",
            &[
                "--remote-debugging-port=9222",
                "--user-data-dir=/Users/u/.chrome-debug-profile",
            ],
            &[("MCP_PULSE_BROKER_EPOCH", "dead-epoch")],
        );
        assert!(!is_safe_reap_descendant(&persistent_chrome, 501));

        let protected_host = mock_proc(
            201,
            100,
            "/Users/u/Library/Application Support/ai.opencode.desktop/cli/opencode-cli",
            "opencode-cli",
            &["opencode-cli", "serve", "--service"],
            &[("MCP_PULSE_BROKER_EPOCH", "dead-epoch")],
        );
        assert!(!is_safe_reap_descendant(&protected_host, 501));

        // Arbitrary node dev server that only inherited MCP_PULSE_BROKER_EPOCH must NOT be reaped.
        let non_mcp_node = mock_proc(
            202,
            100,
            "/opt/homebrew/bin/node",
            "node",
            &["node", "server.js"],
            &[("MCP_PULSE_BROKER_EPOCH", "dead-epoch")],
        );
        assert!(!is_reapable_mcp_fingerprint(&non_mcp_node));
        assert!(!is_safe_reap_descendant(&non_mcp_node, 501));

        // Ephemeral headless Chromium spawned by chrome-devtools-mcp IS eligible.
        let ephemeral_headless = mock_proc(
            203,
            100,
            "/tmp/chromium/chrome",
            "chrome",
            &[
                "chrome",
                "--headless=new",
                "--user-data-dir=/var/folders/xx/tmp-profile",
            ],
            &[("MCP_PULSE_BROKER_EPOCH", "dead-epoch")],
        );
        assert!(is_safe_reap_descendant(&ephemeral_headless, 501));
    }

    #[tokio::test]
    async fn test_mock_for_test_recovers_from_handler_panic_without_poisoning() {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let calls_cb = Arc::clone(&calls);
        let sup = BrokerSupervisorHandle::mock_for_test(move |_cmd| {
            let n = calls_cb.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if n == 0 {
                panic!("simulated handler panic");
            }
            Ok(BrokerControlReply::Ack {
                config_version: Some(42),
            })
        });

        let err = sup
            .send_control(BrokerControlCommand::ReloadToolPins {
                server_id: "cursor__srv".into(),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::ErrInternal);

        // Second request must still invoke the serialized handler cleanly (mutex not poisoned).
        let ok = sup
            .send_control(BrokerControlCommand::ReloadToolPins {
                server_id: "cursor__srv".into(),
            })
            .await
            .expect("second call after panic must succeed");
        assert!(matches!(
            ok,
            BrokerControlReply::Ack {
                config_version: Some(42)
            }
        ));
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2);
    }
}

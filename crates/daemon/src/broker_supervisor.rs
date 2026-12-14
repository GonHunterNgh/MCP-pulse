use std::collections::{HashMap, HashSet};
use std::fs::{self, Permissions};
use std::io::{self, ErrorKind};
use std::mem::size_of;
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use mcp_pulse_core::config::wrap::check_kill_switch_file;
use mcp_pulse_core::macos::proc_collect::{
    collect_all_processes, collect_descendant_pids, verify_pid_identity, RawProcess,
};
use mcp_pulse_core::model::classifier::{
    is_mcp_pulse_self, is_persistent_chromium, is_reapable_mcp_fingerprint, is_system_process,
};
use mcp_pulse_core::model::fingerprint::{compute_logical_fingerprint, load_or_create_salt};
use mcp_pulse_core::paths::{AppPaths, MAX_SUN_PATH_BYTES};
use mcp_pulse_core::policy::denylist::is_protected_ai_host_fields;
use mcp_pulse_core::policy::killer::execute_leaf_first_kill;
use mcp_pulse_ipc::broker_protocol::{
    BrokerControlCommand, BrokerControlReply, BrokerPoolStatsDto, BrokerReport,
};
use mcp_pulse_ipc::errors::{ApiError, ErrorCode};
use mcp_pulse_ipc::framing_v2::{
    read_chunked_message, write_chunked_message, GlobalByteBudget, DEFAULT_MAX_MESSAGE_SIZE,
    FLAG_CONTROL, GLOBAL_BROKER_BUDGET_BYTES, STREAM_FIN_TIMEOUT_SECS,
};
use secrecy::ExposeSecret;
use serde::Deserialize;
use tokio::net::{UnixListener, UnixStream};
use tokio::process::{Child, Command};
use tokio::sync::{mpsc, oneshot};

use crate::actor::{DaemonConfig, InternalMsg};

const SOL_LOCAL: libc::c_int = 0;
const LOCAL_PEERPID: libc::c_int = 0x002;
const ZOMBIE_AUDIT_INTERVAL: Duration = Duration::from_secs(60);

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
            let _ = tokio::time::timeout(Duration::from_secs(5), rx).await;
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
            for desc in collect_descendant_pids(pid) {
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
        let mut tick = tokio::time::interval(Duration::from_millis(250));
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
    tx: mpsc::UnboundedSender<(
        BrokerControlCommand,
        oneshot::Sender<Result<BrokerControlReply, ApiError>>,
    )>,
    reader_task: tokio::task::JoinHandle<()>,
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

    let mut backoff_ms: u64 = 50;
    let mut shutting_down = false;

    loop {
        if shutting_down {
            break;
        }

        let mut child: Option<Child> = None;
        let mut expected_pid: Option<u32> = None;
        let mut active_conn: Option<ActiveControlConn> = None;

        if config.enable_broker && !check_kill_switch_file(&paths) {
            if let Some(ref bin) = broker_bin {
                // Reap stale epochs before EVERY broker respawn (RC1).
                let rp = paths.clone();
                let _ =
                    tokio::task::spawn_blocking(move || reap_stale_broker_epochs(&rp, None)).await;

                // Avoid spawning a broker if Shutdown arrived during startup epoch reaping.
                while let Ok(pending_cmd) = cmd_rx.try_recv() {
                    match pending_cmd {
                        SupervisorCmd::Shutdown(done) => {
                            let _ = fs::remove_file(&paths.broker_ctl_socket_path);
                            let _ = done.send(());
                            return;
                        }
                        SupervisorCmd::SendControl { reply_tx, .. } => {
                            let _ = reply_tx.send(Err(ApiError::new(
                                ErrorCode::ErrDaemonDown,
                                "mcp-pulse-broker is starting",
                            )));
                        }
                        SupervisorCmd::KillSwitchChanged(_) => {}
                    }
                }

                let mut cmd = Command::new(bin);
                cmd.arg("--home").arg(&config.home);
                if let Some(ref pbin) = proxy_bin {
                    cmd.arg("--allow-stub-exe").arg(pbin);
                }
                cmd.stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .kill_on_drop(true);

                match cmd.spawn() {
                    Ok(c) => {
                        expected_pid = c.id();
                        child = Some(c);
                        tracing::info!(pid = ?expected_pid, "spawned supervised mcp-pulse-broker");
                    }
                    Err(e) => {
                        tracing::error!(error = %e, "failed to spawn mcp-pulse-broker");
                    }
                }
            }
        }

        let spawned_at = Instant::now();
        let mut audit_tick = tokio::time::interval(ZOMBIE_AUDIT_INTERVAL);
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
                        Ok((stream, _)) => {
                            if !verify_ctl_peer(&stream, expected_pid) {
                                tracing::warn!("rejected unauthorized peer on broker-ctl.sock");
                                continue;
                            }
                            if let Some(prev) = active_conn.take() {
                                prev.reader_task.abort();
                            }
                            active_conn = Some(attach_control_conn(
                                stream,
                                expected_pid,
                                internal_tx.clone(),
                            ));
                            let _ = internal_tx.send(InternalMsg::BrokerStatsUpdated {
                                alive: true,
                                pid: expected_pid,
                                stats: None,
                            });
                        }
                        Err(e) => {
                            tracing::error!(error = %e, "broker-ctl.sock accept error");
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                }
                status = async {
                    match child.as_mut() {
                        Some(c) => c.wait().await,
                        None => std::future::pending().await,
                    }
                } => {
                    tracing::warn!(pid = ?expected_pid, status = ?status, "supervised mcp-pulse-broker exited");
                    child = None;
                    expected_pid = None;
                    if let Some(prev) = active_conn.take() {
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
                maybe_cmd = cmd_rx.recv() => {
                    let Some(cmd) = maybe_cmd else {
                        shutting_down = true;
                        if let Some(mut c) = child.take() {
                            let _ = c.start_kill();
                            let _ = tokio::time::timeout(Duration::from_millis(500), c.wait()).await;
                        }
                        break;
                    };
                    match cmd {
                        SupervisorCmd::SendControl { cmd, reply_tx } => {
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
                            let wait_ms = if let Some(ref conn) = active_conn {
                                let (ack_tx, ack_rx) = oneshot::channel();
                                let _ = conn.tx.send((BrokerControlCommand::Shutdown, ack_tx));
                                let _ = tokio::time::timeout(Duration::from_millis(500), ack_rx).await;
                                1200
                            } else {
                                if let Some(pid) = child.as_ref().and_then(|c| c.id()) {
                                    unsafe {
                                        libc::kill(pid as libc::pid_t, libc::SIGTERM);
                                    }
                                }
                                400
                            };
                            if let Some(mut c) = child.take() {
                                if tokio::time::timeout(Duration::from_millis(wait_ms), c.wait()).await.is_err() {
                                    let _ = c.start_kill();
                                    let _ = tokio::time::timeout(Duration::from_millis(500), c.wait()).await;
                                }
                            }
                            if let Some(prev) = active_conn.take() {
                                prev.reader_task.abort();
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

fn verify_ctl_peer(stream: &UnixStream, expected_pid: Option<u32>) -> bool {
    let fd = stream.as_raw_fd();
    let mut euid: libc::uid_t = u32::MAX;
    let mut egid: libc::gid_t = u32::MAX;
    if unsafe { libc::getpeereid(fd, &mut euid, &mut egid) } != 0 {
        return false;
    }
    if euid != unsafe { libc::geteuid() } {
        return false;
    }
    let mut peer_pid: libc::pid_t = 0;
    let mut len = size_of::<libc::pid_t>() as libc::socklen_t;
    if unsafe {
        libc::getsockopt(
            fd,
            SOL_LOCAL,
            LOCAL_PEERPID,
            (&mut peer_pid as *mut libc::pid_t) as *mut libc::c_void,
            &mut len,
        )
    } != 0
        || peer_pid <= 0
    {
        return false;
    }
    if let Some(exp) = expected_pid {
        return (peer_pid as u32) == exp;
    }
    true
}

fn attach_control_conn(
    stream: UnixStream,
    broker_pid: Option<u32>,
    internal_tx: mpsc::UnboundedSender<InternalMsg>,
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

    tokio::spawn(async move {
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
    });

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
        let _ = internal_tx.send(InternalMsg::BrokerStatsUpdated {
            alive: false,
            pid: broker_pid,
            stats: None,
        });
    });

    ActiveControlConn { tx, reader_task }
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
}

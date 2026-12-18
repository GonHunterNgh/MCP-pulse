use std::fmt;
use std::io;
use std::mem::size_of;
use std::os::fd::{AsRawFd, RawFd};
use std::sync::Arc;
use std::time::Duration;

use mcp_pulse_core::macos::code_sign::{
    read_proc_start_abstime, verify_peer_audit_token_strict, verify_socket_dir_0700, PeerAuditToken,
};
use mcp_pulse_core::paths::validate_server_id;
use mcp_pulse_core::storage::hmac::hmac_domain_parts;
use mcp_pulse_ipc::broker_protocol::{BrokerControlCommand, BrokerControlReply, BrokerReport};
use mcp_pulse_ipc::errors::{ApiError, ErrorCode};
use mcp_pulse_ipc::framing_v2::{
    read_chunked_message, write_chunked_message, GlobalByteBudget, DEFAULT_MAX_MESSAGE_SIZE,
    FLAG_CONTROL, FLAG_JSONRPC, STREAM_FIN_TIMEOUT_SECS,
};
use secrecy::zeroize::Zeroize;
use serde::{Deserialize, Serialize};
use tokio::net::UnixStream;
use tokio::sync::mpsc;

use crate::constant_time_eq;
use crate::router::BrokerCore;

const SOL_LOCAL: libc::c_int = 0;
const LOCAL_PEERPID: libc::c_int = 0x002;
const LOCAL_PEERTOKEN: libc::c_int = 0x006;

const CTL_DOMAIN_DAEMON: &[u8] = b"mcpp.v5.ctl.daemon\0";
const CTL_DOMAIN_BROKER: &[u8] = b"mcpp.v5.ctl.broker\0";
const CTL_AUTH_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, PartialEq, Eq)]
pub struct CtlToken([u8; 32]);

impl CtlToken {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Drop for CtlToken {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for CtlToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("CtlToken").field(&"[REDACTED]").finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CtlAuthInit {
    pub broker_nonce: String,
    pub broker_pid: u32,
    pub broker_epoch: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CtlAuthResponse {
    pub daemon_nonce: String,
    pub daemon_mac: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CtlAuthConfirm {
    pub broker_mac: String,
}

pub fn compute_ctl_daemon_mac(token: &CtlToken, broker_nonce: &str, daemon_nonce: &str) -> String {
    hmac_domain_parts(
        token.as_bytes(),
        CTL_DOMAIN_DAEMON,
        &[broker_nonce.as_bytes(), daemon_nonce.as_bytes()],
    )
}

pub fn compute_ctl_broker_mac(token: &CtlToken, daemon_nonce: &str, broker_nonce: &str) -> String {
    hmac_domain_parts(
        token.as_bytes(),
        CTL_DOMAIN_BROKER,
        &[daemon_nonce.as_bytes(), broker_nonce.as_bytes()],
    )
}

/// Checks if `fd` is currently open and backed by a FIFO/pipe (`S_ISFIFO`).
pub fn probe_open_pipe_fd(fd: RawFd) -> bool {
    if fd < 3 {
        return false;
    }
    if unsafe { libc::fcntl(fd, libc::F_GETFD) } == -1 {
        return false;
    }
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        return false;
    }
    (st.st_mode & libc::S_IFMT) == libc::S_IFIFO
}

struct FdCloseGuard(RawFd);

impl Drop for FdCloseGuard {
    fn drop(&mut self) {
        if self.0 >= 0 {
            unsafe {
                libc::close(self.0);
            }
        }
    }
}

/// Reads the 32-byte `ctl_token` from `fd` once at boot and immediately closes `fd` (`G0-C2`).
pub fn read_ctl_token_from_fd(fd: RawFd) -> io::Result<CtlToken> {
    if fd < 3 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("ctl_token_fd must be >= 3, got {fd}"),
        ));
    }
    let _close_guard = FdCloseGuard(fd);

    let mut buf = [0u8; 32];
    let mut offset = 0usize;
    while offset < buf.len() {
        let n = unsafe {
            libc::read(
                fd,
                buf[offset..].as_mut_ptr() as *mut libc::c_void,
                buf.len() - offset,
            )
        };
        if n > 0 {
            offset += n as usize;
            continue;
        }
        if n == 0 {
            buf.zeroize();
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!("ctl_token_fd {fd} returned EOF after {offset}/32 bytes"),
            ));
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        if err.kind() == io::ErrorKind::WouldBlock {
            let mut pfd = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            let rc = unsafe { libc::poll(&mut pfd as *mut libc::pollfd, 1, 2_000) };
            if rc <= 0 {
                buf.zeroize();
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("timed out reading 32-byte ctl_token from FD {fd}"),
                ));
            }
            continue;
        }
        buf.zeroize();
        return Err(err);
    }

    let tok = CtlToken::from_bytes(buf);
    buf.zeroize();
    Ok(tok)
}

fn generate_nonce_hex() -> io::Result<String> {
    let mut raw = [0u8; 16];
    getrandom::fill(&mut raw).map_err(|e| io::Error::other(e.to_string()))?;
    let mut out = String::with_capacity(32);
    for b in raw {
        out.push_str(&format!("{b:02x}"));
    }
    Ok(out)
}

fn read_peer_token_and_pid(stream: &UnixStream) -> Result<(u32, PeerAuditToken), String> {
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
            "broker-ctl peer euid {euid} != broker euid {self_euid}"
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
    let pid = peer_pid as u32;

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

    Ok((pid, token))
}

fn verify_ctl_peer_identity(
    stream: &UnixStream,
    expected_pid: Option<u32>,
    expected_start_abstime: Option<u64>,
    strict_peer_auth: bool,
) -> Result<(u32, PeerAuditToken), String> {
    let (pid, token) = read_peer_token_and_pid(stream)?;

    if let Some(exp_pid) = expected_pid {
        if pid != exp_pid {
            return Err(format!(
                "broker-ctl peer pid {pid} != expected_daemon_pid {exp_pid}"
            ));
        }
    }
    if let Some(exp_abs) = expected_start_abstime {
        let actual_abs = read_proc_start_abstime(pid);
        if actual_abs != Some(exp_abs) {
            return Err(format!(
                "broker-ctl peer start_abstime {actual_abs:?} != expected {exp_abs}"
            ));
        }
    }

    verify_peer_audit_token_strict(token, "daemon", strict_peer_auth)
        .map_err(|e| format!("broker-ctl peer code signature rejected: {e}"))?;

    Ok((pid, token))
}

/// Mutual HMAC challenge-response executed by broker after connecting to `broker-ctl.sock`.
async fn authenticate_ctl_connection(
    stream: &mut UnixStream,
    core: &BrokerCore,
) -> Result<(), String> {
    let strict = core.config.is_strict_peer_auth();
    let (_, initial_token) = verify_ctl_peer_identity(
        stream,
        core.config.expected_daemon_pid,
        core.config.expected_daemon_start_abstime,
        strict,
    )?;

    let Some(ref ctl_token) = core.ctl_token else {
        if cfg!(feature = "release-codesign") || core.config.expected_daemon_pid.is_some() {
            return Err("missing required ctl_token for broker-ctl.sock".into());
        }
        return Ok(());
    };

    let broker_nonce = generate_nonce_hex().map_err(|e| e.to_string())?;
    let init = CtlAuthInit {
        broker_nonce: broker_nonce.clone(),
        broker_pid: core.broker_pid,
        broker_epoch: core.epoch.clone(),
    };
    let init_bytes = serde_json::to_vec(&init).map_err(|e| e.to_string())?;
    write_chunked_message(stream, 0, FLAG_CONTROL, &init_bytes)
        .await
        .map_err(|e| format!("failed sending CtlAuthInit: {e}"))?;

    let resp_msg = read_chunked_message(
        stream,
        &core.budget,
        DEFAULT_MAX_MESSAGE_SIZE,
        CTL_AUTH_TIMEOUT,
    )
    .await
    .map_err(|e| format!("failed reading CtlAuthResponse: {e}"))?;
    if (resp_msg.flags & FLAG_CONTROL) == 0 {
        return Err("expected FLAG_CONTROL on CtlAuthResponse".into());
    }
    let resp: CtlAuthResponse = serde_json::from_slice(&resp_msg.payload)
        .map_err(|e| format!("invalid CtlAuthResponse: {e}"))?;
    if resp.daemon_nonce.len() < 16 {
        return Err("daemon_nonce too short".into());
    }

    let expected_daemon_mac = compute_ctl_daemon_mac(ctl_token, &broker_nonce, &resp.daemon_nonce);
    if !constant_time_eq(resp.daemon_mac.as_bytes(), expected_daemon_mac.as_bytes()) {
        return Err("daemon mutual HMAC verification failed on broker-ctl.sock".into());
    }

    let broker_mac = compute_ctl_broker_mac(ctl_token, &resp.daemon_nonce, &broker_nonce);
    let confirm = CtlAuthConfirm { broker_mac };
    let confirm_bytes = serde_json::to_vec(&confirm).map_err(|e| e.to_string())?;
    write_chunked_message(stream, 0, FLAG_CONTROL, &confirm_bytes)
        .await
        .map_err(|e| format!("failed sending CtlAuthConfirm: {e}"))?;

    let (_, post_token) = verify_ctl_peer_identity(
        stream,
        core.config.expected_daemon_pid,
        core.config.expected_daemon_start_abstime,
        strict,
    )?;
    if post_token != initial_token {
        return Err("broker-ctl peer audit_token_t changed during handshake".into());
    }

    Ok(())
}

/// Daemon/listener-side helper executing the exact mutual HMAC challenge-response (`G0-C2`).
pub async fn accept_ctl_auth_server_side(
    stream: &mut UnixStream,
    ctl_token: &CtlToken,
    budget: &GlobalByteBudget,
    expected_broker_pid: Option<u32>,
    expected_broker_start_abstime: Option<u64>,
    strict_peer_auth: bool,
) -> Result<CtlAuthInit, String> {
    let (peer_pid, initial_token) = read_peer_token_and_pid(stream)?;
    if let Some(exp_pid) = expected_broker_pid {
        if peer_pid != exp_pid {
            return Err(format!("broker peer pid {peer_pid} != expected {exp_pid}"));
        }
    }
    if let Some(exp_abs) = expected_broker_start_abstime {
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

    let daemon_nonce = generate_nonce_hex().map_err(|e| e.to_string())?;
    let daemon_mac = compute_ctl_daemon_mac(ctl_token, &init.broker_nonce, &daemon_nonce);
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
    let expected_broker_mac = compute_ctl_broker_mac(ctl_token, &daemon_nonce, &init.broker_nonce);
    if !constant_time_eq(
        confirm.broker_mac.as_bytes(),
        expected_broker_mac.as_bytes(),
    ) {
        return Err("broker mutual HMAC verification failed on broker-ctl.sock".into());
    }

    let (_, post_token) = read_peer_token_and_pid(stream)?;
    if post_token != initial_token {
        return Err("broker peer audit_token_t changed during handshake".into());
    }

    Ok(init)
}

/// Dedicated independent Tokio task connecting to `mcp-pulsed` over `broker-ctl.sock`.
/// Never blocks on JSON-RPC I/O; replies `Ack` to `InvalidateConfig` in `< 100ms`.
pub async fn run_control_task(core: Arc<BrokerCore>) {
    let mut shutdown_rx = core.shutdown_tx.subscribe();
    let mut backoff_ms = 100u64;

    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        let dir_ok = core
            .paths
            .broker_ctl_socket_path
            .parent()
            .is_some_and(|dir| verify_socket_dir_0700(dir).is_ok());
        if !dir_ok {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() { break; }
                }
                _ = tokio::time::sleep(Duration::from_millis(backoff_ms)) => {}
            }
            backoff_ms = (backoff_ms * 2).min(2000);
            continue;
        }

        match UnixStream::connect(&core.paths.broker_ctl_socket_path).await {
            Ok(mut stream) => match authenticate_ctl_connection(&mut stream, &core).await {
                Ok(()) => {
                    backoff_ms = 100;
                    if handle_control_stream(Arc::clone(&core), stream).await {
                        break;
                    }
                }
                Err(err) => {
                    tracing::warn!(error = %err, "rejected broker-ctl.sock peer");
                    drop(stream);
                    tokio::select! {
                        _ = shutdown_rx.changed() => {
                            if *shutdown_rx.borrow() { break; }
                        }
                        _ = tokio::time::sleep(Duration::from_millis(backoff_ms)) => {}
                    }
                    backoff_ms = (backoff_ms * 2).min(2000);
                }
            },
            Err(_) => {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() { break; }
                    }
                    _ = tokio::time::sleep(Duration::from_millis(backoff_ms)) => {}
                }
                backoff_ms = (backoff_ms * 2).min(2000);
            }
        }
    }
}

/// Serializes a broker report and enforces the daemon's 32 MiB (`DEFAULT_MAX_MESSAGE_SIZE`)
/// frame limit so an oversized report is treated as non-retryable and never re-queued in an
/// infinite disconnect loop.
fn serialize_ctl_report_bounded(
    rep: &BrokerReport,
    max_bytes: usize,
) -> Result<Vec<u8>, CtlReportSerializeError> {
    let bytes = serde_json::to_vec(rep).map_err(CtlReportSerializeError::Json)?;
    if bytes.len() > max_bytes {
        return Err(CtlReportSerializeError::Oversized {
            bytes: bytes.len(),
            limit: max_bytes,
        });
    }
    Ok(bytes)
}

enum CtlReportSerializeError {
    Json(serde_json::Error),
    Oversized { bytes: usize, limit: usize },
}

async fn handle_control_stream(core: Arc<BrokerCore>, stream: UnixStream) -> bool {
    let (mut reader, mut writer) = stream.into_split();
    let (reply_tx, mut reply_rx) = mpsc::unbounded_channel::<(u32, u8, Vec<u8>)>();
    let mut shutdown_rx = core.shutdown_tx.subscribe();

    let core_writer = Arc::clone(&core);
    let mut metrics_tick = tokio::time::interval(core.config.metrics_push_interval);
    let mut report_stream_seq: u32 = 0x8000_0001;

    let writer_task = tokio::spawn(async move {
        let mut shutdown_rx_w = core_writer.shutdown_tx.subscribe();
        loop {
            while let Some(in_flight) = core_writer.reports.pop_front_for_delivery() {
                let bytes = match serialize_ctl_report_bounded(
                    in_flight.report(),
                    DEFAULT_MAX_MESSAGE_SIZE,
                ) {
                    Ok(b) => b,
                    Err(CtlReportSerializeError::Oversized { bytes, limit }) => {
                        tracing::warn!(
                            bytes,
                            limit,
                            "dropping oversized broker report exceeding daemon 32 MiB frame limit"
                        );
                        in_flight.mark_discarded();
                        continue;
                    }
                    Err(CtlReportSerializeError::Json(err)) => {
                        tracing::warn!(error = %err, "dropping non-serializable broker report");
                        in_flight.mark_discarded();
                        continue;
                    }
                };
                let sid = report_stream_seq;
                report_stream_seq = report_stream_seq.wrapping_add(1).max(0x8000_0001);
                if write_chunked_message(&mut writer, sid, FLAG_JSONRPC, &bytes)
                    .await
                    .is_err()
                {
                    // Dropping `in_flight` re-queues the valid report at the front using its
                    // reserved critical slot so reconnect delivers it without loss.
                    return;
                }
                in_flight.mark_delivered();
            }

            tokio::select! {
                _ = shutdown_rx_w.changed() => {
                    if *shutdown_rx_w.borrow() {
                        break;
                    }
                }
                maybe_reply = reply_rx.recv() => {
                    let Some((sid, flags, bytes)) = maybe_reply else { break; };
                    if write_chunked_message(&mut writer, sid, flags, &bytes).await.is_err() {
                        break;
                    }
                }
                _ = core_writer.reports.notified() => {}
                _ = metrics_tick.tick() => {
                    let activity_batch = core_writer.drain_activity_buffer();
                    if !activity_batch.is_empty() {
                        core_writer.reports.push(BrokerReport::ToolCallBatch(activity_batch));
                    }
                    let stats = core_writer.pool_stats();
                    core_writer.reports.push(BrokerReport::PoolMetricsSnapshot(stats));
                }
            }
        }
    });

    let mut requested_shutdown = false;
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    requested_shutdown = true;
                    break;
                }
            }
            msg_res = read_chunked_message(
                &mut reader,
                &core.budget,
                DEFAULT_MAX_MESSAGE_SIZE,
                Duration::from_secs(STREAM_FIN_TIMEOUT_SECS),
            ) => {
                match msg_res {
                    Ok(msg) => {
                        let cmd: BrokerControlCommand = match serde_json::from_slice(&msg.payload) {
                            Ok(c) => c,
                            Err(e) => {
                                let reply = BrokerControlReply::Error(ApiError::new(
                                    ErrorCode::ErrInvalidJson,
                                    e.to_string(),
                                ));
                                if let Ok(bytes) = serde_json::to_vec(&reply) {
                                    let _ = reply_tx.send((msg.stream_id, FLAG_CONTROL, bytes));
                                }
                                continue;
                            }
                        };
                        let (reply, should_exit) = dispatch_control_command(&core, cmd).await;
                        if let Ok(bytes) = serde_json::to_vec(&reply) {
                            let _ = reply_tx.send((msg.stream_id, FLAG_CONTROL, bytes));
                        }
                        if should_exit {
                            requested_shutdown = true;
                            tokio::time::sleep(Duration::from_millis(25)).await;
                            let _ = core.shutdown_tx.send(true);
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        }
    }

    writer_task.abort();
    let _ = writer_task.await;
    requested_shutdown
}

async fn dispatch_control_command(
    core: &Arc<BrokerCore>,
    cmd: BrokerControlCommand,
) -> (BrokerControlReply, bool) {
    match cmd {
        BrokerControlCommand::InvalidateConfig {
            server_id,
            config_version,
        } => {
            if let Err(e) = validate_server_id(&server_id) {
                return (
                    BrokerControlReply::Error(ApiError::new(
                        ErrorCode::ErrInvalidJson,
                        e.to_string(),
                    )),
                    false,
                );
            }
            core.invalidate_config(&server_id, config_version);
            (
                BrokerControlReply::Ack {
                    config_version: Some(config_version),
                },
                false,
            )
        }
        BrokerControlCommand::WakeServer { server_id, cwd } => {
            if let Err(e) = validate_server_id(&server_id) {
                return (
                    BrokerControlReply::Error(ApiError::new(
                        ErrorCode::ErrInvalidJson,
                        e.to_string(),
                    )),
                    false,
                );
            }
            match core.wake_server(&server_id, cwd) {
                Ok(()) => (
                    BrokerControlReply::Ack {
                        config_version: None,
                    },
                    false,
                ),
                Err(api_err) => (BrokerControlReply::Error(api_err), false),
            }
        }
        BrokerControlCommand::SleepServer { server_id } => {
            if let Err(e) = validate_server_id(&server_id) {
                return (
                    BrokerControlReply::Error(ApiError::new(
                        ErrorCode::ErrInvalidJson,
                        e.to_string(),
                    )),
                    false,
                );
            }
            core.sleep_server(&server_id);
            (
                BrokerControlReply::Ack {
                    config_version: None,
                },
                false,
            )
        }
        BrokerControlCommand::RefreshManifest { server_id } => {
            if let Err(e) = validate_server_id(&server_id) {
                return (
                    BrokerControlReply::Error(ApiError::new(
                        ErrorCode::ErrInvalidJson,
                        e.to_string(),
                    )),
                    false,
                );
            }
            core.refresh_manifest(&server_id);
            (
                BrokerControlReply::Ack {
                    config_version: None,
                },
                false,
            )
        }
        BrokerControlCommand::GetPoolStats => {
            (BrokerControlReply::PoolStats(core.pool_stats()), false)
        }
        BrokerControlCommand::EnterDrainMode { timeout_secs } => {
            core.enter_drain_mode(timeout_secs).await;
            (
                BrokerControlReply::Ack {
                    config_version: None,
                },
                false,
            )
        }
        BrokerControlCommand::BreakServerLock { server_id } => {
            if let Err(e) = validate_server_id(&server_id) {
                return (
                    BrokerControlReply::Error(ApiError::new(
                        ErrorCode::ErrInvalidJson,
                        e.to_string(),
                    )),
                    false,
                );
            }
            core.break_server_lock(&server_id).await;
            (
                BrokerControlReply::Ack {
                    config_version: None,
                },
                false,
            )
        }
        BrokerControlCommand::UpdatePathSnapshot { path_env } => {
            core.update_path_snapshot(&path_env);
            (
                BrokerControlReply::Ack {
                    config_version: None,
                },
                false,
            )
        }
        BrokerControlCommand::SetPostWakeGrace {
            grace_until_uptime_secs,
        } => {
            core.set_post_wake_grace(grace_until_uptime_secs);
            (
                BrokerControlReply::Ack {
                    config_version: None,
                },
                false,
            )
        }
        BrokerControlCommand::DrainServer {
            server_id,
            timeout_secs,
        } => {
            if let Err(e) = validate_server_id(&server_id) {
                return (
                    BrokerControlReply::Error(ApiError::new(
                        ErrorCode::ErrInvalidJson,
                        e.to_string(),
                    )),
                    false,
                );
            }
            core.drain_server(&server_id, timeout_secs).await;
            (
                BrokerControlReply::Ack {
                    config_version: None,
                },
                false,
            )
        }
        BrokerControlCommand::ReloadToolPolicies { server_id } => {
            if let Err(e) = validate_server_id(&server_id) {
                return (
                    BrokerControlReply::Error(ApiError::new(
                        ErrorCode::ErrInvalidJson,
                        e.to_string(),
                    )),
                    false,
                );
            }
            match core.reload_tool_policies(&server_id) {
                Ok(()) => (
                    BrokerControlReply::Ack {
                        config_version: None,
                    },
                    false,
                ),
                Err(msg) => (
                    BrokerControlReply::Error(ApiError::new(ErrorCode::ErrInternal, msg)),
                    false,
                ),
            }
        }
        BrokerControlCommand::ReloadToolPins { server_id } => {
            if let Err(e) = validate_server_id(&server_id) {
                return (
                    BrokerControlReply::Error(ApiError::new(
                        ErrorCode::ErrInvalidJson,
                        e.to_string(),
                    )),
                    false,
                );
            }
            match core.reload_tool_pins(&server_id) {
                Ok(pin_revision) => (
                    BrokerControlReply::Ack {
                        config_version: pin_revision,
                    },
                    false,
                ),
                Err(msg) => (
                    BrokerControlReply::Error(ApiError::new(ErrorCode::ErrInternal, msg)),
                    false,
                ),
            }
        }
        BrokerControlCommand::SleepAllActive => {
            let slept = core.sleep_all_active();
            (
                BrokerControlReply::Ack {
                    config_version: Some(slept as u64),
                },
                false,
            )
        }
        BrokerControlCommand::Shutdown => (
            BrokerControlReply::Ack {
                config_version: None,
            },
            true,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_serialize_ctl_report_bounded_rejects_oversized_report() {
        let rep = BrokerReport::ManifestCaptured {
            server_id: "cursor__big".to_string(),
            config_fingerprint: "fp".to_string(),
            protocol_version: "2026-07-28".to_string(),
            capabilities_json: "{}".to_string(),
            tools_json: "x".repeat(4096),
            prompts_json: "[]".to_string(),
            resources_json: "[]".to_string(),
            captured_at: 1,
            cache_key_hmac: "k".to_string(),
            hmac_epoch: 1,
            share_profile: "shared_global".to_string(),
            binary_sha256: "b".to_string(),
            client_caps_hash: String::new(),
            cwd_hash: String::new(),
            roots_hash: String::new(),
            client_info_hash: String::new(),
            server_info_json: None,
            instructions: None,
            supports_server_discover: Some(true),
            list_meta_json: None,
        };
        assert!(matches!(
            serialize_ctl_report_bounded(&rep, 1024),
            Err(CtlReportSerializeError::Oversized { bytes, limit: 1024 }) if bytes > 1024
        ));
        assert!(serialize_ctl_report_bounded(&rep, DEFAULT_MAX_MESSAGE_SIZE).is_ok());
    }
}

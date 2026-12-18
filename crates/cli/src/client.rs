use std::mem::size_of;
use std::os::fd::{AsRawFd, RawFd};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use mcp_pulse_core::macos::code_sign::{
    verify_peer_audit_token_strict, verify_peer_executable_non_symlink_inode, PeerAuditToken,
    PeerCodeSignStatus, STRICT_PEER_AUTH_COMPILE_TIME,
};
use mcp_pulse_core::macos::spawn::{spawn_clean, CleanSpawnSpec, CleanStdio};
use mcp_pulse_core::paths::{home_fallback_hash8, AppPaths};
use mcp_pulse_ipc::errors::{ApiError, ErrorCode};
use mcp_pulse_ipc::framing::{read_frame, write_frame};
use mcp_pulse_ipc::protocol::{Command, RequestEnvelope, ResponseEnvelope, ResponsePayload};
use tokio::net::UnixStream;
use uuid::Uuid;

pub const MAX_SUN_PATH_BYTES: usize = 103;
pub const KICKSTART_POLL_TIMEOUT: Duration = Duration::from_secs(10);
pub const RPC_IO_TIMEOUT: Duration = Duration::from_secs(75);
pub const LAUNCHD_LABEL: &str = "dev.mcppulse.daemon";
pub const LAUNCHCTL_PATH: &str = "/bin/launchctl";

const SOL_LOCAL: libc::c_int = 0;
const LOCAL_PEERPID: libc::c_int = 0x002;
const LOCAL_PEERTOKEN: libc::c_int = 0x006;

#[derive(Debug)]
pub enum CliClientError {
    MissingHome,
    NotInstalled { plist_path: PathBuf },
    DaemonDown { detail: String },
    Api(Box<ApiError>),
    Transport(String),
}

impl CliClientError {
    pub fn to_json_value(&self) -> serde_json::Value {
        match self {
            Self::MissingHome => serde_json::json!({
                "error": "ERR_INTERNAL",
                "code": "ERR_INTERNAL",
                "message": "HOME environment variable is unset",
            }),
            Self::NotInstalled { plist_path } => serde_json::json!({
                "error": "NOT_INSTALLED",
                "code": "ERR_NOT_INSTALLED",
                "message": format!("mcp-pulsed is not installed (missing {})", plist_path.display()),
                "hint": "Run `mcp-pulse daemon install` to install and start the LaunchAgent daemon.",
            }),
            Self::DaemonDown { detail } => serde_json::json!({
                "error": "DAEMON_DOWN",
                "code": "ERR_DAEMON_DOWN",
                "message": format!("mcp-pulsed did not become reachable within 10s: {detail}"),
                "hint": "Run `mcp-pulse daemon status` or `mcp-pulse daemon start`.",
            }),
            Self::Api(api) => {
                let code_val = serde_json::to_value(api.code)
                    .unwrap_or_else(|_| serde_json::Value::String("ERR_INTERNAL".into()));
                let mut obj = serde_json::json!({
                    "error": code_val,
                    "code": code_val,
                    "message": api.message,
                    "hint": api.hint,
                });
                if let Some(ref conflict) = api.conflict {
                    if let Some(map) = obj.as_object_mut() {
                        map.insert(
                            "conflict".to_string(),
                            serde_json::to_value(conflict).unwrap_or(serde_json::Value::Null),
                        );
                    }
                }
                if let Some(ref reconcile) = api.reconcile_summary {
                    if let Some(map) = obj.as_object_mut() {
                        map.insert(
                            "reconcile_summary".to_string(),
                            serde_json::to_value(reconcile).unwrap_or(serde_json::Value::Null),
                        );
                    }
                }
                obj
            }
            Self::Transport(msg) => serde_json::json!({
                "error": "ERR_INTERNAL",
                "code": "ERR_INTERNAL",
                "message": msg,
            }),
        }
    }
}

pub fn resolve_home() -> Result<PathBuf, CliClientError> {
    if let Some(h) = std::env::var_os("MCP_PULSE_HOME").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(h));
    }
    if let Some(h) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(h));
    }
    Err(CliClientError::MissingHome)
}

fn fallback_socket_path(home: &Path, name: &str) -> PathBuf {
    let primary = home.join(".local/share/mcp-pulse").join(name);
    if primary.as_os_str().as_encoded_bytes().len() <= MAX_SUN_PATH_BYTES {
        primary
    } else {
        let uid = current_uid();
        let home_hash8 = home_fallback_hash8(home);
        PathBuf::from(format!("/tmp/mcp-pulse-{uid}-{home_hash8}/{name}"))
    }
}

pub fn resolve_socket_path(home: &Path) -> PathBuf {
    AppPaths::resolve_with_home(home)
        .map(|p| p.socket_path)
        .unwrap_or_else(|_| fallback_socket_path(home, "pulse.sock"))
}

pub fn resolve_broker_socket_path(home: &Path) -> PathBuf {
    AppPaths::resolve_with_home(home)
        .map(|p| p.broker_socket_path)
        .unwrap_or_else(|_| fallback_socket_path(home, "broker.sock"))
}

pub fn resolve_plist_path(home: &Path) -> PathBuf {
    home.join("Library/LaunchAgents")
        .join(format!("{LAUNCHD_LABEL}.plist"))
}

pub fn current_uid() -> u32 {
    unsafe { libc::getuid() }
}

pub fn cli_strict_peer_auth_enabled() -> bool {
    if STRICT_PEER_AUTH_COMPILE_TIME {
        return true;
    }
    #[cfg(feature = "release-codesign")]
    {
        true
    }
    #[cfg(not(feature = "release-codesign"))]
    {
        std::env::var("MCP_PULSE_TEST_INSECURE_PEER").as_deref() != Ok("1")
    }
}

fn allowed_helper_exes(home: &Path, bin_name: &str, env_override: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    #[cfg(not(feature = "release-codesign"))]
    if let Some(p) = std::env::var_os(env_override).filter(|v| !v.is_empty()) {
        out.push(PathBuf::from(p));
    }
    #[cfg(feature = "release-codesign")]
    let _ = env_override;

    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            out.push(dir.join(bin_name));
        }
    }
    out.push(home.join(".local/bin").join(bin_name));
    out.push(PathBuf::from("/Applications/MCPPulse.app/Contents/Helpers").join(bin_name));
    out.push(
        home.join("Applications/MCPPulse.app/Contents/Helpers")
            .join(bin_name),
    );
    out
}

pub fn allowed_daemon_exes(home: &Path) -> Vec<PathBuf> {
    allowed_helper_exes(home, "mcp-pulsed", "MCP_PULSE_DAEMON_BIN")
}

pub fn allowed_broker_exes(home: &Path) -> Vec<PathBuf> {
    allowed_helper_exes(home, "mcp-pulse-broker", "MCP_PULSE_BROKER_BIN")
}

/// Verifies the server peer's EUID, macOS audit token code signature, and non-symlink
/// executable inode before trusting any data from `pulse.sock` or `broker.sock`.
pub fn verify_peer_identity_on_fd(
    fd: RawFd,
    expected_role: &str,
    allowed_exes: &[PathBuf],
) -> Result<(), String> {
    let mut euid: libc::uid_t = u32::MAX;
    let mut egid: libc::gid_t = u32::MAX;
    if unsafe { libc::getpeereid(fd, &mut euid, &mut egid) } != 0 {
        return Err(format!(
            "getpeereid failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let self_uid = unsafe { libc::geteuid() };
    if euid != self_uid {
        return Err(format!(
            "peer euid {euid} does not match current euid {self_uid}"
        ));
    }

    let strict = cli_strict_peer_auth_enabled();

    let mut peer_pid: libc::pid_t = 0;
    let mut pid_len = size_of::<libc::pid_t>() as libc::socklen_t;
    let pid_rc = unsafe {
        libc::getsockopt(
            fd,
            SOL_LOCAL,
            LOCAL_PEERPID,
            (&mut peer_pid as *mut libc::pid_t) as *mut libc::c_void,
            &mut pid_len,
        )
    };
    if strict && (pid_rc != 0 || peer_pid <= 0) {
        return Err("missing valid LOCAL_PEERPID on server socket".into());
    }

    let mut token = PeerAuditToken([0u32; 8]);
    let mut tok_len = size_of::<PeerAuditToken>() as libc::socklen_t;
    let tok_rc = unsafe {
        libc::getsockopt(
            fd,
            SOL_LOCAL,
            LOCAL_PEERTOKEN,
            token.0.as_mut_ptr() as *mut libc::c_void,
            &mut tok_len,
        )
    };
    let has_token = tok_rc == 0 && tok_len as usize == size_of::<PeerAuditToken>();
    if strict && !has_token {
        return Err("missing valid LOCAL_PEERTOKEN on server socket".into());
    }

    if has_token {
        let status = verify_peer_audit_token_strict(token, expected_role, strict)
            .map_err(|e| format!("peer ({expected_role}) code signature rejected: {e}"))?;
        if strict {
            match status {
                PeerCodeSignStatus::Valid { .. } => {}
                other => {
                    return Err(format!(
                        "peer ({expected_role}) signature invalid under strict auth: {other:?}"
                    ));
                }
            }
            if !allowed_exes.is_empty() {
                let pid_u32 =
                    u32::try_from(peer_pid).map_err(|_| format!("invalid peer pid {peer_pid}"))?;
                let exe_ok = verify_peer_executable_non_symlink_inode(pid_u32, allowed_exes)
                    .unwrap_or(false);
                if !exe_ok {
                    return Err(format!(
                        "peer ({expected_role}) pid {pid_u32} executable does not match an allowed non-symlink helper binary"
                    ));
                }
            }
        }
    }

    Ok(())
}

pub struct DaemonSession {
    stream: UnixStream,
}

impl DaemonSession {
    pub async fn connect_or_kickstart(home: &Path) -> Result<Self, CliClientError> {
        let sock_path = resolve_socket_path(home);
        let allowed_exes = allowed_daemon_exes(home);
        if let Ok(stream) = UnixStream::connect(&sock_path).await {
            verify_peer_identity_on_fd(stream.as_raw_fd(), "daemon", &allowed_exes)
                .map_err(CliClientError::Transport)?;
            return Ok(Self { stream });
        }

        let plist_path = resolve_plist_path(home);
        if !plist_path.exists() {
            return Err(CliClientError::NotInstalled { plist_path });
        }

        // LaunchAgent plist exists: attempt kickstart + exponential backoff poll up to 10s.
        let target = format!("gui/{}/{LAUNCHD_LABEL}", current_uid());
        let spec = CleanSpawnSpec {
            program: PathBuf::from(LAUNCHCTL_PATH),
            args: vec!["kickstart".to_string(), target],
            clear_env: true,
            stdin: CleanStdio::Null,
            stdout: CleanStdio::Piped,
            stderr: CleanStdio::Piped,
            ..Default::default()
        };
        let child = spawn_clean(&spec, &[]).map_err(|e| CliClientError::DaemonDown {
            detail: format!("failed to run launchctl kickstart: {e}"),
        })?;
        let kickstart_out = child.wait_with_output();
        if let Err(e) = kickstart_out {
            return Err(CliClientError::DaemonDown {
                detail: format!("failed to wait on launchctl kickstart: {e}"),
            });
        }

        let start = Instant::now();
        let mut delay_ms = 50u64;
        let mut last_err = String::from("socket unreachable");

        while start.elapsed() < KICKSTART_POLL_TIMEOUT {
            match UnixStream::connect(&sock_path).await {
                Ok(stream) => {
                    verify_peer_identity_on_fd(stream.as_raw_fd(), "daemon", &allowed_exes)
                        .map_err(CliClientError::Transport)?;
                    return Ok(Self { stream });
                }
                Err(e) => last_err = e.to_string(),
            }
            let remaining = KICKSTART_POLL_TIMEOUT.saturating_sub(start.elapsed());
            if remaining.is_zero() {
                break;
            }
            let sleep_dur = Duration::from_millis(delay_ms).min(remaining);
            tokio::time::sleep(sleep_dur).await;
            delay_ms = (delay_ms.saturating_mul(2)).min(1000);
        }

        Err(CliClientError::DaemonDown { detail: last_err })
    }

    pub async fn send(
        &mut self,
        command: Command,
        idempotency_key: Option<String>,
    ) -> Result<serde_json::Value, CliClientError> {
        self.send_with_meta(command, idempotency_key)
            .await
            .map(|(val, _replayed)| val)
    }

    pub async fn send_with_meta(
        &mut self,
        command: Command,
        idempotency_key: Option<String>,
    ) -> Result<(serde_json::Value, bool), CliClientError> {
        let req = RequestEnvelope {
            request_id: Uuid::new_v4(),
            idempotency_key,
            command,
        };
        let bytes =
            serde_json::to_vec(&req).map_err(|e| CliClientError::Transport(e.to_string()))?;

        tokio::time::timeout(RPC_IO_TIMEOUT, write_frame(&mut self.stream, &bytes))
            .await
            .map_err(|_| CliClientError::Transport("IPC write timed out".into()))?
            .map_err(|e| CliClientError::Transport(e.to_string()))?;

        let frame = tokio::time::timeout(RPC_IO_TIMEOUT, read_frame(&mut self.stream))
            .await
            .map_err(|_| CliClientError::Transport("IPC read timed out".into()))?
            .map_err(|e| CliClientError::Transport(e.to_string()))?;

        let env: ResponseEnvelope =
            serde_json::from_slice(&frame).map_err(|e| CliClientError::Transport(e.to_string()))?;

        match env.payload {
            ResponsePayload::Ok(v) => Ok((v, env.replayed)),
            ResponsePayload::Error(api) => {
                if api.code == ErrorCode::ErrDaemonDown {
                    Err(CliClientError::DaemonDown {
                        detail: api.message,
                    })
                } else {
                    Err(CliClientError::Api(Box::new(api)))
                }
            }
        }
    }
}

use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;
use std::time::{Duration, Instant};

use mcp_pulse_ipc::errors::{ApiError, ErrorCode};
use mcp_pulse_ipc::framing::{read_frame, write_frame};
use mcp_pulse_ipc::protocol::{Command, RequestEnvelope, ResponseEnvelope, ResponsePayload};
use tokio::net::UnixStream;
use uuid::Uuid;

pub const MAX_SUN_PATH_BYTES: usize = 103;
pub const KICKSTART_POLL_TIMEOUT: Duration = Duration::from_secs(10);
pub const RPC_IO_TIMEOUT: Duration = Duration::from_secs(75);
pub const LAUNCHD_LABEL: &str = "dev.mcppulse.daemon";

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

pub fn resolve_socket_path(home: &Path) -> PathBuf {
    let primary = home.join(".local/share/mcp-pulse/pulse.sock");
    if primary.as_os_str().as_encoded_bytes().len() <= MAX_SUN_PATH_BYTES {
        primary
    } else {
        let uid = current_uid();
        PathBuf::from(format!("/tmp/mcp-pulse-{uid}/pulse.sock"))
    }
}

pub fn resolve_plist_path(home: &Path) -> PathBuf {
    home.join("Library/LaunchAgents")
        .join(format!("{LAUNCHD_LABEL}.plist"))
}

pub fn current_uid() -> u32 {
    unsafe { libc::getuid() }
}

pub struct DaemonSession {
    stream: UnixStream,
}

impl DaemonSession {
    pub async fn connect_or_kickstart(home: &Path) -> Result<Self, CliClientError> {
        let sock_path = resolve_socket_path(home);
        if let Ok(stream) = UnixStream::connect(&sock_path).await {
            return Ok(Self { stream });
        }

        let plist_path = resolve_plist_path(home);
        if !plist_path.exists() {
            return Err(CliClientError::NotInstalled { plist_path });
        }

        // LaunchAgent plist exists: attempt kickstart + exponential backoff poll up to 10s.
        let target = format!("gui/{}/{LAUNCHD_LABEL}", current_uid());
        let kickstart_out = StdCommand::new("launchctl")
            .args(["kickstart", &target])
            .output();

        if let Err(e) = kickstart_out {
            return Err(CliClientError::DaemonDown {
                detail: format!("failed to run launchctl kickstart: {e}"),
            });
        }

        let start = Instant::now();
        let mut delay_ms = 50u64;
        let mut last_err = String::from("socket unreachable");

        while start.elapsed() < KICKSTART_POLL_TIMEOUT {
            match UnixStream::connect(&sock_path).await {
                Ok(stream) => return Ok(Self { stream }),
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
            ResponsePayload::Ok(v) => Ok(v),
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

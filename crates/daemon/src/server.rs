use std::ffi::CStr;
use std::mem::size_of;
use std::os::fd::AsRawFd;
use std::time::Duration;

use mcp_pulse_core::macos::code_sign::{
    verify_peer_audit_token, PeerAuditToken, PeerCodeSignStatus,
};
use mcp_pulse_core::policy::denylist::CallerKind;
use mcp_pulse_ipc::errors::{ApiError, ErrorCode};
use mcp_pulse_ipc::framing::{read_frame, write_frame, FrameError};
use mcp_pulse_ipc::protocol::{Command, RequestEnvelope, ResponseEnvelope};
use tokio::io::{AsyncReadExt, Interest};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::oneshot;
use uuid::Uuid;

use crate::actor::{
    ActorHandle, ActorReply, ControlEnvelope, HeartbeatEnvelope, InternalMsg, PeerContext,
};

const SOL_LOCAL: libc::c_int = 0;
const LOCAL_PEERPID: libc::c_int = 0x002;
const LOCAL_PEERTOKEN: libc::c_int = 0x006;
const FRAME_IO_TIMEOUT: Duration = Duration::from_secs(5);
const ESTABLISHED_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const EVENT_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(15);

pub async fn run_accept_loop(
    listener: UnixListener,
    actor: ActorHandle,
    expected_ui_bundle_id: String,
    mut shutdown_rx: oneshot::Receiver<()>,
) {
    loop {
        tokio::select! {
            _ = &mut shutdown_rx => {
                break;
            }
            accept_res = listener.accept() => {
                match accept_res {
                    Ok((stream, _)) => {
                        let actor = actor.clone();
                        let expected = expected_ui_bundle_id.clone();
                        tokio::spawn(async move {
                            handle_connection(stream, actor, &expected).await;
                        });
                    }
                    Err(err) => {
                        tracing::error!(error = %err, "UnixListener accept error");
                        tokio::time::sleep(Duration::from_millis(25)).await;
                    }
                }
            }
        }
    }
}

fn capture_peer_context(
    stream: &UnixStream,
    expected_ui_bundle_id: &str,
) -> std::io::Result<PeerContext> {
    let fd = stream.as_raw_fd();

    let mut euid: libc::uid_t = u32::MAX;
    let mut egid: libc::gid_t = u32::MAX;
    let peereid_rc = unsafe { libc::getpeereid(fd, &mut euid, &mut egid) };
    if peereid_rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let self_uid = unsafe { libc::geteuid() };
    if euid != self_uid {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("peer euid {euid} does not match daemon euid {self_uid}"),
        ));
    }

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
    let peer_pid_u32 = if pid_rc == 0 && peer_pid > 0 {
        peer_pid as u32
    } else {
        0
    };
    let peer_exe = if peer_pid_u32 > 0 {
        read_peer_pidpath(peer_pid_u32 as libc::c_int)
    } else {
        None
    };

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

    let mut is_ui = false;
    let caller = if tok_rc == 0 && tok_len as usize == size_of::<PeerAuditToken>() {
        match verify_peer_audit_token(token, expected_ui_bundle_id) {
            PeerCodeSignStatus::Valid { identifier, .. } => {
                is_ui = true;
                CallerKind::UiSession {
                    session_id: Uuid::new_v4(),
                    bundle_id: identifier,
                }
            }
            _ => CallerKind::CliOrAgent {
                peer_pid: peer_pid_u32,
                peer_exe: peer_exe.clone(),
            },
        }
    } else {
        CallerKind::CliOrAgent {
            peer_pid: peer_pid_u32,
            peer_exe: peer_exe.clone(),
        }
    };

    Ok(PeerContext {
        caller,
        peer_pid: peer_pid_u32,
        peer_exe,
        is_ui,
    })
}

async fn handle_connection(
    mut stream: UnixStream,
    actor: ActorHandle,
    expected_ui_bundle_id: &str,
) {
    let peer = match capture_peer_context(&stream, expected_ui_bundle_id) {
        Ok(p) => p,
        Err(err) => {
            tracing::warn!(error = %err, "rejected unauthorized Unix socket peer");
            return;
        }
    };

    let mut first_frame = true;
    loop {
        let idle_wait = if first_frame {
            FRAME_IO_TIMEOUT
        } else {
            ESTABLISHED_IDLE_TIMEOUT
        };
        if tokio::time::timeout(idle_wait, stream.ready(Interest::READABLE))
            .await
            .is_err()
        {
            break;
        }

        let frame_res = tokio::time::timeout(FRAME_IO_TIMEOUT, read_frame(&mut stream)).await;
        let payload = match frame_res {
            Ok(Ok(bytes)) => bytes,
            Ok(Err(err @ FrameError::UnsupportedVersion(_)))
            | Ok(Err(err @ FrameError::FrameTooLarge(_))) => {
                let resp = ResponseEnvelope::err(Uuid::nil(), false, err.to_api_error());
                if let Ok(bytes) = serde_json::to_vec(&resp) {
                    let _ =
                        tokio::time::timeout(FRAME_IO_TIMEOUT, write_frame(&mut stream, &bytes))
                            .await;
                }
                break;
            }
            Ok(Err(FrameError::Io(_))) | Err(_) => break,
        };
        first_frame = false;

        let req: RequestEnvelope = match serde_json::from_slice(&payload) {
            Ok(r) => r,
            Err(err) => {
                let resp = ResponseEnvelope::err(
                    Uuid::nil(),
                    false,
                    ApiError::new(ErrorCode::ErrInvalidJson, err.to_string()),
                );
                if let Ok(bytes) = serde_json::to_vec(&resp) {
                    let _ =
                        tokio::time::timeout(FRAME_IO_TIMEOUT, write_frame(&mut stream, &bytes))
                            .await;
                }
                break;
            }
        };

        if matches!(req.command, Command::SubscribeEvents) {
            run_event_stream(stream, actor, peer).await;
            return;
        }

        let req_id = req.request_id;
        let response = if matches!(req.command, Command::ForegroundHeartbeat { .. }) {
            let (tx, rx) = oneshot::channel();
            match actor.heartbeat_tx.try_send(HeartbeatEnvelope {
                request: req,
                reply_tx: tx,
            }) {
                Ok(()) => match tokio::time::timeout(FRAME_IO_TIMEOUT, rx).await {
                    Ok(Ok(r)) => r,
                    _ => ResponseEnvelope::err(
                        req_id,
                        false,
                        ApiError::new(ErrorCode::ErrInternal, "heartbeat actor timeout"),
                    ),
                },
                Err(_) => ResponseEnvelope::err(
                    req_id,
                    false,
                    ApiError::new(ErrorCode::ErrBusy, "heartbeat channel full"),
                ),
            }
        } else {
            let (tx, rx) = oneshot::channel();
            match actor.control_tx.try_send(ControlEnvelope {
                request: req,
                peer: peer.clone(),
                reap_reason: None,
                reply_tx: Some(tx),
            }) {
                Ok(()) => match tokio::time::timeout(Duration::from_secs(15), rx).await {
                    Ok(Ok(ActorReply::Immediate(r))) => r,
                    Ok(Ok(ActorReply::Coalesced {
                        request_id,
                        rx: mut bcast_rx,
                    })) => {
                        match tokio::time::timeout(Duration::from_secs(15), bcast_rx.recv()).await {
                            Ok(Ok(payload)) => ResponseEnvelope {
                                request_id,
                                replayed: true,
                                payload,
                            },
                            _ => ResponseEnvelope::err(
                                request_id,
                                false,
                                ApiError::new(ErrorCode::ErrInternal, "coalesced waiter failed"),
                            ),
                        }
                    }
                    _ => ResponseEnvelope::err(
                        req_id,
                        false,
                        ApiError::new(ErrorCode::ErrInternal, "control actor timeout"),
                    ),
                },
                Err(_) => ResponseEnvelope::err(
                    req_id,
                    false,
                    ApiError::new(ErrorCode::ErrBusy, "daemon control queue is full"),
                ),
            }
        };

        let Ok(resp_bytes) = serde_json::to_vec(&response) else {
            break;
        };
        if tokio::time::timeout(FRAME_IO_TIMEOUT, write_frame(&mut stream, &resp_bytes))
            .await
            .is_err()
        {
            break;
        }
    }
}

struct UiConnectionGuard {
    is_ui: bool,
    internal_tx: tokio::sync::mpsc::UnboundedSender<InternalMsg>,
}

impl Drop for UiConnectionGuard {
    fn drop(&mut self) {
        if self.is_ui {
            let _ = self.internal_tx.send(InternalMsg::UiEventDisconnected);
        }
    }
}

async fn run_event_stream(stream: UnixStream, actor: ActorHandle, peer: PeerContext) {
    if peer.is_ui {
        let _ = actor.internal_tx.send(InternalMsg::UiEventConnected);
    }
    let _guard = UiConnectionGuard {
        is_ui: peer.is_ui,
        internal_tx: actor.internal_tx.clone(),
    };

    let mut event_rx = actor.event_tx.subscribe();
    let (mut reader, mut writer) = tokio::io::split(stream);
    let mut ping_interval = tokio::time::interval(EVENT_HEARTBEAT_INTERVAL);
    ping_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut eof_buf = [0u8; 64];

    loop {
        tokio::select! {
            ev_res = event_rx.recv() => {
                match ev_res {
                    Ok(ev) => {
                        let Ok(bytes) = serde_json::to_vec(&ev) else { continue; };
                        if tokio::time::timeout(FRAME_IO_TIMEOUT, write_frame(&mut writer, &bytes))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
            _ = ping_interval.tick() => {
                if tokio::time::timeout(FRAME_IO_TIMEOUT, write_frame(&mut writer, br#"{"type":"ping"}"#))
                    .await
                    .is_err()
                {
                    break;
                }
            }
            read_res = reader.read(&mut eof_buf) => {
                match read_res {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        }
    }
}

fn read_peer_pidpath(pid: libc::c_int) -> Option<String> {
    let mut buf = [0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    let ret =
        unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr() as *mut libc::c_void, buf.len() as u32) };
    if ret <= 0 {
        return None;
    }
    let len = (ret as usize).min(buf.len());
    let path = unsafe { CStr::from_ptr(buf[..len].as_ptr() as *const libc::c_char) }
        .to_string_lossy()
        .into_owned();
    if path.is_empty() {
        None
    } else {
        Some(path)
    }
}

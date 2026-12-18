use std::collections::HashSet;
use std::mem::size_of;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use mcp_pulse_core::config::wrap::check_kill_switch_file;
use mcp_pulse_core::macos::bundle::{
    extract_outermost_app_root, identify_bundled_ai_host, map_bundle_id_to_host, resolve_bundle_id,
    CURSOR_BUNDLE_ID, WINDSURF_BUNDLE_ID,
};
use mcp_pulse_core::macos::code_sign::{
    read_proc_start_abstime, static_signing_identifier, verify_peer_audit_token_strict,
    verify_peer_executable_non_symlink_inode, PeerAuditToken, STRICT_PEER_AUTH_COMPILE_TIME,
};
use mcp_pulse_core::macos::proc_collect::{
    collect_process_identity_with_meta, read_process_args_and_env, read_process_cwd,
    verify_pid_identity, RawProcess,
};
use mcp_pulse_core::model::classifier::match_host_signature;
use mcp_pulse_core::paths::{validate_server_id, AppPaths};
use mcp_pulse_ipc::broker_protocol::{
    BrokerChallenge, BrokerHello, BrokerHelloAck, BROKER_CHALLENGE_TTL_MS,
};
use mcp_pulse_ipc::errors::{ApiError, ErrorCode};
use mcp_pulse_ipc::framing_v2::{
    read_chunked_message, write_chunked_message, GlobalByteBudget, DEFAULT_MAX_MESSAGE_SIZE,
    FLAG_CONTROL, STREAM_FIN_TIMEOUT_SECS,
};
use tokio::net::UnixStream;
use uuid::Uuid;

use crate::constant_time_eq;

const SOL_LOCAL: libc::c_int = 0;
const LOCAL_PEERPID: libc::c_int = 0x002;
const LOCAL_PEERTOKEN: libc::c_int = 0x006;
const MAX_PPID_WALK_DEPTH: usize = 16;

#[derive(Debug, Clone)]
pub struct AuthSession {
    pub session_id: Uuid,
    pub server_id: String,
    pub client: String,
    pub stub_pid: u32,
    pub stub_start_abstime: u64,
    pub audit_token: PeerAuditToken,
    pub strict_peer_auth: bool,
    pub owner_euid: u32,
    pub owner_host_label: String,
    pub kernel_cwd: String,
    pub manifest_path: PathBuf,
}

#[derive(Debug)]
pub enum AuthFailure {
    Unauthorized(String),
    ProtocolOrder(String),
    ChallengeExpired,
    Io(std::io::Error),
}

impl std::fmt::Display for AuthFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unauthorized(s) => write!(f, "unauthorized stub peer: {s}"),
            Self::ProtocolOrder(s) => write!(f, "protocol order error: {s}"),
            Self::ChallengeExpired => write!(f, "challenge expired"),
            Self::Io(e) => write!(f, "auth I/O error: {e}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NearestHostVerdict {
    Matched {
        host_label: String,
    },
    TestHarnessFallback {
        host_label: String,
    },
    BrokenChain {
        detail: String,
    },
    HostMismatch {
        found_host: String,
        expected_client: String,
    },
    NoAiHostFound,
}

/// Executes Broker -> Stub handshake on `broker.sock` (`G0-C1`, `NEW-H2`, `W4`):
/// 1. Verify `getpeereid()`, `LOCAL_PEERPID`, `LOCAL_PEERTOKEN` (`verify_peer_audit_token_strict`).
/// 2. Ensure client sent NO bytes before `BrokerChallenge` (`MSG_PEEK` -> `ERR_PROTOCOL_ORDER`).
/// 3. Send `BrokerChallenge` FIRST (`FLAG_CONTROL | FLAG_FIN`).
/// 4. Read `BrokerHello`, validate nonce within 30s, `validate_server_id`, and `disable-v2` kill-switch.
/// 5. Verify non-symlink executable inode (`verify_peer_executable_non_symlink_inode`) & `KERN_PROCARGS2` argv.
/// 6. Walk public `libproc` `ppid` chain (`depth <= 16`) with `ri_proc_start_abstime`, enforce Nearest-Host rule,
///    and post-walk re-verify `audit_token_t` (`pid + pidversion`).
/// 7. Mint broker-generated UUID `session_id` (ignoring client-supplied `session_id`) and reply `BrokerHelloAck`.
pub async fn authenticate_stub_connection(
    stream: &mut UnixStream,
    budget: &GlobalByteBudget,
    allowed_stub_exes: &[PathBuf],
    require_proxy_argv: bool,
    strict_peer_auth: bool,
    broker_epoch: &str,
    paths: &AppPaths,
) -> Result<AuthSession, AuthFailure> {
    let fd = stream.as_raw_fd();
    let effective_strict = STRICT_PEER_AUTH_COMPILE_TIME || strict_peer_auth;

    // 1. Verify UID matches current effective UID.
    let mut euid: libc::uid_t = u32::MAX;
    let mut egid: libc::gid_t = u32::MAX;
    if unsafe { libc::getpeereid(fd, &mut euid, &mut egid) } != 0 {
        return Err(AuthFailure::Io(std::io::Error::last_os_error()));
    }
    let self_euid = unsafe { libc::geteuid() };
    if euid != self_euid {
        return Err(AuthFailure::Unauthorized(format!(
            "peer euid {euid} != broker euid {self_euid}"
        )));
    }

    // 2. Verify LOCAL_PEERPID and LOCAL_PEERTOKEN (strict code-sign check in prod / release-codesign).
    let (stub_pid, initial_token) = read_peer_pid_and_token(fd)?;
    if let Err(err) = verify_peer_audit_token_strict(initial_token, "cli", effective_strict) {
        let err_msg = err.to_string();
        if err_msg.contains("-67034") {
            let _ = send_control_error(
                stream,
                ErrorCode::ErrBrokerUnavailable,
                "stale proxy stub binary detected after mcp-pulse upgrade (OSStatus -67034); reload MCP servers in your AI host",
            )
            .await;
        }
        return Err(AuthFailure::Unauthorized(format!(
            "peer audit_token_t rejected (pid={stub_pid}): {err_msg}"
        )));
    }

    // 3. Reject any frame arriving BEFORE Broker sends BrokerChallenge (RM3).
    let mut peek_byte = [0u8; 1];
    let peek_rc = unsafe {
        libc::recv(
            fd,
            peek_byte.as_mut_ptr() as *mut libc::c_void,
            1,
            libc::MSG_PEEK | libc::MSG_DONTWAIT,
        )
    };
    if peek_rc > 0 {
        let _ = send_control_error(
            stream,
            ErrorCode::ErrProtocolOrder,
            "client sent frame before BrokerChallenge",
        )
        .await;
        return Err(AuthFailure::ProtocolOrder(
            "client wrote before BrokerChallenge".into(),
        ));
    }

    // 4. Send BrokerChallenge FIRST.
    let nonce = generate_128bit_nonce_hex().map_err(AuthFailure::Io)?;
    let challenge = BrokerChallenge {
        nonce: nonce.clone(),
        ttl_ms: BROKER_CHALLENGE_TTL_MS,
    };
    let ch_bytes =
        serde_json::to_vec(&challenge).map_err(|e| AuthFailure::Unauthorized(e.to_string()))?;
    write_chunked_message(stream, 0, FLAG_CONTROL, &ch_bytes)
        .await
        .map_err(|e| AuthFailure::Io(std::io::Error::other(e.to_string())))?;
    let challenge_issued_at = Instant::now();

    // 5. Read BrokerHello (must be FLAG_CONTROL and match nonce within 30s).
    let msg = match read_chunked_message(
        stream,
        budget,
        DEFAULT_MAX_MESSAGE_SIZE,
        Duration::from_secs(STREAM_FIN_TIMEOUT_SECS),
    )
    .await
    {
        Ok(m) => m,
        Err(e) => {
            let api = e.to_api_error();
            let _ = send_control_error(stream, api.code, &api.message).await;
            return Err(AuthFailure::ProtocolOrder(e.to_string()));
        }
    };

    if (msg.flags & FLAG_CONTROL) == 0 {
        let _ = send_control_error(
            stream,
            ErrorCode::ErrProtocolOrder,
            "expected FLAG_CONTROL BrokerHello during AWAIT_HELLO",
        )
        .await;
        return Err(AuthFailure::ProtocolOrder(
            "non-control frame received before HelloAck".into(),
        ));
    }

    let hello: BrokerHello = match serde_json::from_slice(&msg.payload) {
        Ok(h) => h,
        Err(e) => {
            let _ = send_control_error(
                stream,
                ErrorCode::ErrProtocolOrder,
                &format!("expected BrokerHello: {e}"),
            )
            .await;
            return Err(AuthFailure::ProtocolOrder(e.to_string()));
        }
    };

    if challenge_issued_at.elapsed() > Duration::from_millis(BROKER_CHALLENGE_TTL_MS) {
        let _ = send_control_error(
            stream,
            ErrorCode::ErrChallengeExpired,
            "BrokerChallenge nonce expired",
        )
        .await;
        return Err(AuthFailure::ChallengeExpired);
    }

    if !constant_time_eq(hello.challenge_echo.as_bytes(), nonce.as_bytes()) {
        let _ = send_control_error(
            stream,
            ErrorCode::ErrProtocolOrder,
            "challenge_echo mismatch",
        )
        .await;
        return Err(AuthFailure::ProtocolOrder("challenge_echo mismatch".into()));
    }

    // 6. Validate `server_id` BEFORE any DB or manifest path lookup (`NEW-H2`).
    if let Err(err) = validate_server_id(&hello.server_id) {
        let _ = send_control_error(stream, ErrorCode::ErrProtocolOrder, &err.to_string()).await;
        return Err(AuthFailure::Unauthorized(err.to_string()));
    }

    // 7. Enforce runtime kill-switch (`disable-v2`) on stub connect (`G0-C3`).
    if check_kill_switch_file(paths) {
        let _ = send_control_error(
            stream,
            ErrorCode::ErrKillSwitchActive,
            "v2 kill-switch (disable-v2) is active; proxy connections refused",
        )
        .await;
        return Err(AuthFailure::Unauthorized(
            "v2 kill-switch (disable-v2) is active".into(),
        ));
    }

    // 8. Verify non-symlink peer executable inode (`G0-C1`) and KERN_PROCARGS2 argv.
    if effective_strict || require_proxy_argv {
        let inode_ok =
            verify_peer_executable_non_symlink_inode(stub_pid, allowed_stub_exes).unwrap_or(false);
        if !inode_ok {
            let _ = send_control_error(
                stream,
                ErrorCode::ErrProtocolOrder,
                "stub executable is not a verified non-symlink allowlisted binary",
            )
            .await;
            return Err(AuthFailure::Unauthorized(
                "stub executable failed non-symlink inode check".into(),
            ));
        }
    }

    if require_proxy_argv {
        let (argv, _) = read_process_args_and_env(stub_pid, false);
        if !argv_matches_proxy_hello(&argv, &hello.server_id, &hello.client) {
            let _ = send_control_error(
                stream,
                ErrorCode::ErrProtocolOrder,
                "KERN_PROCARGS2 argv does not match BrokerHello",
            )
            .await;
            return Err(AuthFailure::Unauthorized(
                "KERN_PROCARGS2 argv mismatch".into(),
            ));
        }
    }

    // 9. Public `libproc` PPID chain walk (depth <= 16) + Nearest-Host rule (`W4`)
    //    and kernel metadata (`start_abstime`, `cwd` via `PROC_PIDVNODEPATHINFO`).
    let owner_euid = euid;
    let fallback_cwd = paths.data_dir.display().to_string();
    let hello_client_for_walk = hello.client.clone();
    let (stub_start_abstime, kernel_cwd, nearest_verdict) =
        tokio::task::spawn_blocking(move || {
            let stub_start_abstime = verify_pid_identity(stub_pid)
                .ok()
                .flatten()
                .map(|i| i.start_abstime)
                .unwrap_or(0);
            let kernel_cwd = read_process_cwd(stub_pid)
                .filter(|s| !s.is_empty())
                .unwrap_or(fallback_cwd);
            let (stub_node, ancestors) = collect_ppid_chain(stub_pid);
            let verdict = evaluate_nearest_host_ancestry(
                stub_node.as_ref(),
                &ancestors,
                &hello_client_for_walk,
                effective_strict,
            );
            (stub_start_abstime, kernel_cwd, verdict)
        })
        .await
        .map_err(|e| AuthFailure::Io(std::io::Error::other(e.to_string())))?;

    // Post-walk reverify `audit_token_t` (`pid + pidversion`) & `start_abstime` (`W4`).
    let (post_pid, post_token) = read_peer_pid_and_token(fd)?;
    if post_pid != stub_pid || post_token != initial_token {
        return Err(AuthFailure::Unauthorized(
            "peer audit_token_t changed during ancestry walk".into(),
        ));
    }
    if stub_start_abstime > 0 && read_proc_start_abstime(stub_pid) != Some(stub_start_abstime) {
        return Err(AuthFailure::Unauthorized(
            "peer process start_abstime changed (PID reuse detected)".into(),
        ));
    }
    if let Err(err) = verify_peer_audit_token_strict(initial_token, "cli", effective_strict) {
        return Err(AuthFailure::Unauthorized(format!(
            "post-walk audit_token_t re-verification failed: {err}"
        )));
    }

    let owner_host_label = match nearest_verdict {
        NearestHostVerdict::Matched { host_label }
        | NearestHostVerdict::TestHarnessFallback { host_label } => host_label,
        NearestHostVerdict::BrokenChain { detail } => {
            let _ = send_control_error(stream, ErrorCode::ErrStubClientMismatch, &detail).await;
            return Err(AuthFailure::Unauthorized(detail));
        }
        NearestHostVerdict::HostMismatch {
            found_host,
            expected_client,
        } => {
            let msg = format!(
                "Nearest AI host ancestor '{found_host}' does not match registered client '{expected_client}'"
            );
            let _ = send_control_error(stream, ErrorCode::ErrStubClientMismatch, &msg).await;
            return Err(AuthFailure::Unauthorized(msg));
        }
        NearestHostVerdict::NoAiHostFound => {
            let msg = "No recognized AI host ancestor found in process tree (broken chain or detached launcher)".to_string();
            let _ = send_control_error(stream, ErrorCode::ErrStubClientMismatch, &msg).await;
            return Err(AuthFailure::Unauthorized(msg));
        }
    };

    // Always mint a fresh broker-generated `session_id`; IGNORE client-supplied `hello.session_id`.
    let session_id = Uuid::new_v4();
    let manifest_path = paths
        .safe_manifest_cache_path(&hello.server_id)
        .map_err(|e| AuthFailure::Unauthorized(e.to_string()))?;

    let ack = BrokerHelloAck {
        session_id,
        manifest_path: manifest_path.display().to_string(),
        broker_epoch: broker_epoch.to_string(),
    };
    let ack_bytes =
        serde_json::to_vec(&ack).map_err(|e| AuthFailure::Unauthorized(e.to_string()))?;
    write_chunked_message(stream, 0, FLAG_CONTROL, &ack_bytes)
        .await
        .map_err(|e| AuthFailure::Io(std::io::Error::other(e.to_string())))?;

    Ok(AuthSession {
        session_id,
        server_id: hello.server_id,
        client: hello.client,
        stub_pid,
        stub_start_abstime,
        audit_token: initial_token,
        strict_peer_auth: effective_strict,
        owner_euid,
        owner_host_label,
        kernel_cwd,
        manifest_path,
    })
}

pub fn read_peer_pid_best_effort(fd: libc::c_int) -> Option<u32> {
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
    } == 0
        && peer_pid > 0
    {
        Some(peer_pid as u32)
    } else {
        None
    }
}

fn read_peer_pid_and_token(fd: libc::c_int) -> Result<(u32, PeerAuditToken), AuthFailure> {
    let Some(stub_pid) = read_peer_pid_best_effort(fd) else {
        return Err(AuthFailure::Unauthorized("missing LOCAL_PEERPID".into()));
    };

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
        return Err(AuthFailure::Unauthorized("missing LOCAL_PEERTOKEN".into()));
    }

    Ok((stub_pid, token))
}

async fn send_control_error(stream: &mut UnixStream, code: ErrorCode, msg: &str) {
    let err = ApiError::new(code, msg);
    if let Ok(bytes) = serde_json::to_vec(&err) {
        let _ = write_chunked_message(stream, 0, FLAG_CONTROL, &bytes).await;
    }
}

fn generate_128bit_nonce_hex() -> std::io::Result<String> {
    let mut raw = [0u8; 16];
    getrandom::fill(&mut raw).map_err(|e| std::io::Error::other(e.to_string()))?;
    let mut hex = String::with_capacity(32);
    for b in raw {
        hex.push_str(&format!("{b:02x}"));
    }
    Ok(hex)
}

fn argv_matches_proxy_hello(argv: &[String], server_id: &str, client: &str) -> bool {
    let has_proxy = argv.iter().skip(1).any(|a| a == "proxy");
    if !has_proxy {
        return false;
    }
    let found_server = extract_flag_value(argv, "--server-id");
    let found_client = extract_flag_value(argv, "--client");
    found_server.as_deref() == Some(server_id) && found_client.as_deref() == Some(client)
}

fn extract_flag_value(argv: &[String], flag: &str) -> Option<String> {
    let prefix = format!("{flag}=");
    let mut iter = argv.iter().skip(1);
    while let Some(arg) = iter.next() {
        if arg == flag {
            return iter.next().cloned();
        }
        if let Some(rest) = arg.strip_prefix(&prefix) {
            return Some(rest.to_string());
        }
    }
    None
}

#[derive(Debug, Clone)]
pub struct ProcChainNode {
    pub pid: u32,
    pub ppid: u32,
    pub pgid: u32,
    pub uid: u32,
    pub start_abstime: u64,
    pub exe_path: String,
    pub comm: String,
    pub args: Vec<String>,
}

fn collect_ppid_chain(stub_pid: u32) -> (Option<ProcChainNode>, Vec<ProcChainNode>) {
    let stub_node = collect_process_identity_with_meta(stub_pid)
        .ok()
        .flatten()
        .map(|(ident, comm, args)| ProcChainNode {
            pid: ident.pid,
            ppid: ident.ppid,
            pgid: ident.pgid,
            uid: ident.uid,
            start_abstime: ident.start_abstime,
            exe_path: ident.exe_path,
            comm,
            args,
        });

    let mut ancestors = Vec::new();
    let mut seen = HashSet::new();
    seen.insert(stub_pid);
    let mut cur_pid = stub_node.as_ref().map(|n| n.ppid).unwrap_or(0);

    for _ in 0..MAX_PPID_WALK_DEPTH {
        if cur_pid <= 1 || !seen.insert(cur_pid) {
            break;
        }
        let Ok(Some((ident, comm, args))) = collect_process_identity_with_meta(cur_pid) else {
            break;
        };
        let next_ppid = ident.ppid;
        ancestors.push(ProcChainNode {
            pid: ident.pid,
            ppid: ident.ppid,
            pgid: ident.pgid,
            uid: ident.uid,
            start_abstime: ident.start_abstime,
            exe_path: ident.exe_path,
            comm,
            args,
        });
        cur_pid = next_ppid;
    }

    (stub_node, ancestors)
}

pub fn derive_owner_host_label(stub_pid: u32, hello_client: &str) -> String {
    let (stub_node, ancestors) = collect_ppid_chain(stub_pid);
    resolve_owner_host_label_from_chain(stub_node.as_ref(), &ancestors, hello_client)
}

pub fn evaluate_nearest_host_ancestry(
    stub: Option<&ProcChainNode>,
    ancestors: &[ProcChainNode],
    registered_client: &str,
    strict_peer_auth: bool,
) -> NearestHostVerdict {
    if !strict_peer_auth && stub.is_some_and(is_test_harness_proc) {
        return NearestHostVerdict::TestHarnessFallback {
            host_label: sanitize_client_label(registered_client),
        };
    }

    for node in ancestors {
        if !strict_peer_auth && is_test_harness_proc(node) {
            return NearestHostVerdict::TestHarnessFallback {
                host_label: sanitize_client_label(registered_client),
            };
        }
        if let Some(breaker) = detect_chain_breaker_proc(node) {
            return NearestHostVerdict::BrokenChain {
                detail: format!(
                    "Stub launched inside '{breaker}', breaking process ancestry to the AI host; launch the AI host directly without '{breaker}'"
                ),
            };
        }
        if node.uid == 0 || node.pid <= 1 || node.exe_path.starts_with("/System/") {
            continue;
        }
        if is_self_process_node(node) {
            continue;
        }
        if let Some(matched_host) = match_ancestor_ai_host(node) {
            if host_matches_client_family(&matched_host, registered_client) {
                return NearestHostVerdict::Matched {
                    host_label: matched_host,
                };
            }
            return NearestHostVerdict::HostMismatch {
                found_host: matched_host,
                expected_client: registered_client.to_string(),
            };
        }
    }

    if strict_peer_auth {
        NearestHostVerdict::NoAiHostFound
    } else {
        NearestHostVerdict::TestHarnessFallback {
            host_label: sanitize_client_label(registered_client),
        }
    }
}

pub fn resolve_owner_host_label_from_chain(
    stub: Option<&ProcChainNode>,
    ancestors: &[ProcChainNode],
    hello_client: &str,
) -> String {
    if stub.is_some_and(is_test_harness_proc) {
        return sanitize_client_label(hello_client);
    }

    for node in ancestors {
        if is_test_harness_proc(node) {
            return sanitize_client_label(hello_client);
        }
        if node.uid == 0 || node.pid <= 1 || node.exe_path.starts_with("/System/") {
            continue;
        }
        if is_self_process_node(node) {
            continue;
        }
        if let Some(host) = match_ancestor_ai_host(node) {
            return host;
        }
    }

    sanitize_client_label(hello_client)
}

fn match_ancestor_ai_host(node: &ProcChainNode) -> Option<String> {
    if let Some(host) = identify_bundled_ai_host(&node.exe_path) {
        return Some(host.to_string());
    }
    let raw_proc = RawProcess {
        pid: node.pid,
        ppid: node.ppid,
        pgid: node.pgid,
        uid: node.uid,
        start_abstime: node.start_abstime,
        comm: node.comm.clone(),
        exe_path: node.exe_path.clone(),
        args: node.args.clone(),
        cwd: None,
        env_pairs_redacted_handle: Vec::new(),
        phys_footprint_bytes: 0,
        resident_bytes: 0,
        user_time_ns: 0,
        sys_time_ns: 0,
        disk_read_bytes: 0,
        disk_write_bytes: 0,
        has_controlling_tty: false,
    };
    if let Some(host) = match_host_signature(&raw_proc) {
        return Some(host.to_string());
    }
    if let Some((app_name, bundle_path)) = extract_outermost_app_root(&node.exe_path) {
        if let Some(bundle_host) = resolve_non_terminal_app_host(&app_name, &bundle_path) {
            return Some(bundle_host);
        }
    }
    if !node.exe_path.is_empty() {
        let exe_path = Path::new(&node.exe_path);
        if exe_path.is_file() {
            if let Some(signing_id) = static_signing_identifier(exe_path) {
                if let Some(host) = map_bundle_id_to_host(&signing_id) {
                    return Some(host.to_string());
                }
            }
        }
    }
    None
}

fn detect_chain_breaker_proc(node: &ProcChainNode) -> Option<&'static str> {
    let base = exe_base_lower(&node.exe_path);
    let comm = node.comm.to_ascii_lowercase();
    for (pat, label) in [
        ("tmux", "tmux"),
        ("screen", "screen"),
        ("sshd", "ssh"),
        ("mosh-server", "mosh"),
    ] {
        if base == pat || base.starts_with(&format!("{pat}:")) || comm == pat {
            return Some(label);
        }
    }
    None
}

fn canonical_host_family(label_or_slug: &str) -> String {
    let lower = label_or_slug.trim().to_ascii_lowercase();
    match lower.as_str() {
        "antigravity" | "antigravity ide" => "antigravity".to_string(),
        "opencode" | "opencode_jsonc" | "opencode_json" | "opencode-cli" => "opencode".to_string(),
        "cursor" => "cursor".to_string(),
        "windsurf" => "windsurf".to_string(),
        "claude" | "claude_desktop" | "claude-desktop" | "claude desktop" | "claude_code"
        | "claude-code" | "claude code" => "claude".to_string(),
        "codex" | "chatgpt" => "codex".to_string(),
        "vscode" | "vs-code" | "vs code" | "visual studio code" => "vscode".to_string(),
        "hermes" => "hermes".to_string(),
        "orca" => "orca".to_string(),
        other => other.to_string(),
    }
}

fn host_matches_client_family(matched_host: &str, registered_client: &str) -> bool {
    canonical_host_family(matched_host) == canonical_host_family(registered_client)
}

pub fn sanitize_client_label(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return "unknown".to_string();
    }
    match trimmed.to_ascii_lowercase().as_str() {
        "antigravity" => "Antigravity".to_string(),
        "opencode" | "opencode_jsonc" | "opencode_json" | "opencode-cli" => "OpenCode".to_string(),
        "cursor" => "Cursor".to_string(),
        "windsurf" => "Windsurf".to_string(),
        "claude_desktop" | "claude-desktop" => "Claude Desktop".to_string(),
        "claude_code" | "claude-code" => "Claude Code".to_string(),
        "claude" => "Claude".to_string(),
        "codex" => "Codex".to_string(),
        "vscode" | "vs-code" | "vs code" => "VS Code".to_string(),
        "hermes" => "Hermes".to_string(),
        _ => trimmed.chars().take(64).collect(),
    }
}

fn exe_base_lower(exe_path: &str) -> String {
    Path::new(exe_path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
}

fn is_test_harness_proc(node: &ProcChainNode) -> bool {
    let exe_lower = node.exe_path.to_ascii_lowercase();
    let base = exe_base_lower(&node.exe_path);
    if exe_lower.contains("/debug/deps/") || exe_lower.contains("/release/deps/") {
        return true;
    }
    if base == "cargo"
        && node
            .args
            .iter()
            .any(|a| a == "test" || a == "nextest" || a == "run")
    {
        return true;
    }
    matches!(
        base.as_str(),
        "cargo-nextest" | "nextest" | "pytest" | "xctest"
    )
}

fn is_self_process_node(node: &ProcChainNode) -> bool {
    let exe_lower = node.exe_path.to_ascii_lowercase();
    let comm_lower = node.comm.to_ascii_lowercase();
    exe_lower.contains("mcp-pulse")
        || exe_lower.contains("mcp-pulsed")
        || exe_lower.contains("mcppulse")
        || comm_lower.contains("mcp-pulse")
        || comm_lower.contains("mcp-pulsed")
}

fn resolve_non_terminal_app_host(app_name: &str, bundle_path: &str) -> Option<String> {
    if let Some(bundle_id) = resolve_bundle_id(Path::new(bundle_path)) {
        match bundle_id.as_str() {
            CURSOR_BUNDLE_ID => return Some("Cursor".to_string()),
            WINDSURF_BUNDLE_ID => return Some("Windsurf".to_string()),
            "com.anthropic.claudefordesktop" => return Some("Claude".to_string()),
            "com.microsoft.VSCode" | "com.microsoft.VSCodeInsiders" => {
                return Some("VS Code".to_string())
            }
            "com.openai.chat" | "com.openai.codex" => return Some("Codex".to_string()),
            "dev.zed.Zed" | "dev.zed.Zed-Preview" => return Some("Zed".to_string()),
            "dev.mcppulse.app" | "dev.mcppulse.cli" => return None,
            "com.apple.Terminal"
            | "com.googlecode.iterm2"
            | "com.mitchellh.ghostty"
            | "io.alacritty"
            | "org.alacritty"
            | "net.kovidgoyal.kitty"
            | "com.github.wez.wezterm" => return None,
            _ => {}
        }
    }
    if is_generic_terminal_name(app_name) || app_name.eq_ignore_ascii_case("mcppulse") {
        return None;
    }
    Some(app_name.to_string())
}

fn is_generic_terminal_name(app_name: &str) -> bool {
    matches!(
        app_name.to_ascii_lowercase().as_str(),
        "terminal" | "iterm" | "iterm2" | "ghostty" | "alacritty" | "kitty" | "wezterm"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn node(pid: u32, ppid: u32, exe: &str, comm: &str, args: &[&str]) -> ProcChainNode {
        ProcChainNode {
            pid,
            ppid,
            pgid: pid,
            uid: 501,
            start_abstime: 100,
            exe_path: exe.to_string(),
            comm: comm.to_string(),
            args: args.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn host_attribution_prefers_kernel_parent_over_custom_flag() {
        let stub = node(50, 40, "/usr/local/bin/mcp-pulse", "mcp-pulse", &[]);
        let ancestors = vec![
            node(40, 30, "/bin/zsh", "zsh", &[]),
            node(
                30,
                1,
                "/Applications/Cursor.app/Contents/Frameworks/Cursor Helper.app/Contents/MacOS/Cursor Helper",
                "Cursor Helper",
                &[],
            ),
        ];
        assert_eq!(
            resolve_owner_host_label_from_chain(Some(&stub), &ancestors, "custom"),
            "Cursor"
        );
    }

    #[test]
    fn host_attribution_stops_at_test_harness_and_sanitizes_fallback() {
        let stub = node(
            60,
            50,
            "/repo/target/debug/deps/v2_2_broker_tests-1234",
            "v2_2_broker_tests",
            &[],
        );
        let ancestors = vec![node(
            50,
            1,
            "/Applications/Antigravity.app/Contents/MacOS/Antigravity",
            "Antigravity",
            &[],
        )];
        assert_eq!(
            resolve_owner_host_label_from_chain(Some(&stub), &ancestors, "codex"),
            "Codex"
        );
        assert_eq!(
            resolve_owner_host_label_from_chain(None, &[], "  custom\n\x07client  "),
            "customclient"
        );
    }

    #[test]
    fn host_attribution_uses_bundle_id_even_for_renamed_app() {
        let tmp = tempfile::TempDir::new().unwrap();
        let app_contents = tmp.path().join("RenamedEditor.app/Contents");
        let macos_dir = app_contents.join("MacOS");
        fs::create_dir_all(&macos_dir).unwrap();
        let exe = macos_dir.join("Editor");
        fs::write(&exe, b"bin").unwrap();
        fs::write(
            app_contents.join("Info.plist"),
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>com.todesktop.230313mzl4w4u92</string>
</dict></plist>"#,
        )
        .unwrap();

        let stub = node(70, 60, "/usr/local/bin/mcp-pulse", "mcp-pulse", &[]);
        let ancestors = vec![node(60, 1, &exe.to_string_lossy(), "Editor", &[])];
        assert_eq!(
            resolve_owner_host_label_from_chain(Some(&stub), &ancestors, "custom"),
            "Cursor"
        );
    }

    #[test]
    fn nearest_host_rule_rejects_broken_chains_and_mismatched_ancestors() {
        let stub = node(
            80,
            70,
            "/Users/example/.local/bin/mcp-pulse",
            "mcp-pulse",
            &[],
        );

        // Matching nearest host succeeds.
        let cursor_chain = vec![
            node(70, 60, "/bin/zsh", "zsh", &[]),
            node(
                60,
                1,
                "/Applications/Cursor.app/Contents/MacOS/Cursor",
                "Cursor",
                &[],
            ),
        ];
        assert_eq!(
            evaluate_nearest_host_ancestry(Some(&stub), &cursor_chain, "cursor", true),
            NearestHostVerdict::Matched {
                host_label: "Cursor".to_string()
            }
        );

        // Claiming wrong client under Cursor fails closed.
        assert_eq!(
            evaluate_nearest_host_ancestry(Some(&stub), &cursor_chain, "codex", true),
            NearestHostVerdict::HostMismatch {
                found_host: "Cursor".to_string(),
                expected_client: "codex".to_string(),
            }
        );

        // Nearest-host precedence: Codex spawned inside Cursor must NOT match "cursor".
        let nested_chain = vec![
            node(70, 65, "/opt/homebrew/bin/codex", "codex", &[]),
            node(65, 60, "/bin/zsh", "zsh", &[]),
            node(
                60,
                1,
                "/Applications/Cursor.app/Contents/MacOS/Cursor",
                "Cursor",
                &[],
            ),
        ];
        assert_eq!(
            evaluate_nearest_host_ancestry(Some(&stub), &nested_chain, "cursor", true),
            NearestHostVerdict::HostMismatch {
                found_host: "Codex".to_string(),
                expected_client: "cursor".to_string(),
            }
        );

        // Broken chain via tmux / sshd fails closed with clear explanation.
        let tmux_chain = vec![
            node(70, 60, "/bin/zsh", "zsh", &[]),
            node(60, 1, "/opt/homebrew/bin/tmux", "tmux", &[]),
        ];
        assert!(matches!(
            evaluate_nearest_host_ancestry(Some(&stub), &tmux_chain, "cursor", true),
            NearestHostVerdict::BrokenChain { .. }
        ));
    }
}

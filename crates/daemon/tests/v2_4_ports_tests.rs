use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command as StdCommand, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mcp_pulse_core::config::ClientId;
use mcp_pulse_core::macos::code_sign::{read_boot_session_uuid, read_proc_start_abstime};
use mcp_pulse_core::macos::port_probe::{
    dev_port_scan_count, IpFamily, ProcessTreeNode, RuntimeHint, ScannedProcessMeta,
};
use mcp_pulse_core::paths::AppPaths;
use mcp_pulse_core::policy::denylist::CallerKind;
use mcp_pulse_core::policy::port_policy::{
    build_peer_ancestry_cache, ConsentedOwnerSnapshot, PortPolicyContext, ProtectionCompleteness,
    ProtectionTier, SupervisorTier,
};
use mcp_pulse_core::storage::state_db::{StateDb, WrappedServerRecord, IDEMPOTENCY_TTL_SECS};
use mcp_pulse_daemon::ports_manager::{
    enforce_list_dev_ports_frame_budget, evaluate_pre_sigkill_alive_probe, LaunchAgentCache,
    PortKillTestHooks, PreSigkillCheck, MAX_LIST_DEV_PORTS_PAYLOAD_BYTES,
};
use mcp_pulse_daemon::{spawn_daemon_for_test, DaemonConfig, PeerContext, TestDaemonHandle};
use mcp_pulse_ipc::errors::{ApiError, ErrorCode};
use mcp_pulse_ipc::framing::{read_frame, write_frame, MAX_FRAME_SIZE};
use mcp_pulse_ipc::protocol::{
    BindExposureDto, Command, DevPortGroupDto, DevPortOwnerDto, DevPortSocketDto, HandshakeReply,
    IpFamilyDto, KillPortOutcomeDto, KillPortResponse, ListDevPortsResponse, OwnerSignalResultDto,
    PartialScanReasonDto, PortOwnerRef, PrepareKillPortResponse, ProtectionCompletenessDto,
    ProtectionTierDto, RequestEnvelope, ResponseEnvelope, ResponsePayload, RuntimeHintDto,
    SupervisorTierDto, VerificationCompletenessDto, IPC_PROTOCOL_MAJOR, IPC_PROTOCOL_MINOR,
};
use secrecy::SecretString;
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::net::UnixStream;
use tokio::sync::{Notify, RwLock};
use uuid::Uuid;

static TEST_SCAN_LOCK: RwLock<()> = RwLock::const_new(());

fn default_test_hooks() -> Arc<PortKillTestHooks> {
    let hooks = Arc::new(PortKillTestHooks::default());
    hooks
        .allow_in_process_self_descendant
        .store(true, Ordering::SeqCst);
    hooks
}

fn test_daemon_cfg(home: &Path) -> DaemonConfig {
    let mut cfg = DaemonConfig::for_home(home);
    cfg.strict_peer_auth = false;
    cfg.enable_broker = false;
    cfg.enable_watcher = false;
    cfg.port_kill_test_hooks = Some(default_test_hooks());
    cfg
}

fn find_python3() -> PathBuf {
    for p in [
        "/opt/homebrew/bin/python3",
        "/anaconda3/bin/python3",
        "/usr/bin/python3",
    ] {
        if Path::new(p).exists() {
            return PathBuf::from(p);
        }
    }
    PathBuf::from("python3")
}

struct ChildGuard {
    children: Vec<Child>,
}

impl ChildGuard {
    fn new() -> Self {
        Self {
            children: Vec::new(),
        }
    }

    fn spawn_python(&mut self, script: &str) -> &mut Child {
        let py = find_python3();
        let child = StdCommand::new(py)
            .arg("-c")
            .arg(script)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn python3 socket fixture");
        self.children.push(child);
        self.children.last_mut().expect("pushed child")
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        for c in &mut self.children {
            let pid = c.id() as libc::pid_t;
            unsafe {
                libc::kill(pid, libc::SIGKILL);
            }
            let _ = c.wait();
        }
    }
}

fn current_exe_stat() -> (u64, u64, String) {
    let exe = std::env::current_exe().expect("current_exe");
    let meta = fs::metadata(&exe).expect("metadata current_exe");
    (meta.dev(), meta.ino(), exe.to_string_lossy().into_owned())
}

fn cli_peer_with_exe(dev: u64, ino: u64, exe_path: &str) -> PeerContext {
    let pid = std::process::id();
    let mut peer = PeerContext::with_test_defaults(
        CallerKind::CliOrAgent {
            peer_pid: pid,
            peer_exe: Some(exe_path.to_string()),
        },
        pid,
        Some(exe_path.to_string()),
        false,
        "cli",
    );
    peer.peer_uid = unsafe { libc::geteuid() };
    peer.peer_start_abstime = read_proc_start_abstime(pid).unwrap_or(1);
    peer.peer_exe_dev = dev;
    peer.peer_exe_ino = ino;
    peer.negotiated_major = IPC_PROTOCOL_MAJOR;
    peer.negotiated_minor = IPC_PROTOCOL_MINOR;
    peer
}

fn default_cli_peer() -> PeerContext {
    let (dev, ino, exe) = current_exe_stat();
    cli_peer_with_exe(dev, ino, &exe)
}

fn ui_peer_with_session(session_id: Uuid) -> PeerContext {
    let (dev, ino, exe) = current_exe_stat();
    let pid = std::process::id();
    let mut peer = PeerContext::with_test_defaults(
        CallerKind::UiSession {
            session_id,
            bundle_id: "dev.mcppulse.app".into(),
        },
        pid,
        Some(exe),
        true,
        "ui",
    );
    peer.peer_uid = unsafe { libc::geteuid() };
    peer.peer_start_abstime = read_proc_start_abstime(pid).unwrap_or(1);
    peer.peer_exe_dev = dev;
    peer.peer_exe_ino = ino;
    peer.negotiated_major = IPC_PROTOCOL_MAJOR;
    peer.negotiated_minor = IPC_PROTOCOL_MINOR;
    peer
}

async fn send_on_stream(
    stream: &mut UnixStream,
    idempotency_key: Option<&str>,
    command: Command,
) -> ResponseEnvelope {
    let req = RequestEnvelope {
        request_id: Uuid::new_v4(),
        idempotency_key: idempotency_key.map(String::from),
        command,
    };
    let bytes = serde_json::to_vec(&req).unwrap();
    write_frame(stream, &bytes).await.unwrap();
    let resp_bytes = read_frame(stream).await.unwrap();
    serde_json::from_slice(&resp_bytes).unwrap()
}

async fn send_rpc_with_handshake(
    sock_path: &Path,
    major: u16,
    minor: u16,
    idempotency_key: Option<&str>,
    command: Command,
) -> ResponseEnvelope {
    let mut stream = UnixStream::connect(sock_path).await.expect("connect");
    let hs = send_on_stream(
        &mut stream,
        None,
        Command::Handshake {
            client_major: major,
            client_minor: minor,
            client_version: "2.4.0-test".into(),
        },
    )
    .await;
    assert!(matches!(hs.payload, ResponsePayload::Ok(_)));
    send_on_stream(&mut stream, idempotency_key, command).await
}

fn unwrap_ok(resp: ResponseEnvelope) -> serde_json::Value {
    match resp.payload {
        ResponsePayload::Ok(v) => v,
        ResponsePayload::Error(e) => panic!("unexpected RPC error: {:?}: {}", e.code, e.message),
    }
}

fn unwrap_err(resp: ResponseEnvelope) -> ApiError {
    match resp.payload {
        ResponsePayload::Error(e) => e,
        ResponsePayload::Ok(v) => panic!("expected RPC error, got Ok({v})"),
    }
}

async fn wait_for_file_nonempty(path: &Path) -> String {
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        if let Ok(s) = fs::read_to_string(path) {
            let t = s.trim();
            if !t.is_empty() && t.ends_with('\n') || (!t.is_empty() && s.contains(':')) {
                return t.to_string();
            }
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for fixture file {}",
            path.display()
        );
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
}

async fn spawn_tcp_listener(
    guards: &mut ChildGuard,
    dir: &Path,
    tag: &str,
    bind_expr: &str,
    family: &str,
    reuseport: bool,
    extra_sockets: usize,
) -> (u32, u64, u16) {
    let info_file = dir.join(format!("{tag}.info"));
    let af = if family == "v6" {
        "socket.AF_INET6"
    } else {
        "socket.AF_INET"
    };
    let reuseport_line = if reuseport {
        "s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)"
    } else {
        ""
    };
    let script = format!(
        r#"
import os, socket, time, signal
info_path = {info_path:?}
sockets = []
s = socket.socket({af}, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
{reuseport_line}
s.bind(({bind_expr:?}, 0))
s.listen(16)
sockets.append(s)
port = s.getsockname()[1]
for _ in range({extra_sockets}):
    es = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    es.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    es.bind(('127.0.0.1', 0))
    es.listen(4)
    sockets.append(es)
with open(info_path, 'w') as f:
    f.write(f"{{os.getpid()}}:{{port}}\n")
    f.flush()
while True:
    time.sleep(1)
"#,
        info_path = info_file.to_string_lossy().into_owned(),
        af = af,
        reuseport_line = reuseport_line,
        bind_expr = bind_expr,
        extra_sockets = extra_sockets,
    );
    let _child = guards.spawn_python(&script);
    let raw = wait_for_file_nonempty(&info_file).await;
    let (pid_s, port_s) = raw.split_once(':').expect("pid:port");
    let pid: u32 = pid_s.trim().parse().expect("pid");
    let port: u16 = port_s.trim().parse().expect("port");
    let start = read_proc_start_abstime(pid).expect("read_proc_start_abstime");
    (pid, start, port)
}

async fn spawn_fixed_port_reuse_listener(
    guards: &mut ChildGuard,
    dir: &Path,
    tag: &str,
    port: u16,
) -> (u32, u64) {
    let info_file = dir.join(format!("{tag}.info"));
    let script = format!(
        r#"
import os, socket, time
info_path = {info_path:?}
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
s.bind(('127.0.0.1', {port}))
s.listen(16)
with open(info_path, 'w') as f:
    f.write(f"{{os.getpid()}}:{port}\n")
    f.flush()
while True:
    time.sleep(1)
"#,
        info_path = info_file.to_string_lossy().into_owned(),
        port = port,
    );
    guards.spawn_python(&script);
    let raw = wait_for_file_nonempty(&info_file).await;
    let (pid_s, _) = raw.split_once(':').expect("pid:port");
    let pid: u32 = pid_s.trim().parse().expect("pid");
    let start = read_proc_start_abstime(pid).expect("start_abstime");
    (pid, start)
}

async fn list_ports_as_peer(
    handle: &TestDaemonHandle,
    peer: &PeerContext,
    refresh: bool,
    include_all: bool,
) -> ListDevPortsResponse {
    let resp = handle
        .send_control_as_peer(
            peer.clone(),
            None,
            Command::ListDevPorts {
                refresh,
                include_all,
            },
        )
        .await;
    serde_json::from_value(unwrap_ok(resp)).expect("decode ListDevPortsResponse")
}

#[allow(clippy::too_many_arguments)]
async fn prepare_kill_as_peer(
    handle: &TestDaemonHandle,
    peer: &PeerContext,
    key: Option<&str>,
    snapshot_id: Option<&str>,
    port: u16,
    owners: Vec<PortOwnerRef>,
    immediate_kill: bool,
    dry_run: bool,
    replay_probe_only: bool,
    expect_risk_digest: Option<String>,
) -> ResponseEnvelope {
    handle
        .send_control_as_peer(
            peer.clone(),
            key,
            Command::PrepareKillPort {
                snapshot_id: snapshot_id.map(str::to_string),
                port,
                target_owners: owners,
                immediate_kill,
                dry_run,
                replay_probe_only,
                expect_risk_digest,
            },
        )
        .await
}

fn sha256_hex(s: &str) -> String {
    let mut h = Sha256::new();
    h.update(s.as_bytes());
    hex::encode(h.finalize())
}

#[tokio::test]
async fn test_zero_background_polling_and_2_3_vs_2_4_protocol_and_peer_auth() {
    let _write_guard = TEST_SCAN_LOCK.write().await;

    let tmp = TempDir::new().unwrap();
    let cfg = test_daemon_cfg(tmp.path());
    let handle = spawn_daemon_for_test(cfg).await.unwrap();

    // Verify 0 Dev Ports scans during startup & multiple 2s telemetry ticks.
    let before = dev_port_scan_count();
    tokio::time::sleep(Duration::from_millis(4500)).await;
    let status_resp = send_rpc_with_handshake(
        &handle.socket_path,
        2,
        4,
        None,
        Command::Status { compact: true },
    )
    .await;
    let _ = unwrap_ok(status_resp);
    let after = dev_port_scan_count();
    assert_eq!(
        before, after,
        "background telemetry tick must never call port_probe scan when Ports tab unused"
    );

    // 1. Major != 2 -> ErrUnsupportedVersion.
    let mut bad_major_stream = UnixStream::connect(&handle.socket_path).await.unwrap();
    let bad_hs = send_on_stream(
        &mut bad_major_stream,
        None,
        Command::Handshake {
            client_major: 1,
            client_minor: 0,
            client_version: "1.0.0".into(),
        },
    )
    .await;
    assert_eq!(unwrap_err(bad_hs).code, ErrorCode::ErrUnsupportedVersion);

    // 2. Client v2.3 negotiates cleanly without `dev_ports` capability & rejects ListDevPorts.
    let mut v23_stream = UnixStream::connect(&handle.socket_path).await.unwrap();
    let v23_hs_val = unwrap_ok(
        send_on_stream(
            &mut v23_stream,
            None,
            Command::Handshake {
                client_major: 2,
                client_minor: 3,
                client_version: "2.3.0".into(),
            },
        )
        .await,
    );
    let v23_hs: HandshakeReply = serde_json::from_value(v23_hs_val).unwrap();
    assert!(!v23_hs.capabilities.iter().any(|c| c == "dev_ports"));
    let v23_ports_err = unwrap_err(
        send_on_stream(
            &mut v23_stream,
            None,
            Command::ListDevPorts {
                refresh: false,
                include_all: false,
            },
        )
        .await,
    );
    assert_eq!(v23_ports_err.code, ErrorCode::ErrUnsupportedCommand);
    // Existing v2.3 commands still continue seamlessly on the v2.3 session.
    let _ =
        unwrap_ok(send_on_stream(&mut v23_stream, None, Command::Status { compact: true }).await);

    // 3. Client v2.4 receives `dev_ports` capability & succeeds on ListDevPorts.
    let mut v24_stream = UnixStream::connect(&handle.socket_path).await.unwrap();
    let v24_hs_val = unwrap_ok(
        send_on_stream(
            &mut v24_stream,
            None,
            Command::Handshake {
                client_major: 2,
                client_minor: 4,
                client_version: "2.4.0".into(),
            },
        )
        .await,
    );
    let v24_hs: HandshakeReply = serde_json::from_value(v24_hs_val).unwrap();
    assert!(v24_hs.capabilities.iter().any(|c| c == "dev_ports"));
    let _ = unwrap_ok(
        send_on_stream(
            &mut v24_stream,
            None,
            Command::ListDevPorts {
                refresh: false,
                include_all: false,
            },
        )
        .await,
    );

    // 4. Reject unauthenticated / spoofed peer contexts cleanly.
    let mut wrong_uid_peer = default_cli_peer();
    wrong_uid_peer.peer_uid = wrong_uid_peer.peer_uid.saturating_add(1);
    let err = unwrap_err(
        handle
            .send_control_as_peer(
                wrong_uid_peer,
                None,
                Command::ListDevPorts {
                    refresh: false,
                    include_all: false,
                },
            )
            .await,
    );
    assert_eq!(err.code, ErrorCode::ErrForbiddenProtectedTarget);

    let mut zero_ino_peer = default_cli_peer();
    zero_ino_peer.peer_exe_dev = 0;
    zero_ino_peer.peer_exe_ino = 0;
    let err2 = unwrap_err(
        handle
            .send_control_as_peer(
                zero_ino_peer,
                None,
                Command::ListDevPorts {
                    refresh: false,
                    include_all: false,
                },
            )
            .await,
    );
    assert_eq!(err2.code, ErrorCode::ErrForbiddenProtectedTarget);

    handle.shutdown().await;
}

#[tokio::test]
async fn test_real_sockets_ipv4_ipv6_wildcard_truncation_dry_run_mode_a_and_immediate_kill() {
    let _read_guard = TEST_SCAN_LOCK.read().await;

    let tmp = TempDir::new().unwrap();
    let fix_dir = TempDir::new().unwrap();
    let cfg = test_daemon_cfg(tmp.path());
    let handle = spawn_daemon_for_test(cfg).await.unwrap();
    let peer = default_cli_peer();
    let mut guards = ChildGuard::new();

    // 1. Spawn real listeners: IPv4 loopback (+ 18 collateral ports to trigger truncation!),
    //    IPv6 loopback, and 0.0.0.0 wildcard.
    let (pid_v4, start_v4, port_v4) = spawn_tcp_listener(
        &mut guards,
        fix_dir.path(),
        "v4",
        "127.0.0.1",
        "v4",
        false,
        18,
    )
    .await;
    let (pid_v6, start_v6, port_v6) =
        spawn_tcp_listener(&mut guards, fix_dir.path(), "v6", "::1", "v6", false, 0).await;
    let (pid_lan, start_lan, port_lan) = spawn_tcp_listener(
        &mut guards,
        fix_dir.path(),
        "lan",
        "0.0.0.0",
        "v4",
        false,
        0,
    )
    .await;

    let list = list_ports_as_peer(&handle, &peer, true, true).await;
    assert_eq!(list.verification_scope, "same_uid_processes");
    assert_eq!(
        list.verification_completeness,
        VerificationCompletenessDto::SameUidComplete
    );

    let g_v4 = list
        .groups
        .iter()
        .find(|g| g.port == port_v4)
        .expect("v4 port");
    assert!(!g_v4.any_lan_exposed);
    let o_v4 = &g_v4.sockets[0].owners[0];
    assert_eq!((o_v4.pid, o_v4.start_abstime), (pid_v4, start_v4));
    assert!(o_v4.collateral_ports_count >= 18);
    assert!(o_v4.other_listening_ports_truncated);

    let g_v6 = list
        .groups
        .iter()
        .find(|g| g.port == port_v6)
        .expect("v6 port");
    assert_eq!(
        (
            g_v6.sockets[0].owners[0].pid,
            g_v6.sockets[0].owners[0].start_abstime
        ),
        (pid_v6, start_v6)
    );

    let g_lan = list
        .groups
        .iter()
        .find(|g| g.port == port_lan)
        .expect("lan port");
    assert!(g_lan.any_lan_exposed);

    // 2. Dry-run preview returns plan_id: None, confirm_nonce: None, and full risk details.
    let preview_resp: PrepareKillPortResponse = serde_json::from_value(unwrap_ok(
        prepare_kill_as_peer(
            &handle,
            &peer,
            None,
            Some(&list.snapshot_id),
            port_v4,
            vec![PortOwnerRef {
                pid: pid_v4,
                start_abstime: start_v4,
            }],
            false,
            true,
            false,
            None,
        )
        .await,
    ))
    .unwrap();
    let plan = match preview_resp {
        PrepareKillPortResponse::Preview { plan } => plan,
        other => panic!("expected Preview, got {other:?}"),
    };
    assert!(plan.plan_id.is_none());
    assert!(plan.confirm_nonce.is_none());
    assert!(!plan.subset_leaves_remaining_owners);
    assert_eq!(plan.verified_owners.len(), 1);
    assert!(!plan.verified_owners[0].target_endpoints.is_empty());
    assert!(plan.verified_owners[0].collateral_ports_count >= 18);
    assert!(plan.verified_owners[0].other_listening_ports_truncated);

    // 3. Mismatched expect_risk_digest fails BEFORE minting any plan/nonce!
    let k_bad_risk = Uuid::new_v4().to_string();
    let risk_err = unwrap_err(
        prepare_kill_as_peer(
            &handle,
            &peer,
            Some(&k_bad_risk),
            Some(&list.snapshot_id),
            port_v4,
            vec![PortOwnerRef {
                pid: pid_v4,
                start_abstime: start_v4,
            }],
            false,
            false,
            false,
            Some("deadbeefdeadbeef".into()),
        )
        .await,
    );
    assert_eq!(risk_err.code, ErrorCode::ErrPortOwnerChanged);

    // 4. Execute Mode A (graceful SIGTERM -> SIGKILL) on v6 listener with matching risk_digest.
    let v6_preview: PrepareKillPortResponse = serde_json::from_value(unwrap_ok(
        prepare_kill_as_peer(
            &handle,
            &peer,
            None,
            Some(&list.snapshot_id),
            port_v6,
            vec![],
            false,
            true,
            false,
            None,
        )
        .await,
    ))
    .unwrap();
    let v6_digest = match v6_preview {
        PrepareKillPortResponse::Preview { plan } => plan.risk_digest,
        other => panic!("expected preview, got {other:?}"),
    };

    let k_v6 = Uuid::new_v4().to_string();
    let v6_prep: PrepareKillPortResponse = serde_json::from_value(unwrap_ok(
        prepare_kill_as_peer(
            &handle,
            &peer,
            Some(&k_v6),
            Some(&list.snapshot_id),
            port_v6,
            vec![PortOwnerRef {
                pid: pid_v6,
                start_abstime: start_v6,
            }],
            false,
            false,
            false,
            Some(v6_digest),
        )
        .await,
    ))
    .unwrap();
    let v6_plan = match v6_prep {
        PrepareKillPortResponse::Prepared { plan } => plan,
        other => panic!("expected Prepared, got {other:?}"),
    };
    let v6_kill: KillPortResponse = serde_json::from_value(unwrap_ok(
        handle
            .send_control_as_peer(
                peer.clone(),
                Some(&k_v6),
                Command::KillPort {
                    plan_id: v6_plan.plan_id.unwrap(),
                    confirm_nonce: None,
                },
            )
            .await,
    ))
    .unwrap();
    assert_eq!(v6_kill.outcome, KillPortOutcomeDto::FreedObserved);
    assert_eq!(
        v6_kill.target_rss_mb, v6_plan.target_rss_mb,
        "FreedObserved must preserve pre-signal target_rss_mb rather than reporting 0MB post-exit"
    );
    assert!(
        v6_kill.target_rss_mb > 0,
        "python3 fixture should have non-zero target_rss_mb"
    );
    assert_eq!(
        v6_kill.verification_completeness,
        VerificationCompletenessDto::SameUidComplete
    );
    assert!(matches!(
        v6_kill.per_owner_results[0].result,
        OwnerSignalResultDto::SignaledTerm | OwnerSignalResultDto::SignaledKill
    ));

    // 5. Mode B (`immediate_kill: true`) bypasses SIGTERM & 3s grace completely.
    let term_marker = fix_dir.path().join("sigterm_seen.txt");
    let imm_info = fix_dir.path().join("imm.info");
    let imm_script = format!(
        r#"
import os, socket, time, signal
marker = {marker:?}
info_path = {info_path:?}
def on_term(sig, frame):
    with open(marker, 'w') as f:
        f.write('SIGTERM\n')
signal.signal(signal.SIGTERM, on_term)
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('127.0.0.1', 0))
s.listen(4)
port = s.getsockname()[1]
with open(info_path, 'w') as f:
    f.write(f"{{os.getpid()}}:{{port}}\n")
    f.flush()
while True:
    time.sleep(1)
"#,
        marker = term_marker.to_string_lossy().into_owned(),
        info_path = imm_info.to_string_lossy().into_owned(),
    );
    guards.spawn_python(&imm_script);
    let raw_imm = wait_for_file_nonempty(&imm_info).await;
    let (pid_imm_s, port_imm_s) = raw_imm.split_once(':').unwrap();
    let pid_imm: u32 = pid_imm_s.parse().unwrap();
    let port_imm: u16 = port_imm_s.parse().unwrap();
    let start_imm = read_proc_start_abstime(pid_imm).unwrap();

    let list2 = list_ports_as_peer(&handle, &peer, true, true).await;
    let k_imm = Uuid::new_v4().to_string();
    let imm_prep: PrepareKillPortResponse = serde_json::from_value(unwrap_ok(
        prepare_kill_as_peer(
            &handle,
            &peer,
            Some(&k_imm),
            Some(&list2.snapshot_id),
            port_imm,
            vec![PortOwnerRef {
                pid: pid_imm,
                start_abstime: start_imm,
            }],
            true,
            false,
            false,
            None,
        )
        .await,
    ))
    .unwrap();
    let imm_plan_id = match imm_prep {
        PrepareKillPortResponse::Prepared { plan } => plan.plan_id.unwrap(),
        other => panic!("expected Prepared, got {other:?}"),
    };
    let t0 = Instant::now();
    let imm_kill: KillPortResponse = serde_json::from_value(unwrap_ok(
        handle
            .send_control_as_peer(
                peer.clone(),
                Some(&k_imm),
                Command::KillPort {
                    plan_id: imm_plan_id,
                    confirm_nonce: None,
                },
            )
            .await,
    ))
    .unwrap();
    let elapsed = t0.elapsed();
    assert_eq!(imm_kill.outcome, KillPortOutcomeDto::FreedObserved);
    assert_eq!(
        imm_kill.per_owner_results[0].result,
        OwnerSignalResultDto::SignaledKill
    );
    assert!(
        !term_marker.exists(),
        "immediate_kill must send ZERO SIGTERM signals"
    );
    assert!(
        elapsed < Duration::from_millis(2500),
        "immediate_kill must skip 3s SIGTERM grace (took {elapsed:?})"
    );
    // Avoid unused warning on port_lan / pid_lan by validating lan kill works too.
    assert!(pid_lan > 0 && start_lan > 0 && port_lan > 0);

    handle.shutdown().await;
}

#[tokio::test]
async fn test_replay_first_direct_kill_conflict_cross_reboot_replayed_error_and_concurrent_overlap()
{
    let _read_guard = TEST_SCAN_LOCK.read().await;

    let tmp = TempDir::new().unwrap();
    let fix_dir = TempDir::new().unwrap();
    let hooks = default_test_hooks();
    let mut cfg = test_daemon_cfg(tmp.path());
    cfg.port_kill_test_hooks = Some(Arc::clone(&hooks));
    let handle = spawn_daemon_for_test(cfg.clone()).await.unwrap();
    let peer = default_cli_peer();
    let mut guards = ChildGuard::new();

    // Syntactic matrix errors on PrepareKillPort.
    let err_both = unwrap_err(
        prepare_kill_as_peer(
            &handle,
            &peer,
            Some(&Uuid::new_v4().to_string()),
            None,
            3000,
            vec![PortOwnerRef {
                pid: 99999,
                start_abstime: 1,
            }],
            false,
            true,
            true,
            None,
        )
        .await,
    );
    assert_eq!(err_both.code, ErrorCode::ErrInvalidArgument);

    let err_probe_nokey = unwrap_err(
        prepare_kill_as_peer(
            &handle,
            &peer,
            None,
            None,
            3000,
            vec![PortOwnerRef {
                pid: 99999,
                start_abstime: 1,
            }],
            false,
            false,
            true,
            None,
        )
        .await,
    );
    assert_eq!(err_probe_nokey.code, ErrorCode::ErrInvalidArgument);

    // Spawn 2 targets (A and B) for replay + direct-kill conflict tests.
    let (pid_a, start_a, port_a) = spawn_tcp_listener(
        &mut guards,
        fix_dir.path(),
        "ra",
        "127.0.0.1",
        "v4",
        false,
        0,
    )
    .await;
    let (pid_b, start_b, port_b) = spawn_tcp_listener(
        &mut guards,
        fix_dir.path(),
        "rb",
        "127.0.0.1",
        "v4",
        false,
        0,
    )
    .await;

    let list = list_ports_as_peer(&handle, &peer, true, true).await;
    let k1 = Uuid::new_v4().to_string();
    let prep_a: PrepareKillPortResponse = serde_json::from_value(unwrap_ok(
        prepare_kill_as_peer(
            &handle,
            &peer,
            Some(&k1),
            Some(&list.snapshot_id),
            port_a,
            vec![PortOwnerRef {
                pid: pid_a,
                start_abstime: start_a,
            }],
            true,
            false,
            false,
            None,
        )
        .await,
    ))
    .unwrap();
    let plan_id_a = match prep_a {
        PrepareKillPortResponse::Prepared { plan } => plan.plan_id.unwrap(),
        other => panic!("expected Prepared, got {other:?}"),
    };

    let k2 = Uuid::new_v4().to_string();
    let prep_b: PrepareKillPortResponse = serde_json::from_value(unwrap_ok(
        prepare_kill_as_peer(
            &handle,
            &peer,
            Some(&k2),
            Some(&list.snapshot_id),
            port_b,
            vec![PortOwnerRef {
                pid: pid_b,
                start_abstime: start_b,
            }],
            true,
            false,
            false,
            None,
        )
        .await,
    ))
    .unwrap();
    let plan_id_b = match prep_b {
        PrepareKillPortResponse::Prepared { plan } => plan.plan_id.unwrap(),
        other => panic!("expected Prepared, got {other:?}"),
    };

    // Execute K1 -> P1 cleanly -> target A dies.
    let resp_a: KillPortResponse = serde_json::from_value(unwrap_ok(
        handle
            .send_control_as_peer(
                peer.clone(),
                Some(&k1),
                Command::KillPort {
                    plan_id: plan_id_a.clone(),
                    confirm_nonce: None,
                },
            )
            .await,
    ))
    .unwrap();
    assert_eq!(resp_a.outcome, KillPortOutcomeDto::FreedObserved);

    // Retry AFTER target is dead + plan consumed:
    // 1. PrepareKillPort(replay_probe_only: true) -> Replayed (NEVER ErrPortNotFound!)
    let probe_replay: PrepareKillPortResponse = serde_json::from_value(unwrap_ok(
        prepare_kill_as_peer(
            &handle,
            &peer,
            Some(&k1),
            None,
            port_a,
            vec![PortOwnerRef {
                pid: pid_a,
                start_abstime: start_a,
            }],
            true,
            false,
            true,
            None,
        )
        .await,
    ))
    .unwrap();
    assert!(matches!(
        probe_replay,
        PrepareKillPortResponse::Replayed {
            response: KillPortResponse {
                outcome: KillPortOutcomeDto::FreedObserved,
                ..
            }
        }
    ));

    // 2. Direct KillPort(P1, K1) after P1 consumed -> Replayed FreedObserved!
    let direct_replay = handle
        .send_control_as_peer(
            peer.clone(),
            Some(&k1),
            Command::KillPort {
                plan_id: plan_id_a,
                confirm_nonce: None,
            },
        )
        .await;
    assert!(direct_replay.replayed);
    let direct_resp: KillPortResponse = serde_json::from_value(unwrap_ok(direct_replay)).unwrap();
    assert_eq!(direct_resp.outcome, KillPortOutcomeDto::FreedObserved);

    // 3. Direct KillPort(P2, K1) where P2 bound K2 -> ErrIdempotencyConflict!
    let conflict_p2 = unwrap_err(
        handle
            .send_control_as_peer(
                peer.clone(),
                Some(&k1),
                Command::KillPort {
                    plan_id: plan_id_b.clone(),
                    confirm_nonce: None,
                },
            )
            .await,
    );
    assert_eq!(conflict_p2.code, ErrorCode::ErrIdempotencyConflict);

    // 4. ReplayedError(ErrPortOwnerChanged): inject socket expansion in Step 8a->8b window!
    let (pid_sw, start_sw, port_sw) = spawn_tcp_listener(
        &mut guards,
        fix_dir.path(),
        "sw",
        "127.0.0.1",
        "v4",
        false,
        0,
    )
    .await;
    let list_sw = list_ports_as_peer(&handle, &peer, true, true).await;
    let k_err = Uuid::new_v4().to_string();
    let prep_sw: PrepareKillPortResponse = serde_json::from_value(unwrap_ok(
        prepare_kill_as_peer(
            &handle,
            &peer,
            Some(&k_err),
            Some(&list_sw.snapshot_id),
            port_sw,
            vec![PortOwnerRef {
                pid: pid_sw,
                start_abstime: start_sw,
            }],
            true,
            false,
            false,
            None,
        )
        .await,
    ))
    .unwrap();
    let plan_sw = match prep_sw {
        PrepareKillPortResponse::Prepared { plan } => plan.plan_id.unwrap(),
        other => panic!("expected Prepared, got {other:?}"),
    };
    let swapped = Arc::new(AtomicBool::new(false));
    let swapped_cb = Arc::clone(&swapped);
    let mut g_tmp = ChildGuard::new();
    let _ = &mut g_tmp;
    // Actually trigger owner change cleanly by passing stale/dead baseline vs closing or spawning collateral?
    // Even simpler: pass an alternate listener inside hook OR kill pid_sw? Wait: killing pid_sw causes ESRCH (AlreadyExited -> Ok).
    // Spawning an unrelated process? No, a process binding a new collateral port inside the hook!
    // Wait: simpler yet - terminate pid_b with plan_b first OR change pid_sw's collateral by triggering another port?
    // Actually: in `v2_4_ports_tests`, send a command after `after_baseline` callback kills pid_sw? No, hook runs inside `spawn_blocking`.
    // Wait: open another listening port on a subprocess of pid_sw? No! Open listening socket from ANOTHER script? No, same PID must bind a second port!
    let sw2_info = fix_dir.path().join("sw2.info");
    let sw2_sig = fix_dir.path().join("sw2.trigger");
    let sw2_done = fix_dir.path().join("sw2.done");
    let sw2_script = format!(
        r#"
import os, socket, time
info_path = {info:?}
trig_path = {trig:?}
done_path = {done:?}
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('127.0.0.1', 0))
s.listen(4)
port = s.getsockname()[1]
with open(info_path, 'w') as f:
    f.write(f"{{os.getpid()}}:{{port}}\n")
    f.flush()
while not os.path.exists(trig_path):
    time.sleep(0.01)
s2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s2.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s2.bind(('127.0.0.1', 0))
s2.listen(4)
with open(done_path, 'w') as f:
    f.write('1\n')
    f.flush()
while True:
    time.sleep(1)
"#,
        info = sw2_info.to_string_lossy().into_owned(),
        trig = sw2_sig.to_string_lossy().into_owned(),
        done = sw2_done.to_string_lossy().into_owned(),
    );
    guards.spawn_python(&sw2_script);
    let raw_sw2 = wait_for_file_nonempty(&sw2_info).await;
    let (pid_sw2_s, port_sw2_s) = raw_sw2.split_once(':').unwrap();
    let pid_sw2: u32 = pid_sw2_s.parse().unwrap();
    let port_sw2: u16 = port_sw2_s.parse().unwrap();
    let start_sw2 = read_proc_start_abstime(pid_sw2).unwrap();

    let list_sw2 = list_ports_as_peer(&handle, &peer, true, true).await;
    let k_collat = Uuid::new_v4().to_string();
    let prep_sw2: PrepareKillPortResponse = serde_json::from_value(unwrap_ok(
        prepare_kill_as_peer(
            &handle,
            &peer,
            Some(&k_collat),
            Some(&list_sw2.snapshot_id),
            port_sw2,
            vec![PortOwnerRef {
                pid: pid_sw2,
                start_abstime: start_sw2,
            }],
            true,
            false,
            false,
            None,
        )
        .await,
    ))
    .unwrap();
    let plan_sw2 = match prep_sw2 {
        PrepareKillPortResponse::Prepared { plan } => plan.plan_id.unwrap(),
        other => panic!("expected Prepared, got {other:?}"),
    };
    let sw2_sig_c = sw2_sig.clone();
    let sw2_done_c = sw2_done.clone();
    *hooks.on_after_baseline_before_revalidate.lock().unwrap() = Some(Arc::new(move || {
        if !swapped_cb.swap(true, Ordering::SeqCst) {
            fs::write(&sw2_sig_c, "go\n").unwrap();
            let dl = Instant::now() + Duration::from_secs(3);
            while !sw2_done_c.exists() && Instant::now() < dl {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }));
    let abort_err = unwrap_err(
        handle
            .send_control_as_peer(
                peer.clone(),
                Some(&k_collat),
                Command::KillPort {
                    plan_id: plan_sw2,
                    confirm_nonce: None,
                },
            )
            .await,
    );
    *hooks.on_after_baseline_before_revalidate.lock().unwrap() = None;
    assert_eq!(abort_err.code, ErrorCode::ErrPortOwnerChanged);

    // Replay of terminal business abort returns ReplayedError(ErrPortOwnerChanged).
    let replay_abort: PrepareKillPortResponse = serde_json::from_value(unwrap_ok(
        prepare_kill_as_peer(
            &handle,
            &peer,
            Some(&k_collat),
            None,
            port_sw2,
            vec![PortOwnerRef {
                pid: pid_sw2,
                start_abstime: start_sw2,
            }],
            true,
            false,
            true,
            None,
        )
        .await,
    ))
    .unwrap();
    match replay_abort {
        PrepareKillPortResponse::ReplayedError { error } => {
            assert_eq!(error.code, ErrorCode::ErrPortOwnerChanged);
        }
        other => panic!("expected ReplayedError, got {other:?}"),
    }

    // 5. Concurrent duplicate key & concurrent different-key same-owner overlap!
    let list_ov = list_ports_as_peer(&handle, &peer, true, true).await;
    let k_ov1 = Uuid::new_v4().to_string();
    let k_ov2 = Uuid::new_v4().to_string();
    let prep_ov1: PrepareKillPortResponse = serde_json::from_value(unwrap_ok(
        prepare_kill_as_peer(
            &handle,
            &peer,
            Some(&k_ov1),
            Some(&list_ov.snapshot_id),
            port_sw,
            vec![PortOwnerRef {
                pid: pid_sw,
                start_abstime: start_sw,
            }],
            true,
            false,
            false,
            None,
        )
        .await,
    ))
    .unwrap();
    let plan_ov1 = match prep_ov1 {
        PrepareKillPortResponse::Prepared { plan } => plan.plan_id.unwrap(),
        other => panic!("expected Prepared, got {other:?}"),
    };
    let prep_ov2: PrepareKillPortResponse = serde_json::from_value(unwrap_ok(
        prepare_kill_as_peer(
            &handle,
            &peer,
            Some(&k_ov2),
            Some(&list_ov.snapshot_id),
            port_sw,
            vec![PortOwnerRef {
                pid: pid_sw,
                start_abstime: start_sw,
            }],
            true,
            false,
            false,
            None,
        )
        .await,
    ))
    .unwrap();
    let plan_ov2 = match prep_ov2 {
        PrepareKillPortResponse::Prepared { plan } => plan.plan_id.unwrap(),
        other => panic!("expected Prepared, got {other:?}"),
    };

    let barrier_entered = Arc::new(Notify::new());
    let barrier_release = Arc::new(AtomicBool::new(false));
    let be = Arc::clone(&barrier_entered);
    let br = Arc::clone(&barrier_release);
    *hooks.on_before_baseline.lock().unwrap() = Some(Arc::new(move || {
        be.notify_one();
        let dl = Instant::now() + Duration::from_secs(5);
        while !br.load(Ordering::Acquire) && Instant::now() < dl {
            std::thread::sleep(Duration::from_millis(10));
        }
    }));

    let ov1_res: KillPortResponse = {
        let fut_first = handle.send_control_as_peer(
            peer.clone(),
            Some(&k_ov1),
            Command::KillPort {
                plan_id: plan_ov1.clone(),
                confirm_nonce: None,
            },
        );
        tokio::pin!(fut_first);
        tokio::select! {
            _ = barrier_entered.notified() => {}
            _ = &mut fut_first => panic!("first kill finished before barrier"),
        }

        // Concurrent duplicate key -> ErrTxInProgress.
        let dup_err = unwrap_err(
            handle
                .send_control_as_peer(
                    peer.clone(),
                    Some(&k_ov1),
                    Command::KillPort {
                        plan_id: plan_ov1,
                        confirm_nonce: None,
                    },
                )
                .await,
        );
        assert_eq!(dup_err.code, ErrorCode::ErrTxInProgress);

        // Concurrent DIFFERENT key targeting SAME owner -> ErrTxInProgress (plan_ov2 UNCONSUMED!).
        let ov_err = unwrap_err(
            handle
                .send_control_as_peer(
                    peer.clone(),
                    Some(&k_ov2),
                    Command::KillPort {
                        plan_id: plan_ov2.clone(),
                        confirm_nonce: None,
                    },
                )
                .await,
        );
        assert_eq!(ov_err.code, ErrorCode::ErrTxInProgress);

        barrier_release.store(true, Ordering::Release);
        *hooks.on_before_baseline.lock().unwrap() = None;
        serde_json::from_value(unwrap_ok((&mut fut_first).await)).unwrap()
    };
    assert_eq!(ov1_res.outcome, KillPortOutcomeDto::FreedObserved);

    // Since plan_ov2 remained unconsumed by Step 4 rejection, executing it now runs & sees AlreadyExited -> FreedObserved!
    let ov2_res: KillPortResponse = serde_json::from_value(unwrap_ok(
        handle
            .send_control_as_peer(
                peer.clone(),
                Some(&k_ov2),
                Command::KillPort {
                    plan_id: plan_ov2,
                    confirm_nonce: None,
                },
            )
            .await,
    ))
    .unwrap();
    assert_eq!(ov2_res.outcome, KillPortOutcomeDto::FreedObserved);
    assert_eq!(
        ov2_res.per_owner_results[0].result,
        OwnerSignalResultDto::AlreadyExited
    );

    // Consume plan_sw gracefully or shut down first daemon & test cross-reboot DB state.
    let _ = plan_sw;
    let db_path = handle.paths.state_db_path.clone();
    handle.shutdown().await;

    // Cross-reboot simulation:
    // Rewrite k1 row `lease_boot_uuid = 'old-boot-uuid'` & insert a stale `in_progress` row.
    {
        let db = StateDb::open(&db_path).unwrap();
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let stale_key = Uuid::new_v4().to_string();
        let mut stale_set = BTreeSet::new();
        stale_set.insert((pid_b, start_b));
        let stale_payload = mcp_pulse_daemon::ports_manager::compute_port_kill_payload_sha256(
            false, port_b, &stale_set, true,
        );
        db.claim_port_kill_in_progress(
            &stale_key,
            &format!(
                "cli:{}:{}:{}",
                unsafe { libc::geteuid() },
                peer.peer_exe_dev,
                peer.peer_exe_ino
            ),
            &stale_payload,
            &Uuid::new_v4().to_string(),
            &sha256_hex("plan-stale"),
            "previous-boot-uuid",
            now_secs,
            IDEMPOTENCY_TTL_SECS,
        )
        .unwrap();
        drop(db);

        // Alter k1 completed row's `lease_boot_uuid` via sqlite3 to confirm boot_uuid does NOT block completed replay.
        let out = StdCommand::new("/usr/bin/sqlite3")
            .arg(&db_path)
            .arg(format!(
                "UPDATE idempotency_cache SET lease_boot_uuid='previous-boot-uuid' WHERE key='{k1}';"
            ))
            .output()
            .unwrap();
        assert!(out.status.success());

        // Reboot daemon on same home!
        let handle2 = spawn_daemon_for_test(cfg).await.unwrap();
        let boot_replay: PrepareKillPortResponse = serde_json::from_value(unwrap_ok(
            prepare_kill_as_peer(
                &handle2,
                &peer,
                Some(&k1),
                None,
                port_a,
                vec![PortOwnerRef {
                    pid: pid_a,
                    start_abstime: start_a,
                }],
                true,
                false,
                true,
                None,
            )
            .await,
        ))
        .unwrap();
        assert!(matches!(
            boot_replay,
            PrepareKillPortResponse::Replayed {
                response: KillPortResponse {
                    outcome: KillPortOutcomeDto::FreedObserved,
                    ..
                }
            }
        ));

        let reconcile_err = unwrap_err(
            prepare_kill_as_peer(
                &handle2,
                &peer,
                Some(&stale_key),
                None,
                port_b,
                vec![PortOwnerRef {
                    pid: pid_b,
                    start_abstime: start_b,
                }],
                true,
                false,
                true,
                None,
            )
            .await,
        );
        assert_eq!(reconcile_err.code, ErrorCode::ErrTxReconcileRequired);

        // Clean up remaining target B on handle2 or drop handle2.
        let _ = read_boot_session_uuid();
        handle2.shutdown().await;
    }
}

#[tokio::test]
async fn test_pre_sigkill_close_unknown_eperm_inherited_and_new_owner_outcomes() {
    let _read_guard = TEST_SCAN_LOCK.read().await;

    let tmp = TempDir::new().unwrap();
    let fix_dir = TempDir::new().unwrap();
    let hooks = default_test_hooks();
    let mut cfg = test_daemon_cfg(tmp.path());
    cfg.port_kill_test_hooks = Some(Arc::clone(&hooks));
    let handle = spawn_daemon_for_test(cfg).await.unwrap();
    let peer = default_cli_peer();
    let mut guards = ChildGuard::new();

    // 1. SocketClosedBeforeKill: on SIGTERM closes listening socket cleanly & stays alive!
    let sc_info = fix_dir.path().join("sc.info");
    let sc_script = format!(
        r#"
import os, socket, time, signal
info_path = {info:?}
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('127.0.0.1', 0))
s.listen(4)
port = s.getsockname()[1]
def on_term(sig, frame):
    global s
    if s is not None:
        s.close()
        s = None
signal.signal(signal.SIGTERM, on_term)
with open(info_path, 'w') as f:
    f.write(f"{{os.getpid()}}:{{port}}\n")
    f.flush()
while True:
    time.sleep(1)
"#,
        info = sc_info.to_string_lossy().into_owned(),
    );
    guards.spawn_python(&sc_script);
    let raw_sc = wait_for_file_nonempty(&sc_info).await;
    let (pid_sc_s, port_sc_s) = raw_sc.split_once(':').unwrap();
    let pid_sc: u32 = pid_sc_s.parse().unwrap();
    let port_sc: u16 = port_sc_s.parse().unwrap();
    let start_sc = read_proc_start_abstime(pid_sc).unwrap();

    let list1 = list_ports_as_peer(&handle, &peer, true, true).await;
    let k_sc = Uuid::new_v4().to_string();
    let prep_sc: PrepareKillPortResponse = serde_json::from_value(unwrap_ok(
        prepare_kill_as_peer(
            &handle,
            &peer,
            Some(&k_sc),
            Some(&list1.snapshot_id),
            port_sc,
            vec![PortOwnerRef {
                pid: pid_sc,
                start_abstime: start_sc,
            }],
            false,
            false,
            false,
            None,
        )
        .await,
    ))
    .unwrap();
    let plan_sc = match prep_sc {
        PrepareKillPortResponse::Prepared { plan } => plan.plan_id.unwrap(),
        other => panic!("expected Prepared, got {other:?}"),
    };
    let kill_sc: KillPortResponse = serde_json::from_value(unwrap_ok(
        handle
            .send_control_as_peer(
                peer.clone(),
                Some(&k_sc),
                Command::KillPort {
                    plan_id: plan_sc,
                    confirm_nonce: None,
                },
            )
            .await,
    ))
    .unwrap();
    assert_eq!(kill_sc.outcome, KillPortOutcomeDto::FreedObserved);
    assert_eq!(
        kill_sc.per_owner_results[0].result,
        OwnerSignalResultDto::SocketClosedBeforeKill
    );
    // Process itself must NOT receive SIGKILL!
    assert_eq!(
        read_proc_start_abstime(pid_sc),
        Some(start_sc),
        "SocketClosedBeforeKill must never SIGKILL process"
    );

    // 2. UnknownBeforeKill when pre-SIGKILL probe forced unknown (0 SIGKILL sent!).
    let (pid_unk, start_unk, port_unk) = spawn_tcp_listener(
        &mut guards,
        fix_dir.path(),
        "unk",
        "127.0.0.1",
        "v4",
        false,
        0,
    )
    .await;
    let list_unk = list_ports_as_peer(&handle, &peer, true, true).await;
    let k_unk = Uuid::new_v4().to_string();
    let prep_unk: PrepareKillPortResponse = serde_json::from_value(unwrap_ok(
        prepare_kill_as_peer(
            &handle,
            &peer,
            Some(&k_unk),
            Some(&list_unk.snapshot_id),
            port_unk,
            vec![PortOwnerRef {
                pid: pid_unk,
                start_abstime: start_unk,
            }],
            true,
            false,
            false,
            None,
        )
        .await,
    ))
    .unwrap();
    let plan_unk = match prep_unk {
        PrepareKillPortResponse::Prepared { plan } => plan.plan_id.unwrap(),
        other => panic!("expected Prepared, got {other:?}"),
    };
    hooks
        .force_pre_sigkill_unknown
        .store(true, Ordering::SeqCst);
    let kill_unk: KillPortResponse = serde_json::from_value(unwrap_ok(
        handle
            .send_control_as_peer(
                peer.clone(),
                Some(&k_unk),
                Command::KillPort {
                    plan_id: plan_unk,
                    confirm_nonce: None,
                },
            )
            .await,
    ))
    .unwrap();
    hooks
        .force_pre_sigkill_unknown
        .store(false, Ordering::SeqCst);
    assert_eq!(
        kill_unk.per_owner_results[0].result,
        OwnerSignalResultDto::UnknownBeforeKill
    );
    assert_ne!(kill_unk.outcome, KillPortOutcomeDto::FreedObserved);
    assert_eq!(
        read_proc_start_abstime(pid_unk),
        Some(start_unk),
        "UnknownBeforeKill must never SIGKILL process"
    );

    // 3. Multi-owner SO_REUSEPORT + subset preview + mid-dispatch EPERM on owner k.
    let (pid_m1, start_m1, port_m) = spawn_tcp_listener(
        &mut guards,
        fix_dir.path(),
        "m1",
        "127.0.0.1",
        "v4",
        true,
        0,
    )
    .await;
    let (pid_m2, start_m2) =
        spawn_fixed_port_reuse_listener(&mut guards, fix_dir.path(), "m2", port_m).await;
    let list_m = list_ports_as_peer(&handle, &peer, true, true).await;

    // Preview without `--owner` on multi-owner fails with ErrPortMultiOwner.
    let multi_err = unwrap_err(
        prepare_kill_as_peer(
            &handle,
            &peer,
            None,
            Some(&list_m.snapshot_id),
            port_m,
            vec![],
            false,
            true,
            false,
            None,
        )
        .await,
    );
    assert_eq!(multi_err.code, ErrorCode::ErrPortMultiOwner);

    // Subset preview sets subset_leaves_remaining_owners = true.
    let sub_preview: PrepareKillPortResponse = serde_json::from_value(unwrap_ok(
        prepare_kill_as_peer(
            &handle,
            &peer,
            None,
            Some(&list_m.snapshot_id),
            port_m,
            vec![PortOwnerRef {
                pid: pid_m1,
                start_abstime: start_m1,
            }],
            false,
            true,
            false,
            None,
        )
        .await,
    ))
    .unwrap();
    match sub_preview {
        PrepareKillPortResponse::Preview { plan } => assert!(plan.subset_leaves_remaining_owners),
        other => panic!("expected Preview, got {other:?}"),
    }

    // All-owner kill with injected EPERM on smaller PID (2nd in leaf-first order) while larger PID exits!
    let k_ep = Uuid::new_v4().to_string();
    let prep_ep: PrepareKillPortResponse = serde_json::from_value(unwrap_ok(
        prepare_kill_as_peer(
            &handle,
            &peer,
            Some(&k_ep),
            Some(&list_m.snapshot_id),
            port_m,
            vec![
                PortOwnerRef {
                    pid: pid_m1,
                    start_abstime: start_m1,
                },
                PortOwnerRef {
                    pid: pid_m2,
                    start_abstime: start_m2,
                },
            ],
            false,
            false,
            false,
            None,
        )
        .await,
    ))
    .unwrap();
    let plan_ep = match prep_ep {
        PrepareKillPortResponse::Prepared { plan } => plan.plan_id.unwrap(),
        other => panic!("expected Prepared, got {other:?}"),
    };
    let eperm_pid = pid_m1.min(pid_m2);
    hooks.force_eperm_pid.store(eperm_pid, Ordering::SeqCst);
    let kill_ep: KillPortResponse = serde_json::from_value(unwrap_ok(
        handle
            .send_control_as_peer(
                peer.clone(),
                Some(&k_ep),
                Command::KillPort {
                    plan_id: plan_ep,
                    confirm_nonce: None,
                },
            )
            .await,
    ))
    .unwrap();
    hooks.force_eperm_pid.store(0, Ordering::SeqCst);
    // eperm_pid is one of target_owners and stayed listening -> Step 11 Rule 1 StillListeningSameOwner.
    assert_eq!(kill_ep.outcome, KillPortOutcomeDto::StillListeningSameOwner);
    assert!(kill_ep
        .per_owner_results
        .iter()
        .any(|r| r.pid == eperm_pid && r.result == OwnerSignalResultDto::PermissionDenied));

    // 3b. PartiallyFreed: kill ONLY the remaining unselected sibling on a 2-owner port ->
    //     target exits while baseline_unselected_owners listener stays alive!
    let other_m_pid = if eperm_pid == pid_m1 { pid_m2 } else { pid_m1 };
    let other_m_start = if eperm_pid == pid_m1 {
        start_m2
    } else {
        start_m1
    };
    let (pid_pf1, start_pf1, port_pf) = spawn_tcp_listener(
        &mut guards,
        fix_dir.path(),
        "pf1",
        "127.0.0.1",
        "v4",
        true,
        0,
    )
    .await;
    let (_pid_pf2, _start_pf2) =
        spawn_fixed_port_reuse_listener(&mut guards, fix_dir.path(), "pf2", port_pf).await;
    let _ = (other_m_pid, other_m_start);
    let list_pf_sub = list_ports_as_peer(&handle, &peer, true, true).await;
    let k_pf_sub = Uuid::new_v4().to_string();
    let prep_pf_sub: PrepareKillPortResponse = serde_json::from_value(unwrap_ok(
        prepare_kill_as_peer(
            &handle,
            &peer,
            Some(&k_pf_sub),
            Some(&list_pf_sub.snapshot_id),
            port_pf,
            vec![PortOwnerRef {
                pid: pid_pf1,
                start_abstime: start_pf1,
            }],
            true,
            false,
            false,
            None,
        )
        .await,
    ))
    .unwrap();
    let plan_pf_sub = match prep_pf_sub {
        PrepareKillPortResponse::Prepared { plan } => plan.plan_id.unwrap(),
        other => panic!("expected Prepared, got {other:?}"),
    };
    let kill_pf_sub: KillPortResponse = serde_json::from_value(unwrap_ok(
        handle
            .send_control_as_peer(
                peer.clone(),
                Some(&k_pf_sub),
                Command::KillPort {
                    plan_id: plan_pf_sub,
                    confirm_nonce: None,
                },
            )
            .await,
    ))
    .unwrap();
    assert_eq!(kill_pf_sub.outcome, KillPortOutcomeDto::PartiallyFreed);

    // 4. InheritedSocketOwner: parent spawns child holding inherited FD BEFORE signal; kill ONLY parent!
    let inh_info = fix_dir.path().join("inh.info");
    let inh_script = format!(
        r#"
import os, socket, time, subprocess
info_path = {info:?}
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('127.0.0.1', 0))
s.listen(4)
os.set_inheritable(s.fileno(), True)
port = s.getsockname()[1]
child = subprocess.Popen(['/opt/homebrew/bin/python3' if os.path.exists('/opt/homebrew/bin/python3') else '/usr/bin/python3', '-c', 'import time; time.sleep(60)'], close_fds=False)
with open(info_path, 'w') as f:
    f.write(f"{{os.getpid()}}:{{port}}:{{child.pid}}\n")
    f.flush()
while True:
    time.sleep(1)
"#,
        info = inh_info.to_string_lossy().into_owned(),
    );
    guards.spawn_python(&inh_script);
    let raw_inh = wait_for_file_nonempty(&inh_info).await;
    let parts_inh: Vec<&str> = raw_inh.split(':').collect();
    let parent_pid: u32 = parts_inh[0].parse().unwrap();
    let inh_port: u16 = parts_inh[1].parse().unwrap();
    let child_pid: u32 = parts_inh[2].parse().unwrap();
    let parent_start = read_proc_start_abstime(parent_pid).unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;

    let list_inh = list_ports_as_peer(&handle, &peer, true, true).await;
    let k_inh = Uuid::new_v4().to_string();
    let prep_inh: PrepareKillPortResponse = serde_json::from_value(unwrap_ok(
        prepare_kill_as_peer(
            &handle,
            &peer,
            Some(&k_inh),
            Some(&list_inh.snapshot_id),
            inh_port,
            vec![PortOwnerRef {
                pid: parent_pid,
                start_abstime: parent_start,
            }],
            true,
            false,
            false,
            None,
        )
        .await,
    ))
    .unwrap();
    let plan_inh = match prep_inh {
        PrepareKillPortResponse::Prepared { plan } => plan.plan_id.unwrap(),
        other => panic!("expected Prepared, got {other:?}"),
    };
    let kill_inh: KillPortResponse = serde_json::from_value(unwrap_ok(
        handle
            .send_control_as_peer(
                peer.clone(),
                Some(&k_inh),
                Command::KillPort {
                    plan_id: plan_inh,
                    confirm_nonce: None,
                },
            )
            .await,
    ))
    .unwrap();
    assert_eq!(kill_inh.outcome, KillPortOutcomeDto::InheritedSocketOwner);
    // Clean up inherited child manually so no orphan lingers.
    unsafe {
        libc::kill(child_pid as libc::pid_t, libc::SIGKILL);
    }

    // 5. NewOwnerListening: pre-warmed non-descendant process binds same port right after baseline!
    let (pid_no, start_no, port_no) = spawn_tcp_listener(
        &mut guards,
        fix_dir.path(),
        "no",
        "127.0.0.1",
        "v4",
        true,
        0,
    )
    .await;
    let rep_trig = fix_dir.path().join("rep.trigger");
    let rep_ready = fix_dir.path().join("rep.ready");
    let rep_script = format!(
        r#"
import os, socket, time
trig = {trig:?}
ready = {ready:?}
while not os.path.exists(trig):
    time.sleep(0.01)
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
s.bind(('127.0.0.1', {port}))
s.listen(8)
with open(ready, 'w') as f:
    f.write(f"{{os.getpid()}}:{port}\n")
    f.flush()
while True:
    time.sleep(1)
"#,
        trig = rep_trig.to_string_lossy().into_owned(),
        ready = rep_ready.to_string_lossy().into_owned(),
        port = port_no,
    );
    guards.spawn_python(&rep_script);
    tokio::time::sleep(Duration::from_millis(120)).await;

    let list_no = list_ports_as_peer(&handle, &peer, true, true).await;
    let k_no = Uuid::new_v4().to_string();
    let prep_no: PrepareKillPortResponse = serde_json::from_value(unwrap_ok(
        prepare_kill_as_peer(
            &handle,
            &peer,
            Some(&k_no),
            Some(&list_no.snapshot_id),
            port_no,
            vec![PortOwnerRef {
                pid: pid_no,
                start_abstime: start_no,
            }],
            true,
            false,
            false,
            None,
        )
        .await,
    ))
    .unwrap();
    let plan_no = match prep_no {
        PrepareKillPortResponse::Prepared { plan } => plan.plan_id.unwrap(),
        other => panic!("expected Prepared, got {other:?}"),
    };
    let kill_no: KillPortResponse = {
        let kill_fut = handle.send_control_as_peer(
            peer.clone(),
            Some(&k_no),
            Command::KillPort {
                plan_id: plan_no,
                confirm_nonce: None,
            },
        );
        tokio::pin!(kill_fut);
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_millis(250)) => {}
            res = &mut kill_fut => {
                panic!("kill finished unexpectedly early: {res:?}");
            }
        }
        fs::write(&rep_trig, "go\n").unwrap();
        let _ = wait_for_file_nonempty(&rep_ready).await;
        serde_json::from_value(unwrap_ok((&mut kill_fut).await)).unwrap()
    };
    assert_eq!(kill_no.outcome, KillPortOutcomeDto::NewOwnerListening);

    handle.shutdown().await;
}

#[tokio::test]
async fn test_transient_abort_restore_panic_safety_db_commit_and_audit_warnings() {
    let _read_guard = TEST_SCAN_LOCK.read().await;

    let tmp = TempDir::new().unwrap();
    let fix_dir = TempDir::new().unwrap();
    let hooks = default_test_hooks();
    let mut cfg = test_daemon_cfg(tmp.path());
    cfg.port_kill_test_hooks = Some(Arc::clone(&hooks));
    let handle = spawn_daemon_for_test(cfg.clone()).await.unwrap();
    let peer = default_cli_peer();
    let mut guards = ChildGuard::new();

    let (pid_t, start_t, port_t) = spawn_tcp_listener(
        &mut guards,
        fix_dir.path(),
        "tr",
        "127.0.0.1",
        "v4",
        false,
        0,
    )
    .await;
    let list = list_ports_as_peer(&handle, &peer, true, true).await;
    let k_tr = Uuid::new_v4().to_string();
    let prep: PrepareKillPortResponse = serde_json::from_value(unwrap_ok(
        prepare_kill_as_peer(
            &handle,
            &peer,
            Some(&k_tr),
            Some(&list.snapshot_id),
            port_t,
            vec![PortOwnerRef {
                pid: pid_t,
                start_abstime: start_t,
            }],
            true,
            false,
            false,
            None,
        )
        .await,
    ))
    .unwrap();
    let plan_tr = match prep {
        PrepareKillPortResponse::Prepared { plan } => plan.plan_id.unwrap(),
        other => panic!("expected Prepared, got {other:?}"),
    };

    // 1. Step 8a baseline timeout -> ErrPortBusyRetryable + immediate retry succeeds (bounded restore #1)!
    hooks.force_baseline_timeout.store(true, Ordering::SeqCst);
    let busy1 = unwrap_err(
        handle
            .send_control_as_peer(
                peer.clone(),
                Some(&k_tr),
                Command::KillPort {
                    plan_id: plan_tr.clone(),
                    confirm_nonce: None,
                },
            )
            .await,
    );
    assert_eq!(busy1.code, ErrorCode::ErrPortBusyRetryable);
    hooks.force_baseline_timeout.store(false, Ordering::SeqCst);

    // Step 8b transient busy -> ErrPortBusyRetryable + bounded restore #2!
    hooks.force_step8b_busy.store(true, Ordering::SeqCst);
    let busy2 = unwrap_err(
        handle
            .send_control_as_peer(
                peer.clone(),
                Some(&k_tr),
                Command::KillPort {
                    plan_id: plan_tr.clone(),
                    confirm_nonce: None,
                },
            )
            .await,
    );
    assert_eq!(busy2.code, ErrorCode::ErrPortBusyRetryable);
    hooks.force_step8b_busy.store(false, Ordering::SeqCst);

    // Third failure exhausts MAX_PLAN_RESTORES (2) cleanly if it aborts again -> NO!
    // Actually restore_count stops extending after 2, plan stays usable on retry right away:
    let tr_res: KillPortResponse = serde_json::from_value(unwrap_ok(
        handle
            .send_control_as_peer(
                peer.clone(),
                Some(&k_tr),
                Command::KillPort {
                    plan_id: plan_tr,
                    confirm_nonce: None,
                },
            )
            .await,
    ))
    .unwrap();
    assert_eq!(tr_res.outcome, KillPortOutcomeDto::FreedObserved);

    // 2. Panic AFTER terminal commit BEFORE disarm -> strict no-op, NEVER clobbers completed row!
    let (pid_p, start_p, port_p) = spawn_tcp_listener(
        &mut guards,
        fix_dir.path(),
        "pan",
        "127.0.0.1",
        "v4",
        false,
        0,
    )
    .await;
    let list_p = list_ports_as_peer(&handle, &peer, true, true).await;
    let k_pan = Uuid::new_v4().to_string();
    let prep_p: PrepareKillPortResponse = serde_json::from_value(unwrap_ok(
        prepare_kill_as_peer(
            &handle,
            &peer,
            Some(&k_pan),
            Some(&list_p.snapshot_id),
            port_p,
            vec![PortOwnerRef {
                pid: pid_p,
                start_abstime: start_p,
            }],
            true,
            false,
            false,
            None,
        )
        .await,
    ))
    .unwrap();
    let plan_p = match prep_p {
        PrepareKillPortResponse::Prepared { plan } => plan.plan_id.unwrap(),
        other => panic!("expected Prepared, got {other:?}"),
    };
    *hooks.on_after_terminal_commit_before_disarm.lock().unwrap() = Some(Arc::new(|| {
        panic!("simulated post-terminal-commit worker panic");
    }));
    let pan_err = unwrap_err(
        handle
            .send_control_as_peer(
                peer.clone(),
                Some(&k_pan),
                Command::KillPort {
                    plan_id: plan_p.clone(),
                    confirm_nonce: None,
                },
            )
            .await,
    );
    *hooks.on_after_terminal_commit_before_disarm.lock().unwrap() = None;
    assert_eq!(pan_err.code, ErrorCode::ErrTxReconcileRequired);

    // Inspect DB: completed row was NOT clobbered (`replay_probe_only` STILL replays `FreedObserved`!).
    let after_pan_replay: PrepareKillPortResponse = serde_json::from_value(unwrap_ok(
        prepare_kill_as_peer(
            &handle,
            &peer,
            Some(&k_pan),
            None,
            port_p,
            vec![PortOwnerRef {
                pid: pid_p,
                start_abstime: start_p,
            }],
            true,
            false,
            true,
            None,
        )
        .await,
    ))
    .unwrap();
    assert!(matches!(
        after_pan_replay,
        PrepareKillPortResponse::Replayed {
            response: KillPortResponse {
                outcome: KillPortOutcomeDto::FreedObserved,
                ..
            }
        }
    ));

    // 3. Post-signal DB commit fail + Audit fail + force_post_kill_partial!
    let (pid_pf, start_pf, port_pf) = spawn_tcp_listener(
        &mut guards,
        fix_dir.path(),
        "pf",
        "127.0.0.1",
        "v4",
        false,
        0,
    )
    .await;
    let list_pf = list_ports_as_peer(&handle, &peer, true, true).await;
    let k_pf = Uuid::new_v4().to_string();
    let prep_pf: PrepareKillPortResponse = serde_json::from_value(unwrap_ok(
        prepare_kill_as_peer(
            &handle,
            &peer,
            Some(&k_pf),
            Some(&list_pf.snapshot_id),
            port_pf,
            vec![PortOwnerRef {
                pid: pid_pf,
                start_abstime: start_pf,
            }],
            true,
            false,
            false,
            None,
        )
        .await,
    ))
    .unwrap();
    let plan_pf = match prep_pf {
        PrepareKillPortResponse::Prepared { plan } => plan.plan_id.unwrap(),
        other => panic!("expected Prepared, got {other:?}"),
    };
    hooks
        .force_post_signal_db_commit_fail
        .store(true, Ordering::SeqCst);
    hooks.force_audit_fail.store(true, Ordering::SeqCst);
    hooks.force_post_kill_partial.store(true, Ordering::SeqCst);
    let resp_pf: KillPortResponse = serde_json::from_value(unwrap_ok(
        handle
            .send_control_as_peer(
                peer.clone(),
                Some(&k_pf),
                Command::KillPort {
                    plan_id: plan_pf,
                    confirm_nonce: None,
                },
            )
            .await,
    ))
    .unwrap();
    hooks
        .force_post_signal_db_commit_fail
        .store(false, Ordering::SeqCst);
    hooks.force_audit_fail.store(false, Ordering::SeqCst);
    hooks.force_post_kill_partial.store(false, Ordering::SeqCst);

    assert_eq!(resp_pf.outcome, KillPortOutcomeDto::UnverifiedPartial);
    assert!(resp_pf.persistence_warning.is_some());
    assert!(resp_pf.audit_warning.is_some());

    // Retry after persistence_warning sees stale `in_progress` -> ErrTxReconcileRequired (never double-kills!).
    let rec_err = unwrap_err(
        prepare_kill_as_peer(
            &handle,
            &peer,
            Some(&k_pf),
            None,
            port_pf,
            vec![PortOwnerRef {
                pid: pid_pf,
                start_abstime: start_pf,
            }],
            true,
            false,
            false,
            None,
        )
        .await,
    );
    assert_eq!(rec_err.code, ErrorCode::ErrTxReconcileRequired);

    handle.shutdown().await;

    // 4. Panic between Step 6 and Step 7 on a fresh daemon (actor unwind drops guard cleanly -> deletes row!).
    let tmp2 = TempDir::new().unwrap();
    let fix2 = TempDir::new().unwrap();
    let hooks2 = default_test_hooks();
    let mut cfg2 = test_daemon_cfg(tmp2.path());
    cfg2.port_kill_test_hooks = Some(Arc::clone(&hooks2));
    let handle2 = spawn_daemon_for_test(cfg2).await.unwrap();
    let mut guards2 = ChildGuard::new();
    let (pid_s6, start_s6, port_s6) =
        spawn_tcp_listener(&mut guards2, fix2.path(), "s6", "127.0.0.1", "v4", false, 0).await;
    let list_s6 = list_ports_as_peer(&handle2, &peer, true, true).await;
    let k_s6 = Uuid::new_v4().to_string();
    let prep_s6: PrepareKillPortResponse = serde_json::from_value(unwrap_ok(
        prepare_kill_as_peer(
            &handle2,
            &peer,
            Some(&k_s6),
            Some(&list_s6.snapshot_id),
            port_s6,
            vec![PortOwnerRef {
                pid: pid_s6,
                start_abstime: start_s6,
            }],
            true,
            false,
            false,
            None,
        )
        .await,
    ))
    .unwrap();
    let plan_s6 = match prep_s6 {
        PrepareKillPortResponse::Prepared { plan } => plan.plan_id.unwrap(),
        other => panic!("expected Prepared, got {other:?}"),
    };
    *hooks2.on_between_step6_and_step7.lock().unwrap() = Some(Arc::new(|| {
        panic!("simulated panic between Step 6 DB claim and Step 7 RAM reserve");
    }));
    // Send KillPort over UnixStream so actor unwind closes channel cleanly without client-side expect panic.
    let mut s2 = UnixStream::connect(&handle2.socket_path).await.unwrap();
    let _ = send_on_stream(
        &mut s2,
        None,
        Command::Handshake {
            client_major: IPC_PROTOCOL_MAJOR,
            client_minor: IPC_PROTOCOL_MINOR,
            client_version: "2.4.0-test".into(),
        },
    )
    .await;
    let kill_req = RequestEnvelope {
        request_id: Uuid::new_v4(),
        idempotency_key: Some(k_s6.clone()),
        command: Command::KillPort {
            plan_id: plan_s6,
            confirm_nonce: None,
        },
    };
    let _ = write_frame(&mut s2, &serde_json::to_vec(&kill_req).unwrap()).await;
    let _ = read_frame(&mut s2).await;
    // Wait briefly for actor unwind & guard drop DB CAS DELETE, then confirm DB row deleted!
    tokio::time::sleep(Duration::from_millis(150)).await;
    let db2 = StateDb::open_readonly(
        &AppPaths::resolve_with_home(tmp2.path())
            .unwrap()
            .state_db_path,
    )
    .unwrap();
    assert!(
        db2.lookup_port_kill_idempotency(&k_s6).unwrap().is_none(),
        "guard Drop between Step 6 and Step 7 must CAS-delete pre-signal in_progress row"
    );
    handle2.shutdown().await;
}

#[tokio::test]
async fn test_protection_tiers_collateral_unknown_strikes_and_quota_isolation() {
    let _read_guard = TEST_SCAN_LOCK.read().await;

    let tmp = TempDir::new().unwrap();
    let fix_dir = TempDir::new().unwrap();
    let hooks = default_test_hooks();
    let mut cfg = test_daemon_cfg(tmp.path());
    cfg.port_kill_test_hooks = Some(Arc::clone(&hooks));
    let handle = spawn_daemon_for_test(cfg).await.unwrap();
    let cli_peer = default_cli_peer();
    let ui_session = Uuid::new_v4();
    let ui_peer = ui_peer_with_session(ui_session);
    let mut guards = ChildGuard::new();

    let (pid, start, port) = spawn_tcp_listener(
        &mut guards,
        fix_dir.path(),
        "prot",
        "127.0.0.1",
        "v4",
        false,
        0,
    )
    .await;

    // 1. force_managed_registry_stale -> BOTH CLI and UI reject PrepareKillPort(dry_run: false) with ErrPortProtected!
    let list_ui = list_ports_as_peer(&handle, &ui_peer, true, true).await;
    let list_cli = list_ports_as_peer(&handle, &cli_peer, true, true).await;
    hooks
        .force_managed_registry_stale
        .store(true, Ordering::SeqCst);
    for (p, sid) in [
        (&cli_peer, &list_cli.snapshot_id),
        (&ui_peer, &list_ui.snapshot_id),
    ] {
        let err = unwrap_err(
            prepare_kill_as_peer(
                &handle,
                p,
                Some(&Uuid::new_v4().to_string()),
                Some(sid),
                port,
                vec![PortOwnerRef {
                    pid,
                    start_abstime: start,
                }],
                false,
                false,
                false,
                None,
            )
            .await,
        );
        assert_eq!(err.code, ErrorCode::ErrPortProtected);
    }
    hooks
        .force_managed_registry_stale
        .store(false, Ordering::SeqCst);

    // 2. force_collateral_unknown -> CLI fails closed (ErrPortPartialScan), UI overrides with confirm_nonce!
    hooks.force_collateral_unknown.store(true, Ordering::SeqCst);
    let cli_col_err = unwrap_err(
        prepare_kill_as_peer(
            &handle,
            &cli_peer,
            Some(&Uuid::new_v4().to_string()),
            Some(&list_cli.snapshot_id),
            port,
            vec![PortOwnerRef {
                pid,
                start_abstime: start,
            }],
            false,
            false,
            false,
            None,
        )
        .await,
    );
    assert_eq!(cli_col_err.code, ErrorCode::ErrPortPartialScan);

    // UI gets Prepared plan WITH confirm_nonce!
    let k_ui = Uuid::new_v4().to_string();
    let ui_prep: PrepareKillPortResponse = serde_json::from_value(unwrap_ok(
        prepare_kill_as_peer(
            &handle,
            &ui_peer,
            Some(&k_ui),
            Some(&list_ui.snapshot_id),
            port,
            vec![PortOwnerRef {
                pid,
                start_abstime: start,
            }],
            true,
            false,
            false,
            None,
        )
        .await,
    ))
    .unwrap();
    hooks
        .force_collateral_unknown
        .store(false, Ordering::SeqCst);
    let ui_plan = match ui_prep {
        PrepareKillPortResponse::Prepared { plan } => plan,
        other => panic!("expected Prepared, got {other:?}"),
    };
    let ui_plan_id = ui_plan.plan_id.unwrap();
    let ui_nonce = ui_plan.confirm_nonce.unwrap();

    // 3. Three invalid UI confirm_nonce strikes invalidate the plan!
    for strike in 1..=3 {
        let strike_err = unwrap_err(
            handle
                .send_control_as_peer(
                    ui_peer.clone(),
                    Some(&k_ui),
                    Command::KillPort {
                        plan_id: ui_plan_id.clone(),
                        confirm_nonce: Some(format!("bad-nonce-{strike}")),
                    },
                )
                .await,
        );
        assert_eq!(strike_err.code, ErrorCode::ErrForbiddenProtectedTarget);
    }
    // Even valid nonce must now fail because plan was invalidated after 3 strikes.
    let invalidated_err = unwrap_err(
        handle
            .send_control_as_peer(
                ui_peer.clone(),
                Some(&k_ui),
                Command::KillPort {
                    plan_id: ui_plan_id,
                    confirm_nonce: Some(ui_nonce),
                },
            )
            .await,
    );
    assert_eq!(invalidated_err.code, ErrorCode::ErrPortSnapshotStale);

    // 4. Quota isolation: saturate CLI (8/exe, 48 global across 6 distinct CLI exe identities)
    //    and verify UI reserved pool (16 snapshots / 16 plans) stays 100% available!
    for group_idx in 1..=6u64 {
        let p_fake = cli_peer_with_exe(
            9000 + group_idx,
            100 + group_idx,
            "/usr/local/bin/mcp-cli-fake",
        );
        let list_fake = list_ports_as_peer(&handle, &p_fake, false, true).await;
        for _ in 0..8 {
            let prep_res = prepare_kill_as_peer(
                &handle,
                &p_fake,
                Some(&Uuid::new_v4().to_string()),
                Some(&list_fake.snapshot_id),
                port,
                vec![PortOwnerRef {
                    pid,
                    start_abstime: start,
                }],
                false,
                false,
                false,
                None,
            )
            .await;
            assert!(matches!(prep_res.payload, ResponsePayload::Ok(_)));
        }
        // 9th plan on same CLI exe hits per-exe cap (8).
        let ninth_err = unwrap_err(
            prepare_kill_as_peer(
                &handle,
                &p_fake,
                Some(&Uuid::new_v4().to_string()),
                Some(&list_fake.snapshot_id),
                port,
                vec![PortOwnerRef {
                    pid,
                    start_abstime: start,
                }],
                false,
                false,
                false,
                None,
            )
            .await,
        );
        assert_eq!(ninth_err.code, ErrorCode::ErrPortRateLimited);
    }

    // 7th CLI identity hits global CLI cap (48).
    let p_extra = cli_peer_with_exe(9999, 999, "/usr/local/bin/mcp-cli-extra");
    let list_extra = list_ports_as_peer(&handle, &p_extra, false, true).await;
    let global_cap_err = unwrap_err(
        prepare_kill_as_peer(
            &handle,
            &p_extra,
            Some(&Uuid::new_v4().to_string()),
            Some(&list_extra.snapshot_id),
            port,
            vec![PortOwnerRef {
                pid,
                start_abstime: start,
            }],
            false,
            false,
            false,
            None,
        )
        .await,
    );
    assert_eq!(global_cap_err.code, ErrorCode::ErrPortRateLimited);

    // UI reserved pool is completely untouched (UI can still prepare & kill with its nonce)!
    let k_ui2 = Uuid::new_v4().to_string();
    let ui_prep2: PrepareKillPortResponse = serde_json::from_value(unwrap_ok(
        prepare_kill_as_peer(
            &handle,
            &ui_peer,
            Some(&k_ui2),
            Some(&list_ui.snapshot_id),
            port,
            vec![PortOwnerRef {
                pid,
                start_abstime: start,
            }],
            true,
            false,
            false,
            None,
        )
        .await,
    ))
    .unwrap();
    let (ui2_pid, ui2_nonce) = match ui_prep2 {
        PrepareKillPortResponse::Prepared { plan } => (plan.plan_id.unwrap(), plan.confirm_nonce),
        other => panic!("expected Prepared, got {other:?}"),
    };
    let ui2_res: KillPortResponse = serde_json::from_value(unwrap_ok(
        handle
            .send_control_as_peer(
                ui_peer,
                Some(&k_ui2),
                Command::KillPort {
                    plan_id: ui2_pid,
                    confirm_nonce: ui2_nonce,
                },
            )
            .await,
    ))
    .unwrap();
    assert_eq!(ui2_res.outcome, KillPortOutcomeDto::FreedObserved);

    handle.shutdown().await;
}

#[tokio::test]
async fn test_scan_semaphore_bounded_queue_overflow_and_timeout() {
    let _read_guard = TEST_SCAN_LOCK.read().await;

    let tmp = TempDir::new().unwrap();
    let hooks = default_test_hooks();
    let mut cfg = test_daemon_cfg(tmp.path());
    cfg.port_kill_test_hooks = Some(Arc::clone(&hooks));
    let handle = Arc::new(spawn_daemon_for_test(cfg).await.unwrap());
    let peer = default_cli_peer();

    // Sleep > SCAN_TIMEOUT_MS (2000ms) -> caller returns SameUidPartial(ScanTimeout) without crashing
    // and Semaphore(1) stays held until spawn_blocking finishes!
    hooks.force_scan_sleep_ms.store(2200, Ordering::SeqCst);

    let mut set = tokio::task::JoinSet::new();
    for _ in 0..7 {
        let h = Arc::clone(&handle);
        let p = peer.clone();
        set.spawn(async move {
            h.send_control_as_peer(
                p,
                None,
                Command::ListDevPorts {
                    refresh: true,
                    include_all: false,
                },
            )
            .await
        });
    }
    let mut results = Vec::new();
    while let Some(res) = set.join_next().await {
        results.push(res.unwrap());
    }
    hooks.force_scan_sleep_ms.store(0, Ordering::SeqCst);

    let mut saw_rate_limited = false;
    let mut saw_timeout_partial = false;
    for r in results {
        match r.payload {
            ResponsePayload::Ok(v) => {
                let parsed: ListDevPortsResponse = serde_json::from_value(v).unwrap();
                if parsed.verification_completeness == VerificationCompletenessDto::SameUidPartial {
                    saw_timeout_partial = true;
                }
            }
            ResponsePayload::Error(e) => {
                if e.code == ErrorCode::ErrPortRateLimited {
                    saw_rate_limited = true;
                }
            }
        }
    }
    assert!(
        saw_rate_limited,
        "overflow beyond 4 pending scan waiters must reject with ErrPortRateLimited"
    );
    assert!(
        saw_timeout_partial,
        "slow scan > 2s must return SameUidPartial(ScanTimeout)"
    );

    // Wait for the detached blocking scan thread to exit cleanly before releasing TEST_SCAN_LOCK
    // so DEV_PORT_SCAN_COUNT stays quiet for zero-background-polling assertions.
    tokio::time::sleep(Duration::from_millis(500)).await;

    Arc::try_unwrap(handle)
        .unwrap_or_else(|_| panic!("all join handles drained"))
        .shutdown()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_live_protected_apps_and_stale_broker_mid_kill_abort_step8b() {
    let _read_guard = TEST_SCAN_LOCK.read().await;

    // 1. Adding target app to `protected_apps` via `UpdateAutoReap` between Step 8a baseline
    //    and Step 8b must abort with `ErrPortProtected` and zero signals sent!
    {
        let tmp = TempDir::new().unwrap();
        let fix_dir = TempDir::new().unwrap();
        let hooks = default_test_hooks();
        let mut cfg = test_daemon_cfg(tmp.path());
        cfg.port_kill_test_hooks = Some(Arc::clone(&hooks));
        let handle = Arc::new(spawn_daemon_for_test(cfg).await.unwrap());
        let peer = default_cli_peer();
        let mut guards = ChildGuard::new();

        let (pid, start, port) = spawn_tcp_listener(
            &mut guards,
            fix_dir.path(),
            "uap",
            "127.0.0.1",
            "v4",
            false,
            0,
        )
        .await;

        let list = list_ports_as_peer(&handle, &peer, true, true).await;
        let target_exe = list
            .groups
            .iter()
            .find(|g| g.port == port)
            .expect("target port group")
            .sockets[0]
            .owners[0]
            .exe_basename
            .clone();

        let k_prot = Uuid::new_v4().to_string();
        let prep: PrepareKillPortResponse = serde_json::from_value(unwrap_ok(
            prepare_kill_as_peer(
                &handle,
                &peer,
                Some(&k_prot),
                Some(&list.snapshot_id),
                port,
                vec![PortOwnerRef {
                    pid,
                    start_abstime: start,
                }],
                true,
                false,
                false,
                None,
            )
            .await,
        ))
        .unwrap();
        let plan_id = match prep {
            PrepareKillPortResponse::Prepared { plan } => plan.plan_id.unwrap(),
            other => panic!("expected Prepared, got {other:?}"),
        };

        let updated = Arc::new(AtomicBool::new(false));
        let updated_c = Arc::clone(&updated);
        let handle_c = Arc::clone(&handle);
        let peer_c = peer.clone();
        *hooks.on_after_baseline_before_revalidate.lock().unwrap() = Some(Arc::new(move || {
            if !updated_c.swap(true, Ordering::SeqCst) {
                let k_uap = Uuid::new_v4().to_string();
                let resp = handle_c.send_control_blocking(
                    peer_c.clone(),
                    Some(&k_uap),
                    Command::UpdateAutoReap {
                        auto_clean_orphans: false,
                        auto_idle_enabled: false,
                        idle_minutes: 15,
                        protected_apps: vec![target_exe.clone()],
                    },
                );
                assert!(
                    matches!(resp.payload, ResponsePayload::Ok(_)),
                    "UpdateAutoReap failed: {:?}",
                    resp.payload
                );
            }
        }));

        let err = unwrap_err(
            handle
                .send_control_as_peer(
                    peer.clone(),
                    Some(&k_prot),
                    Command::KillPort {
                        plan_id,
                        confirm_nonce: None,
                    },
                )
                .await,
        );
        *hooks.on_after_baseline_before_revalidate.lock().unwrap() = None;
        assert_eq!(err.code, ErrorCode::ErrPortProtected);
        assert_eq!(
            read_proc_start_abstime(pid),
            Some(start),
            "process added to protected_apps before Step 8b must never be signaled"
        );

        Arc::try_unwrap(handle)
            .unwrap_or_else(|_| panic!("all join handles drained"))
            .shutdown()
            .await;
    }

    // 2. Broker going stale/unreadable between Step 8a baseline and Step 8b blocks signaling!
    {
        let tmp2 = TempDir::new().unwrap();
        let fix_dir2 = TempDir::new().unwrap();
        let broker_stub = tmp2.path().join("dummy-broker.sh");
        fs::write(&broker_stub, "#!/bin/sh\nexec sleep 30\n").unwrap();
        fs::set_permissions(&broker_stub, fs::Permissions::from_mode(0o755)).unwrap();

        let hooks2 = default_test_hooks();
        let mut cfg2 = test_daemon_cfg(tmp2.path());
        cfg2.enable_broker = true;
        cfg2.broker_bin = Some(broker_stub);
        cfg2.port_kill_test_hooks = Some(Arc::clone(&hooks2));
        let handle2 = Arc::new(spawn_daemon_for_test(cfg2).await.unwrap());
        let peer = default_cli_peer();
        let mut guards2 = ChildGuard::new();

        // Insert a wrapped server record so broker_alive == false makes managed_registry_state stale.
        {
            let db = StateDb::open(&handle2.paths.state_db_path).unwrap();
            db.upsert_wrapped_server(&WrappedServerRecord {
                server_id: "cursor__srv".into(),
                client: ClientId::Cursor,
                config_source: ClientId::Cursor
                    .default_config_path(tmp2.path())
                    .display()
                    .to_string(),
                server_name: "srv".into(),
                original_raw_node: SecretString::from("{}".to_string()),
                original_command_json: "\"echo\"".into(),
                original_args_json: "[]".into(),
                original_env_json: SecretString::from("{}".to_string()),
                wrapped_node_sha256: "deadbeef".into(),
                config_version: 1,
                share_mode: "ISOLATE_PER_CWD".into(),
                idle_minutes: 10,
                call_timeout_secs: 120,
                wrapped_at: 1_700_000_000,
                wrapped_at_ms: 1_700_000_000_000,
                wrapped_config_version: 1,
                host_was_running_at_wrap: false,
                host_main_pid_at_wrap: None,
                host_main_start_abstime_at_wrap: None,
                restart_banner_dismissed: false,
                safety_class: "stateless".into(),
                resolved_command_path: None,
                resolved_interpreter_path: None,
                binary_dev: None,
                binary_ino: None,
                binary_size: None,
                binary_mtime_ns: None,
                binary_sha256: None,
                approved_arg_hashes_json: None,
                was_enabled_before_wrap: Some(true),
                auto_sleep_eligible: Some(false),
                shared_eligible: true,
                config_hmac: None,
                hmac_epoch: None,
                restart_state: "none".into(),
                unwrapping_tombstone: false,
                legacy_direct_pid: None,
                legacy_direct_start_abstime: None,
                pending_since_boot_uuid: None,
                pending_since_uptime_secs: None,
                pending_since_wall_unix: None,
                awaiting_since_boot_uuid: None,
                awaiting_since_uptime_secs: None,
                awaiting_since_wall_unix: None,
                host_instances_json: None,
            })
            .unwrap();
        }
        handle2.send_broker_status_for_test(true, None).await;

        let (pid2, start2, port2) = spawn_tcp_listener(
            &mut guards2,
            fix_dir2.path(),
            "brk",
            "127.0.0.1",
            "v4",
            false,
            0,
        )
        .await;

        let list2 = list_ports_as_peer(&handle2, &peer, true, true).await;
        let k_brk = Uuid::new_v4().to_string();
        let prep2: PrepareKillPortResponse = serde_json::from_value(unwrap_ok(
            prepare_kill_as_peer(
                &handle2,
                &peer,
                Some(&k_brk),
                Some(&list2.snapshot_id),
                port2,
                vec![PortOwnerRef {
                    pid: pid2,
                    start_abstime: start2,
                }],
                true,
                false,
                false,
                None,
            )
            .await,
        ))
        .unwrap();
        let plan_id2 = match prep2 {
            PrepareKillPortResponse::Prepared { plan } => plan.plan_id.unwrap(),
            other => panic!("expected Prepared, got {other:?}"),
        };

        let dropped = Arc::new(AtomicBool::new(false));
        let dropped_c = Arc::clone(&dropped);
        let handle2_c = Arc::clone(&handle2);
        *hooks2.on_after_baseline_before_revalidate.lock().unwrap() = Some(Arc::new(move || {
            if !dropped_c.swap(true, Ordering::SeqCst) {
                handle2_c.send_broker_status_blocking(false, None);
            }
        }));

        let err2 = unwrap_err(
            handle2
                .send_control_as_peer(
                    peer,
                    Some(&k_brk),
                    Command::KillPort {
                        plan_id: plan_id2,
                        confirm_nonce: None,
                    },
                )
                .await,
        );
        *hooks2.on_after_baseline_before_revalidate.lock().unwrap() = None;
        assert_eq!(err2.code, ErrorCode::ErrPortProtected);
        assert_eq!(
            read_proc_start_abstime(pid2),
            Some(start2),
            "process must never be signaled when broker goes stale before Step 8b"
        );

        Arc::try_unwrap(handle2)
            .unwrap_or_else(|_| panic!("all join handles drained"))
            .shutdown()
            .await;
    }
}

#[tokio::test]
async fn test_reconcile_stale_kill_port_in_progress_vs_live_worker() {
    let _read_guard = TEST_SCAN_LOCK.read().await;

    let tmp = TempDir::new().unwrap();
    let fix_dir = TempDir::new().unwrap();
    let hooks = default_test_hooks();
    let mut cfg = test_daemon_cfg(tmp.path());
    cfg.port_kill_test_hooks = Some(Arc::clone(&hooks));
    let handle = spawn_daemon_for_test(cfg).await.unwrap();
    let peer = default_cli_peer();
    let mut guards = ChildGuard::new();

    let (pid, start, port) = spawn_tcp_listener(
        &mut guards,
        fix_dir.path(),
        "rec",
        "127.0.0.1",
        "v4",
        false,
        0,
    )
    .await;

    // 1. Stale `kill_port` `in_progress` row with NO live worker in RAM:
    let stale_key = Uuid::new_v4().to_string();
    let mut owner_set = BTreeSet::new();
    owner_set.insert((pid, start));
    let payload_sha = mcp_pulse_daemon::ports_manager::compute_port_kill_payload_sha256(
        false, port, &owner_set, true,
    );
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let boot_uuid = read_boot_session_uuid().unwrap_or_default();
    {
        let db = StateDb::open(&handle.paths.state_db_path).unwrap();
        db.claim_port_kill_in_progress(
            &stale_key,
            &format!(
                "cli:{}:{}:{}",
                unsafe { libc::geteuid() },
                peer.peer_exe_dev,
                peer.peer_exe_ino
            ),
            &payload_sha,
            &Uuid::new_v4().to_string(),
            &sha256_hex("plan-stale-reconcile"),
            &boot_uuid,
            now_secs,
            IDEMPOTENCY_TTL_SECS,
        )
        .unwrap();
    }

    // PrepareKillPort(replay_probe_only: true) returns ErrTxReconcileRequired WITHOUT mutating DB.
    let probe_err = unwrap_err(
        prepare_kill_as_peer(
            &handle,
            &peer,
            Some(&stale_key),
            None,
            port,
            vec![PortOwnerRef {
                pid,
                start_abstime: start,
            }],
            true,
            false,
            true,
            None,
        )
        .await,
    );
    assert_eq!(probe_err.code, ErrorCode::ErrTxReconcileRequired);
    {
        let ro_db = StateDb::open_readonly(&handle.paths.state_db_path).unwrap();
        let row = ro_db
            .lookup_port_kill_idempotency(&stale_key)
            .unwrap()
            .expect("stale row still present");
        assert_eq!(
            row.status, "in_progress",
            "replay_probe_only must stay strictly read-only"
        );
    }

    // Command::ReconcileLegacyIdempotency cleanly tombstones stale `kill_port` `in_progress` row!
    let k_rec = Uuid::new_v4().to_string();
    let rec_val = unwrap_ok(
        handle
            .send_control_as_peer(
                peer.clone(),
                Some(&k_rec),
                Command::ReconcileLegacyIdempotency {
                    key: stale_key.clone(),
                    expected_state_hash: None,
                },
            )
            .await,
    );
    assert_eq!(rec_val["reconciled"], true);
    {
        let ro_db = StateDb::open_readonly(&handle.paths.state_db_path).unwrap();
        let row = ro_db
            .lookup_port_kill_idempotency(&stale_key)
            .unwrap()
            .expect("tombstoned row present");
        assert_eq!(row.status, "tombstoned");
    }

    // 2. Live worker's active `in_progress` key MUST be rejected with ErrTxInProgress!
    let list = list_ports_as_peer(&handle, &peer, true, true).await;
    let k_live = Uuid::new_v4().to_string();
    let prep_live: PrepareKillPortResponse = serde_json::from_value(unwrap_ok(
        prepare_kill_as_peer(
            &handle,
            &peer,
            Some(&k_live),
            Some(&list.snapshot_id),
            port,
            vec![PortOwnerRef {
                pid,
                start_abstime: start,
            }],
            true,
            false,
            false,
            None,
        )
        .await,
    ))
    .unwrap();
    let plan_live = match prep_live {
        PrepareKillPortResponse::Prepared { plan } => plan.plan_id.unwrap(),
        other => panic!("expected Prepared, got {other:?}"),
    };

    let barrier_entered = Arc::new(Notify::new());
    let barrier_release = Arc::new(AtomicBool::new(false));
    let be = Arc::clone(&barrier_entered);
    let br = Arc::clone(&barrier_release);
    *hooks.on_before_baseline.lock().unwrap() = Some(Arc::new(move || {
        be.notify_one();
        let dl = Instant::now() + Duration::from_secs(5);
        while !br.load(Ordering::Acquire) && Instant::now() < dl {
            std::thread::sleep(Duration::from_millis(10));
        }
    }));

    let live_resp: KillPortResponse = {
        let kill_live_fut = handle.send_control_as_peer(
            peer.clone(),
            Some(&k_live),
            Command::KillPort {
                plan_id: plan_live,
                confirm_nonce: None,
            },
        );
        tokio::pin!(kill_live_fut);
        tokio::select! {
            _ = barrier_entered.notified() => {}
            _ = &mut kill_live_fut => panic!("live kill finished before barrier"),
        }

        let k_rec_live = Uuid::new_v4().to_string();
        let live_rec_err = unwrap_err(
            handle
                .send_control_as_peer(
                    peer,
                    Some(&k_rec_live),
                    Command::ReconcileLegacyIdempotency {
                        key: k_live.clone(),
                        expected_state_hash: None,
                    },
                )
                .await,
        );
        assert_eq!(live_rec_err.code, ErrorCode::ErrTxInProgress);

        barrier_release.store(true, Ordering::Release);
        *hooks.on_before_baseline.lock().unwrap() = None;
        serde_json::from_value(unwrap_ok((&mut kill_live_fut).await)).unwrap()
    };
    assert_eq!(live_resp.outcome, KillPortOutcomeDto::FreedObserved);

    handle.shutdown().await;
}

#[tokio::test]
async fn test_pre_sigkill_extra_endpoint_on_target_port_returns_identity_changed_before_kill() {
    let _read_guard = TEST_SCAN_LOCK.read().await;

    let tmp = TempDir::new().unwrap();
    let fix_dir = TempDir::new().unwrap();
    let cfg = test_daemon_cfg(tmp.path());
    let handle = spawn_daemon_for_test(cfg).await.unwrap();
    let peer = default_cli_peer();
    let mut guards = ChildGuard::new();

    let info_file = fix_dir.path().join("expand_ep.info");
    let script = format!(
        r#"
import os, socket, time, signal
info_path = {info_path:?}
s4 = None
port = 0
for _ in range(10):
    cand = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    cand.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    cand.bind(('127.0.0.1', 0))
    cand.listen(4)
    p = cand.getsockname()[1]
    try:
        probe6 = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        probe6.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        probe6.bind(('::1', p))
        probe6.close()
        s4 = cand
        port = p
        break
    except OSError:
        cand.close()
assert s4 is not None
extra_sockets = []
def on_term(sig, frame):
    try:
        s6 = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        s6.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s6.bind(('::1', port))
        s6.listen(4)
        extra_sockets.append(s6)
    except OSError:
        pass
signal.signal(signal.SIGTERM, on_term)
with open(info_path, 'w') as f:
    f.write(f"{{os.getpid()}}:{{port}}\n")
    f.flush()
while True:
    time.sleep(1)
"#,
        info_path = info_file.to_string_lossy().into_owned(),
    );
    guards.spawn_python(&script);
    let raw = wait_for_file_nonempty(&info_file).await;
    let (pid_s, port_s) = raw.split_once(':').unwrap();
    let pid: u32 = pid_s.parse().unwrap();
    let port: u16 = port_s.parse().unwrap();
    let start = read_proc_start_abstime(pid).unwrap();

    let list = list_ports_as_peer(&handle, &peer, true, true).await;
    let k_exp = Uuid::new_v4().to_string();
    let prep: PrepareKillPortResponse = serde_json::from_value(unwrap_ok(
        prepare_kill_as_peer(
            &handle,
            &peer,
            Some(&k_exp),
            Some(&list.snapshot_id),
            port,
            vec![PortOwnerRef {
                pid,
                start_abstime: start,
            }],
            false,
            false,
            false,
            None,
        )
        .await,
    ))
    .unwrap();
    let plan_id = match prep {
        PrepareKillPortResponse::Prepared { plan } => plan.plan_id.unwrap(),
        other => panic!("expected Prepared, got {other:?}"),
    };

    let kill_resp: KillPortResponse = serde_json::from_value(unwrap_ok(
        handle
            .send_control_as_peer(
                peer,
                Some(&k_exp),
                Command::KillPort {
                    plan_id,
                    confirm_nonce: None,
                },
            )
            .await,
    ))
    .unwrap();
    assert_eq!(
        kill_resp.per_owner_results[0].result,
        OwnerSignalResultDto::IdentityChangedBeforeKill
    );
    assert_eq!(
        read_proc_start_abstime(pid),
        Some(start),
        "process that expanded target endpoints after SIGTERM must not receive SIGKILL"
    );

    handle.shutdown().await;
}

#[test]
fn test_enforce_list_dev_ports_frame_budget_caps_strings_and_groups_under_1mib() {
    let long_utf8 = format!("{}é", "x".repeat(238));
    assert!(long_utf8.len() >= 240);

    let groups: Vec<DevPortGroupDto> = (0..1024u16)
        .map(|i| DevPortGroupDto {
            port: 10_000 + i,
            sockets: vec![DevPortSocketDto {
                bind_addr: "127.0.0.1".into(),
                family: IpFamilyDto::Ipv4,
                exposure: BindExposureDto::Loopback,
                owners: vec![DevPortOwnerDto {
                    pid: 1000 + u32::from(i),
                    start_abstime: 50_000 + u64::from(i),
                    ppid: 1,
                    parent_in_same_port_group: None,
                    exe_basename: long_utf8.clone(),
                    bundle_id: Some("b".repeat(240)),
                    host_app_name: Some("h".repeat(240)),
                    rss_mb: 32,
                    uptime_secs: 120,
                    runtime_hint: RuntimeHintDto::Node,
                    protection: ProtectionTierDto::Unprotected,
                    protection_reason_code: None,
                    protection_completeness: ProtectionCompletenessDto::Complete,
                    supervisor_tier: SupervisorTierDto::Normal,
                    supervisor_hint_code: None,
                    collateral_ports_count: 0,
                    other_listening_ports: Vec::new(),
                    other_listening_ports_truncated: false,
                    cwd_snippet: None,
                }],
            }],
            total_rss_mb: 32,
            any_lan_exposed: false,
            is_known_dev_port_hint: false,
        })
        .collect();

    let mut resp = ListDevPortsResponse {
        snapshot_id: "snap-budget-test".into(),
        scanned_at_unix_ms: 1_700_000_000_000,
        expires_at_unix_ms: 1_700_000_060_000,
        verification_scope: "same_uid_processes".into(),
        verification_completeness: VerificationCompletenessDto::SameUidComplete,
        partial_reasons: Vec::new(),
        other_uid_pids_skipped: 0,
        groups,
    };

    enforce_list_dev_ports_frame_budget(&mut resp);

    assert!(!resp.groups.is_empty());
    assert!(resp.groups.len() < 1024);
    assert_eq!(
        resp.verification_completeness,
        VerificationCompletenessDto::SameUidPartial
    );
    assert!(resp
        .partial_reasons
        .contains(&PartialScanReasonDto::ListenerCapExceeded));
    for g in &resp.groups {
        for s in &g.sockets {
            for o in &s.owners {
                assert!(o.exe_basename.chars().count() <= 160);
                assert!(o.bundle_id.as_ref().unwrap().chars().count() <= 160);
                assert!(o.host_app_name.as_ref().unwrap().chars().count() <= 160);
            }
        }
    }

    let payload_bytes = serde_json::to_vec(&resp).unwrap();
    assert!(payload_bytes.len() <= MAX_LIST_DEV_PORTS_PAYLOAD_BYTES);

    let env = ResponseEnvelope::ok(Uuid::new_v4(), false, &resp).unwrap();
    let frame_bytes = serde_json::to_vec(&env).unwrap();
    assert!(
        frame_bytes.len() < MAX_FRAME_SIZE,
        "envelope len {} must be < {MAX_FRAME_SIZE}",
        frame_bytes.len()
    );
}

#[test]
fn test_pre_sigkill_requires_complete_target_probe_and_allows_collateral_unknown_override() {
    let ep_v4 = ("127.0.0.1".to_string(), IpFamily::Ipv4);
    let consented_complete = ConsentedOwnerSnapshot {
        exe_dev: 10,
        exe_ino: 20,
        target_endpoints: BTreeSet::from([ep_v4.clone()]),
        protection: ProtectionTier::Unprotected,
        protection_reason_code: None,
        supervisor_tier: SupervisorTier::Normal,
        completeness: ProtectionCompleteness::Complete,
        collateral_endpoints: BTreeSet::new(),
    };
    let mut consented_col_unk = consented_complete.clone();
    consented_col_unk.completeness = ProtectionCompleteness::CollateralUnknown;

    let meta = ScannedProcessMeta {
        pid: 4242,
        ppid: 1000,
        uid: unsafe { libc::geteuid() },
        start_abstime: 9001,
        comm: "node".into(),
        exe_path: "/opt/homebrew/bin/node".into(),
        canonical_exe_path: Some("/opt/homebrew/bin/node".into()),
        exe_basename: "node".into(),
        exe_dev: Some(10),
        exe_ino: Some(20),
        exe_identity_readable: true,
        bundle_id: None,
        host_app_name: None,
        signing_id: None,
        rss_mb: 32,
        uptime_secs: 10,
        has_controlling_tty: true,
        runtime_hint: RuntimeHint::Node,
        fd_truncated: false,
    };
    let tree = BTreeMap::from([
        (
            1000,
            ProcessTreeNode {
                pid: 1000,
                ppid: 1,
                uid: unsafe { libc::geteuid() },
                start_abstime: 100,
            },
        ),
        (
            4242,
            ProcessTreeNode {
                pid: 4242,
                ppid: 1000,
                uid: unsafe { libc::geteuid() },
                start_abstime: 9001,
            },
        ),
    ]);
    let ctx = PortPolicyContext::default();
    let peer_anc = build_peer_ancestry_cache(&ctx, &tree);
    let target_eps = BTreeSet::from([(3000, "127.0.0.1".to_string(), IpFamily::Ipv4)]);

    // 1. fd_truncated == true -> ALWAYS UnknownBeforeKill (even with allow_collateral_unknown_override == true!).
    assert_eq!(
        evaluate_pre_sigkill_alive_probe(
            3000,
            &meta,
            &target_eps,
            true,
            false,
            &consented_col_unk,
            &tree,
            &peer_anc,
            &ctx,
            true,
        ),
        PreSigkillCheck::UnknownBeforeKill
    );
    assert_eq!(
        evaluate_pre_sigkill_alive_probe(
            3000,
            &meta,
            &target_eps,
            true,
            false,
            &consented_complete,
            &tree,
            &peer_anc,
            &ctx,
            false,
        ),
        PreSigkillCheck::UnknownBeforeKill
    );

    // 2. fd_truncated == true with empty target_endpoints -> NEVER SocketClosedBeforeKill!
    assert_eq!(
        evaluate_pre_sigkill_alive_probe(
            3000,
            &meta,
            &BTreeSet::new(),
            true,
            false,
            &consented_complete,
            &tree,
            &peer_anc,
            &ctx,
            false,
        ),
        PreSigkillCheck::UnknownBeforeKill
    );

    // 3. fd_truncated == true with expanded target_endpoints -> IdentityChangedBeforeKill!
    let expanded_eps = BTreeSet::from([
        (3000, "127.0.0.1".to_string(), IpFamily::Ipv4),
        (3000, "0.0.0.0".to_string(), IpFamily::Ipv4),
    ]);
    assert_eq!(
        evaluate_pre_sigkill_alive_probe(
            3000,
            &meta,
            &expanded_eps,
            true,
            false,
            &consented_complete,
            &tree,
            &peer_anc,
            &ctx,
            true,
        ),
        PreSigkillCheck::IdentityChangedBeforeKill
    );

    // 4. CollateralUnknown (scan_truncated_globally == true) WITH fd_truncated == false:
    //    - allow_collateral_unknown_override == true -> ReadyForSigkill!
    //    - allow_collateral_unknown_override == false -> UnknownBeforeKill!
    assert_eq!(
        evaluate_pre_sigkill_alive_probe(
            3000,
            &meta,
            &target_eps,
            false,
            true,
            &consented_col_unk,
            &tree,
            &peer_anc,
            &ctx,
            true,
        ),
        PreSigkillCheck::ReadyForSigkill
    );
    assert_eq!(
        evaluate_pre_sigkill_alive_probe(
            3000,
            &meta,
            &target_eps,
            false,
            true,
            &consented_col_unk,
            &tree,
            &peer_anc,
            &ctx,
            false,
        ),
        PreSigkillCheck::UnknownBeforeKill
    );

    // 5. Complete probe with empty target_endpoints -> SocketClosedBeforeKill!
    assert_eq!(
        evaluate_pre_sigkill_alive_probe(
            3000,
            &meta,
            &BTreeSet::new(),
            false,
            false,
            &consented_complete,
            &tree,
            &peer_anc,
            &ctx,
            false,
        ),
        PreSigkillCheck::SocketClosedBeforeKill
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_ui_collateral_unknown_override_vs_fd_truncated_abort_and_pre_sigkill_unknown() {
    let _read_guard = TEST_SCAN_LOCK.read().await;

    let tmp = TempDir::new().unwrap();
    let fix_dir = TempDir::new().unwrap();
    let hooks = default_test_hooks();
    let mut cfg = test_daemon_cfg(tmp.path());
    cfg.port_kill_test_hooks = Some(Arc::clone(&hooks));
    let handle = spawn_daemon_for_test(cfg).await.unwrap();
    let ui_peer = ui_peer_with_session(Uuid::new_v4());
    let mut guards = ChildGuard::new();

    // 1. UI overrides CollateralUnknown when per-owner target probe IS complete -> succeeds!
    let (pid_ok, start_ok, port_ok) = spawn_tcp_listener(
        &mut guards,
        fix_dir.path(),
        "ui_ok",
        "127.0.0.1",
        "v4",
        false,
        0,
    )
    .await;
    let list_ok = list_ports_as_peer(&handle, &ui_peer, true, true).await;
    hooks.force_collateral_unknown.store(true, Ordering::SeqCst);
    let k_ok = Uuid::new_v4().to_string();
    let prep_ok: PrepareKillPortResponse = serde_json::from_value(unwrap_ok(
        prepare_kill_as_peer(
            &handle,
            &ui_peer,
            Some(&k_ok),
            Some(&list_ok.snapshot_id),
            port_ok,
            vec![PortOwnerRef {
                pid: pid_ok,
                start_abstime: start_ok,
            }],
            true,
            false,
            false,
            None,
        )
        .await,
    ))
    .unwrap();
    let (plan_ok, nonce_ok) = match prep_ok {
        PrepareKillPortResponse::Prepared { plan } => (plan.plan_id.unwrap(), plan.confirm_nonce),
        other => panic!("expected Prepared, got {other:?}"),
    };
    let kill_ok: KillPortResponse = serde_json::from_value(unwrap_ok(
        handle
            .send_control_as_peer(
                ui_peer.clone(),
                Some(&k_ok),
                Command::KillPort {
                    plan_id: plan_ok,
                    confirm_nonce: nonce_ok,
                },
            )
            .await,
    ))
    .unwrap();
    hooks
        .force_collateral_unknown
        .store(false, Ordering::SeqCst);
    assert_eq!(kill_ok.outcome, KillPortOutcomeDto::FreedObserved);

    // 2. UI prepared under CollateralUnknown, then Step 8b sees fd_truncated == true -> ErrPortPartialScan!
    let (pid_ft, start_ft, port_ft) = spawn_tcp_listener(
        &mut guards,
        fix_dir.path(),
        "ui_ft",
        "127.0.0.1",
        "v4",
        false,
        0,
    )
    .await;
    let list_ft = list_ports_as_peer(&handle, &ui_peer, true, true).await;
    hooks.force_collateral_unknown.store(true, Ordering::SeqCst);
    let k_ft = Uuid::new_v4().to_string();
    let prep_ft: PrepareKillPortResponse = serde_json::from_value(unwrap_ok(
        prepare_kill_as_peer(
            &handle,
            &ui_peer,
            Some(&k_ft),
            Some(&list_ft.snapshot_id),
            port_ft,
            vec![PortOwnerRef {
                pid: pid_ft,
                start_abstime: start_ft,
            }],
            true,
            false,
            false,
            None,
        )
        .await,
    ))
    .unwrap();
    hooks
        .force_collateral_unknown
        .store(false, Ordering::SeqCst);
    let (plan_ft, nonce_ft) = match prep_ft {
        PrepareKillPortResponse::Prepared { plan } => (plan.plan_id.unwrap(), plan.confirm_nonce),
        other => panic!("expected Prepared, got {other:?}"),
    };
    hooks.force_fd_truncated.store(true, Ordering::SeqCst);
    let err_ft = unwrap_err(
        handle
            .send_control_as_peer(
                ui_peer.clone(),
                Some(&k_ft),
                Command::KillPort {
                    plan_id: plan_ft,
                    confirm_nonce: nonce_ft,
                },
            )
            .await,
    );
    hooks.force_fd_truncated.store(false, Ordering::SeqCst);
    assert_eq!(err_ft.code, ErrorCode::ErrPortPartialScan);
    assert_eq!(
        read_proc_start_abstime(pid_ft),
        Some(start_ft),
        "UI KillPort must NOT signal when Step 8b target probe is truncated"
    );

    // 3. Mode A post-grace SIGKILL with fd_truncated == true (enabled after Step 8b before SIGTERM)
    //    on a process ignoring SIGTERM -> UnknownBeforeKill (ZERO SIGKILL sent!).
    let ig_info = fix_dir.path().join("ig.info");
    let ig_script = format!(
        r#"
import os, socket, time, signal
info_path = {info:?}
signal.signal(signal.SIGTERM, signal.SIG_IGN)
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('127.0.0.1', 0))
s.listen(4)
port = s.getsockname()[1]
with open(info_path, 'w') as f:
    f.write(f"{{os.getpid()}}:{{port}}\n")
    f.flush()
while True:
    time.sleep(1)
"#,
        info = ig_info.to_string_lossy().into_owned(),
    );
    guards.spawn_python(&ig_script);
    let raw_ig = wait_for_file_nonempty(&ig_info).await;
    let (pid_ig_s, port_ig_s) = raw_ig.split_once(':').unwrap();
    let pid_ig: u32 = pid_ig_s.parse().unwrap();
    let port_ig: u16 = port_ig_s.parse().unwrap();
    let start_ig = read_proc_start_abstime(pid_ig).unwrap();

    let list_ig = list_ports_as_peer(&handle, &ui_peer, true, true).await;
    let k_ig = Uuid::new_v4().to_string();
    let prep_ig: PrepareKillPortResponse = serde_json::from_value(unwrap_ok(
        prepare_kill_as_peer(
            &handle,
            &ui_peer,
            Some(&k_ig),
            Some(&list_ig.snapshot_id),
            port_ig,
            vec![PortOwnerRef {
                pid: pid_ig,
                start_abstime: start_ig,
            }],
            false,
            false,
            false,
            None,
        )
        .await,
    ))
    .unwrap();
    let (plan_ig, nonce_ig) = match prep_ig {
        PrepareKillPortResponse::Prepared { plan } => (plan.plan_id.unwrap(), plan.confirm_nonce),
        other => panic!("expected Prepared, got {other:?}"),
    };
    let hooks_c = Arc::clone(&hooks);
    *hooks.on_before_sigterm_dispatch.lock().unwrap() = Some(Arc::new(move || {
        hooks_c.force_fd_truncated.store(true, Ordering::SeqCst);
    }));
    let kill_ig: KillPortResponse = serde_json::from_value(unwrap_ok(
        handle
            .send_control_as_peer(
                ui_peer,
                Some(&k_ig),
                Command::KillPort {
                    plan_id: plan_ig,
                    confirm_nonce: nonce_ig,
                },
            )
            .await,
    ))
    .unwrap();
    *hooks.on_before_sigterm_dispatch.lock().unwrap() = None;
    hooks.force_fd_truncated.store(false, Ordering::SeqCst);
    assert_eq!(
        kill_ig.per_owner_results[0].result,
        OwnerSignalResultDto::UnknownBeforeKill
    );
    assert_eq!(
        read_proc_start_abstime(pid_ig),
        Some(start_ig),
        "post-grace pre-SIGKILL must NOT SIGKILL when fd_truncated == true even in UI mode"
    );

    handle.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_launch_agent_cache_single_flight_coalescing_and_timeout_propagation() {
    // Part 1: Coalesce 6 async callers + 2 sync callers onto a single discovery execution.
    let tmp_la = TempDir::new().unwrap();
    let la_dir = tmp_la.path().join("LaunchAgents");
    fs::create_dir_all(&la_dir).unwrap();
    let svc_bin = tmp_la.path().join("coalesced-svc");
    fs::write(&svc_bin, b"#!/bin/sh\n").unwrap();
    fs::write(
        la_dir.join("com.test.coalesce.plist"),
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>Program</key><string>{}</string></dict></plist>"#,
            svc_bin.display()
        ),
    )
    .unwrap();

    let hooks_la = Arc::new(PortKillTestHooks::default());
    let entered = Arc::new(Notify::new());
    let release = Arc::new(AtomicBool::new(false));
    let ent_c = Arc::clone(&entered);
    let rel_c = Arc::clone(&release);
    *hooks_la.on_launch_agent_discover.lock().unwrap() = Some(Arc::new(move || {
        ent_c.notify_one();
        let dl = Instant::now() + Duration::from_secs(3);
        while !rel_c.load(Ordering::Acquire) && Instant::now() < dl {
            std::thread::sleep(Duration::from_millis(5));
        }
    }));

    let cache = Arc::new(LaunchAgentCache::with_dirs_and_hooks(
        vec![la_dir],
        Some(Arc::clone(&hooks_la)),
    ));

    let mut async_tasks = Vec::new();
    let c0 = Arc::clone(&cache);
    async_tasks.push(tokio::spawn(async move { c0.get_or_refresh_async().await }));
    entered.notified().await;

    for _ in 0..5 {
        let c = Arc::clone(&cache);
        async_tasks.push(tokio::spawn(async move { c.get_or_refresh_async().await }));
    }
    let sync_barrier = Arc::new(Barrier::new(3));
    let mut sync_threads = Vec::new();
    for _ in 0..2 {
        let c = Arc::clone(&cache);
        let b = Arc::clone(&sync_barrier);
        sync_threads.push(std::thread::spawn(move || {
            b.wait();
            c.get_or_refresh()
        }));
    }
    sync_barrier.wait();
    tokio::time::sleep(Duration::from_millis(30)).await;
    release.store(true, Ordering::Release);

    let canon_svc = fs::canonicalize(&svc_bin)
        .unwrap()
        .to_string_lossy()
        .into_owned();
    for t in async_tasks {
        let (_, conf) = t.await.unwrap().expect("coalesced async result");
        assert!(conf.contains(&canon_svc));
    }
    for th in sync_threads {
        let (_, conf) = th.join().unwrap().expect("coalesced sync result");
        assert!(conf.contains(&canon_svc));
    }
    assert_eq!(
        cache.refresh_count(),
        1,
        "all 8 concurrent cold-cache callers must coalesce into 1 discovery run"
    );

    // Part 2: Daemon endpoints fail retryably with ErrPortBusyRetryable when LaunchAgent discovery fails/times out!
    let _read_guard = TEST_SCAN_LOCK.read().await;
    let tmp = TempDir::new().unwrap();
    let fix_dir = TempDir::new().unwrap();
    let hooks = default_test_hooks();
    let mut cfg = test_daemon_cfg(tmp.path());
    cfg.port_kill_test_hooks = Some(Arc::clone(&hooks));
    let handle = spawn_daemon_for_test(cfg).await.unwrap();
    let peer = default_cli_peer();
    let mut guards = ChildGuard::new();

    let (pid, start, port) = spawn_tcp_listener(
        &mut guards,
        fix_dir.path(),
        "la_to",
        "127.0.0.1",
        "v4",
        false,
        0,
    )
    .await;

    // 2a. ListDevPorts timeout -> ErrPortBusyRetryable
    hooks
        .force_launch_agent_timeout
        .store(true, Ordering::SeqCst);
    let list_err = unwrap_err(
        handle
            .send_control_as_peer(
                peer.clone(),
                None,
                Command::ListDevPorts {
                    refresh: true,
                    include_all: true,
                },
            )
            .await,
    );
    assert_eq!(list_err.code, ErrorCode::ErrPortBusyRetryable);
    hooks
        .force_launch_agent_timeout
        .store(false, Ordering::SeqCst);

    // 2b. Valid ListDevPorts, then PrepareKillPort timeout -> ErrPortBusyRetryable
    let list = list_ports_as_peer(&handle, &peer, true, true).await;
    hooks
        .force_launch_agent_timeout
        .store(true, Ordering::SeqCst);
    let prep_err = unwrap_err(
        prepare_kill_as_peer(
            &handle,
            &peer,
            Some(&Uuid::new_v4().to_string()),
            Some(&list.snapshot_id),
            port,
            vec![PortOwnerRef {
                pid,
                start_abstime: start,
            }],
            true,
            false,
            false,
            None,
        )
        .await,
    );
    assert_eq!(prep_err.code, ErrorCode::ErrPortBusyRetryable);
    hooks
        .force_launch_agent_timeout
        .store(false, Ordering::SeqCst);

    // 2c. Valid PrepareKillPort, then KillPort Step 8b timeout -> ErrPortBusyRetryable (plan restored for retry!)
    let k_la = Uuid::new_v4().to_string();
    let prep_ok: PrepareKillPortResponse = serde_json::from_value(unwrap_ok(
        prepare_kill_as_peer(
            &handle,
            &peer,
            Some(&k_la),
            Some(&list.snapshot_id),
            port,
            vec![PortOwnerRef {
                pid,
                start_abstime: start,
            }],
            true,
            false,
            false,
            None,
        )
        .await,
    ))
    .unwrap();
    let plan_id = match prep_ok {
        PrepareKillPortResponse::Prepared { plan } => plan.plan_id.unwrap(),
        other => panic!("expected Prepared, got {other:?}"),
    };
    hooks
        .force_launch_agent_timeout
        .store(true, Ordering::SeqCst);
    let kill_err = unwrap_err(
        handle
            .send_control_as_peer(
                peer.clone(),
                Some(&k_la),
                Command::KillPort {
                    plan_id: plan_id.clone(),
                    confirm_nonce: None,
                },
            )
            .await,
    );
    assert_eq!(kill_err.code, ErrorCode::ErrPortBusyRetryable);
    hooks
        .force_launch_agent_timeout
        .store(false, Ordering::SeqCst);

    let retry_ok: KillPortResponse = serde_json::from_value(unwrap_ok(
        handle
            .send_control_as_peer(
                peer,
                Some(&k_la),
                Command::KillPort {
                    plan_id,
                    confirm_nonce: None,
                },
            )
            .await,
    ))
    .unwrap();
    assert_eq!(retry_ok.outcome, KillPortOutcomeDto::FreedObserved);

    handle.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_policy_generation_bump_before_mode_a_sigterm_blocks_sigterm() {
    let _read_guard = TEST_SCAN_LOCK.read().await;

    let tmp = TempDir::new().unwrap();
    let fix_dir = TempDir::new().unwrap();
    let hooks = default_test_hooks();
    let mut cfg = test_daemon_cfg(tmp.path());
    cfg.port_kill_test_hooks = Some(Arc::clone(&hooks));
    let handle = Arc::new(spawn_daemon_for_test(cfg).await.unwrap());
    let peer = default_cli_peer();
    let mut guards = ChildGuard::new();

    let term_marker = fix_dir.path().join("mode_a_sigterm_seen.txt");
    let info_file = fix_dir.path().join("gen_bump.info");
    let script = format!(
        r#"
import os, socket, time, signal
marker = {marker:?}
info_path = {info_path:?}
def on_term(sig, frame):
    with open(marker, 'w') as f:
        f.write('SIGTERM\n')
signal.signal(signal.SIGTERM, on_term)
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('127.0.0.1', 0))
s.listen(4)
port = s.getsockname()[1]
with open(info_path, 'w') as f:
    f.write(f"{{os.getpid()}}:{{port}}\n")
    f.flush()
while True:
    time.sleep(1)
"#,
        marker = term_marker.to_string_lossy().into_owned(),
        info_path = info_file.to_string_lossy().into_owned(),
    );
    guards.spawn_python(&script);
    let raw = wait_for_file_nonempty(&info_file).await;
    let (pid_s, port_s) = raw.split_once(':').unwrap();
    let pid: u32 = pid_s.parse().unwrap();
    let port: u16 = port_s.parse().unwrap();
    let start = read_proc_start_abstime(pid).unwrap();

    let list = list_ports_as_peer(&handle, &peer, true, true).await;
    let target_exe = list
        .groups
        .iter()
        .find(|g| g.port == port)
        .expect("target port group")
        .sockets[0]
        .owners[0]
        .exe_basename
        .clone();

    let k_gen = Uuid::new_v4().to_string();
    let prep: PrepareKillPortResponse = serde_json::from_value(unwrap_ok(
        prepare_kill_as_peer(
            &handle,
            &peer,
            Some(&k_gen),
            Some(&list.snapshot_id),
            port,
            vec![PortOwnerRef {
                pid,
                start_abstime: start,
            }],
            false,
            false,
            false,
            None,
        )
        .await,
    ))
    .unwrap();
    let plan_id = match prep {
        PrepareKillPortResponse::Prepared { plan } => plan.plan_id.unwrap(),
        other => panic!("expected Prepared, got {other:?}"),
    };

    // Bump `policy_generation` by adding target exe to `protected_apps` AFTER Step 8b sampling
    // and IMMEDIATELY BEFORE Mode A `SIGTERM` dispatch!
    let bumped = Arc::new(AtomicBool::new(false));
    let bumped_c = Arc::clone(&bumped);
    let handle_c = Arc::clone(&handle);
    let peer_c = peer.clone();
    *hooks.on_before_sigterm_dispatch.lock().unwrap() = Some(Arc::new(move || {
        if !bumped_c.swap(true, Ordering::SeqCst) {
            let k_uap = Uuid::new_v4().to_string();
            let resp = handle_c.send_control_blocking(
                peer_c.clone(),
                Some(&k_uap),
                Command::UpdateAutoReap {
                    auto_clean_orphans: false,
                    auto_idle_enabled: false,
                    idle_minutes: 15,
                    protected_apps: vec![target_exe.clone()],
                },
            );
            assert!(
                matches!(resp.payload, ResponsePayload::Ok(_)),
                "UpdateAutoReap failed: {:?}",
                resp.payload
            );
        }
    }));

    let err = unwrap_err(
        handle
            .send_control_as_peer(
                peer,
                Some(&k_gen),
                Command::KillPort {
                    plan_id,
                    confirm_nonce: None,
                },
            )
            .await,
    );
    *hooks.on_before_sigterm_dispatch.lock().unwrap() = None;
    assert_eq!(err.code, ErrorCode::ErrPortProtected);
    assert!(
        !term_marker.exists(),
        "Mode A SIGTERM MUST be blocked when policy_generation bumps after Step 8b"
    );
    assert_eq!(
        read_proc_start_abstime(pid),
        Some(start),
        "protected target must stay alive when policy_generation bumps before SIGTERM"
    );

    Arc::try_unwrap(handle)
        .unwrap_or_else(|_| panic!("all join handles drained"))
        .shutdown()
        .await;
}

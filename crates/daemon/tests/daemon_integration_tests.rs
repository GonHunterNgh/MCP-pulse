use std::fs;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener as StdUnixListener;
use std::path::Path;
use std::process::{Command as StdCommand, Stdio};
use std::time::{Duration, Instant};

use mcp_pulse_core::macos::proc_collect::verify_pid_identity;
use mcp_pulse_core::paths::AppPaths;
use mcp_pulse_daemon::startup::{acquire_and_bind, DaemonStartupError};
use mcp_pulse_daemon::{spawn_daemon_for_test, DaemonConfig};
use mcp_pulse_ipc::errors::ErrorCode;
use mcp_pulse_ipc::framing::{read_frame, write_frame};
use mcp_pulse_ipc::protocol::{
    Command, DaemonEvent, FullSnapshotDto, KillJobAccepted, KillJobResult, KillJobState,
    McpEntryDto, RequestEnvelope, ResponseEnvelope, ResponsePayload,
};
use tempfile::TempDir;
use tokio::net::UnixStream;
use uuid::Uuid;

fn test_daemon_cfg(home: &Path) -> DaemonConfig {
    let mut cfg = DaemonConfig::for_home(home);
    cfg.strict_peer_auth = false;
    cfg
}

async fn send_rpc(
    sock_path: &Path,
    idempotency_key: Option<&str>,
    command: Command,
) -> ResponseEnvelope {
    let mut stream = UnixStream::connect(sock_path)
        .await
        .expect("connect to daemon socket");
    let req = RequestEnvelope {
        request_id: Uuid::new_v4(),
        idempotency_key: idempotency_key.map(String::from),
        command,
    };
    let bytes = serde_json::to_vec(&req).unwrap();
    write_frame(&mut stream, &bytes).await.unwrap();
    let resp_bytes = read_frame(&mut stream).await.unwrap();
    serde_json::from_slice(&resp_bytes).unwrap()
}

#[tokio::test]
async fn test_lock_then_probe_prevents_second_instance_and_unlinks_stale_socket() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::resolve_with_home(tmp.path()).unwrap();

    // Simulate a crashed previous daemon leaving a stale socket file behind.
    {
        let _stale = StdUnixListener::bind(&paths.socket_path).unwrap();
    }
    assert!(paths.socket_path.exists());

    // First daemon acquires lock, recovers WAL, unlinks stale socket, and binds 0600.
    let runtime = acquire_and_bind(tmp.path()).expect("first instance should bind");
    let mode = fs::metadata(&runtime.paths.socket_path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600, "socket must be chmod 0600");

    // Second instance attempting lock-then-probe must be rejected with AlreadyRunning.
    let second = acquire_and_bind(tmp.path());
    assert!(
        matches!(second, Err(DaemonStartupError::AlreadyRunning)),
        "expected AlreadyRunning on second instance"
    );
}

#[tokio::test]
async fn test_idempotency_missing_key_and_concurrent_coalescing() {
    let tmp = TempDir::new().unwrap();
    let cfg_dir = tmp.path().join(".gemini/config");
    fs::create_dir_all(&cfg_dir).unwrap();
    let cfg_path = cfg_dir.join("mcp_config.json");
    fs::write(
        &cfg_path,
        r#"{
  "mcpServers": {
    "context7": { "command": "npx", "args": ["-y", "context7"], "env": { "API_KEY": "secret-val" } },
    "claude-mem": { "command": "bun", "args": ["mem.js"] }
  }
}
"#,
    )
    .unwrap();

    let daemon = spawn_daemon_for_test(test_daemon_cfg(tmp.path()))
        .await
        .expect("start test daemon");

    // 1. Mutation without idempotency_key -> ERR_MISSING_IDEMPOTENCY_KEY.
    let missing = send_rpc(
        &daemon.socket_path,
        None,
        Command::SetMcp {
            client: "antigravity".into(),
            server: "context7".into(),
            enabled: false,
            dry_run: false,
        },
    )
    .await;
    match missing.payload {
        ResponsePayload::Error(err) => {
            assert_eq!(err.code, ErrorCode::ErrMissingIdempotencyKey);
        }
        other => panic!("expected ErrMissingIdempotencyKey, got {other:?}"),
    }

    // 2. Concurrent mutations with SAME idempotency_key execute ONCE and coalesce cleanly.
    let sock1 = daemon.socket_path.clone();
    let sock2 = daemon.socket_path.clone();
    let key = "coalesce-disable-context7";

    let (r1, r2) = tokio::join!(
        send_rpc(
            &sock1,
            Some(key),
            Command::SetMcp {
                client: "antigravity".into(),
                server: "context7".into(),
                enabled: false,
                dry_run: false,
            },
        ),
        send_rpc(
            &sock2,
            Some(key),
            Command::SetMcp {
                client: "antigravity".into(),
                server: "context7".into(),
                enabled: false,
                dry_run: false,
            },
        )
    );

    let v1 = match r1.payload {
        ResponsePayload::Ok(v) => v,
        other => panic!("request 1 failed: {other:?}"),
    };
    let v2 = match r2.payload {
        ResponsePayload::Ok(v) => v,
        other => panic!("request 2 failed: {other:?}"),
    };
    assert_eq!(v1["tx_id"], v2["tx_id"]);
    assert!(
        r1.replayed || r2.replayed,
        "one of the two identical concurrent requests must be marked replayed=true"
    );
    assert!(
        !r1.replayed || !r2.replayed,
        "exactly one request executes as original (replayed=false)"
    );

    // Ensure secret was never leaked into response or audit logs.
    let v1_str = serde_json::to_string(&v1).unwrap();
    assert!(!v1_str.contains("secret-val"));

    // Only 1 backup file created because execution ran strictly once.
    let backup_dir = daemon.paths.backups_dir.join("antigravity");
    let backup_count = fs::read_dir(&backup_dir).unwrap().count();
    assert_eq!(backup_count, 1, "WAL must execute strictly once");

    daemon.shutdown().await;
}

#[tokio::test]
async fn test_async_kill_returns_accepted_fast_without_blocking_status_and_emits_event() {
    let tmp = TempDir::new().unwrap();
    let daemon = spawn_daemon_for_test(test_daemon_cfg(tmp.path()))
        .await
        .expect("start test daemon");

    // Subscribe to events before triggering kill.
    let mut ev_stream = UnixStream::connect(&daemon.socket_path).await.unwrap();
    let sub_req = RequestEnvelope {
        request_id: Uuid::new_v4(),
        idempotency_key: None,
        command: Command::SubscribeEvents,
    };
    write_frame(&mut ev_stream, &serde_json::to_vec(&sub_req).unwrap())
        .await
        .unwrap();

    // Spawn a dummy sleep child process.
    let mut child = StdCommand::new("/bin/sleep")
        .arg("30")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn /bin/sleep");
    let child_pid = child.id();
    let identity = verify_pid_identity(child_pid)
        .unwrap()
        .expect("child identity");

    let t0 = Instant::now();
    let resp = send_rpc(
        &daemon.socket_path,
        Some("kill-sleep-1"),
        Command::KillProcess {
            pid: child_pid,
            start_abstime: identity.start_abstime,
            force: false,
            dry_run: false,
            confirm_nonce: None,
        },
    )
    .await;
    let elapsed = t0.elapsed();
    assert!(
        elapsed < Duration::from_millis(750),
        "KillProcess must accept asynchronously in <750ms, took {elapsed:?}"
    );

    let accepted: KillJobAccepted = match resp.payload {
        ResponsePayload::Ok(val) => serde_json::from_value(val).unwrap(),
        other => panic!("expected KillJobAccepted, got {other:?}"),
    };
    assert_eq!(accepted.status, "ACCEPTED");
    assert_eq!(accepted.pid, child_pid);

    // Concurrent Status must remain snappy while kill runs.
    let t_status = Instant::now();
    let status_resp = send_rpc(&daemon.socket_path, None, Command::Status { compact: true }).await;
    assert!(matches!(status_resp.payload, ResponsePayload::Ok(_)));
    assert!(t_status.elapsed() < Duration::from_millis(500));

    // Wait for KillCompleted event on SubscribeEvents stream.
    let mut completed_result: Option<KillJobResult> = None;
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Ok(Ok(frame)) =
            tokio::time::timeout(Duration::from_secs(2), read_frame(&mut ev_stream)).await
        {
            if let Ok(DaemonEvent::KillCompleted { result }) =
                serde_json::from_slice::<DaemonEvent>(&frame)
            {
                if result.job_id == accepted.job_id {
                    completed_result = Some(result);
                    break;
                }
            }
        }
    }

    let result = completed_result.expect("must receive KillCompleted event");
    assert_eq!(result.state, KillJobState::Completed);
    assert!(result.killed_pids.contains(&child_pid));

    // Verify JobStatus also matches terminal result.
    let job_resp = send_rpc(
        &daemon.socket_path,
        None,
        Command::JobStatus {
            job_id: accepted.job_id,
        },
    )
    .await;
    let polled: KillJobResult = match job_resp.payload {
        ResponsePayload::Ok(v) => serde_json::from_value(v).unwrap(),
        other => panic!("expected JobStatus ok, got {other:?}"),
    };
    assert_eq!(polled.state, KillJobState::Completed);

    let _ = child.wait();
    daemon.shutdown().await;
}

#[tokio::test]
async fn test_non_ui_peer_rejected_from_protected_kill_and_nonce_mint_and_framing_errors() {
    let tmp = TempDir::new().unwrap();
    let daemon = spawn_daemon_for_test(test_daemon_cfg(tmp.path()))
        .await
        .expect("start test daemon");

    let self_pid = std::process::id();
    let self_id = verify_pid_identity(self_pid).unwrap().unwrap();

    // Non-UI peer cannot mint ui_confirm_nonce.
    let mint_resp = send_rpc(
        &daemon.socket_path,
        None,
        Command::RequestUiConfirmNonce {
            pid: self_pid,
            start_abstime: self_id.start_abstime,
            action: "kill_protected".into(),
        },
    )
    .await;
    match mint_resp.payload {
        ResponsePayload::Error(err) => {
            assert_eq!(err.code, ErrorCode::ErrForbiddenProtectedTarget);
        }
        other => panic!("expected ErrForbiddenProtectedTarget on mint, got {other:?}"),
    }

    // Non-UI peer trying to kill protected target (daemon/self process mcp-pulsed or test host) rejected.
    let daemon_pid = std::process::id();
    let daemon_id = verify_pid_identity(daemon_pid).unwrap().unwrap();
    let kill_resp = send_rpc(
        &daemon.socket_path,
        Some("bad-protected-kill"),
        Command::KillProcess {
            pid: daemon_pid,
            start_abstime: daemon_id.start_abstime,
            force: false,
            dry_run: false,
            confirm_nonce: Some("fake-nonce".into()),
        },
    )
    .await;
    match kill_resp.payload {
        ResponsePayload::Error(err) => {
            assert_eq!(err.code, ErrorCode::ErrForbiddenProtectedTarget);
        }
        other => panic!("expected ErrForbiddenProtectedTarget on protected kill, got {other:?}"),
    }

    // Unsupported version frame -> server writes clean ApiError frame and closes.
    {
        use tokio::io::AsyncWriteExt;
        let mut raw = UnixStream::connect(&daemon.socket_path).await.unwrap();
        raw.write_all(&[0x02, 0, 0, 0, 2, b'{', b'}'])
            .await
            .unwrap();
        let err_frame = read_frame(&mut raw).await.unwrap();
        let env: ResponseEnvelope = serde_json::from_slice(&err_frame).unwrap();
        match env.payload {
            ResponsePayload::Error(e) => assert_eq!(e.code, ErrorCode::ErrUnsupportedVersion),
            other => panic!("expected ErrUnsupportedVersion, got {other:?}"),
        }
    }

    // FrameTooLarge -> server writes clean ApiError frame before allocation and closes.
    {
        use tokio::io::AsyncWriteExt;
        let mut raw = UnixStream::connect(&daemon.socket_path).await.unwrap();
        let len_be = 2_000_000u32.to_be_bytes();
        raw.write_all(&[0x01, len_be[0], len_be[1], len_be[2], len_be[3]])
            .await
            .unwrap();
        let err_frame = read_frame(&mut raw).await.unwrap();
        let env: ResponseEnvelope = serde_json::from_slice(&err_frame).unwrap();
        match env.payload {
            ResponsePayload::Error(e) => assert_eq!(e.code, ErrorCode::ErrFrameTooLarge),
            other => panic!("expected ErrFrameTooLarge, got {other:?}"),
        }
    }

    daemon.shutdown().await;
}

#[tokio::test]
#[ignore]
async fn ui_heartbeat_helper() {
    let Some(sock_str) = std::env::var_os("MCP_PULSE_TEST_UI_HB_SOCK") else {
        return;
    };
    let ready_file = std::env::var_os("MCP_PULSE_TEST_READY_FILE");
    let sock_path = Path::new(&sock_str);
    let mut ev_stream = UnixStream::connect(sock_path).await.unwrap();
    let sub_req = RequestEnvelope {
        request_id: Uuid::new_v4(),
        idempotency_key: None,
        command: Command::SubscribeEvents,
    };
    write_frame(&mut ev_stream, &serde_json::to_vec(&sub_req).unwrap())
        .await
        .unwrap();

    let hb_resp = send_rpc(
        sock_path,
        None,
        Command::ForegroundHeartbeat {
            bundle_id: "com.apple.Terminal".into(),
            pid: 1234,
            ts_unix_ms: 1_700_000_000_000,
        },
    )
    .await;
    assert!(
        matches!(hb_resp.payload, ResponsePayload::Ok(_)),
        "signed UI helper heartbeat must succeed, got {:?}",
        hb_resp.payload
    );

    if let Some(rf) = ready_file {
        fs::write(rf, b"READY").unwrap();
    }
    tokio::task::spawn_blocking(|| {
        let mut buf = [0u8; 8];
        let _ = std::io::stdin().read(&mut buf);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn test_heartbeat_silence_transitions_foreground_unknown_and_pauses_auto_idle() {
    let tmp = TempDir::new().unwrap();
    let mut cfg = test_daemon_cfg(tmp.path());
    cfg.test_disable_native_foreground = true;
    cfg.heartbeat_silence_timeout = Duration::from_millis(250);
    cfg.ui_disconnect_grace = Duration::from_millis(200);
    cfg.telemetry_interval = Duration::from_millis(100);

    let daemon = spawn_daemon_for_test(cfg).await.expect("start test daemon");

    // Non-UI caller MUST be rejected from ForegroundHeartbeat even when strict_peer_auth=false (`NEW-H1`).
    let rejected_hb = send_rpc(
        &daemon.socket_path,
        None,
        Command::ForegroundHeartbeat {
            bundle_id: "com.apple.Terminal".into(),
            pid: 1234,
            ts_unix_ms: 1_700_000_000_000,
        },
    )
    .await;
    match rejected_hb.payload {
        ResponsePayload::Error(e) => {
            assert_eq!(e.code, ErrorCode::ErrForbiddenProtectedTarget);
        }
        other => panic!("expected ErrForbiddenProtectedTarget for non-UI heartbeat, got {other:?}"),
    }

    let mut ev_stream = UnixStream::connect(&daemon.socket_path).await.unwrap();
    let sub_req = RequestEnvelope {
        request_id: Uuid::new_v4(),
        idempotency_key: None,
        command: Command::SubscribeEvents,
    };
    write_frame(&mut ev_stream, &serde_json::to_vec(&sub_req).unwrap())
        .await
        .unwrap();

    // Sign a copy of this test binary with `dev.mcppulse.app` so it authenticates as UI peer (`NEW-H1`).
    let signed_ui_bin = tmp.path().join("MCPPulse");
    fs::copy(std::env::current_exe().unwrap(), &signed_ui_bin).unwrap();
    let sign_status = StdCommand::new("/usr/bin/codesign")
        .args(["--force", "--sign", "-", "--identifier", "dev.mcppulse.app"])
        .arg(&signed_ui_bin)
        .status()
        .unwrap();
    assert!(sign_status.success(), "codesign dev.mcppulse.app failed");

    let t0 = Instant::now();
    let ready_file = tmp.path().join("ui.ready");
    let mut ui_child = StdCommand::new(&signed_ui_bin)
        .env("MCP_PULSE_TEST_UI_HB_SOCK", &daemon.socket_path)
        .env("MCP_PULSE_TEST_READY_FILE", &ready_file)
        .args(["--ignored", "--exact", "ui_heartbeat_helper"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let ui_stdin = ui_child.stdin.take().unwrap();
    let ready_deadline = Instant::now() + Duration::from_secs(5);
    while !ready_file.exists() && Instant::now() < ready_deadline {
        if let Some(status) = ui_child.try_wait().unwrap() {
            let mut out = String::new();
            let mut err = String::new();
            let _ = ui_child.stdout.as_mut().map(|s| s.read_to_string(&mut out));
            let _ = ui_child.stderr.as_mut().map(|s| s.read_to_string(&mut err));
            panic!("UI helper exited early ({status}): stdout={out:?} stderr={err:?}");
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let t_ready = t0.elapsed();
    assert!(ready_file.exists(), "UI helper failed to write ready file");

    let snap1_resp = send_rpc(&daemon.socket_path, None, Command::GetSnapshot).await;
    let t_snap = t0.elapsed();
    let snap1: FullSnapshotDto = match snap1_resp.payload {
        ResponsePayload::Ok(v) => serde_json::from_value(v).unwrap(),
        other => panic!("expected GetSnapshot ok, got {other:?}"),
    };
    assert!(
        !snap1.foreground_state_unknown,
        "snap1 unknown! t_ready={t_ready:?} t_snap={t_snap:?} fg_bundle={:?}",
        snap1.foreground_state_unknown
    );

    // Close UI helper stdin so it exits cleanly and drops its UI SubscribeEvents stream.
    drop(ui_stdin);
    let _ = ui_child.wait();

    // Wait past heartbeat silence threshold (> 250ms) without heartbeats.
    let mut saw_unknown_event = false;
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if let Ok(Ok(frame)) =
            tokio::time::timeout(Duration::from_millis(500), read_frame(&mut ev_stream)).await
        {
            if let Ok(DaemonEvent::ForegroundStateChanged { unknown: true, .. }) =
                serde_json::from_slice::<DaemonEvent>(&frame)
            {
                saw_unknown_event = true;
                break;
            }
        }
    }
    assert!(
        saw_unknown_event,
        "must emit ForegroundStateChanged {{ unknown: true }} on silence"
    );

    let snap2_resp = send_rpc(&daemon.socket_path, None, Command::GetSnapshot).await;
    let snap2: FullSnapshotDto = match snap2_resp.payload {
        ResponsePayload::Ok(v) => serde_json::from_value(v).unwrap(),
        other => panic!("expected GetSnapshot ok, got {other:?}"),
    };
    assert!(snap2.foreground_state_unknown);
    assert!(daemon.is_auto_idle_paused().await);

    daemon.shutdown().await;
}

#[tokio::test]
async fn test_subtree_kill_blocks_protected_descendant_dry_run_and_real() {
    use std::io::BufRead;

    let tmp = TempDir::new().unwrap();
    let daemon = spawn_daemon_for_test(test_daemon_cfg(tmp.path()))
        .await
        .expect("start test daemon");

    // Spawn an unprotected parent shell (/bin/sh) with a child (/bin/sleep).
    let mut parent = StdCommand::new("/bin/sh")
        .args(["-c", "/bin/sleep 30 & echo $!; read _"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn parent shell");

    let stdout = parent.stdout.take().unwrap();
    let mut reader = std::io::BufReader::new(stdout);
    let mut child_pid_line = String::new();
    reader.read_line(&mut child_pid_line).unwrap();
    let child_pid: u32 = child_pid_line.trim().parse().unwrap();
    let parent_pid = parent.id();

    tokio::time::sleep(Duration::from_millis(50)).await;
    let parent_id = verify_pid_identity(parent_pid).unwrap().unwrap();

    // Protect child (`sleep`) so unprotected parent `sh` has a protected descendant in subtree.
    let prot_resp = send_rpc(
        &daemon.socket_path,
        Some("protect-sleep-child"),
        Command::UpdateAutoReap {
            auto_clean_orphans: false,
            auto_idle_enabled: false,
            idle_minutes: 15,
            protected_apps: vec!["sleep".into()],
        },
    )
    .await;
    assert!(matches!(prot_resp.payload, ResponsePayload::Ok(_)));

    // Both dry_run=true and dry_run=false on unprotected parent MUST fail with ERR_FORBIDDEN_PROTECTED_TARGET.
    for (idx, dry_run) in [true, false].into_iter().enumerate() {
        let resp = send_rpc(
            &daemon.socket_path,
            (!dry_run)
                .then_some(format!("kill-parent-{idx}"))
                .as_deref(),
            Command::KillProcess {
                pid: parent_pid,
                start_abstime: parent_id.start_abstime,
                force: false,
                dry_run,
                confirm_nonce: None,
            },
        )
        .await;
        match resp.payload {
            ResponsePayload::Error(err) => {
                assert_eq!(
                    err.code,
                    ErrorCode::ErrForbiddenProtectedTarget,
                    "dry_run={dry_run} must block subtree containing protected descendant"
                );
            }
            other => {
                panic!("expected ErrForbiddenProtectedTarget for dry_run={dry_run}, got {other:?}")
            }
        }
    }

    // Confirm both processes are still alive.
    assert!(verify_pid_identity(parent_pid).unwrap().is_some());
    assert!(verify_pid_identity(child_pid).unwrap().is_some());

    // Cleanup spawned test processes.
    let _ = parent.kill();
    let _ = parent.wait();
    unsafe {
        libc::kill(child_pid as i32, libc::SIGKILL);
    }
    daemon.shutdown().await;
}

#[tokio::test]
async fn test_forbidden_error_not_cached_in_idempotency() {
    let tmp = TempDir::new().unwrap();
    let daemon = spawn_daemon_for_test(test_daemon_cfg(tmp.path()))
        .await
        .expect("start test daemon");

    let mut child = StdCommand::new("/bin/sleep")
        .arg("30")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn /bin/sleep");
    let pid = child.id();
    let id = verify_pid_identity(pid).unwrap().unwrap();

    // Protect sleep temporarily.
    let _ = send_rpc(
        &daemon.socket_path,
        Some("prot-on"),
        Command::UpdateAutoReap {
            auto_clean_orphans: false,
            auto_idle_enabled: false,
            idle_minutes: 15,
            protected_apps: vec!["sleep".into()],
        },
    )
    .await;

    let idem_key = "retry-after-forbidden";
    let r1 = send_rpc(
        &daemon.socket_path,
        Some(idem_key),
        Command::KillProcess {
            pid,
            start_abstime: id.start_abstime,
            force: false,
            dry_run: false,
            confirm_nonce: None,
        },
    )
    .await;
    match r1.payload {
        ResponsePayload::Error(err) => assert_eq!(err.code, ErrorCode::ErrForbiddenProtectedTarget),
        other => panic!("expected ErrForbiddenProtectedTarget, got {other:?}"),
    }

    // Remove protection, then retry with the EXACT SAME idempotency_key.
    let _ = send_rpc(
        &daemon.socket_path,
        Some("prot-off"),
        Command::UpdateAutoReap {
            auto_clean_orphans: false,
            auto_idle_enabled: false,
            idle_minutes: 15,
            protected_apps: Vec::new(),
        },
    )
    .await;

    let r2 = send_rpc(
        &daemon.socket_path,
        Some(idem_key),
        Command::KillProcess {
            pid,
            start_abstime: id.start_abstime,
            force: false,
            dry_run: false,
            confirm_nonce: None,
        },
    )
    .await;
    assert!(!r2.replayed, "precondition error must NOT have been cached");
    assert!(
        matches!(r2.payload, ResponsePayload::Ok(_)),
        "retry with same idempotency_key after protection removed must succeed, got {:?}",
        r2.payload
    );

    let _ = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::task::spawn_blocking(move || {
            let _ = child.wait();
        }),
    )
    .await;
    daemon.shutdown().await;
}

#[tokio::test]
async fn test_set_mcp_immediately_visible_in_list_mcps_and_apply_profile() {
    let tmp = TempDir::new().unwrap();
    let cfg_dir = tmp.path().join(".gemini/config");
    fs::create_dir_all(&cfg_dir).unwrap();
    fs::write(
        cfg_dir.join("mcp_config.json"),
        r#"{
  "mcpServers": {
    "context7": { "command": "npx", "args": ["-y", "context7"] },
    "claude-mem": { "command": "bun", "args": ["mem.js"] }
  }
}
"#,
    )
    .unwrap();

    // Long telemetry interval (60s) proves visibility comes immediately from WalFinished reload, not telemetry polling.
    let mut cfg = test_daemon_cfg(tmp.path());
    cfg.telemetry_interval = Duration::from_secs(60);
    let daemon = spawn_daemon_for_test(cfg).await.expect("start test daemon");

    // 1. Disable context7 via SetMcp.
    let set_resp = send_rpc(
        &daemon.socket_path,
        Some("set-disable-ctx7"),
        Command::SetMcp {
            client: "antigravity".into(),
            server: "context7".into(),
            enabled: false,
            dry_run: false,
        },
    )
    .await;
    assert!(matches!(set_resp.payload, ResponsePayload::Ok(_)));

    // 2. Immediately (<100ms) check ListMcps sees configured_enabled=false.
    let list_resp = send_rpc(
        &daemon.socket_path,
        None,
        Command::ListMcps {
            compact: false,
            fields: None,
            since_seq: None,
            limit: None,
        },
    )
    .await;
    let mcps: Vec<McpEntryDto> = match list_resp.payload {
        ResponsePayload::Ok(v) => serde_json::from_value(v).unwrap(),
        other => panic!("expected ListMcps ok, got {other:?}"),
    };
    let ctx7 = mcps
        .iter()
        .find(|m| m.name == "context7" && m.client == "antigravity")
        .expect("context7 entry present");
    assert!(
        !ctx7.configured_enabled,
        "ListMcps immediately after SetMcp must show configured_enabled=false"
    );

    // 3. Immediately apply `memory_saver` profile (no heavy browser MCPs configured): must see 0 ops (no ERR_NOT_FOUND).
    let saver_resp = send_rpc(
        &daemon.socket_path,
        Some("apply-memory-saver-1"),
        Command::ApplyProfile {
            name: "memory_saver".into(),
            dry_run: false,
        },
    )
    .await;
    match saver_resp.payload {
        ResponsePayload::Ok(v) => assert_eq!(v["applied_count"], 0),
        other => panic!("ApplyProfile(memory_saver) failed with stale config: {other:?}"),
    }

    // 4. Immediately apply `all_enabled` profile (wildcard enables disabled context7): must see 1 op and restore context7 cleanly.
    let all_resp = send_rpc(
        &daemon.socket_path,
        Some("apply-all-enabled-1"),
        Command::ApplyProfile {
            name: "all_enabled".into(),
            dry_run: false,
        },
    )
    .await;
    match all_resp.payload {
        ResponsePayload::Ok(v) => assert_eq!(v["applied_count"], 1),
        other => panic!("ApplyProfile(all_enabled) failed: {other:?}"),
    }

    // 5. Immediately verify ListMcps sees context7 enabled again.
    let list_after = send_rpc(
        &daemon.socket_path,
        None,
        Command::ListMcps {
            compact: false,
            fields: None,
            since_seq: None,
            limit: None,
        },
    )
    .await;
    let mcps_after: Vec<McpEntryDto> = match list_after.payload {
        ResponsePayload::Ok(v) => serde_json::from_value(v).unwrap(),
        other => panic!("expected ListMcps ok, got {other:?}"),
    };
    let ctx7_after = mcps_after
        .iter()
        .find(|m| m.name == "context7" && m.client == "antigravity")
        .expect("context7 entry present after profile");
    assert!(ctx7_after.configured_enabled);

    daemon.shutdown().await;
}

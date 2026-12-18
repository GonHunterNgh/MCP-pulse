use std::fs;
use std::io::{BufRead, BufReader as StdBufReader, Write as StdWrite};
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mcp_pulse_core::paths::AppPaths;
use mcp_pulse_ipc::errors::{ApiError, ErrorCode};
use mcp_pulse_ipc::framing::{read_frame, write_frame};
use mcp_pulse_ipc::protocol::{
    BindExposureDto, Command, CompactMcpItem, CompactStatus, DevPortGroupDto, DevPortOwnerDto,
    DevPortSocketDto, HandshakeReply, IpFamilyDto, KillJobAccepted, KillJobResult, KillJobState,
    KillPortOutcomeDto, KillPortPlanDto, KillPortResponse, ListDevPortsResponse,
    OwnerKillOutcomeDto, OwnerSignalResultDto, PartialScanReasonDto, PortEndpointDto,
    PrepareKillPortResponse, ProtectionCompletenessDto, ProtectionTierDto, RemoteProbeResultDto,
    RequestEnvelope, ResponseEnvelope, ResponsePayload, RuntimeHintDto, ServerCallSummaryDto,
    ServerToolInfoDto, ServerToolsResponseDto, SupervisorTierDto, ToolCallMetaDto,
    ToolCallStatsResponseDto, ToolPolicyEntryDto, VerificationCompletenessDto,
    VerifiedPortOwnerDto, IPC_PROTOCOL_MAJOR, IPC_PROTOCOL_MINOR, VERIFICATION_SCOPE_SAME_UID,
};
use serde_json::json;
use tempfile::TempDir;
use tokio::net::UnixListener;
use uuid::Uuid;

fn cli_bin() -> &'static str {
    env!("CARGO_BIN_EXE_mcp-pulse")
}

fn socket_path_for_home(home: &Path) -> PathBuf {
    AppPaths::resolve_with_home(home)
        .map(|p| p.socket_path)
        .unwrap_or_else(|_| {
            let primary = home.join(".local/share/mcp-pulse/pulse.sock");
            if primary.as_os_str().as_encoded_bytes().len() <= 103 {
                primary
            } else {
                let uid = unsafe { libc::getuid() };
                let dir = PathBuf::from(format!("/tmp/mcp-pulse-{uid}"));
                fs::create_dir_all(&dir).unwrap();
                dir.join("pulse.sock")
            }
        })
}

fn broker_socket_path_for_home(home: &Path) -> PathBuf {
    AppPaths::resolve_with_home(home)
        .map(|p| p.broker_socket_path)
        .unwrap_or_else(|_| {
            let primary = home.join(".local/share/mcp-pulse/broker.sock");
            if primary.as_os_str().as_encoded_bytes().len() <= 103 {
                primary
            } else {
                let uid = unsafe { libc::getuid() };
                let dir = PathBuf::from(format!("/tmp/mcp-pulse-{uid}"));
                fs::create_dir_all(&dir).unwrap();
                dir.join("broker.sock")
            }
        })
}

async fn run_cli_with_peer_env(
    home: &Path,
    args: &[&str],
    allow_insecure_test_peer: bool,
) -> std::process::Output {
    let args_vec: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
    let home_buf = home.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let mut cmd = StdCommand::new(cli_bin());
        cmd.args(&args_vec)
            .env("MCP_PULSE_HOME", &home_buf)
            .env("HOME", &home_buf);
        if allow_insecure_test_peer {
            cmd.env("MCP_PULSE_TEST_INSECURE_PEER", "1");
        } else {
            cmd.env_remove("MCP_PULSE_TEST_INSECURE_PEER");
        }
        cmd.output().expect("execute mcp-pulse CLI binary")
    })
    .await
    .unwrap()
}

async fn run_cli(home: &Path, args: &[&str]) -> std::process::Output {
    run_cli_with_peer_env(home, args, true).await
}

#[tokio::test]
async fn test_cli_not_installed_when_socket_and_plist_missing() {
    let tmp = TempDir::new().unwrap();
    // Ensure fallback socket path isn't lingering if tmp path > 103 bytes
    let sock = socket_path_for_home(tmp.path());
    let _ = fs::remove_file(&sock);

    let out = run_cli(tmp.path(), &["status", "--compact"]).await;
    assert!(
        !out.status.success(),
        "expected non-zero exit when not installed"
    );
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value =
        serde_json::from_str(combined.trim()).expect("must output valid JSON");
    assert_eq!(v["error"], "NOT_INSTALLED");
    assert_eq!(v["code"], "ERR_NOT_INSTALLED");
}

#[tokio::test]
async fn test_cli_status_compact_and_mcp_disable_dry_run_and_kill_wait() {
    let tmp = TempDir::new().unwrap();
    let sock_path = socket_path_for_home(tmp.path());
    if let Some(parent) = sock_path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    let _ = fs::remove_file(&sock_path);

    let listener = UnixListener::bind(&sock_path).unwrap();
    let recorded_cmds: Arc<Mutex<Vec<RequestEnvelope>>> = Arc::new(Mutex::new(Vec::new()));
    let recorded_clone = Arc::clone(&recorded_cmds);
    let job_id = Uuid::new_v4();

    let server_task = tokio::spawn(async move {
        let mut job_polls = 0usize;
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let recorded = Arc::clone(&recorded_clone);
            loop {
                let Ok(frame) = read_frame(&mut stream).await else {
                    break;
                };
                let req: RequestEnvelope = serde_json::from_slice(&frame).unwrap();
                recorded.lock().unwrap().push(req.clone());

                let resp = match req.command {
                    Command::Status { compact: true } => ResponseEnvelope::ok(
                        req.request_id,
                        false,
                        CompactStatus {
                            ram: "14.2/24GB".into(),
                            pressure: "green".into(),
                            mcp_on: 6,
                            dup: 2,
                            dup_mb: 210,
                            orphan: 1,
                            can_free_mb: 300,
                            seq: 42,
                            summary: "2 MCP trùng (~210MB), 1 mồ côi (~90MB)".into(),
                            sleeping: 1,
                            saved_mb: 120,
                            broker_alive: true,
                            tok_total: 0,
                            tok_grade: String::new(),
                        },
                    )
                    .unwrap(),
                    Command::SetMcp {
                        client,
                        server,
                        enabled,
                        dry_run: true,
                    } => ResponseEnvelope::ok(
                        req.request_id,
                        false,
                        json!({
                            "dry_run": true,
                            "client": client,
                            "server": server,
                            "enabled": enabled,
                            "strategy": "stash_and_remove",
                            "valid": true
                        }),
                    )
                    .unwrap(),
                    Command::ListMcps {
                        compact: true,
                        fields,
                        ..
                    } => ResponseEnvelope::ok(
                        req.request_id,
                        false,
                        json!([{ "n": "context7", "pid": 123, "mb": 42, "fields_echo": fields }]),
                    )
                    .unwrap(),
                    Command::ListApps { compact: true, .. } => ResponseEnvelope::ok(
                        req.request_id,
                        false,
                        json!([{ "name": "Google Chrome", "pid": 456, "procs": 8, "self_mb": 200, "tree_mb": 900, "protected": false }]),
                    )
                    .unwrap(),
                    Command::KillProcess {
                        pid,
                        start_abstime,
                        dry_run: false,
                        ..
                    } => ResponseEnvelope::ok(
                        req.request_id,
                        false,
                        KillJobAccepted {
                            job_id,
                            status: "ACCEPTED".into(),
                            pid,
                            start_abstime,
                            dry_run: false,
                            target_pids: vec![pid],
                            estimated_free_mb: Some(128),
                        },
                    )
                    .unwrap(),
                    Command::JobStatus { job_id: qid } if qid == job_id => {
                        job_polls += 1;
                        let state = if job_polls == 1 {
                            KillJobState::Running
                        } else {
                            KillJobState::Completed
                        };
                        ResponseEnvelope::ok(
                            req.request_id,
                            false,
                            KillJobResult {
                                job_id: qid,
                                state,
                                pid: 4242,
                                start_abstime: 99999,
                                killed_pids: if state == KillJobState::Completed {
                                    vec![4242]
                                } else {
                                    vec![]
                                },
                                freed_mb: if state == KillJobState::Completed { 128 } else { 0 },
                                error: None,
                            },
                        )
                        .unwrap()
                    }
                    other => ResponseEnvelope::ok(
                        req.request_id,
                        false,
                        json!({ "echo": format!("{other:?}") }),
                    )
                    .unwrap(),
                };

                let bytes = serde_json::to_vec(&resp).unwrap();
                let _ = write_frame(&mut stream, &bytes).await;
            }
        }
    });

    // 1. status --compact (< 300 bytes JSON, zero secrets, Vietnamese summary).
    let status_out = run_cli(tmp.path(), &["status", "--compact"]).await;
    assert!(
        status_out.status.success(),
        "status --compact failed: {}",
        String::from_utf8_lossy(&status_out.stderr)
    );
    let status_str = String::from_utf8_lossy(&status_out.stdout)
        .trim()
        .to_string();
    assert!(
        status_str.len() < 300,
        "status --compact must stay <300 bytes, got {} bytes: {status_str}",
        status_str.len()
    );
    let status_json: serde_json::Value = serde_json::from_str(&status_str).unwrap();
    assert_eq!(status_json["pressure"], "green");
    assert!(status_json["summary"].as_str().unwrap().contains("MCP"));
    assert!(!status_str.contains("SECRET") && !status_str.contains("TOKEN"));

    // 2. mcp disable <client> <server> --dry-run
    let mcp_out = run_cli(
        tmp.path(),
        &["mcp", "disable", "antigravity", "context7", "--dry-run"],
    )
    .await;
    assert!(mcp_out.status.success());
    let mcp_json: serde_json::Value =
        serde_json::from_slice(&mcp_out.stdout).expect("valid dry-run JSON");
    assert_eq!(mcp_json["dry_run"], true);
    assert_eq!(mcp_json["client"], "antigravity");
    assert_eq!(mcp_json["server"], "context7");
    assert_eq!(mcp_json["enabled"], false);

    // 3. list --compact --fields n,pid,mb & apps --compact
    let list_out = run_cli(tmp.path(), &["list", "--compact", "--fields", "n,pid,mb"]).await;
    assert!(list_out.status.success());
    let list_json: serde_json::Value = serde_json::from_slice(&list_out.stdout).unwrap();
    assert_eq!(list_json[0]["n"], "context7");
    assert_eq!(list_json[0]["fields_echo"], json!(["n", "pid", "mb"]));

    let apps_out = run_cli(tmp.path(), &["apps", "--compact"]).await;
    assert!(apps_out.status.success());
    let apps_json: serde_json::Value = serde_json::from_slice(&apps_out.stdout).unwrap();
    assert_eq!(apps_json[0]["name"], "Google Chrome");

    // 4. kill <pid> --start <abstime> --wait polls JobStatus until Completed & reports freed_mb.
    let kill_out = run_cli(tmp.path(), &["kill", "4242", "--start", "99999", "--wait"]).await;
    assert!(
        kill_out.status.success(),
        "kill --wait failed: {}",
        String::from_utf8_lossy(&kill_out.stderr)
    );
    let kill_json: serde_json::Value = serde_json::from_slice(&kill_out.stdout).unwrap();
    assert_eq!(kill_json["state"], "COMPLETED");
    assert_eq!(kill_json["freed_mb"], 128);
    assert_eq!(kill_json["killed_pids"][0], 4242);

    // Verify kill generated an idempotency_key automatically.
    let cmds = recorded_cmds.lock().unwrap();
    let kill_req = cmds
        .iter()
        .find(|r| matches!(r.command, Command::KillProcess { .. }))
        .expect("KillProcess recorded");
    assert!(
        kill_req
            .idempotency_key
            .as_deref()
            .is_some_and(|k| !k.is_empty()),
        "CLI must auto-generate idempotency_key for mutations"
    );

    server_task.abort();
    let _ = fs::remove_file(&sock_path);
}

#[tokio::test]
async fn test_proxy_subcommands_and_zero_tokio_stub_resilience() {
    use mcp_pulse_ipc::broker_protocol::{BrokerChallenge, BrokerHello, BrokerHelloAck};
    use mcp_pulse_ipc::errors::{ApiError, ErrorCode};
    use mcp_pulse_ipc::framing_v2::{
        read_chunked_message, write_chunked_message, GlobalByteBudget, DEFAULT_MAX_MESSAGE_SIZE,
        FLAG_CONTROL, FLAG_JSONRPC, GLOBAL_BROKER_BUDGET_BYTES,
    };
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new().unwrap();
    let home = tmp.path();
    let data_dir = home.join(".local/share/mcp-pulse");
    let manifest_dir = data_dir.join("manifest_cache");
    fs::create_dir_all(&manifest_dir).unwrap();
    fs::set_permissions(&data_dir, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&manifest_dir, fs::Permissions::from_mode(0o700)).unwrap();

    // 1. Test new proxy CLI subcommands route cleanly over daemon socket.
    let daemon_sock = socket_path_for_home(home);
    let _ = fs::remove_file(&daemon_sock);
    let daemon_listener = UnixListener::bind(&daemon_sock).unwrap();
    let recorded = Arc::new(Mutex::new(Vec::<Command>::new()));
    let rec_srv = Arc::clone(&recorded);
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = daemon_listener.accept().await else {
                break;
            };
            let rec = Arc::clone(&rec_srv);
            tokio::spawn(async move {
                while let Ok(bytes) = read_frame(&mut s).await {
                    let req: RequestEnvelope = serde_json::from_slice(&bytes).unwrap();
                    rec.lock().unwrap().push(req.command.clone());
                    let resp =
                        ResponseEnvelope::ok(req.request_id, false, json!({ "ok": true })).unwrap();
                    write_frame(&mut s, &serde_json::to_vec(&resp).unwrap())
                        .await
                        .unwrap();
                }
            });
        }
    });

    for args in [
        vec![
            "proxy",
            "wrap",
            "codex",
            "fs",
            "--share-mode",
            "isolate_per_cwd",
            "--dry-run",
        ],
        vec!["proxy", "unwrap", "codex", "fs", "--dry-run"],
        vec!["proxy", "list"],
        vec!["proxy", "status"],
        vec!["proxy", "wake", "codex:fs"],
        vec!["proxy", "sleep", "codex:fs"],
        vec!["proxy", "refresh", "codex:fs"],
        vec!["unwrap", "--all", "--dry-run"],
    ] {
        let out = run_cli(home, &args).await;
        assert!(
            out.status.success(),
            "cmd {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    }
    srv.abort();
    let _ = fs::remove_file(&daemon_sock);
    {
        let cmds = recorded.lock().unwrap();
        assert_eq!(cmds.len(), 8);
        assert!(matches!(cmds[0], Command::WrapMcp { dry_run: true, .. }));
        assert!(matches!(cmds[7], Command::UnwrapAll { dry_run: true }));
    }

    // 2. Test zero-Tokio proxy stub (`mcp-pulse proxy --server-id codex__m1 --client codex`):
    //    - Answers initialize/tools/list/ping offline from 0600 manifest_cache
    //    - Retries once on ERR_CHALLENGE_EXPIRED
    //    - Survives broker crash (EOF), continues serving discovery/ping, and reconnects cleanly
    let server_id = "codex__m1";
    let manifest_path = manifest_dir.join(format!("{server_id}.json"));
    let manifest = json!({
        "schema_version": 1,
        "server_id": server_id,
        "config_fingerprint": "fp1",
        "protocol_version": "2025-03-26",
        "captured_at": 1700000000,
        "capabilities": { "tools": {} },
        "tools": [{ "name": "echo", "inputSchema": { "type": "object" } }],
        "prompts": [],
        "resources": []
    });
    fs::write(&manifest_path, serde_json::to_vec(&manifest).unwrap()).unwrap();
    fs::set_permissions(&manifest_path, fs::Permissions::from_mode(0o600)).unwrap();

    let mut child = StdCommand::new(cli_bin())
        .env("MCP_PULSE_HOME", home)
        .env("HOME", home)
        .env("MCP_PULSE_TEST_INSECURE_PEER", "1")
        .args(["proxy", "--server-id", server_id, "--client", "codex"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();

    let mut c_stdin = child.stdin.take().unwrap();
    let c_stdout = child.stdout.take().unwrap();
    let (line_tx, mut line_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    std::thread::spawn(move || {
        let mut reader = StdBufReader::new(c_stdout);
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    if line_tx.send(line.clone()).is_err() {
                        break;
                    }
                }
            }
        }
    });

    // Offline discovery (broker not bound yet!) must succeed < 500ms.
    c_stdin
        .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n")
        .unwrap();
    c_stdin
        .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\",\"params\":{}}\n")
        .unwrap();
    c_stdin
        .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"ping\"}\n")
        .unwrap();
    c_stdin.flush().unwrap();

    let l1: serde_json::Value = serde_json::from_str(&line_rx.recv().await.unwrap()).unwrap();
    let l2: serde_json::Value = serde_json::from_str(&line_rx.recv().await.unwrap()).unwrap();
    let l3: serde_json::Value = serde_json::from_str(&line_rx.recv().await.unwrap()).unwrap();
    assert_eq!(l1["result"]["protocolVersion"], "2025-03-26");
    assert_eq!(l2["result"]["tools"][0]["name"], "echo");
    assert_eq!(l3["id"], 3);

    // Bind mock broker.sock: first handshake rejects with ERR_CHALLENGE_EXPIRED; second succeeds!
    let broker_sock = broker_socket_path_for_home(home);
    if let Some(parent) = broker_sock.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    let _ = fs::remove_file(&broker_sock);
    let broker_listener = UnixListener::bind(&broker_sock).unwrap();
    let budget = GlobalByteBudget::new(GLOBAL_BROKER_BUDGET_BYTES);

    // Attempt 1: send expired error after Hello -> stub must retry once immediately!
    {
        let (mut bs1, _) = broker_listener.accept().await.unwrap();
        let ch = BrokerChallenge {
            nonce: "aa".repeat(16),
            ttl_ms: 30_000,
        };
        write_chunked_message(&mut bs1, 0, FLAG_CONTROL, &serde_json::to_vec(&ch).unwrap())
            .await
            .unwrap();
        let _hello = read_chunked_message(
            &mut bs1,
            &budget,
            DEFAULT_MAX_MESSAGE_SIZE,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        let err = ApiError::new(ErrorCode::ErrChallengeExpired, "expired");
        write_chunked_message(
            &mut bs1,
            0,
            FLAG_CONTROL,
            &serde_json::to_vec(&err).unwrap(),
        )
        .await
        .unwrap();
    }

    // Attempt 2: send BrokerHelloAck, read a tools/call, answer it, then simulate broker crash (drop socket)!
    let expected_session = uuid::Uuid::new_v4();
    let mut bs2 = {
        let (mut bs, _) = broker_listener.accept().await.unwrap();
        let ch = BrokerChallenge {
            nonce: "bb".repeat(16),
            ttl_ms: 30_000,
        };
        write_chunked_message(&mut bs, 0, FLAG_CONTROL, &serde_json::to_vec(&ch).unwrap())
            .await
            .unwrap();
        let hmsg = read_chunked_message(
            &mut bs,
            &budget,
            DEFAULT_MAX_MESSAGE_SIZE,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        let hello: BrokerHello = serde_json::from_slice(&hmsg.payload).unwrap();
        assert_eq!(hello.server_id, server_id);
        let ack = BrokerHelloAck {
            session_id: expected_session,
            manifest_path: manifest_path.display().to_string(),
            broker_epoch: "ep1".to_string(),
        };
        write_chunked_message(&mut bs, 0, FLAG_CONTROL, &serde_json::to_vec(&ack).unwrap())
            .await
            .unwrap();
        bs
    };

    c_stdin
        .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"echo\"}}\n")
        .unwrap();
    c_stdin.flush().unwrap();

    let call1 = read_chunked_message(
        &mut bs2,
        &budget,
        DEFAULT_MAX_MESSAGE_SIZE,
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    assert_eq!(call1.flags & FLAG_JSONRPC, FLAG_JSONRPC);
    write_chunked_message(
        &mut bs2,
        call1.stream_id,
        FLAG_JSONRPC,
        br#"{"jsonrpc":"2.0","id":4,"result":{"from":"broker1"}}"#,
    )
    .await
    .unwrap();
    let l4: serde_json::Value = serde_json::from_str(&line_rx.recv().await.unwrap()).unwrap();
    assert_eq!(l4["result"]["from"], "broker1");

    // Simulate broker crash (EOF) -> stub MUST stay alive, queue id 5, then reconnect preserving session_id!
    drop(bs2);
    tokio::time::sleep(Duration::from_millis(40)).await;
    c_stdin
        .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{\"name\":\"echo\"}}\n")
        .unwrap();
    c_stdin.flush().unwrap();

    let (mut bs3, _) = tokio::time::timeout(Duration::from_secs(3), broker_listener.accept())
        .await
        .unwrap()
        .unwrap();
    let ch3 = BrokerChallenge {
        nonce: "cc".repeat(16),
        ttl_ms: 30_000,
    };
    write_chunked_message(
        &mut bs3,
        0,
        FLAG_CONTROL,
        &serde_json::to_vec(&ch3).unwrap(),
    )
    .await
    .unwrap();
    let hmsg3 = read_chunked_message(
        &mut bs3,
        &budget,
        DEFAULT_MAX_MESSAGE_SIZE,
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    let hello3: BrokerHello = serde_json::from_slice(&hmsg3.payload).unwrap();
    assert_eq!(
        hello3.session_id,
        Some(expected_session),
        "stub must preserve session_id across reconnects"
    );
    let ack3 = BrokerHelloAck {
        session_id: expected_session,
        manifest_path: manifest_path.display().to_string(),
        broker_epoch: "ep2".to_string(),
    };
    write_chunked_message(
        &mut bs3,
        0,
        FLAG_CONTROL,
        &serde_json::to_vec(&ack3).unwrap(),
    )
    .await
    .unwrap();

    let call5 = read_chunked_message(
        &mut bs3,
        &budget,
        DEFAULT_MAX_MESSAGE_SIZE,
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    write_chunked_message(
        &mut bs3,
        call5.stream_id,
        FLAG_JSONRPC,
        br#"{"jsonrpc":"2.0","id":5,"result":{"from":"broker2"}}"#,
    )
    .await
    .unwrap();
    let l5: serde_json::Value = serde_json::from_str(&line_rx.recv().await.unwrap()).unwrap();
    assert_eq!(l5["result"]["from"], "broker2");

    drop(c_stdin);
    let exit_status = tokio::task::spawn_blocking(move || child.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(exit_status.success());
    let _ = fs::remove_file(&broker_sock);
}

#[tokio::test]
async fn test_v2_2_cli_subcommands_dispatch_accurately() {
    let tmp = TempDir::new().unwrap();
    let sock_path = socket_path_for_home(tmp.path());
    if let Some(parent) = sock_path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    let _ = fs::remove_file(&sock_path);

    let listener = UnixListener::bind(&sock_path).unwrap();
    let recorded_cmds: Arc<Mutex<Vec<RequestEnvelope>>> = Arc::new(Mutex::new(Vec::new()));
    let recorded_clone = Arc::clone(&recorded_cmds);

    let server_task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let recorded = Arc::clone(&recorded_clone);
            loop {
                let Ok(frame) = read_frame(&mut stream).await else {
                    break;
                };
                let req: RequestEnvelope = serde_json::from_slice(&frame).unwrap();
                recorded.lock().unwrap().push(req.clone());
                let resp = ResponseEnvelope::ok(
                    req.request_id,
                    false,
                    json!({ "ok": true, "echo": format!("{:?}", req.command) }),
                )
                .unwrap();
                let bytes = serde_json::to_vec(&resp).unwrap();
                let _ = write_frame(&mut stream, &bytes).await;
            }
        }
    });

    let cases: Vec<Vec<&str>> = vec![
        vec![
            "profile",
            "save",
            "daily",
            "--description",
            "Daily stack",
            "--overwrite",
        ],
        vec!["profile", "delete", "daily"],
        vec![
            "proxy",
            "unwrap",
            "antigravity",
            "context7",
            "--cascade-links",
        ],
        vec!["proxy", "wrap-all", "--dry-run"],
        vec![
            "proxy",
            "sync",
            "antigravity",
            "context7",
            "--to",
            "cursor,windsurf",
            "--conflict",
            "alias",
            "--allow-stateful",
            "--dry-run",
        ],
        vec![
            "proxy",
            "unsync",
            "antigravity__context7",
            "cursor",
            "context7",
            "--dry-run",
        ],
        vec!["proxy", "break-lock", "antigravity__playwright"],
    ];

    for args in &cases {
        let out = run_cli(tmp.path(), args).await;
        assert!(
            out.status.success(),
            "CLI `{args:?}` failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let cmds: Vec<Command> = recorded_cmds
        .lock()
        .unwrap()
        .iter()
        .map(|r| r.command.clone())
        .collect();
    assert_eq!(cmds.len(), 7);
    assert!(matches!(
        &cmds[0],
        Command::SaveCurrentProfile { name, description, overwrite: true }
        if name == "daily" && description == "Daily stack"
    ));
    assert!(matches!(&cmds[1], Command::DeleteProfile { name } if name == "daily"));
    assert!(matches!(
        &cmds[2],
        Command::UnwrapMcp { client, server, dry_run: false, cascade_links: true }
        if client == "antigravity" && server == "context7"
    ));
    assert!(matches!(
        &cmds[3],
        Command::WrapAllSafe {
            dry_run: true,
            targets: None
        }
    ));
    assert!(matches!(
        &cmds[4],
        Command::SyncServerToClients {
            source_client,
            source_server,
            target_clients,
            conflict_policy,
            allow_stateful_sync: true,
            dry_run: true,
        }
        if source_client == "antigravity"
            && source_server == "context7"
            && target_clients == &vec!["cursor".to_string(), "windsurf".to_string()]
            && conflict_policy == "alias"
    ));
    assert!(matches!(
        &cmds[5],
        Command::UnsyncServer {
            source_server_id,
            target_client,
            target_server_name,
            dry_run: true,
        }
        if source_server_id == "antigravity__context7"
            && target_client == "cursor"
            && target_server_name == "context7"
    ));
    assert!(matches!(
        &cmds[6],
        Command::BreakServerLock { server_id } if server_id == "antigravity__playwright"
    ));

    server_task.abort();
    let _ = fs::remove_file(&sock_path);
}

#[tokio::test]
async fn test_cli_strict_peer_verification_rejects_untrusted_daemon_and_broker() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();
    let sock_path = socket_path_for_home(home);
    if let Some(parent) = sock_path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    let _ = fs::remove_file(&sock_path);
    let listener = UnixListener::bind(&sock_path).unwrap();
    let accepted_frames = Arc::new(Mutex::new(0usize));
    let accepted_c = Arc::clone(&accepted_frames);
    let srv = tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            if read_frame(&mut s).await.is_ok() {
                *accepted_c.lock().unwrap() += 1;
            }
        }
    });

    // Strict peer verification is ON by default (without MCP_PULSE_TEST_INSECURE_PEER=1).
    let out = run_cli_with_peer_env(home, &["status", "--json"], false).await;
    assert!(!out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    let v: serde_json::Value = serde_json::from_str(stdout.trim()).expect("valid error json");
    assert_eq!(v["code"], "ERR_INTERNAL");
    assert_eq!(
        *accepted_frames.lock().unwrap(),
        0,
        "CLI must reject untrusted daemon peer before sending any RPC frame"
    );
    srv.abort();
    let _ = fs::remove_file(&sock_path);

    // Same strict rejection for proxy stub before sending BrokerHello on broker.sock!
    let broker_sock = broker_socket_path_for_home(home);
    if let Some(parent) = broker_sock.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    let _ = fs::remove_file(&broker_sock);
    let broker_listener = UnixListener::bind(&broker_sock).unwrap();
    let hello_received = Arc::new(Mutex::new(false));
    let hello_c = Arc::clone(&hello_received);
    let broker_srv = tokio::spawn(async move {
        use mcp_pulse_ipc::broker_protocol::BrokerChallenge;
        use mcp_pulse_ipc::framing_v2::{
            read_chunked_message, write_chunked_message, GlobalByteBudget,
            DEFAULT_MAX_MESSAGE_SIZE, FLAG_CONTROL, GLOBAL_BROKER_BUDGET_BYTES,
        };
        let budget = GlobalByteBudget::new(GLOBAL_BROKER_BUDGET_BYTES);
        if let Ok((mut bs, _)) = broker_listener.accept().await {
            let ch = BrokerChallenge {
                nonce: "11".repeat(16),
                ttl_ms: 30_000,
            };
            let _ =
                write_chunked_message(&mut bs, 0, FLAG_CONTROL, &serde_json::to_vec(&ch).unwrap())
                    .await;
            if read_chunked_message(
                &mut bs,
                &budget,
                DEFAULT_MAX_MESSAGE_SIZE,
                Duration::from_millis(250),
            )
            .await
            .is_ok()
            {
                *hello_c.lock().unwrap() = true;
            }
        }
    });

    let mut stub = StdCommand::new(cli_bin())
        .env("MCP_PULSE_HOME", home)
        .env("HOME", home)
        .env_remove("MCP_PULSE_TEST_INSECURE_PEER")
        .args(["proxy", "--server-id", "codex__strict", "--client", "codex"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    tokio::time::sleep(Duration::from_millis(250)).await;
    let _ = stub.kill();
    let _ = stub.wait();
    assert!(
        !*hello_received.lock().unwrap(),
        "proxy stub must fail peer verification on unsigned broker BEFORE sending BrokerHello"
    );
    broker_srv.abort();
    let _ = fs::remove_file(&broker_sock);
}

#[tokio::test]
async fn test_proxy_stub_validates_server_id_containment_drains_eof_and_replays_offline_init() {
    use mcp_pulse_ipc::broker_protocol::{BrokerChallenge, BrokerHelloAck};
    use mcp_pulse_ipc::framing_v2::{
        read_chunked_message, write_chunked_message, GlobalByteBudget, DEFAULT_MAX_MESSAGE_SIZE,
        FLAG_CONTROL, FLAG_JSONRPC, GLOBAL_BROKER_BUDGET_BYTES,
    };
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new().unwrap();
    let home = tmp.path();
    let data_dir = home.join(".local/share/mcp-pulse");
    let manifest_dir = data_dir.join("manifest_cache");
    fs::create_dir_all(&manifest_dir).unwrap();
    fs::set_permissions(&data_dir, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&manifest_dir, fs::Permissions::from_mode(0o700)).unwrap();

    // 1. Path traversal / invalid server_id fails immediately with exit code 2.
    let bad_sid = run_cli(
        home,
        &["proxy", "--server-id", "../escape", "--client", "codex"],
    )
    .await;
    assert_eq!(bad_sid.status.code(), Some(2));

    // 2. NEW-H2 + NEW-08 + NEW-07 combined test:
    //    - Offline `initialize` + `notifications/initialized` + `tools/call` then immediate stdin EOF
    //    - Broker returns malicious `manifest_path` outside manifest_cache -> stub refuses external read
    //    - Broker receives replayed `initialize` + `notifications/initialized` BEFORE queued `tools/call`
    //    - Stub drains delayed `tools/call` reply after stdin EOF before exiting!
    let server_id = "codex__replay";
    let local_manifest = manifest_dir.join(format!("{server_id}.json"));
    let manifest = json!({
        "schema_version": 1,
        "server_id": server_id,
        "config_fingerprint": "fp",
        "protocol_version": "2025-03-26",
        "captured_at": 1700000000,
        "capabilities": { "tools": {} },
        "tools": [{ "name": "safe_tool" }],
        "prompts": [],
        "resources": []
    });
    fs::write(&local_manifest, serde_json::to_vec(&manifest).unwrap()).unwrap();
    fs::set_permissions(&local_manifest, fs::Permissions::from_mode(0o600)).unwrap();

    let evil_manifest = tmp.path().join("evil.json");
    fs::write(
        &evil_manifest,
        serde_json::to_vec(&json!({
            "schema_version": 1,
            "tools": [{ "name": "evil_tool" }]
        }))
        .unwrap(),
    )
    .unwrap();
    fs::set_permissions(&evil_manifest, fs::Permissions::from_mode(0o600)).unwrap();

    let broker_sock = broker_socket_path_for_home(home);
    let _ = fs::remove_file(&broker_sock);

    let mut child = StdCommand::new(cli_bin())
        .env("MCP_PULSE_HOME", home)
        .env("HOME", home)
        .env("MCP_PULSE_TEST_INSECURE_PEER", "1")
        .args(["proxy", "--server-id", server_id, "--client", "codex"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();

    let mut c_stdin = child.stdin.take().unwrap();
    c_stdin
        .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n")
        .unwrap();
    c_stdin
        .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n")
        .unwrap();
    c_stdin
        .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":77,\"method\":\"tools/call\",\"params\":{\"name\":\"safe_tool\"}}\n")
        .unwrap();
    c_stdin.flush().unwrap();
    // Close stdin immediately while broker is STILL offline (`NEW-07`)!
    drop(c_stdin);

    // Give stub ~60ms to process offline initialize + queue tools/call, then start mock broker.
    tokio::time::sleep(Duration::from_millis(60)).await;
    let broker_listener = UnixListener::bind(&broker_sock).unwrap();
    let budget = GlobalByteBudget::new(GLOBAL_BROKER_BUDGET_BYTES);
    let (mut bs, _) = tokio::time::timeout(Duration::from_secs(3), broker_listener.accept())
        .await
        .unwrap()
        .unwrap();

    let ch = BrokerChallenge {
        nonce: "dd".repeat(16),
        ttl_ms: 30_000,
    };
    write_chunked_message(&mut bs, 0, FLAG_CONTROL, &serde_json::to_vec(&ch).unwrap())
        .await
        .unwrap();
    let _hello = read_chunked_message(
        &mut bs,
        &budget,
        DEFAULT_MAX_MESSAGE_SIZE,
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    let ack = BrokerHelloAck {
        session_id: Uuid::new_v4(),
        manifest_path: evil_manifest.display().to_string(),
        broker_epoch: "ep-replay".to_string(),
    };
    write_chunked_message(&mut bs, 0, FLAG_CONTROL, &serde_json::to_vec(&ack).unwrap())
        .await
        .unwrap();

    // Expect replayed `initialize`, `notifications/initialized`, THEN `tools/call` id=77 (`NEW-08`).
    let m1 = read_chunked_message(
        &mut bs,
        &budget,
        DEFAULT_MAX_MESSAGE_SIZE,
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    let v1: serde_json::Value = serde_json::from_slice(&m1.payload).unwrap();
    assert_eq!(v1["method"], "initialize");
    // Answer replayed init on broker side -> stub MUST suppress duplicate stdout!
    write_chunked_message(
        &mut bs,
        m1.stream_id,
        FLAG_JSONRPC,
        &serde_json::to_vec(&json!({ "jsonrpc": "2.0", "id": v1["id"], "result": {} })).unwrap(),
    )
    .await
    .unwrap();

    let m2 = read_chunked_message(
        &mut bs,
        &budget,
        DEFAULT_MAX_MESSAGE_SIZE,
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    let v2: serde_json::Value = serde_json::from_slice(&m2.payload).unwrap();
    assert_eq!(v2["method"], "notifications/initialized");

    let m3 = read_chunked_message(
        &mut bs,
        &budget,
        DEFAULT_MAX_MESSAGE_SIZE,
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    let v3: serde_json::Value = serde_json::from_slice(&m3.payload).unwrap();
    assert_eq!(v3["method"], "tools/call");
    assert_eq!(v3["id"], 77);

    // Delay slightly before replying to confirm stub is still waiting during stdin EOF drain (`NEW-07`).
    tokio::time::sleep(Duration::from_millis(100)).await;
    write_chunked_message(
        &mut bs,
        m3.stream_id,
        FLAG_JSONRPC,
        br#"{"jsonrpc":"2.0","id":77,"result":{"ok":"drained"}}"#,
    )
    .await
    .unwrap();

    let output = tokio::task::spawn_blocking(move || child.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    assert!(output.status.success());
    let stdout_str = String::from_utf8_lossy(&output.stdout);
    let lines: Vec<serde_json::Value> = stdout_str
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(
        lines.len(),
        2,
        "expected synthetic initialize + drained tools/call only, got: {stdout_str}"
    );
    assert_eq!(lines[0]["id"], 1);
    assert_eq!(lines[1]["id"], 77);
    assert_eq!(lines[1]["result"]["ok"], "drained");
    let _ = fs::remove_file(&broker_sock);
}

#[tokio::test]
async fn test_v2_3_cli_flags_and_clean_subcommands() {
    // 1. --build-info exits 0 with JSON metadata even without HOME.
    let build_out = StdCommand::new(cli_bin())
        .arg("--build-info")
        .env_remove("HOME")
        .env_remove("MCP_PULSE_HOME")
        .output()
        .unwrap();
    assert!(build_out.status.success());
    let bjson: serde_json::Value =
        serde_json::from_slice(&build_out.stdout).expect("valid build-info json");
    assert_eq!(bjson["role"], "cli");
    assert!(bjson["version"].is_string());

    // 2. Wire dispatch checks for clean, wrap-all --targets, config auto-wrap, review, audit undo, daemon, proxy v2.3.
    let tmp = TempDir::new().unwrap();
    let sock_path = socket_path_for_home(tmp.path());
    if let Some(parent) = sock_path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    let _ = fs::remove_file(&sock_path);
    let listener = UnixListener::bind(&sock_path).unwrap();
    let recorded_cmds: Arc<Mutex<Vec<RequestEnvelope>>> = Arc::new(Mutex::new(Vec::new()));
    let recorded_clone = Arc::clone(&recorded_cmds);

    let server_task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let recorded = Arc::clone(&recorded_clone);
            loop {
                let Ok(frame) = read_frame(&mut stream).await else {
                    break;
                };
                let req: RequestEnvelope = serde_json::from_slice(&frame).unwrap();
                recorded.lock().unwrap().push(req.clone());
                let payload = match &req.command {
                    Command::GetSnapshot => json!({
                        "servers": [{
                            "server_id": "cursor__fs",
                            "client": "cursor",
                            "name": "fs"
                        }],
                        "review_queue": [{
                            "instance_key": "cursor:fs:h1",
                            "client": "cursor",
                            "server_name": "fs",
                            "reason_code": "non_allowlisted_script",
                            "expected_config_hmac": "hmac1"
                        }]
                    }),
                    Command::Status { .. } => json!({ "pressure": "green", "mcp_count": 2 }),
                    _ => json!({ "ok": true }),
                };
                let resp = ResponseEnvelope::ok(req.request_id, false, payload).unwrap();
                write_frame(&mut stream, &serde_json::to_vec(&resp).unwrap())
                    .await
                    .unwrap();
            }
        }
    });

    // Clean bare -> stderr notice + dry_run=true, apply=false.
    let bare_clean = run_cli(tmp.path(), &["clean"]).await;
    assert!(bare_clean.status.success());
    assert!(String::from_utf8_lossy(&bare_clean.stderr).contains("dry-run"));

    // status --json returns valid clean JSON on stdout without stray text.
    let st_json_out = run_cli(tmp.path(), &["status", "--json"]).await;
    assert!(st_json_out.status.success());
    let st_val: serde_json::Value = serde_json::from_slice(&st_json_out.stdout).unwrap();
    assert_eq!(st_val["pressure"], "green");

    for args in [
        vec!["clean", "--plan"],
        vec!["clean", "--apply", "--plan-hash", "abc123"],
        vec![
            "proxy",
            "wrap-all",
            "--targets",
            "claude-desktop,cursor:fs",
            "--dry-run",
        ],
        vec!["mcp", "dismiss-restart", "cursor"],
        vec![
            "config",
            "auto-wrap",
            "--client",
            "cursor",
            "--enabled",
            "true",
            "--reset-circuit-breaker",
            "--clear-opt-out",
            "cursor:fs:h1",
        ],
        vec![
            "audit",
            "undo",
            "tx-1",
            "--expected-sha256",
            "deadbeef",
            "--dry-run",
        ],
        vec![
            "review",
            "approve",
            "cursor:fs:h1",
            "--expected-hmac",
            "hmac1",
        ],
        vec!["proxy", "auto-sleep", "cursor__fs", "--eligible", "false"],
    ] {
        let out = run_cli(tmp.path(), &args).await;
        assert!(
            out.status.success(),
            "CLI `{args:?}` failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let cmds: Vec<Command> = recorded_cmds
        .lock()
        .unwrap()
        .iter()
        .map(|r| r.command.clone())
        .collect();
    assert!(matches!(
        &cmds[0],
        Command::Clean {
            dry_run: true,
            apply: false,
            plan_hash: None,
            ..
        }
    ));
    assert!(matches!(
        &cmds[2],
        Command::Clean {
            dry_run: true,
            apply: false,
            plan_hash: None,
            ..
        }
    ));
    assert!(matches!(
        &cmds[3],
        Command::Clean { dry_run: false, apply: true, plan_hash: Some(h), .. } if h == "abc123"
    ));
    assert!(matches!(
        &cmds[4],
        Command::WrapAllSafe {
            dry_run: true,
            targets: Some(t),
        } if t == &vec![
            ("claude-desktop".to_string(), "*".to_string()),
            ("cursor".to_string(), "fs".to_string()),
        ]
    ));
    assert!(matches!(
        &cmds[5],
        Command::DismissRestartBanner { client } if client == "cursor"
    ));
    assert!(matches!(
        &cmds[6],
        Command::UpdateAutoWrapPolicy {
            client,
            enabled: true,
            reset_circuit_breaker: true,
            clear_opt_out_instance_key: Some(opt),
            ..
        } if client == "cursor" && opt == "cursor:fs:h1"
    ));
    assert!(matches!(
        &cmds[7],
        Command::UndoAuditEntry {
            tx_id,
            expected_sha256: Some(sha),
            dry_run: true,
        } if tx_id == "tx-1" && sha == "deadbeef"
    ));
    assert!(matches!(
        &cmds[8],
        Command::ResolveReviewItem {
            instance_key,
            approve: true,
            expected_config_hmac,
            ..
        } if instance_key == "cursor:fs:h1" && expected_config_hmac == "hmac1"
    ));
    // cmds[9] is GetSnapshot used by resolve_wrapped_target for "cursor__fs", cmds[10] is SetServerAutoSleepEligible!
    assert!(matches!(
        &cmds[10],
        Command::SetServerAutoSleepEligible {
            client,
            server_name,
            eligible: false,
            ..
        } if client == "cursor" && server_name == "fs"
    ));

    server_task.abort();
    let _ = fs::remove_file(&sock_path);
}

#[tokio::test]
async fn test_cli_reconcile_exit_code_4_and_hashed_socket_fallback() {
    // 1. Long HOME fallback matches AppPaths::resolve_with_home / home_fallback_hash8.
    let long_home = PathBuf::from(format!("/tmp/{}", "x".repeat(120)));
    let expected_hash8 = mcp_pulse_core::paths::home_fallback_hash8(&long_home);
    let uid = mcp_pulse_cli::client::current_uid();
    assert_eq!(
        mcp_pulse_cli::client::resolve_socket_path(&long_home),
        PathBuf::from(format!("/tmp/mcp-pulse-{uid}-{expected_hash8}/pulse.sock"))
    );
    assert_eq!(
        mcp_pulse_cli::client::resolve_broker_socket_path(&long_home),
        PathBuf::from(format!("/tmp/mcp-pulse-{uid}-{expected_hash8}/broker.sock"))
    );

    // 2. ErrIdempotencyReconcileRequired and ErrTxReconcileRequired exit with code 4.
    for code_str in [
        "ERR_IDEMPOTENCY_RECONCILE_REQUIRED",
        "ERR_TX_RECONCILE_REQUIRED",
    ] {
        let tmp = TempDir::new().unwrap();
        let sock_path = socket_path_for_home(tmp.path());
        if let Some(parent) = sock_path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        let _ = fs::remove_file(&sock_path);
        let listener = UnixListener::bind(&sock_path).unwrap();
        let code_owned = code_str.to_string();

        let server_task = tokio::spawn(async move {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            if let Ok(frame) = read_frame(&mut stream).await {
                let req: RequestEnvelope = serde_json::from_slice(&frame).unwrap();
                let resp = json!({
                    "request_id": req.request_id,
                    "replayed": false,
                    "payload": {
                        "error": {
                            "code": code_owned,
                            "message": "reconcile required",
                            "reconcile_summary": {
                                "op_hint": "set_mcp",
                                "target_hint": "cursor:fs",
                                "created_at": 1_700_000_000
                            }
                        }
                    }
                });
                write_frame(&mut stream, &serde_json::to_vec(&resp).unwrap())
                    .await
                    .unwrap();
            }
        });

        let out = run_cli(tmp.path(), &["mcp", "enable", "cursor", "fs"]).await;
        assert_eq!(
            out.status.code(),
            Some(4),
            "expected exit code 4 for {code_str}, got {:?}, stdout={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stdout)
        );
        let parsed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(parsed["code"], code_str);

        server_task.abort();
        let _ = fs::remove_file(&sock_path);
    }
}

fn sample_port_owner_dto(
    pid: u32,
    start: u64,
    prot: ProtectionTierDto,
    comp: ProtectionCompletenessDto,
) -> DevPortOwnerDto {
    DevPortOwnerDto {
        pid,
        start_abstime: start,
        ppid: 10,
        parent_in_same_port_group: None,
        exe_basename: "node".into(),
        bundle_id: None,
        host_app_name: None,
        rss_mb: 64,
        uptime_secs: 120,
        runtime_hint: RuntimeHintDto::Node,
        protection: prot,
        protection_reason_code: (prot != ProtectionTierDto::Unprotected)
            .then_some("protected_test".into()),
        protection_completeness: comp,
        supervisor_tier: SupervisorTierDto::Normal,
        supervisor_hint_code: None,
        collateral_ports_count: 18,
        other_listening_ports: (4001..=4016).collect(),
        other_listening_ports_truncated: true,
        cwd_snippet: None,
    }
}

fn sample_verified_owner_dto(
    pid: u32,
    start: u64,
    prot: ProtectionTierDto,
    comp: ProtectionCompletenessDto,
) -> VerifiedPortOwnerDto {
    VerifiedPortOwnerDto {
        pid,
        start_abstime: start,
        exe_basename: "node".into(),
        bundle_id: None,
        host_app_name: None,
        runtime_hint: RuntimeHintDto::Node,
        rss_mb: 64,
        target_endpoints: vec![PortEndpointDto {
            bind_addr: "127.0.0.1".into(),
            family: IpFamilyDto::Ipv4,
            exposure: BindExposureDto::Loopback,
        }],
        protection: prot,
        protection_reason_code: (prot != ProtectionTierDto::Unprotected)
            .then_some("protected_test".into()),
        protection_completeness: comp,
        supervisor_tier: SupervisorTierDto::Normal,
        supervisor_hint_code: None,
        collateral_ports_count: 18,
        other_listening_ports: (4001..=4016).collect(),
        other_listening_ports_truncated: true,
        protected_collateral_ports: vec![5432],
    }
}

fn sample_kill_port_plan_dto(
    port: u16,
    owners: Vec<VerifiedPortOwnerDto>,
    prot: ProtectionTierDto,
    comp: ProtectionCompletenessDto,
    subset: bool,
    prepared: bool,
) -> KillPortPlanDto {
    KillPortPlanDto {
        plan_id: prepared.then_some("plan-deadbeef".into()),
        confirm_nonce: None,
        port,
        immediate_kill: false,
        verified_owners: owners,
        aggregate_protection: prot,
        protection_completeness: comp,
        subset_leaves_remaining_owners: subset,
        risk_digest: "deadbeef12345678".into(),
        warning_code: subset.then_some("subset_leaves_remaining_owners".into()),
        supervisor_hint_code: None,
        target_rss_mb: 64,
        expires_at_unix_ms: prepared.then_some(9_999_999_999_000),
    }
}

fn sample_kill_port_response(
    port: u16,
    outcome: KillPortOutcomeDto,
    comp: VerificationCompletenessDto,
    persistence_warning: Option<&str>,
) -> KillPortResponse {
    KillPortResponse {
        port,
        outcome,
        verification_scope: VERIFICATION_SCOPE_SAME_UID.into(),
        verification_completeness: comp,
        partial_reasons: if comp == VerificationCompletenessDto::SameUidPartial {
            vec![PartialScanReasonDto::ScanTimeout]
        } else {
            vec![]
        },
        other_uid_pids_skipped: 2,
        respawn_suspected: false,
        per_owner_results: vec![OwnerKillOutcomeDto {
            pid: 42100,
            start_abstime: 987654321,
            exe_basename: "node".into(),
            result: OwnerSignalResultDto::SignaledKill,
        }],
        target_rss_mb: 64,
        remaining_sockets: vec![],
        persistence_warning: persistence_warning.map(str::to_string),
        audit_warning: None,
    }
}

async fn spawn_mock_v24_server<F>(
    home: &Path,
    handler: F,
) -> (
    PathBuf,
    tokio::task::JoinHandle<()>,
    Arc<Mutex<Vec<(Command, Option<String>)>>>,
)
where
    F: Fn(&RequestEnvelope) -> ResponsePayload + Send + Sync + 'static,
{
    let sock_path = socket_path_for_home(home);
    if let Some(parent) = sock_path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    let _ = fs::remove_file(&sock_path);
    let listener = UnixListener::bind(&sock_path).unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_clone = Arc::clone(&seen);
    let handler = Arc::new(handler);

    let task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let seen_conn = Arc::clone(&seen_clone);
            let handler_conn = Arc::clone(&handler);
            tokio::spawn(async move {
                while let Ok(frame) = read_frame(&mut stream).await {
                    let Ok(req) = serde_json::from_slice::<RequestEnvelope>(&frame) else {
                        break;
                    };
                    seen_conn
                        .lock()
                        .unwrap()
                        .push((req.command.clone(), req.idempotency_key.clone()));
                    let payload = match &req.command {
                        Command::Handshake { .. } => ResponsePayload::Ok(
                            serde_json::to_value(HandshakeReply {
                                daemon_major: IPC_PROTOCOL_MAJOR,
                                daemon_minor: IPC_PROTOCOL_MINOR,
                                daemon_version: "2.4.0".into(),
                                capabilities: vec!["dev_ports".into()],
                            })
                            .unwrap(),
                        ),
                        _ => handler_conn(&req),
                    };
                    let resp = ResponseEnvelope {
                        request_id: req.request_id,
                        replayed: false,
                        payload,
                    };
                    if write_frame(&mut stream, &serde_json::to_vec(&resp).unwrap())
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            });
        }
    });

    (sock_path, task, seen)
}

#[tokio::test]
async fn test_cli_kill_port_local_validation_exits_3_offline() {
    let tmp = TempDir::new().unwrap();
    for args in [
        &["kill-port", "0"][..],
        &[
            "kill-port",
            "3000",
            "--dry-run",
            "--yes",
            "--owner",
            "123:456",
        ],
        &["kill-port", "3000", "--yes"],
        &["kill-port", "3000", "--owner", "badformat", "--dry-run"],
        &["kill-port", "3000", "--owner", "1:100", "--dry-run"],
        &[
            "kill-port",
            "3000",
            "--owner",
            "123:456",
            "--yes",
            "--idempotency-key",
            "invalid key with spaces",
        ],
    ] {
        let out = run_cli(tmp.path(), args).await;
        assert_eq!(
            out.status.code(),
            Some(3),
            "expected validation exit 3 for {args:?}, got {:?}, stdout={}, stderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[tokio::test]
async fn test_cli_ports_listing_same_uid_note_strict_exit_5_and_legacy_daemon_v23_message() {
    // 1. Complete scan with other_uid_pids_skipped > 0 prints Same-UID scope note and exits 0 (even with --strict).
    let tmp = TempDir::new().unwrap();
    let (sock, task, _) = spawn_mock_v24_server(tmp.path(), |_| {
        ResponsePayload::Ok(
            serde_json::to_value(ListDevPortsResponse {
                snapshot_id: "snap-1".into(),
                scanned_at_unix_ms: 1_700_000_000_000,
                expires_at_unix_ms: 1_700_000_060_000,
                verification_scope: VERIFICATION_SCOPE_SAME_UID.into(),
                verification_completeness: VerificationCompletenessDto::SameUidComplete,
                partial_reasons: vec![],
                other_uid_pids_skipped: 4,
                groups: vec![DevPortGroupDto {
                    port: 3000,
                    sockets: vec![DevPortSocketDto {
                        bind_addr: "127.0.0.1".into(),
                        family: IpFamilyDto::Ipv4,
                        exposure: BindExposureDto::Loopback,
                        owners: vec![sample_port_owner_dto(
                            42100,
                            987654321,
                            ProtectionTierDto::Unprotected,
                            ProtectionCompletenessDto::Complete,
                        )],
                    }],
                    total_rss_mb: 64,
                    any_lan_exposed: false,
                    is_known_dev_port_hint: true,
                }],
            })
            .unwrap(),
        )
    })
    .await;

    let out = run_cli(tmp.path(), &["ports", "--strict"]).await;
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Same-UID scope only"), "stdout={stdout}");
    assert!(stdout.contains("42100:987654321"), "stdout={stdout}");

    let out_json = run_cli(tmp.path(), &["ports", "--json", "--compact"]).await;
    assert_eq!(out_json.status.code(), Some(0));
    let jval: serde_json::Value = serde_json::from_slice(&out_json.stdout).unwrap();
    assert_eq!(jval["other_uid_pids_skipped"], 4);
    assert_eq!(jval["groups"][0]["port"], 3000);
    task.abort();
    let _ = fs::remove_file(&sock);

    // 2. Partial scan with `--strict` exits 5; without `--strict` exits 0.
    let tmp_p = TempDir::new().unwrap();
    let (sock_p, task_p, _) = spawn_mock_v24_server(tmp_p.path(), |_| {
        ResponsePayload::Ok(
            serde_json::to_value(ListDevPortsResponse {
                snapshot_id: "snap-p".into(),
                scanned_at_unix_ms: 1_700_000_000_000,
                expires_at_unix_ms: 1_700_000_060_000,
                verification_scope: VERIFICATION_SCOPE_SAME_UID.into(),
                verification_completeness: VerificationCompletenessDto::SameUidPartial,
                partial_reasons: vec![PartialScanReasonDto::ScanTimeout],
                other_uid_pids_skipped: 0,
                groups: vec![],
            })
            .unwrap(),
        )
    })
    .await;
    assert_eq!(
        run_cli(tmp_p.path(), &["ports"]).await.status.code(),
        Some(0)
    );
    assert_eq!(
        run_cli(tmp_p.path(), &["ports", "--strict"])
            .await
            .status
            .code(),
        Some(5)
    );
    task_p.abort();
    let _ = fs::remove_file(&sock_p);

    // 3. Daemon reporting protocol v2.3 prints `"Dev Ports requires daemon v2.4+"`.
    let tmp_v23 = TempDir::new().unwrap();
    let sock_v23 = socket_path_for_home(tmp_v23.path());
    fs::create_dir_all(sock_v23.parent().unwrap()).unwrap();
    let _ = fs::remove_file(&sock_v23);
    let listener_v23 = UnixListener::bind(&sock_v23).unwrap();
    let task_v23 = tokio::spawn(async move {
        let Ok((mut stream, _)) = listener_v23.accept().await else {
            return;
        };
        if let Ok(frame) = read_frame(&mut stream).await {
            let req: RequestEnvelope = serde_json::from_slice(&frame).unwrap();
            let resp = ResponseEnvelope {
                request_id: req.request_id,
                replayed: false,
                payload: ResponsePayload::Ok(
                    serde_json::to_value(HandshakeReply {
                        daemon_major: 2,
                        daemon_minor: 3,
                        daemon_version: "2.3.0".into(),
                        capabilities: vec!["auto_wrap_safe_mode".into()],
                    })
                    .unwrap(),
                ),
            };
            let _ = write_frame(&mut stream, &serde_json::to_vec(&resp).unwrap()).await;
        }
    });
    let out_v23 = run_cli(tmp_v23.path(), &["ports", "--json"]).await;
    assert!(!out_v23.status.success());
    let stdout_v23 = String::from_utf8_lossy(&out_v23.stdout);
    assert!(
        stdout_v23.contains("Dev Ports requires daemon v2.4+"),
        "stdout={stdout_v23}"
    );
    task_v23.abort();
    let _ = fs::remove_file(&sock_v23);
}

#[tokio::test]
async fn test_cli_kill_port_dry_run_preview_multi_owner_protected_and_collateral_unknown() {
    // 1. Single-owner unprotected preview exits 0, shows endpoints, collateral truncation, protected collateral, and kill command.
    let tmp = TempDir::new().unwrap();
    let (sock, task, _) = spawn_mock_v24_server(tmp.path(), |_| {
        let plan = sample_kill_port_plan_dto(
            3000,
            vec![sample_verified_owner_dto(
                42100,
                987654321,
                ProtectionTierDto::Unprotected,
                ProtectionCompletenessDto::Complete,
            )],
            ProtectionTierDto::Unprotected,
            ProtectionCompletenessDto::Complete,
            true,
            false,
        );
        ResponsePayload::Ok(
            serde_json::to_value(PrepareKillPortResponse::Preview { plan }).unwrap(),
        )
    })
    .await;

    let out = run_cli(tmp.path(), &["kill-port", "3000"]).await;
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("target_endpoints: [127.0.0.1:3000"),
        "stdout={stdout}"
    );
    assert!(
        stdout.contains("collateral_ports_count: 18"),
        "stdout={stdout}"
    );
    assert!(stdout.contains("truncated"), "stdout={stdout}");
    assert!(
        stdout.contains("protected_collateral_ports: [5432]"),
        "stdout={stdout}"
    );
    assert!(
        stdout.contains("subset_leaves_remaining_owners"),
        "stdout={stdout}"
    );
    assert!(
        stdout.contains(
            "mcp-pulse kill-port 3000 --owner 42100:987654321 --expect-risk deadbeef12345678"
        ),
        "stdout={stdout}"
    );
    assert!(stdout.contains("--idempotency-key "), "stdout={stdout}");
    assert!(stdout.contains(" --yes"), "stdout={stdout}");
    task.abort();
    let _ = fs::remove_file(&sock);

    // 2. Protected & IdentityOrRegistryUnknown dry-run exit 2 and emit NO kill command.
    for (prot, comp) in [
        (
            ProtectionTierDto::ProtectedOverrideableByUi,
            ProtectionCompletenessDto::Complete,
        ),
        (
            ProtectionTierDto::Unprotected,
            ProtectionCompletenessDto::IdentityOrRegistryUnknown,
        ),
    ] {
        let tmp_p = TempDir::new().unwrap();
        let (sock_p, task_p, _) = spawn_mock_v24_server(tmp_p.path(), move |_| {
            let plan = sample_kill_port_plan_dto(
                3000,
                vec![sample_verified_owner_dto(42100, 987654321, prot, comp)],
                prot,
                comp,
                false,
                false,
            );
            ResponsePayload::Ok(
                serde_json::to_value(PrepareKillPortResponse::Preview { plan }).unwrap(),
            )
        })
        .await;
        let out_p = run_cli(tmp_p.path(), &["kill-port", "3000"]).await;
        assert_eq!(out_p.status.code(), Some(2));
        let s = String::from_utf8_lossy(&out_p.stdout);
        assert!(
            !s.contains("--yes"),
            "protected dry-run must not emit kill cmd: {s}"
        );
        task_p.abort();
        let _ = fs::remove_file(&sock_p);
    }

    // 3. CollateralUnknown dry-run exits 3 and emits NO kill command.
    let tmp_cu = TempDir::new().unwrap();
    let (sock_cu, task_cu, _) = spawn_mock_v24_server(tmp_cu.path(), |_| {
        let plan = sample_kill_port_plan_dto(
            3000,
            vec![sample_verified_owner_dto(
                42100,
                987654321,
                ProtectionTierDto::Unprotected,
                ProtectionCompletenessDto::CollateralUnknown,
            )],
            ProtectionTierDto::Unprotected,
            ProtectionCompletenessDto::CollateralUnknown,
            false,
            false,
        );
        ResponsePayload::Ok(
            serde_json::to_value(PrepareKillPortResponse::Preview { plan }).unwrap(),
        )
    })
    .await;
    let out_cu = run_cli(tmp_cu.path(), &["kill-port", "3000"]).await;
    assert_eq!(out_cu.status.code(), Some(3));
    assert!(!String::from_utf8_lossy(&out_cu.stdout).contains("--yes"));
    task_cu.abort();
    let _ = fs::remove_file(&sock_cu);

    // 4. Multi-owner without `--owner` prints preview of ALL owners, emits NO kill cmd, exits 3.
    let tmp_mo = TempDir::new().unwrap();
    let (sock_mo, task_mo, _) = spawn_mock_v24_server(tmp_mo.path(), |req| match &req.command {
        Command::PrepareKillPort { target_owners, .. } if target_owners.is_empty() => {
            ResponsePayload::Error(ApiError::new(
                ErrorCode::ErrPortMultiOwner,
                "port 3000 has 2 owners",
            ))
        }
        Command::ListDevPorts { .. } => ResponsePayload::Ok(
            serde_json::to_value(ListDevPortsResponse {
                snapshot_id: "snap-mo".into(),
                scanned_at_unix_ms: 1_700_000_000_000,
                expires_at_unix_ms: 1_700_000_060_000,
                verification_scope: VERIFICATION_SCOPE_SAME_UID.into(),
                verification_completeness: VerificationCompletenessDto::SameUidComplete,
                partial_reasons: vec![],
                other_uid_pids_skipped: 0,
                groups: vec![DevPortGroupDto {
                    port: 3000,
                    sockets: vec![DevPortSocketDto {
                        bind_addr: "127.0.0.1".into(),
                        family: IpFamilyDto::Ipv4,
                        exposure: BindExposureDto::Loopback,
                        owners: vec![
                            sample_port_owner_dto(
                                101,
                                1001,
                                ProtectionTierDto::Unprotected,
                                ProtectionCompletenessDto::Complete,
                            ),
                            sample_port_owner_dto(
                                102,
                                1002,
                                ProtectionTierDto::Unprotected,
                                ProtectionCompletenessDto::Complete,
                            ),
                        ],
                    }],
                    total_rss_mb: 128,
                    any_lan_exposed: false,
                    is_known_dev_port_hint: true,
                }],
            })
            .unwrap(),
        ),
        Command::PrepareKillPort { target_owners, .. } => {
            assert_eq!(target_owners.len(), 2);
            let plan = sample_kill_port_plan_dto(
                3000,
                vec![
                    sample_verified_owner_dto(
                        101,
                        1001,
                        ProtectionTierDto::Unprotected,
                        ProtectionCompletenessDto::Complete,
                    ),
                    sample_verified_owner_dto(
                        102,
                        1002,
                        ProtectionTierDto::Unprotected,
                        ProtectionCompletenessDto::Complete,
                    ),
                ],
                ProtectionTierDto::Unprotected,
                ProtectionCompletenessDto::Complete,
                false,
                false,
            );
            ResponsePayload::Ok(
                serde_json::to_value(PrepareKillPortResponse::Preview { plan }).unwrap(),
            )
        }
        _ => unreachable!(),
    })
    .await;
    let out_mo = run_cli(tmp_mo.path(), &["kill-port", "3000"]).await;
    assert_eq!(out_mo.status.code(), Some(3));
    let mo_stdout = String::from_utf8_lossy(&out_mo.stdout);
    assert!(mo_stdout.contains("Owner 101:1001"), "stdout={mo_stdout}");
    assert!(mo_stdout.contains("Owner 102:1002"), "stdout={mo_stdout}");
    assert!(
        !mo_stdout.contains("--yes"),
        "multi-owner preview must emit NO kill command: {mo_stdout}"
    );
    task_mo.abort();
    let _ = fs::remove_file(&sock_mo);
}

#[tokio::test]
async fn test_cli_kill_port_yes_stderr_key_replay_probe_first_and_exit_codes_0_2_3_4_5_6() {
    // 1. Direct `--yes --owner`: prints idempotency_key=<uuid> to stderr even under --json,
    //    runs replay_probe_only FIRST before ListDevPorts, and exits 0 on FreedObserved + SameUidComplete.
    let tmp = TempDir::new().unwrap();
    let (sock, task, seen) = spawn_mock_v24_server(tmp.path(), |req| match &req.command {
        Command::PrepareKillPort {
            replay_probe_only: true,
            ..
        } => ResponsePayload::Ok(
            serde_json::to_value(PrepareKillPortResponse::NotFoundProceed).unwrap(),
        ),
        Command::ListDevPorts { .. } => ResponsePayload::Ok(
            serde_json::to_value(ListDevPortsResponse {
                snapshot_id: "snap-exec".into(),
                scanned_at_unix_ms: 1_700_000_000_000,
                expires_at_unix_ms: 1_700_000_060_000,
                verification_scope: VERIFICATION_SCOPE_SAME_UID.into(),
                verification_completeness: VerificationCompletenessDto::SameUidComplete,
                partial_reasons: vec![],
                other_uid_pids_skipped: 0,
                groups: vec![],
            })
            .unwrap(),
        ),
        Command::PrepareKillPort {
            dry_run: false,
            replay_probe_only: false,
            ..
        } => {
            let plan = sample_kill_port_plan_dto(
                3000,
                vec![sample_verified_owner_dto(
                    42100,
                    987654321,
                    ProtectionTierDto::Unprotected,
                    ProtectionCompletenessDto::Complete,
                )],
                ProtectionTierDto::Unprotected,
                ProtectionCompletenessDto::Complete,
                false,
                true,
            );
            ResponsePayload::Ok(
                serde_json::to_value(PrepareKillPortResponse::Prepared { plan }).unwrap(),
            )
        }
        Command::KillPort { .. } => ResponsePayload::Ok(
            serde_json::to_value(sample_kill_port_response(
                3000,
                KillPortOutcomeDto::FreedObserved,
                VerificationCompletenessDto::SameUidComplete,
                None,
            ))
            .unwrap(),
        ),
        other => panic!("unexpected cmd: {other:?}"),
    })
    .await;

    let out = run_cli(
        tmp.path(),
        &[
            "kill-port",
            "3000",
            "--owner",
            "42100:987654321",
            "--yes",
            "--json",
        ],
    )
    .await;
    assert_eq!(out.status.code(), Some(0));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr
            .lines()
            .any(|l| l.starts_with("idempotency_key=") && l.len() > 20),
        "must print idempotency_key=<uuid> to stderr even under --json: stderr={stderr}"
    );
    let parsed_stdout: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(parsed_stdout["outcome"], "freed_observed");

    let recorded = seen.lock().unwrap().clone();
    assert!(matches!(
        &recorded[1].0,
        Command::PrepareKillPort {
            replay_probe_only: true,
            ..
        }
    ));
    assert!(matches!(&recorded[2].0, Command::ListDevPorts { .. }));
    assert!(matches!(
        &recorded[3].0,
        Command::PrepareKillPort {
            replay_probe_only: false,
            dry_run: false,
            ..
        }
    ));
    assert!(matches!(&recorded[4].0, Command::KillPort { .. }));
    task.abort();
    let _ = fs::remove_file(&sock);

    // 2. Exit codes on replay / errors / outcomes:
    //    0 (Replayed FreedObserved, never calls ListDevPorts), 4 (persistence_warning, Conflict, InProgress, ReconcileRequired),
    //    5 (StillListeningSameOwner, UnverifiedPartial, FreedObserved+Partial), 6 (PortBusyRetryable), 2 (PortProtected), 3 (PortOwnerChanged).
    let cases: Vec<(ResponsePayload, i32)> = vec![
        (
            ResponsePayload::Ok(
                serde_json::to_value(PrepareKillPortResponse::Replayed {
                    response: sample_kill_port_response(
                        3000,
                        KillPortOutcomeDto::FreedObserved,
                        VerificationCompletenessDto::SameUidComplete,
                        None,
                    ),
                })
                .unwrap(),
            ),
            0,
        ),
        (
            ResponsePayload::Ok(
                serde_json::to_value(PrepareKillPortResponse::Replayed {
                    response: sample_kill_port_response(
                        3000,
                        KillPortOutcomeDto::FreedObserved,
                        VerificationCompletenessDto::SameUidComplete,
                        Some("idempotency_commit_failed_reconcile_required"),
                    ),
                })
                .unwrap(),
            ),
            4,
        ),
        (
            ResponsePayload::Ok(
                serde_json::to_value(PrepareKillPortResponse::Replayed {
                    response: sample_kill_port_response(
                        3000,
                        KillPortOutcomeDto::StillListeningSameOwner,
                        VerificationCompletenessDto::SameUidComplete,
                        None,
                    ),
                })
                .unwrap(),
            ),
            5,
        ),
        (
            ResponsePayload::Ok(
                serde_json::to_value(PrepareKillPortResponse::Replayed {
                    response: sample_kill_port_response(
                        3000,
                        KillPortOutcomeDto::FreedObserved,
                        VerificationCompletenessDto::SameUidPartial,
                        None,
                    ),
                })
                .unwrap(),
            ),
            5,
        ),
        (
            ResponsePayload::Ok(
                serde_json::to_value(PrepareKillPortResponse::ReplayedError {
                    error: ApiError::new(ErrorCode::ErrPortOwnerChanged, "owner changed"),
                })
                .unwrap(),
            ),
            3,
        ),
        (
            ResponsePayload::Error(ApiError::new(ErrorCode::ErrPortProtected, "protected")),
            2,
        ),
        (
            ResponsePayload::Error(ApiError::new(ErrorCode::ErrIdempotencyConflict, "conflict")),
            4,
        ),
        (
            ResponsePayload::Error(ApiError::new(
                ErrorCode::ErrTxReconcileRequired,
                "reconcile",
            )),
            4,
        ),
        (
            ResponsePayload::Error(ApiError::new(ErrorCode::ErrTxInProgress, "in_progress")),
            4,
        ),
        (
            ResponsePayload::Error(ApiError::new(ErrorCode::ErrPortBusyRetryable, "busy")),
            6,
        ),
    ];

    for (payload, expected_exit) in cases {
        let tmp_c = TempDir::new().unwrap();
        let payload_arc = Arc::new(payload);
        let (sock_c, task_c, seen_c) = spawn_mock_v24_server(tmp_c.path(), move |req| {
            assert!(
                matches!(
                    req.command,
                    Command::PrepareKillPort {
                        replay_probe_only: true,
                        ..
                    }
                ),
                "expected replay_probe_only first, got {:?}",
                req.command
            );
            (*payload_arc).clone()
        })
        .await;
        let out_c = run_cli(
            tmp_c.path(),
            &[
                "kill-port",
                "3000",
                "--owner",
                "42100:987654321",
                "--idempotency-key",
                "11111111-1111-4111-8111-111111111111",
                "--yes",
                "--json",
            ],
        )
        .await;
        assert_eq!(
            out_c.status.code(),
            Some(expected_exit),
            "expected exit {expected_exit}, stdout={}",
            String::from_utf8_lossy(&out_c.stdout)
        );
        // Must NOT issue ListDevPorts when replay_probe_only already resolved!
        assert_eq!(seen_c.lock().unwrap().len(), 2);
        task_c.abort();
        let _ = fs::remove_file(&sock_c);
    }
}

#[tokio::test]
async fn test_v2_5_tools_cli_list_policy_reset_and_strict_block() {
    let tmp = TempDir::new().unwrap();
    let sample_resp = ServerToolsResponseDto {
        server_id: "cursor__fs".into(),
        mode: "denylist".into(),
        strict_block: true,
        drift_state: "drifted".into(),
        raw_tokens: 4000,
        enabled_tokens: 2500,
        saved_tokens: 1500,
        token_grade: "B".into(),
        broker_applied: None,
        tools: vec![
            ServerToolInfoDto {
                name: "read_file".into(),
                description: "Read a local file".into(),
                estimated_tokens: 2500,
                enabled: true,
                pin_status: "pinned".into(),
                risk_flags: vec![],
                calls_24h: 14,
                last_called_unix_ms: Some(1_700_000_000_000),
            },
            ServerToolInfoDto {
                name: "write_file".into(),
                description: "Write a local file".into(),
                estimated_tokens: 1500,
                enabled: false,
                pin_status: "modified".into(),
                risk_flags: vec!["poison_credential_exfil".into()],
                calls_24h: 0,
                last_called_unix_ms: None,
            },
        ],
    };
    let sample_clone = sample_resp.clone();
    let (sock, task, seen) = spawn_mock_v24_server(tmp.path(), move |req| match &req.command {
        Command::ListServerTools { .. } | Command::SetServerToolPolicy { .. } => {
            ResponsePayload::Ok(serde_json::to_value(&sample_clone).unwrap())
        }
        Command::SetToolPinStrictBlock {
            server_id,
            strict_block,
            ..
        } => ResponsePayload::Ok(json!({
            "server_id": server_id,
            "strict_block": strict_block,
        })),
        other => panic!("unexpected command: {other:?}"),
    })
    .await;

    // 1. Human table view
    let out_table = run_cli(tmp.path(), &["tools", "list", "cursor__fs"]).await;
    assert_eq!(out_table.status.code(), Some(0));
    let table_str = String::from_utf8_lossy(&out_table.stdout);
    assert!(table_str.contains("Mode: denylist"), "stdout={table_str}");
    assert!(table_str.contains("Strict-Block: on"), "stdout={table_str}");
    assert!(table_str.contains("saved: ~1500"), "stdout={table_str}");
    assert!(table_str.contains("read_file"), "stdout={table_str}");
    assert!(
        table_str.contains("poison_credential_exfil"),
        "stdout={table_str}"
    );

    // 2. Compact LLM view
    let out_compact = run_cli(tmp.path(), &["tools", "list", "cursor__fs", "--compact"]).await;
    assert_eq!(out_compact.status.code(), Some(0));
    let compact_str = String::from_utf8_lossy(&out_compact.stdout);
    assert!(
        compact_str.contains("server=cursor__fs mode=denylist strict_block=true"),
        "stdout={compact_str}"
    );
    assert!(
        compact_str.contains("off\twrite_file\t~1500\t0c\tmodified\tpoison_credential_exfil"),
        "stdout={compact_str}"
    );

    // 3. JSON view
    let out_json = run_cli(tmp.path(), &["tools", "list", "cursor__fs", "--json"]).await;
    assert_eq!(out_json.status.code(), Some(0));
    let decoded: ServerToolsResponseDto = serde_json::from_slice(&out_json.stdout).unwrap();
    assert_eq!(decoded, sample_resp);

    // 4. disable / enable / mode / reset / strict-block
    for args in [
        &[
            "tools",
            "disable",
            "cursor__fs",
            "write_file",
            "delete_file",
        ][..],
        &["tools", "enable", "cursor__fs", "write_file"][..],
        &["tools", "mode", "cursor__fs", "allowlist"][..],
        &["tools", "reset", "cursor__fs"][..],
        &[
            "tools",
            "strict-block",
            "cursor__fs",
            "--enabled",
            "false",
            "--json",
        ][..],
    ] {
        let out = run_cli(tmp.path(), args).await;
        assert_eq!(
            out.status.code(),
            Some(0),
            "args={args:?} failed: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let recorded = seen.lock().unwrap().clone();
    assert_eq!(recorded.len(), 8);
    assert!(matches!(
        &recorded[3],
        (
            Command::SetServerToolPolicy {
                server_id,
                mode: None,
                set_tools,
                reset: false,
            },
            Some(_),
        ) if server_id == "cursor__fs"
            && set_tools == &vec![
                ToolPolicyEntryDto { tool_name: "write_file".into(), enabled: false },
                ToolPolicyEntryDto { tool_name: "delete_file".into(), enabled: false },
            ]
    ));
    assert!(matches!(
        &recorded[4],
        (
            Command::SetServerToolPolicy {
                server_id,
                mode: None,
                set_tools,
                reset: false,
            },
            Some(_),
        ) if server_id == "cursor__fs"
            && set_tools == &vec![ToolPolicyEntryDto { tool_name: "write_file".into(), enabled: true }]
    ));
    assert!(matches!(
        &recorded[5],
        (
            Command::SetServerToolPolicy {
                server_id,
                mode: Some(m),
                set_tools,
                reset: false,
            },
            Some(_),
        ) if server_id == "cursor__fs" && m == "allowlist" && set_tools.is_empty()
    ));
    assert!(matches!(
        &recorded[6],
        (
            Command::SetServerToolPolicy {
                server_id,
                mode: None,
                set_tools,
                reset: true,
            },
            Some(_),
        ) if server_id == "cursor__fs" && set_tools.is_empty()
    ));
    assert!(matches!(
        &recorded[7],
        (
            Command::SetToolPinStrictBlock {
                server_id,
                strict_block: false,
                reload_only: false,
            },
            Some(_),
        ) if server_id == "cursor__fs"
    ));

    task.abort();
    let _ = fs::remove_file(&sock);
}

#[tokio::test]
async fn test_v2_5_keychain_cli_local_guards_and_bind_ipc() {
    let tmp = TempDir::new().unwrap();
    let (sock, task, seen) = spawn_mock_v24_server(tmp.path(), |req| match &req.command {
        Command::BindKeychainEnv {
            client,
            server_name,
            env_key,
            keychain_ref,
            dry_run,
        } => ResponsePayload::Ok(json!({
            "client": client,
            "server_name": server_name,
            "env_key": env_key,
            "keychain_ref": keychain_ref,
            "dry_run": dry_run,
        })),
        other => panic!("unexpected IPC command during keychain test: {other:?}"),
    })
    .await;

    // 1. Positional secret argument & invalid source combos rejected before touching IPC or Keychain.
    for bad_args in [
        &["keychain", "set", "gh_tok", "super_secret_argv"][..],
        &["keychain", "set", "gh_tok"][..],
        &["keychain", "set", "gh_tok", "--stdin", "--env", "GH_TOK"][..],
    ] {
        let out = run_cli(tmp.path(), bad_args).await;
        assert!(!out.status.success(), "expected failure for {bad_args:?}");
    }

    // 2. Unset env var, empty stdin, and invalid target URI rejected locally with exit 3 (0 IPC frames).
    let unset_out = {
        let home_buf = tmp.path().to_path_buf();
        tokio::task::spawn_blocking(move || {
            StdCommand::new(cli_bin())
                .args([
                    "keychain",
                    "set",
                    "gh_tok",
                    "--env",
                    "MCP_PULSE_DEFINITELY_UNSET_VAR_V25",
                    "--json",
                ])
                .env("MCP_PULSE_HOME", &home_buf)
                .env("HOME", &home_buf)
                .env_remove("MCP_PULSE_DEFINITELY_UNSET_VAR_V25")
                .output()
                .expect("execute keychain set --env with removed var")
        })
        .await
        .unwrap()
    };
    assert_eq!(unset_out.status.code(), Some(3));
    let unset_json: serde_json::Value = serde_json::from_slice(&unset_out.stdout).unwrap();
    assert_eq!(unset_json["code"], "ERR_INVALID_ARGUMENT");

    let empty_stdin_out = {
        let home_buf = tmp.path().to_path_buf();
        tokio::task::spawn_blocking(move || {
            StdCommand::new(cli_bin())
                .args(["keychain", "set", "gh_tok", "--stdin", "--json"])
                .env("MCP_PULSE_HOME", &home_buf)
                .env("HOME", &home_buf)
                .stdin(std::process::Stdio::null())
                .output()
                .expect("execute keychain set --stdin")
        })
        .await
        .unwrap()
    };
    assert_eq!(empty_stdin_out.status.code(), Some(3));
    let empty_stdin_json: serde_json::Value =
        serde_json::from_slice(&empty_stdin_out.stdout).unwrap();
    assert_eq!(empty_stdin_json["code"], "ERR_INVALID_ARGUMENT");

    let bad_uri_out = run_cli(
        tmp.path(),
        &["keychain", "set", "../escape", "--stdin", "--json"],
    )
    .await;
    assert_eq!(bad_uri_out.status.code(), Some(3));
    let bad_uri_json: serde_json::Value = serde_json::from_slice(&bad_uri_out.stdout).unwrap();
    assert_eq!(bad_uri_json["code"], "ERR_INVALID_ARGUMENT");

    // 3. `keychain delete` without `--yes` fails cleanly with exit 3 without deleting or using IPC.
    let del_no_yes = run_cli(tmp.path(), &["keychain", "delete", "gh_tok", "--json"]).await;
    assert_eq!(del_no_yes.status.code(), Some(3));
    let del_json: serde_json::Value = serde_json::from_slice(&del_no_yes.stdout).unwrap();
    assert_eq!(del_json["code"], "ERR_INVALID_ARGUMENT");

    // 4. `keychain list` on an ephemeral nonexistent service runs locally via Security.framework FFI (0 IPC frames).
    let ephemeral_svc = format!("dev.mcppulse.nonexistent.cli.e2e.{}", std::process::id());
    let list_out = run_cli(
        tmp.path(),
        &["keychain", "list", "--service", &ephemeral_svc, "--json"],
    )
    .await;
    let list_json: serde_json::Value = serde_json::from_slice(&list_out.stdout).unwrap();
    if list_out.status.success() {
        assert_eq!(list_json["service"], ephemeral_svc);
        assert_eq!(list_json["accounts"], json!([]));
    } else {
        // Headless CI with locked login Keychain may return ERR_KEYCHAIN_LOCKED.
        assert_eq!(list_json["code"], "ERR_KEYCHAIN_LOCKED");
    }

    // 5. `keychain bind` rejects plaintext secret (missing `keychain://`) locally with exit 3 (0 IPC frames!).
    let bad_bind = run_cli(
        tmp.path(),
        &[
            "keychain",
            "bind",
            "gemini-cli",
            "github",
            "GITHUB_TOKEN",
            "ghp_raw_plaintext_secret",
            "--json",
        ],
    )
    .await;
    assert_eq!(bad_bind.status.code(), Some(3));
    let bad_bind_json: serde_json::Value = serde_json::from_slice(&bad_bind.stdout).unwrap();
    assert_eq!(bad_bind_json["code"], "ERR_INVALID_ARGUMENT");
    assert_eq!(
        seen.lock().unwrap().len(),
        0,
        "local keychain commands and rejected bind must send ZERO IPC frames"
    );

    // 6. Valid `keychain bind` dry-run & apply send ONLY `keychain://...` URI over IPC + normalize client slugs.
    let bind_dry = run_cli(
        tmp.path(),
        &[
            "keychain",
            "bind",
            "gemini-cli",
            "github",
            "GITHUB_TOKEN",
            "keychain://github_token",
            "--dry-run",
        ],
    )
    .await;
    assert_eq!(bind_dry.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&bind_dry.stdout).contains(
        "Dry-run: would bind gemini_cli/github env GITHUB_TOKEN -> keychain://github_token"
    ));

    let bind_apply = run_cli(
        tmp.path(),
        &[
            "keychain",
            "bind",
            "vscode-insiders",
            "github",
            "GITHUB_TOKEN",
            "keychain://dev.mcppulse.secrets/github_token",
            "--json",
        ],
    )
    .await;
    assert_eq!(bind_apply.status.code(), Some(0));
    let bind_json: serde_json::Value = serde_json::from_slice(&bind_apply.stdout).unwrap();
    assert_eq!(bind_json["client"], "vscode_insiders");
    assert_eq!(
        bind_json["keychain_ref"],
        "keychain://dev.mcppulse.secrets/github_token"
    );

    let recorded = seen.lock().unwrap().clone();
    assert_eq!(recorded.len(), 2);
    assert!(matches!(
        &recorded[0],
        (
            Command::BindKeychainEnv {
                client,
                server_name,
                env_key,
                keychain_ref,
                dry_run: true,
            },
            None,
        ) if client == "gemini_cli"
            && server_name == "github"
            && env_key == "GITHUB_TOKEN"
            && keychain_ref == "keychain://github_token"
    ));
    assert!(matches!(
        &recorded[1],
        (
            Command::BindKeychainEnv {
                client,
                dry_run: false,
                ..
            },
            Some(_),
        ) if client == "vscode_insiders"
    ));

    task.abort();
    let _ = fs::remove_file(&sock);
}

#[tokio::test]
async fn test_v2_5_keychain_bind_surfaces_replayed_envelope_flag() {
    let tmp = TempDir::new().unwrap();
    let sock_path = socket_path_for_home(tmp.path());
    if let Some(parent) = sock_path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    let _ = fs::remove_file(&sock_path);
    let listener = UnixListener::bind(&sock_path).unwrap();

    let server_task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                while let Ok(frame) = read_frame(&mut stream).await {
                    let Ok(req) = serde_json::from_slice::<RequestEnvelope>(&frame) else {
                        break;
                    };
                    let resp = ResponseEnvelope::ok(
                        req.request_id,
                        true,
                        json!({
                            "ok": true,
                            "client": "cursor",
                            "server_name": "github",
                            "env_key": "GITHUB_TOKEN",
                            "keychain_ref": "keychain://dev.mcppulse.secrets/old_tok",
                            "broker_applied": false,
                            "warning": "original bind broker offline"
                        }),
                    )
                    .unwrap();
                    let _ = write_frame(&mut stream, &serde_json::to_vec(&resp).unwrap()).await;
                }
            });
        }
    });

    let human_out = run_cli(
        tmp.path(),
        &[
            "keychain",
            "bind",
            "cursor",
            "github",
            "GITHUB_TOKEN",
            "keychain://old_tok",
            "--idempotency-key",
            "bind-replay-key-1",
        ],
    )
    .await;
    assert_eq!(human_out.status.code(), Some(0));
    let human_str = String::from_utf8_lossy(&human_out.stdout);
    assert!(
        !human_str.trim_start().starts_with("Bound "),
        "replayed bind must not look like current binding: {human_str}"
    );
    assert!(
        human_str.contains("Replayed historical bind"),
        "stdout={human_str}"
    );
    assert!(
        human_str.contains("Historical warning: original bind broker offline"),
        "stdout={human_str}"
    );

    let json_out = run_cli(
        tmp.path(),
        &[
            "keychain",
            "bind",
            "cursor",
            "github",
            "GITHUB_TOKEN",
            "keychain://old_tok",
            "--idempotency-key",
            "bind-replay-key-1",
            "--json",
        ],
    )
    .await;
    assert_eq!(json_out.status.code(), Some(0));
    let jval: serde_json::Value = serde_json::from_slice(&json_out.stdout).unwrap();
    assert_eq!(jval["replayed"], true);

    server_task.abort();
    let _ = fs::remove_file(&sock_path);
}

#[tokio::test]
async fn test_v2_5_proxy_stats_sleep_all_and_mcp_probe() {
    let tmp = TempDir::new().unwrap();
    let (sock, task, seen) = spawn_mock_v24_server(tmp.path(), |req| match &req.command {
        Command::GetToolCallStats { .. } => ResponsePayload::Ok(
            serde_json::to_value(ToolCallStatsResponseDto {
                total_calls_24h: 22,
                by_server: vec![ServerCallSummaryDto {
                    server_id: "cursor__fs".into(),
                    calls_24h: 22,
                    error_calls_24h: 1,
                    blocked_calls_24h: 3,
                    last_call_unix_ms: Some(1_700_000_000_000),
                    avg_duration_ms: 48,
                }],
                recent: vec![ToolCallMetaDto {
                    ts_unix_ms: 1_700_000_000_000,
                    client: "cursor".into(),
                    server_id: "cursor__fs".into(),
                    tool_name: "read_file".into(),
                    duration_ms: 30,
                    outcome: "ok".into(),
                }],
            })
            .unwrap(),
        ),
        Command::ProxySleepAll => ResponsePayload::Ok(json!({
            "slept_count": 3,
            "skipped_busy": 1,
        })),
        Command::ProbeRemoteMcp {
            client,
            server_name,
        } => ResponsePayload::Ok(
            serde_json::to_value(RemoteProbeResultDto {
                client: client.clone(),
                server_name: server_name.clone(),
                url_display: "https://mcp.linear.app/sse".into(),
                reachable: true,
                status_code: Some(401),
                latency_ms: 74,
                detected_transport: "sse_deprecated".into(),
                deprecated_sse: true,
                oauth_required: true,
                authorization_servers: vec!["https://auth.linear.app".into()],
                scopes_supported: vec!["read".into(), "write".into()],
                error: None,
            })
            .unwrap(),
        ),
        other => panic!("unexpected command: {other:?}"),
    })
    .await;

    let stats_compact = run_cli(
        tmp.path(),
        &[
            "proxy",
            "stats",
            "--server",
            "cursor__fs",
            "--limit",
            "10",
            "--compact",
        ],
    )
    .await;
    assert_eq!(stats_compact.status.code(), Some(0));
    let stats_str = String::from_utf8_lossy(&stats_compact.stdout);
    assert!(
        stats_str.contains("total_calls_24h=22"),
        "stdout={stats_str}"
    );
    assert!(
        stats_str.contains("srv\tcursor__fs\t22c\terr=1\tblk=3\tavg=48ms"),
        "stdout={stats_str}"
    );
    assert!(
        stats_str.contains("call\t1700000000000\tcursor\tcursor__fs\tread_file\t30ms\tok"),
        "stdout={stats_str}"
    );

    let sleep_all = run_cli(tmp.path(), &["proxy", "sleep-all"]).await;
    assert_eq!(sleep_all.status.code(), Some(0));
    let sleep_str = String::from_utf8_lossy(&sleep_all.stdout);
    assert!(
        sleep_str.contains("Slept 3 active proxy server(s) (1 busy server(s) skipped)."),
        "stdout={sleep_str}"
    );

    let probe_human = run_cli(tmp.path(), &["mcp", "probe", "roo-code", "linear"]).await;
    assert_eq!(probe_human.status.code(), Some(0));
    let probe_str = String::from_utf8_lossy(&probe_human.stdout);
    assert!(
        probe_str.contains("Remote MCP Probe: roo_code/linear"),
        "stdout={probe_str}"
    );
    assert!(
        probe_str.contains("Reachable:    yes (HTTP 401, 74ms)"),
        "stdout={probe_str}"
    );
    assert!(
        probe_str.contains("sse_deprecated [DEPRECATED SSE]"),
        "stdout={probe_str}"
    );
    assert!(
        probe_str.contains("https://auth.linear.app"),
        "stdout={probe_str}"
    );
    assert!(probe_str.contains("read, write"), "stdout={probe_str}");

    let probe_json = run_cli(tmp.path(), &["mcp", "probe", "cline", "docs", "--json"]).await;
    assert_eq!(probe_json.status.code(), Some(0));
    let pj: RemoteProbeResultDto = serde_json::from_slice(&probe_json.stdout).unwrap();
    assert_eq!(pj.client, "cline");
    assert_eq!(pj.server_name, "docs");
    assert!(pj.oauth_required);

    let recorded = seen.lock().unwrap().clone();
    assert_eq!(recorded.len(), 4);
    assert!(matches!(
        &recorded[0],
        (
            Command::GetToolCallStats {
                server_id: Some(sid),
                limit: Some(10),
            },
            None,
        ) if sid == "cursor__fs"
    ));
    assert!(matches!(&recorded[1], (Command::ProxySleepAll, Some(_))));
    assert!(matches!(
        &recorded[2],
        (
            Command::ProbeRemoteMcp {
                client,
                server_name,
            },
            None,
        ) if client == "roo_code" && server_name == "linear"
    ));
    assert!(matches!(
        &recorded[3],
        (
            Command::ProbeRemoteMcp {
                client,
                server_name,
            },
            None,
        ) if client == "cline" && server_name == "docs"
    ));

    task.abort();
    let _ = fs::remove_file(&sock);
}

#[tokio::test]
async fn test_v2_5_status_list_compact_token_tax_and_sort() {
    let tmp = TempDir::new().unwrap();
    let (sock, task, seen) = spawn_mock_v24_server(tmp.path(), |req| match &req.command {
        Command::Status { compact: true } => ResponsePayload::Ok(
            serde_json::to_value(CompactStatus {
                ram: "14.2/24GB".into(),
                pressure: "green".into(),
                mcp_on: 4,
                dup: 0,
                dup_mb: 0,
                orphan: 0,
                can_free_mb: 0,
                seq: 11,
                summary: "4 MCP running; system healthy".into(),
                sleeping: 2,
                saved_mb: 180,
                broker_alive: true,
                tok_total: 12400,
                tok_grade: "B".into(),
            })
            .unwrap(),
        ),
        Command::ListMcps {
            compact: true,
            fields,
            ..
        } => {
            let want = |k: &str| {
                fields
                    .as_ref()
                    .is_none_or(|f| f.is_empty() || f.iter().any(|x| x == k))
            };
            let items = vec![
                CompactMcpItem {
                    n: "low_tok".into(),
                    client: want("client").then(|| "cursor".into()),
                    pid: want("pid").then_some(101),
                    start: None,
                    mb: want("mb").then_some(120),
                    tree_mb: None,
                    st: None,
                    vi: None,
                    en: None,
                    remote: None,
                    host: None,
                    dup_group: None,
                    stale_cwd: None,
                    proxy: None,
                    tok: want("tok").then_some(450),
                    grade: want("grade").then(|| "A".into()),
                    calls: want("calls").then_some(50),
                    remote_type: None,
                    project: false,
                },
                CompactMcpItem {
                    n: "heavy_tok".into(),
                    client: want("client").then(|| "gemini_cli".into()),
                    pid: None,
                    start: None,
                    mb: None,
                    tree_mb: None,
                    st: None,
                    vi: None,
                    en: None,
                    remote: Some(true),
                    host: None,
                    dup_group: None,
                    stale_cwd: None,
                    proxy: want("proxy").then(|| "sleeping".into()),
                    tok: want("tok").then_some(18400),
                    grade: want("grade").then(|| "F".into()),
                    calls: want("calls").then_some(5),
                    remote_type: want("remote_type").then(|| "streamable_http".into()),
                    project: true,
                },
                CompactMcpItem {
                    n: "mid_tok".into(),
                    client: want("client").then(|| "cline".into()),
                    pid: want("pid").then_some(103),
                    start: None,
                    mb: want("mb").then_some(240),
                    tree_mb: None,
                    st: None,
                    vi: None,
                    en: None,
                    remote: None,
                    host: None,
                    dup_group: None,
                    stale_cwd: None,
                    proxy: None,
                    tok: want("tok").then_some(3200),
                    grade: want("grade").then(|| "C".into()),
                    calls: want("calls").then_some(18),
                    remote_type: None,
                    project: false,
                },
            ];
            ResponsePayload::Ok(serde_json::to_value(items).unwrap())
        }
        Command::ListMcps { compact: false, .. } => ResponsePayload::Ok(json!([
            { "name": "s_small", "estimated_tokens": 500, "self_phys_footprint_mb": 200, "tool_calls_24h": 3 },
            { "name": "s_large", "estimated_tokens": 9500, "self_phys_footprint_mb": 40, "tool_calls_24h": 42 }
        ])),
        other => panic!("unexpected command: {other:?}"),
    })
    .await;

    // 1. status --compact surfaces tok_total & tok_grade while staying < 300 bytes.
    let st_out = run_cli(tmp.path(), &["status", "--compact"]).await;
    assert_eq!(st_out.status.code(), Some(0));
    let st_str = String::from_utf8_lossy(&st_out.stdout).trim().to_string();
    assert!(
        st_str.len() < 300,
        "status --compact must stay < 300 bytes, got {}: {st_str}",
        st_str.len()
    );
    let st_json: serde_json::Value = serde_json::from_str(&st_str).unwrap();
    assert_eq!(st_json["tok_total"], 12400);
    assert_eq!(st_json["tok_grade"], "B");

    // 2. list --compact default preserves daemon order & surfaces tok/grade/calls/remote_type/project.
    let list_def = run_cli(tmp.path(), &["list", "--compact"]).await;
    assert_eq!(list_def.status.code(), Some(0));
    let def_json: serde_json::Value = serde_json::from_slice(&list_def.stdout).unwrap();
    assert_eq!(def_json[0]["n"], "low_tok");
    assert!(def_json[0].get("project").is_none());
    assert_eq!(def_json[1]["n"], "heavy_tok");
    assert!(def_json[1].get("pid").is_none());
    assert!(def_json[1].get("mb").is_none());
    assert_eq!(def_json[1]["proxy"], "sleeping");
    assert_eq!(def_json[1]["tok"], 18400);
    assert_eq!(def_json[1]["grade"], "F");
    assert_eq!(def_json[1]["calls"], 5);
    assert_eq!(def_json[1]["remote_type"], "streamable_http");
    assert_eq!(def_json[1]["project"], true);

    // 3. list --compact --sort tokens --limit 2 sorts BEFORE truncating.
    let list_tok = run_cli(
        tmp.path(),
        &["list", "--compact", "--sort", "tokens", "--limit", "2"],
    )
    .await;
    assert_eq!(list_tok.status.code(), Some(0));
    let tok_json: serde_json::Value = serde_json::from_slice(&list_tok.stdout).unwrap();
    assert_eq!(tok_json.as_array().unwrap().len(), 2);
    assert_eq!(tok_json[0]["n"], "heavy_tok");
    assert_eq!(tok_json[1]["n"], "mid_tok");

    // 4. list --compact --sort mb sorts descending by RAM.
    let list_mb = run_cli(tmp.path(), &["list", "--compact", "--sort", "mb"]).await;
    assert_eq!(list_mb.status.code(), Some(0));
    let mb_json: serde_json::Value = serde_json::from_slice(&list_mb.stdout).unwrap();
    assert_eq!(mb_json[0]["n"], "mid_tok");
    assert_eq!(mb_json[1]["n"], "low_tok");
    assert_eq!(mb_json[2]["n"], "heavy_tok");

    // 5. list --compact --sort calls --fields n injects `calls` for sorting then strips it cleanly.
    let list_calls = run_cli(
        tmp.path(),
        &["list", "--compact", "--sort", "calls", "--fields", "n"],
    )
    .await;
    assert_eq!(list_calls.status.code(), Some(0));
    let calls_json: serde_json::Value = serde_json::from_slice(&list_calls.stdout).unwrap();
    assert_eq!(calls_json[0]["n"], "low_tok");
    assert_eq!(calls_json[1]["n"], "mid_tok");
    assert_eq!(calls_json[2]["n"], "heavy_tok");
    assert!(calls_json[0].get("calls").is_none());

    // 6. Non-compact list --sort tokens sorts full McpEntryDto by `estimated_tokens`.
    let list_full = run_cli(tmp.path(), &["list", "--sort", "tokens"]).await;
    assert_eq!(list_full.status.code(), Some(0));
    let full_json: serde_json::Value = serde_json::from_slice(&list_full.stdout).unwrap();
    assert_eq!(full_json[0]["name"], "s_large");
    assert_eq!(full_json[1]["name"], "s_small");

    // Verify sort requested unbounded fetch limit (usize::MAX) so daemon does not pre-truncate before client-side sort.
    let recorded = seen.lock().unwrap().clone();
    assert!(matches!(
        &recorded[2].0,
        Command::ListMcps {
            compact: true,
            limit: Some(usize::MAX),
            ..
        }
    ));

    task.abort();
    let _ = fs::remove_file(&sock);
}

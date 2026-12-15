use std::fs;
use std::io::{BufRead, BufReader as StdBufReader, Write as StdWrite};
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mcp_pulse_core::paths::AppPaths;
use mcp_pulse_ipc::framing::{read_frame, write_frame};
use mcp_pulse_ipc::protocol::{
    Command, CompactStatus, KillJobAccepted, KillJobResult, KillJobState, RequestEnvelope,
    ResponseEnvelope,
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

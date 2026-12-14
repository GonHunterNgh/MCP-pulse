use std::fs;
use std::io::{BufRead, BufReader as StdBufReader, Write as StdWrite};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command as StdCommand, Stdio};
use std::time::{Duration, Instant};

use mcp_pulse_core::macos::proc_collect::is_pid_alive_non_zombie;
use mcp_pulse_core::paths::AppPaths;
use mcp_pulse_core::storage::state_db::StateDb;
use mcp_pulse_daemon::broker_supervisor::reap_stale_broker_epochs;
use mcp_pulse_daemon::{spawn_daemon_for_test, DaemonConfig};
use mcp_pulse_ipc::framing::{read_frame, write_frame};
use mcp_pulse_ipc::protocol::{
    Command, CompactStatus, FullSnapshotDto, RequestEnvelope, ResponseEnvelope, ResponsePayload,
};
use serde_json::Value;
use tempfile::TempDir;
use tokio::net::UnixStream;
use uuid::Uuid;

fn sibling_workspace_bin(name: &str) -> PathBuf {
    let exe = std::env::current_exe().unwrap();
    for ancestor in exe.ancestors().skip(1).take(6) {
        let candidate = ancestor.join(name);
        if candidate.is_file() {
            return candidate;
        }
    }
    let fallback = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/debug")
        .join(name);
    assert!(
        fallback.exists(),
        "expected workspace binary '{}' near {} or {} — run cargo build --workspace first",
        name,
        exe.display(),
        fallback.display()
    );
    fallback
}

fn find_python3() -> PathBuf {
    for p in [
        "/opt/homebrew/bin/python3",
        "/opt/anaconda3/bin/python3",
        "/usr/bin/python3",
    ] {
        if Path::new(p).exists() {
            return PathBuf::from(p);
        }
    }
    PathBuf::from("python3")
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

fn unwrap_ok(resp: ResponseEnvelope) -> Value {
    match resp.payload {
        ResponsePayload::Ok(v) => v,
        ResponsePayload::Error(e) => panic!("unexpected RPC error: {:?}: {}", e.code, e.message),
    }
}

async fn wait_for_epoch_broker_pid(
    paths: &AppPaths,
    prev_pid: Option<u32>,
    timeout: Duration,
) -> u32 {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(entries) = fs::read_dir(paths.epochs_dir()) {
            for ent in entries.flatten() {
                if let Ok(bytes) = fs::read(ent.path()) {
                    if let Ok(val) = serde_json::from_slice::<Value>(&bytes) {
                        if let Some(pid) = val.get("broker_pid").and_then(|v| v.as_u64()) {
                            let pid_u32 = pid as u32;
                            if Some(pid_u32) != prev_pid && is_pid_alive_non_zombie(pid_u32) {
                                return pid_u32;
                            }
                        }
                    }
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for supervised broker epoch file");
}

#[tokio::test]
async fn test_sigkill_broker_reaps_orphan_via_epoch_and_respawns_while_stub_stays_connected() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();
    let paths = AppPaths::resolve_with_home(home).unwrap();
    let broker_bin = sibling_workspace_bin("mcp-pulse-broker");
    let proxy_bin = sibling_workspace_bin("mcp-pulse");

    // 1. Write Codex config (`~/.codex/config.toml`) with a mock Python MCP server.
    let codex_dir = home.join(".codex");
    fs::create_dir_all(&codex_dir).unwrap();
    let script = home.join("mock_supervised_mcp.py");
    fs::write(
        &script,
        r#"import json, os, sys
for line in sys.stdin:
    line = line.strip()
    if not line: continue
    req = json.loads(line)
    m = req.get("method")
    rid = req.get("id")
    if m == "initialize":
        print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"protocolVersion":"2025-03-26","capabilities":{"tools":{}},"serverInfo":{"name":"sup","version":"1.0"}}}), flush=True)
    elif m == "tools/list":
        print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"tools":[{"name":"whoami","inputSchema":{"type":"object"}}]}}), flush=True)
    elif m == "tools/call":
        print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"pid":os.getpid()}}), flush=True)
"#,
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    let py = find_python3();
    fs::write(
        codex_dir.join("config.toml"),
        format!(
            "[mcp_servers.sup]\ncommand = \"{}\"\nargs = [\"-u\", \"{}\"]\n",
            py.display(),
            script.display()
        ),
    )
    .unwrap();

    // Unrelated user process that MUST NEVER be killed during stale epoch reaping!
    let mut unrelated = StdCommand::new(&py)
        .args(["-c", "import time; time.sleep(30)"])
        .spawn()
        .unwrap();
    let unrelated_pid = unrelated.id();

    let mut cfg = DaemonConfig::for_home(home);
    cfg.enable_watcher = false;
    cfg.enable_broker = true;
    cfg.broker_bin = Some(broker_bin);
    cfg.proxy_bin = Some(proxy_bin.clone());
    let daemon = spawn_daemon_for_test(cfg).await.unwrap();

    // Wait for daemon-supervised broker epoch.
    let broker_pid_1 = wait_for_epoch_broker_pid(&paths, None, Duration::from_secs(5)).await;

    // Wrap `codex:sup` via daemon RPC -> WAL commit + InvalidateConfig!
    let wrap_resp = send_rpc(
        &daemon.socket_path,
        Some("wrap-sup-1"),
        Command::WrapMcp {
            client: "codex".into(),
            server: "sup".into(),
            share_mode: Some("isolate_per_cwd".into()),
            dry_run: false,
        },
    )
    .await;
    let wrap_val = unwrap_ok(wrap_resp);
    assert_eq!(wrap_val["wrapped"], true);
    let server_id = wrap_val["server_id"].as_str().unwrap().to_string();
    assert_eq!(server_id, "codex__sup");

    // Spawn real zero-Tokio proxy stub (`mcp-pulse proxy --server-id codex__sup --client codex`).
    let mut stub = StdCommand::new(&proxy_bin)
        .env("MCP_PULSE_HOME", home)
        .args(["proxy", "--server-id", &server_id, "--client", "codex"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stub_stdin = stub.stdin.take().unwrap();
    let stub_stdout = stub.stdout.take().unwrap();
    let (line_tx, mut line_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    std::thread::spawn(move || {
        let mut reader = StdBufReader::new(stub_stdout);
        let mut buf = String::new();
        loop {
            buf.clear();
            match reader.read_line(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    if line_tx.send(buf.clone()).is_err() {
                        break;
                    }
                }
            }
        }
    });

    stub_stdin
        .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-03-26\",\"capabilities\":{}}}\n")
        .unwrap();
    stub_stdin
        .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"whoami\",\"arguments\":{}}}\n")
        .unwrap();
    stub_stdin.flush().unwrap();

    let init_r: Value = serde_json::from_str(
        &tokio::time::timeout(Duration::from_secs(5), line_rx.recv())
            .await
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(init_r["id"], 1);
    let call1: Value = serde_json::from_str(
        &tokio::time::timeout(Duration::from_secs(5), line_rx.recv())
            .await
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    let upstream_pid_1 = call1["result"]["pid"].as_u64().unwrap() as u32;
    assert!(is_pid_alive_non_zombie(upstream_pid_1));

    // Confirm ManifestCaptured persisted to StateDb AND manifest_cache/<server_id>.json!
    let manifest_deadline = Instant::now() + Duration::from_secs(3);
    let mut manifest_saved = false;
    while Instant::now() < manifest_deadline {
        if paths.manifest_cache_path(&server_id).is_file() {
            let db = StateDb::open_readonly(&paths.state_db_path).unwrap();
            if db.get_manifest(&server_id, None).unwrap().is_some() {
                manifest_saved = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        manifest_saved,
        "ManifestCaptured must persist to StateDb & manifest_cache"
    );

    // SIGKILL supervised broker! Daemon MUST reap orphan upstream_pid_1 via epoch and respawn broker!
    unsafe {
        libc::kill(broker_pid_1 as libc::c_int, libc::SIGKILL);
    }

    let broker_pid_2 =
        wait_for_epoch_broker_pid(&paths, Some(broker_pid_1), Duration::from_secs(8)).await;
    assert_ne!(broker_pid_2, broker_pid_1);

    // Orphaned upstream_pid_1 must be reaped quickly; unrelated non-MCP process MUST survive!
    let reap_deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < reap_deadline && is_pid_alive_non_zombie(upstream_pid_1) {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        !is_pid_alive_non_zombie(upstream_pid_1),
        "orphaned upstream PID {upstream_pid_1} from killed broker epoch must be reaped"
    );
    assert!(
        is_pid_alive_non_zombie(unrelated_pid),
        "unrelated python process MUST NOT be killed by epoch reaper"
    );

    // Stub MUST still be running (never exited!) and reconnect to broker_pid_2!
    assert!(
        stub.try_wait().unwrap().is_none(),
        "proxy stub must never exit when broker dies"
    );

    stub_stdin
        .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"whoami\",\"arguments\":{}}}\n")
        .unwrap();
    stub_stdin.flush().unwrap();

    let call2: Value = serde_json::from_str(
        &tokio::time::timeout(Duration::from_secs(8), line_rx.recv())
            .await
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(call2["id"], 3);
    let upstream_pid_2 = call2["result"]["pid"].as_u64().unwrap() as u32;
    assert_ne!(upstream_pid_2, upstream_pid_1);

    drop(stub_stdin);
    let _ = stub.wait();
    let _ = unrelated.kill();
    let _ = unrelated.wait();
    daemon.shutdown().await;
}

#[tokio::test]
async fn test_disable_v2_kill_switch_auto_unwraps_all_and_v2_dto_commands() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();
    let paths = AppPaths::resolve_with_home(home).unwrap();
    let broker_bin = sibling_workspace_bin("mcp-pulse-broker");
    let proxy_bin = sibling_workspace_bin("mcp-pulse");

    let py = find_python3();
    let script = home.join("fake_demo_mcp.py");
    fs::write(
        &script,
        r#"import sys, json, os
for line in sys.stdin:
    line = line.strip()
    if not line: continue
    msg = json.loads(line)
    m = msg.get("method")
    rid = msg.get("id")
    if m == "initialize":
        print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"protocolVersion":"2025-03-26","capabilities":{"tools":{}},"serverInfo":{"name":"demo","version":"1.0"}}}), flush=True)
    elif m == "tools/list":
        print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"tools":[{"name":"echo","inputSchema":{"type":"object"}}]}}), flush=True)
    elif m == "tools/call":
        print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"ok":True,"pid":os.getpid()}}), flush=True)
"#,
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();

    let claude_json = home.join(".claude.json");
    let original_claude = format!(
        r#"{{
  "mcpServers": {{
    "demo": {{
      "command": "{}",
      "args": ["-u", "{}"],
      "env": {{ "FOO": "bar" }}
    }}
  }},
  "theme": "dark"
}}"#,
        py.display(),
        script.display()
    );
    fs::write(&claude_json, &original_claude).unwrap();

    // Also test stale epoch reaping API directly with empty epochs dir -> 0 reaped.
    let reaped0 = reap_stale_broker_epochs(&paths, None);
    assert_eq!(reaped0, 0);

    let mut cfg = DaemonConfig::for_home(home);
    cfg.enable_watcher = false;
    cfg.enable_broker = true;
    cfg.broker_bin = Some(broker_bin);
    cfg.proxy_bin = Some(proxy_bin);
    let daemon = spawn_daemon_for_test(cfg).await.unwrap();
    let _broker_pid = wait_for_epoch_broker_pid(&paths, None, Duration::from_secs(5)).await;

    // Update OpenCode sleep & lazy proxy config -> verify FullSnapshotDto reflects them.
    let _ = unwrap_ok(
        send_rpc(
            &daemon.socket_path,
            Some("upd-oc-1"),
            Command::UpdateOpenCodeAutoSleep {
                enabled: true,
                dry_run: true,
                idle_minutes: 20,
            },
        )
        .await,
    );
    let _ = unwrap_ok(
        send_rpc(
            &daemon.socket_path,
            Some("upd-lp-1"),
            Command::UpdateLazyProxyConfig {
                idle_minutes: 12,
                kill_switch: false,
            },
        )
        .await,
    );

    // Wrap `claude_code:demo` -> verify verbatim wrap & Status/GetSnapshot v2 fields.
    let wrap_res = unwrap_ok(
        send_rpc(
            &daemon.socket_path,
            Some("wrap-demo"),
            Command::WrapMcp {
                client: "claude_code".into(),
                server: "demo".into(),
                share_mode: Some("lazy_only".into()),
                dry_run: false,
            },
        )
        .await,
    );
    assert_eq!(wrap_res["wrapped"], true);

    let snap_val = unwrap_ok(send_rpc(&daemon.socket_path, None, Command::GetSnapshot).await);
    let snap: FullSnapshotDto = serde_json::from_value(snap_val).unwrap();
    assert!(snap.broker_alive);
    assert_eq!(snap.lazy_idle_minutes, 12);
    assert!(snap.opencode_auto_sleep.enabled);
    assert_eq!(snap.opencode_auto_sleep.idle_minutes, 20);
    assert!(!snap.v2_kill_switch_active);

    let compact_val =
        unwrap_ok(send_rpc(&daemon.socket_path, None, Command::Status { compact: true }).await);
    let compact: CompactStatus = serde_json::from_value(compact_val).unwrap();
    assert!(compact.broker_alive);

    // Hermes wrap MUST be rejected with ErrUnsupportedWrap (NO_WRAP_V2).
    let hermes_resp = send_rpc(
        &daemon.socket_path,
        Some("wrap-hermes-1"),
        Command::WrapMcp {
            client: "hermes".into(),
            server: "notes".into(),
            share_mode: None,
            dry_run: false,
        },
    )
    .await;
    match hermes_resp.payload {
        ResponsePayload::Error(e) => {
            assert_eq!(e.code, mcp_pulse_ipc::errors::ErrorCode::ErrUnsupportedWrap);
        }
        other => panic!("expected ErrUnsupportedWrap for Hermes, got {other:?}"),
    }

    // Exercise ProxyList / ProxyWake / ProxyRefresh / ProxySleep / UnwrapMcp end-to-end.
    let proxy_list = unwrap_ok(send_rpc(&daemon.socket_path, None, Command::ProxyList).await);
    assert!(proxy_list["broker_pid"].as_u64().unwrap_or(0) > 0);

    let wake_res = unwrap_ok(
        send_rpc(
            &daemon.socket_path,
            Some("wake-demo"),
            Command::ProxyWake {
                server_id: "claude_code__demo".into(),
            },
        )
        .await,
    );
    assert_eq!(wake_res["server_id"], "claude_code__demo");

    let refresh_res = unwrap_ok(
        send_rpc(
            &daemon.socket_path,
            Some("refresh-demo"),
            Command::ProxyRefresh {
                server_id: "claude_code__demo".into(),
            },
        )
        .await,
    );
    assert_eq!(refresh_res["server_id"], "claude_code__demo");

    let sleep_res = unwrap_ok(
        send_rpc(
            &daemon.socket_path,
            Some("sleep-demo"),
            Command::ProxySleep {
                server_id: "claude_code__demo".into(),
            },
        )
        .await,
    );
    assert_eq!(sleep_res["server_id"], "claude_code__demo");

    let unwrap_one = unwrap_ok(
        send_rpc(
            &daemon.socket_path,
            Some("unwrap-demo-1"),
            Command::UnwrapMcp {
                client: "claude_code".into(),
                server: "demo".into(),
                dry_run: false,
                cascade_links: false,
            },
        )
        .await,
    );
    assert_eq!(unwrap_one["unwrapped"], true);
    assert_eq!(fs::read_to_string(&claude_json).unwrap(), original_claude);

    // Re-wrap so UnwrapAll dry-run and disable-v2 kill-switch have a live wrapped entry.
    let rewrap = unwrap_ok(
        send_rpc(
            &daemon.socket_path,
            Some("wrap-demo-2"),
            Command::WrapMcp {
                client: "claude_code".into(),
                server: "demo".into(),
                share_mode: Some("lazy_only".into()),
                dry_run: false,
            },
        )
        .await,
    );
    assert_eq!(rewrap["wrapped"], true);

    // Dry-run unwrap_all reports planned count without modifying file.
    let dry_unwrap = unwrap_ok(
        send_rpc(
            &daemon.socket_path,
            None,
            Command::UnwrapAll { dry_run: true },
        )
        .await,
    );
    assert_eq!(dry_unwrap["unwrapped"], 1);
    assert_eq!(dry_unwrap["dry_run"], true);

    // Create disable-v2 kill-switch -> daemon MUST detect & auto-unwrap verbatim!
    fs::write(paths.disable_v2_path(), b"1").unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        let content = fs::read_to_string(&claude_json).unwrap();
        if content == original_claude {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        fs::read_to_string(&claude_json).unwrap(),
        original_claude,
        "disable-v2 kill-switch must auto-unwrap back to exact original JSON"
    );

    let snap2: FullSnapshotDto = serde_json::from_value(unwrap_ok(
        send_rpc(&daemon.socket_path, None, Command::GetSnapshot).await,
    ))
    .unwrap();
    assert!(snap2.v2_kill_switch_active);

    daemon.shutdown().await;
}

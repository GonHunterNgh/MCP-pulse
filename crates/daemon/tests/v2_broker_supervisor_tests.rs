use std::fs;
use std::io::{BufRead, BufReader as StdBufReader, Write as StdWrite};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command as StdCommand, Stdio};
use std::time::{Duration, Instant};

use mcp_pulse_core::macos::proc_collect::{
    collect_all_processes, is_pid_alive_non_zombie, kill_pgid_and_descendants,
};
use mcp_pulse_core::paths::AppPaths;
use mcp_pulse_core::storage::hmac::HmacKey;
use mcp_pulse_core::storage::state_db::StateDb;
use mcp_pulse_daemon::broker_supervisor::reap_stale_broker_epochs;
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

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn as_mut(&mut self) -> &mut Child {
        self.0.as_mut().expect("child guard active")
    }

    fn cleanup(&mut self) {
        if let Some(mut c) = self.0.take() {
            if let Ok(None) = c.try_wait() {
                let _ = c.kill();
            }
            let _ = c.wait();
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.cleanup();
    }
}

struct SignedTestCluster {
    daemon_child: Child,
    home: PathBuf,
    paths: AppPaths,
    socket_path: PathBuf,
    broker_bin: PathBuf,
    proxy_bin: PathBuf,
}

impl SignedTestCluster {
    async fn start(home: &Path, bin_dir: &Path) -> Self {
        fs::create_dir_all(bin_dir).unwrap();
        let src_daemon = PathBuf::from(env!("CARGO_BIN_EXE_mcp-pulsed"));
        let src_broker = sibling_workspace_bin("mcp-pulse-broker");
        let src_cli = sibling_workspace_bin("mcp-pulse");

        let daemon_bin = bin_dir.join("mcp-pulsed");
        let broker_bin = bin_dir.join("mcp-pulse-broker");
        let proxy_bin = bin_dir.join("mcp-pulse");

        fs::copy(&src_daemon, &daemon_bin).unwrap();
        fs::copy(&src_broker, &broker_bin).unwrap();
        fs::copy(&src_cli, &proxy_bin).unwrap();

        for (bin, ident) in [
            (&daemon_bin, "dev.mcppulse.daemon"),
            (&broker_bin, "dev.mcppulse.broker"),
            (&proxy_bin, "dev.mcppulse.cli"),
        ] {
            let status = StdCommand::new("/usr/bin/codesign")
                .args(["--force", "--sign", "-", "--identifier", ident])
                .arg(bin)
                .status()
                .expect("run codesign");
            assert!(
                status.success(),
                "codesign failed for {} ({ident})",
                bin.display()
            );
        }

        let paths = AppPaths::resolve_with_home(home).unwrap();
        let mut daemon_child = StdCommand::new(&daemon_bin)
            .args(["--home", &home.to_string_lossy()])
            .env("MCP_PULSE_HOME", home)
            .env("HOME", home)
            .env("MCP_PULSE_BROKER_BIN", &broker_bin)
            .env("MCP_PULSE_BIN", &proxy_bin)
            .env("MCP_PULSE_ALLOW_STUB_EXE", &proxy_bin)
            // Only relaxes pulse.sock for the unsigned cargo-test `send_rpc` runner;
            // broker_supervisor uses `clear_env: true`, so daemon<->broker and broker<->stub
            // still execute with strict peer code-signature verification.
            .env("MCP_PULSE_TEST_INSECURE_PEER", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn signed mcp-pulsed");

        let deadline = Instant::now() + Duration::from_secs(6);
        while Instant::now() < deadline {
            if UnixStream::connect(&paths.socket_path).await.is_ok() {
                return Self {
                    daemon_child,
                    home: home.to_path_buf(),
                    socket_path: paths.socket_path.clone(),
                    paths,
                    broker_bin,
                    proxy_bin,
                };
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
        let _ = daemon_child.kill();
        let _ = daemon_child.wait();
        reap_test_cluster_orphans(home, &paths);
        panic!(
            "timed out waiting for signed mcp-pulsed socket at {}",
            paths.socket_path.display()
        );
    }

    async fn shutdown(mut self) {
        unsafe {
            libc::kill(self.daemon_child.id() as libc::c_int, libc::SIGTERM);
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if let Ok(Some(_)) = self.daemon_child.try_wait() {
                reap_test_cluster_orphans(&self.home, &self.paths);
                return;
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
        let _ = self.daemon_child.kill();
        let _ = self.daemon_child.wait();
        reap_test_cluster_orphans(&self.home, &self.paths);
    }
}

fn reap_test_cluster_orphans(home: &Path, paths: &AppPaths) {
    let _ = reap_stale_broker_epochs(paths, None);
    let home_str = home.to_string_lossy();
    if let Ok(procs) = collect_all_processes() {
        for p in procs {
            let is_broker =
                p.exe_path.ends_with("/mcp-pulse-broker") || p.comm == "mcp-pulse-broker";
            if is_broker && p.args.iter().any(|a| a == home_str.as_ref()) {
                kill_pgid_and_descendants(p.pid);
            }
        }
    }
}

impl Drop for SignedTestCluster {
    fn drop(&mut self) {
        if let Ok(None) = self.daemon_child.try_wait() {
            unsafe {
                libc::kill(self.daemon_child.id() as libc::c_int, libc::SIGTERM);
            }
            let deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < deadline {
                if let Ok(Some(_)) = self.daemon_child.try_wait() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            if let Ok(None) = self.daemon_child.try_wait() {
                let _ = self.daemon_child.kill();
                let _ = self.daemon_child.wait();
            }
        }
        reap_test_cluster_orphans(&self.home, &self.paths);
    }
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
        print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"protocolVersion":"2025-03-26","capabilities":{"tools":{}},"serverInfo":{"name":"sup","version":"1.0"},"instructions":"supervised-instructions"}}), flush=True)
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
    let unrelated = StdCommand::new(&py)
        .args(["-c", "import time; time.sleep(30)"])
        .spawn()
        .unwrap();
    let unrelated_pid = unrelated.id();
    let mut unrelated = ChildGuard::new(unrelated);

    let daemon = SignedTestCluster::start(home, &home.join("bin")).await;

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

    // Spawn real zero-Tokio proxy stub under an authentic `codex` host process ancestor so strict
    // broker PPID provenance (`evaluate_nearest_host_ancestry(..., true)`) succeeds end-to-end.
    let fake_codex_host = home.join("bin/codex");
    fs::copy("/bin/bash", &fake_codex_host).expect("copy /bin/bash as mock codex host");
    fs::set_permissions(&fake_codex_host, fs::Permissions::from_mode(0o755)).unwrap();
    let cs_status = StdCommand::new("/usr/bin/codesign")
        .args(["--force", "--sign", "-", "--identifier", "com.openai.codex"])
        .arg(&fake_codex_host)
        .status()
        .expect("codesign fake codex host");
    assert!(cs_status.success());

    let mut stub = ChildGuard::new(
        StdCommand::new(&fake_codex_host)
            .args([
                "-c",
                "\"$@\"; rc=$?; echo -n ''; exit $rc",
                "_",
                &daemon.proxy_bin.to_string_lossy(),
                "proxy",
                "--server-id",
                &server_id,
                "--client",
                "codex",
            ])
            .env("MCP_PULSE_HOME", home)
            .env("HOME", home)
            .env("MCP_PULSE_BROKER_BIN", &daemon.broker_bin)
            .env_remove("MCP_PULSE_TEST_INSECURE_PEER")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut stub_stdin = stub.as_mut().stdin.take().unwrap();
    let stub_stdout = stub.as_mut().stdout.take().unwrap();
    let mut stub_stderr = stub.as_mut().stderr.take().unwrap();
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

    let init_line = match tokio::time::timeout(Duration::from_secs(5), line_rx.recv()).await {
        Ok(Some(l)) => l,
        Ok(None) => {
            use std::io::Read;
            let mut err_buf = String::new();
            let _ = stub_stderr.read_to_string(&mut err_buf);
            let exit = stub.as_mut().try_wait();
            panic!("stub stdout EOF early (exit={exit:?}, stderr={err_buf:?})");
        }
        Err(_) => {
            let plist = send_rpc(&daemon.socket_path, None, Command::ProxyList).await;
            let audit = send_rpc(&daemon.socket_path, None, Command::GetAudit { limit: 20 }).await;
            let mut logs_dump = String::new();
            if let Ok(ents) = fs::read_dir(&paths.logs_dir) {
                for ent in ents.flatten() {
                    if let Ok(txt) = fs::read_to_string(ent.path()) {
                        logs_dump.push_str(&format!("--- {} ---\n{txt}\n", ent.path().display()));
                    }
                }
            }
            let db_ro = StateDb::open_readonly(&paths.state_db_path).ok();
            let wrapped = db_ro.as_ref().and_then(|d| d.list_wrapped_servers().ok());
            let stub_meta = mcp_pulse_core::macos::proc_collect::collect_process_identity_with_meta(
                stub.as_mut().id(),
            );
            let stub_ppid_meta =
                stub_meta
                    .as_ref()
                    .ok()
                    .and_then(|o| o.as_ref())
                    .and_then(|(id, _, _)| {
                        mcp_pulse_core::macos::proc_collect::collect_process_identity_with_meta(
                            id.ppid,
                        )
                        .ok()
                        .flatten()
                    });
            panic!(
                "timeout waiting for init reply; stub_alive={:?}, stub_meta={stub_meta:?}, stub_ppid_meta={stub_ppid_meta:?}, broker_sock_exists={}, wrapped={wrapped:?}, proxy_list={plist:?}, audit={audit:?}\nlogs:\n{logs_dump}",
                stub.as_mut().try_wait(),
                paths.broker_socket_path.exists(),
            );
        }
    };
    let init_r: Value = serde_json::from_str(&init_line).unwrap();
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

    // Confirm ManifestCaptured persisted to StateDb AND manifest_cache/<server_id>.json,
    // AND passes SQLite v5 `get_manifest_v5(..., Some(&hmac_key))` preserving serverInfo & instructions!
    let manifest_deadline = Instant::now() + Duration::from_secs(3);
    let mut manifest_saved = false;
    let hmac_key = HmacKey::load_or_create(&paths.hmac_key_path).unwrap();
    while Instant::now() < manifest_deadline {
        if paths
            .manifest_cache_path(&server_id)
            .is_ok_and(|p| p.is_file())
        {
            let db = StateDb::open_readonly(&paths.state_db_path).unwrap();
            if let Some(m) = db.get_manifest(&server_id, None).unwrap() {
                if !m.cache_key_hmac.is_empty() {
                    let v5 = db
                        .get_manifest_v5(
                            &server_id,
                            &m.protocol_version,
                            &m.cache_key_hmac,
                            Some(hmac_key.as_bytes()),
                        )
                        .unwrap()
                        .expect("SQLite v5 manifest row_hmac must verify against hmac.key");
                    assert_eq!(
                        v5.server_info_json.as_deref(),
                        Some("{\"name\":\"sup\",\"version\":\"1.0\"}")
                    );
                    assert_eq!(v5.instructions.as_deref(), Some("supervised-instructions"));
                    manifest_saved = true;
                    break;
                }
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
        stub.as_mut().try_wait().unwrap().is_none(),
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
    let _ = stub.as_mut().wait();
    unrelated.cleanup();
    daemon.shutdown().await;
}

#[tokio::test]
async fn test_disable_v2_kill_switch_auto_unwraps_all_and_v2_dto_commands() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();
    let paths = AppPaths::resolve_with_home(home).unwrap();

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

    let daemon = SignedTestCluster::start(home, &home.join("bin")).await;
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
    // Use `isolate_per_cwd` so ProxyWake/ProxyRefresh/ProxySleep pre-warm lifecycle exercises cleanly.
    let wrap_res = unwrap_ok(
        send_rpc(
            &daemon.socket_path,
            Some("wrap-demo"),
            Command::WrapMcp {
                client: "claude_code".into(),
                server: "demo".into(),
                share_mode: Some("isolate_per_cwd".into()),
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

use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command as StdCommand, Stdio};
use std::time::{Duration, Instant};

use mcp_pulse_core::macos::foreground::ForegroundResult;
use mcp_pulse_core::paths::AppPaths;
use mcp_pulse_core::storage::hmac::HmacKey;
use mcp_pulse_core::storage::state_db::StateDb;
use mcp_pulse_daemon::engine_v2_3::SleepWakeTracker;
use mcp_pulse_daemon::startup::{acquire_and_bind, DaemonStartupError};
use mcp_pulse_daemon::{spawn_daemon_for_test, DaemonConfig};
use mcp_pulse_ipc::errors::ErrorCode;
use mcp_pulse_ipc::framing::{read_frame, write_frame};
use mcp_pulse_ipc::protocol::{
    CleanPlanDto, Command, FullSnapshotDto, HandshakeReply, RequestEnvelope, ResponseEnvelope,
    ResponsePayload, IPC_PROTOCOL_MAJOR, IPC_PROTOCOL_MINOR,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::net::UnixStream;
use uuid::Uuid;

fn daemon_bin() -> &'static str {
    env!("CARGO_BIN_EXE_mcp-pulsed")
}

fn test_daemon_cfg(home: &Path) -> DaemonConfig {
    let mut cfg = DaemonConfig::for_home(home);
    cfg.strict_peer_auth = false;
    cfg.enable_broker = false;
    cfg.enable_watcher = false;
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

fn unwrap_ok(resp: ResponseEnvelope) -> Value {
    match resp.payload {
        ResponsePayload::Ok(v) => v,
        ResponsePayload::Error(e) => panic!("unexpected RPC error: {:?}: {}", e.code, e.message),
    }
}

fn unwrap_err_code(resp: ResponseEnvelope) -> ErrorCode {
    match resp.payload {
        ResponsePayload::Error(e) => e.code,
        ResponsePayload::Ok(v) => panic!("expected RPC error, got Ok({v})"),
    }
}

fn run_sqlite3(db_path: &Path, sql: &str) {
    let out = StdCommand::new("/usr/bin/sqlite3")
        .arg(db_path)
        .arg(sql)
        .output()
        .expect("execute /usr/bin/sqlite3");
    assert!(
        out.status.success(),
        "sqlite3 failed ({}): {}",
        sql,
        String::from_utf8_lossy(&out.stderr)
    );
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

#[tokio::test]
async fn test_daemon_build_info_startup_quarantine_and_lock_symlink_g0_c4() {
    // 1. --build-info prints role=daemon JSON and exits 0.
    let build_out = StdCommand::new(daemon_bin())
        .arg("--build-info")
        .env_remove("HOME")
        .env_remove("MCP_PULSE_HOME")
        .output()
        .unwrap();
    assert!(build_out.status.success());
    let bjson: Value = serde_json::from_slice(&build_out.stdout).expect("valid build-info json");
    assert_eq!(bjson["role"], "daemon");
    assert!(bjson["version"].is_string());

    // 2. SchemaVersionTooNew quarantine writes 0600 `daemon-startup-error.json` AND exits 0
    //    so LaunchAgent KeepAlive={SuccessfulExit=false} does NOT crash-loop.
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();
    let paths = AppPaths::resolve_with_home(home).unwrap();
    {
        let _db = StateDb::open(&paths.state_db_path).unwrap();
    }
    run_sqlite3(&paths.state_db_path, "PRAGMA user_version = 999;");

    let quarantine_out = StdCommand::new(daemon_bin())
        .args(["--home", &home.to_string_lossy()])
        .env("MCP_PULSE_HOME", home)
        .env("HOME", home)
        .env("MCP_PULSE_TEST_INSECURE_PEER", "1")
        .output()
        .unwrap();
    assert!(
        quarantine_out.status.success(),
        "quarantined daemon MUST exit 0 (got {:?}): {}",
        quarantine_out.status.code(),
        String::from_utf8_lossy(&quarantine_out.stderr)
    );
    assert!(paths.startup_error_path.is_file());
    let err_mode = fs::metadata(&paths.startup_error_path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(err_mode, 0o600);
    let err_json: Value =
        serde_json::from_slice(&fs::read(&paths.startup_error_path).unwrap()).unwrap();
    assert_eq!(err_json["code"], "SCHEMA_VERSION_TOO_NEW");

    // 3. Symlink at daemon.lock MUST be rejected cleanly (`G0-C4`).
    let sym_tmp = TempDir::new().unwrap();
    let sym_paths = AppPaths::resolve_with_home(sym_tmp.path()).unwrap();
    fs::create_dir_all(sym_paths.lock_path.parent().unwrap()).unwrap();
    let decoy = sym_tmp.path().join("decoy.txt");
    fs::write(&decoy, b"decoy").unwrap();
    symlink(&decoy, &sym_paths.lock_path).unwrap();
    match acquire_and_bind(sym_tmp.path()) {
        Err(DaemonStartupError::Core(_)) => {}
        Ok(_) => panic!("daemon.lock symlink must be rejected"),
        Err(other) => panic!("expected symlink Core rejection, got {other:?}"),
    }

    // 4. Healthy startup unlinks stale `daemon-startup-error.json` & sets `v5_boot_verified = 1`.
    let healthy_tmp = TempDir::new().unwrap();
    let healthy_paths = AppPaths::resolve_with_home(healthy_tmp.path()).unwrap();
    fs::create_dir_all(healthy_paths.startup_error_path.parent().unwrap()).unwrap();
    fs::write(&healthy_paths.startup_error_path, br#"{"code":"STALE"}"#).unwrap();
    let daemon = spawn_daemon_for_test(test_daemon_cfg(healthy_tmp.path()))
        .await
        .unwrap();
    assert!(
        !healthy_paths.startup_error_path.exists(),
        "healthy startup must unlink stale daemon-startup-error.json"
    );
    daemon.shutdown().await;
    let db = StateDb::open_readonly(&healthy_paths.state_db_path).unwrap();
    assert_eq!(
        db.get_daemon_meta("v5_boot_verified").unwrap().as_deref(),
        Some("\"1\"")
    );
}

#[tokio::test]
async fn test_peer_caller_kind_g0_h7_heartbeat_new_h1_handshake_and_legacy_idempotency_new_h6() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();
    let paths = AppPaths::resolve_with_home(home).unwrap();
    fs::create_dir_all(paths.backups_dir.parent().unwrap()).unwrap();
    {
        let _db = StateDb::open(&paths.state_db_path).unwrap();
    }
    // Seed a pre-v5 `legacy_completed` entry directly in SQLite `idempotency_cache`.
    run_sqlite3(
        &paths.state_db_path,
        "INSERT INTO idempotency_cache(key, caller_identity, command_name, payload_sha256, status, response_json, redacted_summary_json, lease_boot_uuid, lease_expires_uptime_secs, created_at, expires_at)
         VALUES ('legacy-idem-1', NULL, NULL, NULL, 'legacy_completed', '{\"ok\":true}', '{\"command\":\"update_auto_reap\"}', NULL, NULL, 9999999999, 9999999999);",
    );

    let daemon = spawn_daemon_for_test(test_daemon_cfg(home)).await.unwrap();

    // 1. Handshake returns v2.3 protocol metadata + capabilities.
    let hs_val = unwrap_ok(
        send_rpc(
            &daemon.socket_path,
            None,
            Command::Handshake {
                client_major: IPC_PROTOCOL_MAJOR,
                client_minor: IPC_PROTOCOL_MINOR,
                client_version: "2.3.0".into(),
            },
        )
        .await,
    );
    let hs: HandshakeReply = serde_json::from_value(hs_val).unwrap();
    assert_eq!(hs.daemon_major, IPC_PROTOCOL_MAJOR);
    assert_eq!(hs.daemon_minor, IPC_PROTOCOL_MINOR);
    assert!(hs.capabilities.iter().any(|c| c == "auto_wrap_safe_mode"));

    // 2. Non-UI peer sending `Command::ForegroundHeartbeat` MUST be rejected (`NEW-H1`).
    let hb_resp = send_rpc(
        &daemon.socket_path,
        None,
        Command::ForegroundHeartbeat {
            bundle_id: "dev.mcppulse.app".into(),
            pid: std::process::id(),
            ts_unix_ms: 1_700_000_000_000,
        },
    )
    .await;
    assert_eq!(
        unwrap_err_code(hb_resp),
        ErrorCode::ErrForbiddenProtectedTarget
    );

    // 3. Mutating command records server-derived `caller_kind` (`"cli"`, `G0-H7`).
    let cursor_dir = home.join(".cursor");
    fs::create_dir_all(&cursor_dir).unwrap();
    fs::write(
        cursor_dir.join("mcp.json"),
        json!({
            "mcpServers": {
                "audit_srv": { "command": "/bin/cat", "args": [] }
            }
        })
        .to_string(),
    )
    .unwrap();
    let _ = unwrap_ok(
        send_rpc(
            &daemon.socket_path,
            Some("fresh-setmcp-1"),
            Command::SetMcp {
                client: "cursor".into(),
                server: "audit_srv".into(),
                enabled: false,
                dry_run: false,
            },
        )
        .await,
    );
    let audit_val =
        unwrap_ok(send_rpc(&daemon.socket_path, None, Command::GetAudit { limit: 10 }).await);
    let audit_arr = audit_val.as_array().unwrap();
    assert!(!audit_arr.is_empty());
    assert_eq!(audit_arr[0]["caller_kind"], "cli");

    // 4. `legacy_completed` idempotency key returns `ErrIdempotencyReconcileRequired` + `reconcile_summary` (`NEW-H6`).
    let legacy_resp = send_rpc(
        &daemon.socket_path,
        Some("legacy-idem-1"),
        Command::UpdateAutoReap {
            auto_clean_orphans: false,
            auto_idle_enabled: false,
            idle_minutes: 30,
            protected_apps: vec![],
        },
    )
    .await;
    match legacy_resp.payload {
        ResponsePayload::Error(api) => {
            assert_eq!(api.code, ErrorCode::ErrIdempotencyReconcileRequired);
            assert!(
                api.reconcile_summary.is_some(),
                "ERR_IDEMPOTENCY_RECONCILE_REQUIRED must carry reconcile_summary"
            );
        }
        other => panic!("expected ErrIdempotencyReconcileRequired, got {other:?}"),
    }

    // Reconcile the legacy key -> succeeds and binds/tombstones it so new call works cleanly.
    let rec_res = unwrap_ok(
        send_rpc(
            &daemon.socket_path,
            Some("reconcile-legacy-1"),
            Command::ReconcileLegacyIdempotency {
                key: "legacy-idem-1".into(),
                expected_state_hash: None,
            },
        )
        .await,
    );
    assert_eq!(rec_res["reconciled"], true);

    daemon.shutdown().await;
}

#[tokio::test]
async fn test_sleep_wake_grace_native_foreground_correlation_f04_and_no_vi_strings_f19() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();
    let paths = AppPaths::resolve_with_home(home).unwrap();

    // 1. SleepWakeTracker: gap jump >30s arms 120s post-wake grace and persists across reload.
    {
        let db = StateDb::open(&paths.state_db_path).unwrap();
        let mut tracker = SleepWakeTracker::load(&db);
        let boot = tracker.boot_uuid.clone();
        assert_eq!(
            tracker.observe_pair_values(
                &db,
                boot.clone(),
                1_000,
                1_000,
                1_700_000_000,
                1_700_000_000_000
            ),
            None
        );
        assert!(!tracker.is_post_wake_grace_active());
        // Simulate 45s sleep gap: mono advances +60 while uptime only advances +15!
        let armed = tracker.observe_pair_values(
            &db,
            boot.clone(),
            1_060,
            1_015,
            1_700_000_060,
            1_700_000_060_000,
        );
        assert_eq!(armed, Some(1_015 + 120));
        assert!(tracker.is_post_wake_grace_active());
        // Reload from DB preserves last_mono / last_uptime pair.
        let reloaded = SleepWakeTracker::load(&db);
        assert_eq!(reloaded.last_mono_secs, Some(1_060));
        assert_eq!(reloaded.last_uptime_secs, Some(1_015));
    }

    // 2. Spawn a real long-running MCP process configured in Antigravity (`~/.gemini/config/mcp_config.json`)
    //    with `.current_dir("/")` (`CwdState::Global`) so 3-layer correlation (`F-04`) merges it into the
    //    configured card instead of emitting a false `unmanaged` entry.
    let py = find_python3();
    let corr_script = home.join("mcp-server-corr.py");
    fs::write(&corr_script, "import time\ntime.sleep(30)\n").unwrap();
    fs::set_permissions(&corr_script, fs::Permissions::from_mode(0o755)).unwrap();

    let mut live_mcp = StdCommand::new(&py)
        .arg(&corr_script)
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn dummy live mcp process");
    let live_pid = live_mcp.id();

    let agy_dir = home.join(".gemini/config");
    fs::create_dir_all(&agy_dir).unwrap();
    fs::write(
        agy_dir.join("mcp_config.json"),
        json!({
            "mcpServers": {
                "corr_demo": {
                    "command": py,
                    "args": [corr_script],
                }
            }
        })
        .to_string(),
    )
    .unwrap();

    let mut cfg = test_daemon_cfg(home);
    // Native foreground fallback `F-07`: even with NO UI heartbeat, LockedOrOffConsole -> foreground_state_unknown == false!
    cfg.test_native_foreground_override = Some(ForegroundResult::LockedOrOffConsole);
    let daemon = spawn_daemon_for_test(cfg).await.unwrap();

    // Wait briefly for telemetry poll to classify live_mcp into `corr_demo`.
    let mut matched_snap: Option<FullSnapshotDto> = None;
    let mut last_mcps = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(6);
    while Instant::now() < deadline {
        let val = unwrap_ok(send_rpc(&daemon.socket_path, None, Command::GetSnapshot).await);
        let snap: FullSnapshotDto = serde_json::from_value(val).unwrap();
        last_mcps = snap.mcps.clone();
        let has_matched = snap.mcps.iter().any(|m| {
            m.client == "antigravity"
                && m.name == "corr_demo"
                && m.pid == Some(live_pid)
                && matches!(m.correlation_status.as_str(), "exact" | "strong")
        });
        if has_matched {
            matched_snap = Some(snap);
            break;
        }
        tokio::time::sleep(Duration::from_millis(120)).await;
    }

    let snap = matched_snap.unwrap_or_else(|| {
        let diag_proc = mcp_pulse_core::macos::proc_collect::collect_all_processes()
            .ok()
            .and_then(|ps| ps.into_iter().find(|p| p.pid == live_pid));
        panic!("configured running MCP (pid={live_pid}) must correlate cleanly into antigravity:corr_demo; diag_proc={diag_proc:?}; saw mcps={last_mcps:?}")
    });
    assert!(
        !snap.foreground_state_unknown,
        "native foreground fallback F-07 must prevent foreground_state_unknown=true"
    );
    // Zero false duplicate `unmanaged` entry for live_pid!
    assert!(
        !snap
            .mcps
            .iter()
            .any(|m| m.client == "unmanaged" && m.pid == Some(live_pid)),
        "correlated process PID {live_pid} must NOT double-appear as unmanaged"
    );

    // `F-19`: verify structured DTO fields / system_group_kind / restart_action_kind / descriptions contain NO hardcoded Vietnamese UI strings.
    for app in &snap.apps {
        if let Some(ref kind) = app.system_group_kind {
            assert!(
                !kind.contains("Hệ thống") && !kind.contains("Cấu hình"),
                "unexpected Vietnamese system_group_kind: {kind}"
            );
        }
    }
    for m in &snap.mcps {
        assert!(
            !m.description_en.contains("Hệ thống") && !m.description_en.contains("Cấu hình"),
            "unexpected Vietnamese in description_en: {}",
            m.description_en
        );
        assert!(
            !m.restart_action_kind.contains(' '),
            "restart_action_kind must be machine code, got {}",
            m.restart_action_kind
        );
    }

    let _ = live_mcp.kill();
    let _ = live_mcp.wait();
    daemon.shutdown().await;
}

#[tokio::test]
async fn test_safe_unwrap_order_new_03_kill_switch_busy_tx_new_12_and_clean_plan_hash() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();
    let paths = AppPaths::resolve_with_home(home).unwrap();

    // Seed `~/.claude.json` & `~/.cursor/` for Sync + Cascade Unwrap (`NEW-03`) + busy-TX Kill-Switch (`NEW-12`).
    let claude_json = home.join(".claude.json");
    let orig_claude = json!({
        "mcpServers": {
            "stateless_srv": {
                "command": "/bin/cat",
                "args": ["--stdio"]
            },
            "toggle_srv": {
                "command": "/bin/cat",
                "args": ["--stdio"]
            }
        }
    })
    .to_string();
    fs::write(&claude_json, &orig_claude).unwrap();
    let cursor_dir = home.join(".cursor");
    fs::create_dir_all(&cursor_dir).unwrap();
    let cursor_json = cursor_dir.join("mcp.json");
    fs::write(&cursor_json, r#"{"mcpServers":{}}"#).unwrap();

    let mut cfg = test_daemon_cfg(home);
    cfg.test_tx_delay = Some(Duration::from_millis(350));
    let daemon = spawn_daemon_for_test(cfg).await.unwrap();

    // 1. Wrap `claude_code:stateless_srv` and sync to `cursor` -> creates `synced_links`.
    let w = unwrap_ok(
        send_rpc(
            &daemon.socket_path,
            Some("wrap-s1"),
            Command::WrapMcp {
                client: "claude_code".into(),
                server: "stateless_srv".into(),
                share_mode: Some("lazy_only".into()),
                dry_run: false,
            },
        )
        .await,
    );
    assert_eq!(w["wrapped"], true);

    let s = unwrap_ok(
        send_rpc(
            &daemon.socket_path,
            Some("sync-s1"),
            Command::SyncServerToClients {
                source_client: "claude_code".into(),
                source_server: "stateless_srv".into(),
                target_clients: vec!["cursor".into()],
                conflict_policy: "skip".into(),
                allow_stateful_sync: false,
                dry_run: false,
            },
        )
        .await,
    );
    assert_eq!(s["synced"].as_array().unwrap().len(), 1);
    assert!(fs::read_to_string(&cursor_json)
        .unwrap()
        .contains("stateless_srv"));

    // Corrupt `~/.claude.json` to invalid JSON so source unwrap fails -> synced_links MUST survive (`NEW-03`)!
    let wrapped_claude_bak = fs::read_to_string(&claude_json).unwrap();
    fs::write(&claude_json, b"{broken json").unwrap();
    let unwrap_fail = send_rpc(
        &daemon.socket_path,
        Some("unwrap-fail-1"),
        Command::UnwrapMcp {
            client: "claude_code".into(),
            server: "stateless_srv".into(),
            dry_run: false,
            cascade_links: true,
        },
    )
    .await;
    assert!(matches!(unwrap_fail.payload, ResponsePayload::Error(_)));
    let db_mid = StateDb::open_readonly(&paths.state_db_path).unwrap();
    assert_eq!(
        db_mid.list_synced_links().unwrap().len(),
        1,
        "NEW-03: synced_links must NOT be deleted when source unwrap fails"
    );
    assert!(fs::read_to_string(&cursor_json)
        .unwrap()
        .contains("stateless_srv"));

    // Restore valid wrapped `~/.claude.json` -> `UnwrapMcp(cascade_links: true)` succeeds cleanly AND removes synced link AFTER source restore!
    fs::write(&claude_json, wrapped_claude_bak).unwrap();
    let unwrap_ok_val = unwrap_ok(
        send_rpc(
            &daemon.socket_path,
            Some("unwrap-ok-1"),
            Command::UnwrapMcp {
                client: "claude_code".into(),
                server: "stateless_srv".into(),
                dry_run: false,
                cascade_links: true,
            },
        )
        .await,
    );
    assert_eq!(unwrap_ok_val["unwrapped"], true);
    assert!(!fs::read_to_string(&cursor_json)
        .unwrap()
        .contains("stateless_srv"));

    // 2. Clean `plan_hash` mismatch protection -> dry_run produces hash, wrong plan_hash returns ERR_PLAN_MISMATCH.
    let plan_val = unwrap_ok(
        send_rpc(
            &daemon.socket_path,
            None,
            Command::Clean {
                orphans: true,
                idle: false,
                dry_run: true,
                apply: false,
                plan_hash: None,
            },
        )
        .await,
    );
    let plan: CleanPlanDto = serde_json::from_value(plan_val).unwrap();
    assert!(plan.plan_hash.is_some());

    let bad_apply = send_rpc(
        &daemon.socket_path,
        Some("clean-bad-hash"),
        Command::Clean {
            orphans: true,
            idle: false,
            dry_run: false,
            apply: true,
            plan_hash: Some("00000000wronghash".into()),
        },
    )
    .await;
    assert_eq!(unwrap_err_code(bad_apply), ErrorCode::ErrPlanMismatch);

    // 3. `activate_kill_switch` under busy TX (`NEW-12`):
    //    Re-wrap `stateless_srv`, start slow `SetMcp` TX (holding tx for 350ms), immediately send `kill_switch: true`.
    let _ = unwrap_ok(
        send_rpc(
            &daemon.socket_path,
            Some("wrap-s2"),
            Command::WrapMcp {
                client: "claude_code".into(),
                server: "stateless_srv".into(),
                share_mode: Some("lazy_only".into()),
                dry_run: false,
            },
        )
        .await,
    );
    let sock_c = daemon.socket_path.clone();
    let slow_tx = tokio::spawn(async move {
        send_rpc(
            &sock_c,
            Some("slow-disable-1"),
            Command::SetMcp {
                client: "claude_code".into(),
                server: "toggle_srv".into(),
                enabled: false,
                dry_run: false,
            },
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(60)).await;
    let ks_res = unwrap_ok(
        send_rpc(
            &daemon.socket_path,
            Some("ks-busy-1"),
            Command::UpdateLazyProxyConfig {
                idle_minutes: 10,
                kill_switch: true,
            },
        )
        .await,
    );
    assert_eq!(ks_res["kill_switch"], true);
    assert!(
        paths.disable_v2_path().exists(),
        "NEW-12: kill_switch must write disable-v2 immediately even when another TX is active"
    );
    let _ = slow_tx.await.unwrap();

    // Wait for queued unwrap reconciliation to finish auto-unwrapping `stateless_srv`.
    let dl = Instant::now() + Duration::from_secs(4);
    while Instant::now() < dl {
        let db = StateDb::open_readonly(&paths.state_db_path).unwrap();
        if db.list_wrapped_servers().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let db_end = StateDb::open_readonly(&paths.state_db_path).unwrap();
    assert!(
        db_end.list_wrapped_servers().unwrap().is_empty(),
        "NEW-12: queued kill-switch unwrap must complete after busy TX"
    );

    daemon.shutdown().await;
}

#[tokio::test]
async fn test_auto_wrap_safe_mode_review_cas_pause_24h_reresolve_path_and_undo_audit() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();
    let paths = AppPaths::resolve_with_home(home).unwrap();

    // Create standalone Mach-O binary copy (safe binary) + Python script (goes to Review Queue).
    let bin_dir = home.join("safe_bins");
    fs::create_dir_all(&bin_dir).unwrap();
    let safe_macho = bin_dir.join("safe-mcp");
    fs::copy("/bin/cat", &safe_macho).unwrap();
    fs::set_permissions(&safe_macho, fs::Permissions::from_mode(0o755)).unwrap();

    let script_path = home.join("custom_script.py");
    fs::write(&script_path, "print('hello')\n").unwrap();

    let cursor_dir = home.join(".cursor");
    fs::create_dir_all(&cursor_dir).unwrap();
    let cursor_json = cursor_dir.join("mcp.json");
    fs::write(&cursor_json, r#"{"mcpServers":{}}"#).unwrap();

    let mut cfg = test_daemon_cfg(home);
    cfg.enable_watcher = true;
    cfg.test_auto_wrap_debounce = Duration::from_millis(80);
    cfg.proxy_bin = Some(PathBuf::from("/usr/bin/true"));
    let daemon = spawn_daemon_for_test(cfg).await.unwrap();

    // 1. Enable Auto-Wrap for `cursor` (off by default!).
    let aw_off = unwrap_ok(send_rpc(&daemon.socket_path, None, Command::GetSnapshot).await);
    let snap0: FullSnapshotDto = serde_json::from_value(aw_off).unwrap();
    assert!(snap0
        .auto_wrap
        .as_ref()
        .unwrap()
        .clients
        .iter()
        .all(|c| !c.enabled));

    let _ = unwrap_ok(
        send_rpc(
            &daemon.socket_path,
            Some("aw-enable-cursor"),
            Command::UpdateAutoWrapPolicy {
                client: "cursor".into(),
                enabled: true,
                reset_circuit_breaker: false,
                clear_opt_out_instance_key: None,
                idempotency_key: Some("aw-enable-cursor".into()),
            },
        )
        .await,
    );

    // Write Cursor config containing BOTH:
    // - `macho_safe`: standalone Mach-O + allowlisted flag `--stdio` + Tier-1 env `NODE_ENV=production`
    // - `script_risky`: Python script + secret env `API_KEY=supersecretvalue` -> MUST route to Review Queue (NEVER auto-wrapped, secret NEVER leaked!)
    fs::write(
        &cursor_json,
        json!({
            "mcpServers": {
                "macho_safe": {
                    "command": safe_macho,
                    "args": ["--stdio"],
                    "env": { "NODE_ENV": "production" }
                },
                "script_risky": {
                    "command": find_python3(),
                    "args": [script_path],
                    "env": { "API_KEY": "supersecretvalue" }
                }
            }
        })
        .to_string(),
    )
    .unwrap();

    // Wait for watcher + 80ms debounce + auto-wrap pass.
    let mut review_item = None;
    let dl = Instant::now() + Duration::from_secs(8);
    while Instant::now() < dl {
        let val = unwrap_ok(send_rpc(&daemon.socket_path, None, Command::GetSnapshot).await);
        let snap: FullSnapshotDto = serde_json::from_value(val).unwrap();
        let db = StateDb::open_readonly(&paths.state_db_path).unwrap();
        let wrapped = db.list_wrapped_servers().unwrap();
        let safe_wrapped = wrapped
            .iter()
            .find(|w| w.client.slug() == "cursor" && w.server_name == "macho_safe");
        if let Some(sw) = safe_wrapped {
            assert_eq!(
                sw.share_mode, "LAZY_ONLY_NO_SHARE",
                "Auto-Wrap MUST only wrap into LAZY_ONLY_NO_SHARE, never shared"
            );
            if let Some(rq) = snap
                .review_queue
                .iter()
                .find(|r| r.client == "cursor" && r.server_name == "script_risky")
            {
                review_item = Some(rq.clone());
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
    }

    let rq = review_item.expect("safe Mach-O auto-wrapped and risky script queued for review");
    let rq_str = serde_json::to_string(&rq).unwrap();
    assert!(
        !rq_str.contains("supersecretvalue"),
        "Review Queue DTO must NEVER expose raw secret env value: {rq_str}"
    );
    assert!(rq.redacted_env_keys.contains(&"API_KEY".to_string()));

    // Verify `auto_wrap` audit record emitted for `macho_safe`.
    let audit_val =
        unwrap_ok(send_rpc(&daemon.socket_path, None, Command::GetAudit { limit: 10 }).await);
    assert!(audit_val
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["caller_kind"] == "auto_wrap"));

    // 2. `ResolveReviewItem`: mismatched CAS HMAC fails; valid HMAC rejects with permanent opt-out.
    let bad_cas = send_rpc(
        &daemon.socket_path,
        Some("rq-bad-hmac"),
        Command::ResolveReviewItem {
            instance_key: rq.instance_key.clone(),
            approve: true,
            expected_config_hmac: "wrong-hmac".into(),
            idempotency_key: Some("rq-bad-hmac".into()),
        },
    )
    .await;
    assert_eq!(unwrap_err_code(bad_cas), ErrorCode::ErrCasMismatch);

    let rej_ok = unwrap_ok(
        send_rpc(
            &daemon.socket_path,
            Some("rq-reject-1"),
            Command::ResolveReviewItem {
                instance_key: rq.instance_key.clone(),
                approve: false,
                expected_config_hmac: rq.config_hmac.clone(),
                idempotency_key: Some("rq-reject-1".into()),
            },
        )
        .await,
    );
    assert_eq!(rej_ok["resolved"], true);
    assert_eq!(rej_ok["approved"], false);

    // Clear opt-out & test `ReResolveWrappedBinary`, `SetServerAutoSleepEligible`, `RefreshPathSnapshot`.
    let _ = unwrap_ok(
        send_rpc(
            &daemon.socket_path,
            Some("aw-clear-optout"),
            Command::UpdateAutoWrapPolicy {
                client: "cursor".into(),
                enabled: false,
                reset_circuit_breaker: true,
                clear_opt_out_instance_key: Some(rq.instance_key.clone()),
                idempotency_key: Some("aw-clear-optout".into()),
            },
        )
        .await,
    );

    let re_res = unwrap_ok(
        send_rpc(
            &daemon.socket_path,
            Some("reresolve-1"),
            Command::ReResolveWrappedBinary {
                client: "cursor".into(),
                server_name: "macho_safe".into(),
                idempotency_key: Some("reresolve-1".into()),
            },
        )
        .await,
    );
    assert_eq!(re_res["re_resolved"], true);

    let as_res = unwrap_ok(
        send_rpc(
            &daemon.socket_path,
            Some("autosleep-1"),
            Command::SetServerAutoSleepEligible {
                client: "cursor".into(),
                server_name: "macho_safe".into(),
                eligible: false,
                idempotency_key: Some("autosleep-1".into()),
            },
        )
        .await,
    );
    assert_eq!(as_res["auto_sleep_eligible"], false);
    let db_check = StateDb::open_readonly(&paths.state_db_path).unwrap();
    let wrapped_rec = db_check
        .get_wrapped_server_by_client_server(mcp_pulse_core::config::ClientId::Cursor, "macho_safe")
        .unwrap()
        .unwrap();
    assert_eq!(wrapped_rec.auto_sleep_eligible, Some(false));
    drop(db_check);

    let path_res = unwrap_ok(
        send_rpc(
            &daemon.socket_path,
            Some("refresh-path-1"),
            Command::RefreshPathSnapshot {
                probe_shell: false,
                confirm_entries: Some(vec!["/usr/bin".into(), "/bin".into()]),
                idempotency_key: Some("refresh-path-1".into()),
            },
        )
        .await,
    );
    assert_eq!(path_res["source"], "user_confirmed");

    // 3. `UndoAuditEntry`: toggle a standalone server off, verify `undoable` + CAS mismatch -> ERR_CONFIG_CONFLICT + real Undo restores it!
    fs::write(
        &cursor_json,
        json!({
            "mcpServers": {
                "undo_srv": { "command": "/bin/cat", "args": [] }
            }
        })
        .to_string(),
    )
    .unwrap();
    let dis_res = unwrap_ok(
        send_rpc(
            &daemon.socket_path,
            Some("dis-undo-srv"),
            Command::SetMcp {
                client: "cursor".into(),
                server: "undo_srv".into(),
                enabled: false,
                dry_run: false,
            },
        )
        .await,
    );
    let tx_id = dis_res["tx_id"].as_str().unwrap().to_string();
    let sha_after = hex::encode(Sha256::digest(fs::read(&cursor_json).unwrap()));

    let bad_undo = send_rpc(
        &daemon.socket_path,
        Some("undo-bad-cas"),
        Command::UndoAuditEntry {
            tx_id: tx_id.clone(),
            expected_sha256: Some("wrongsha256".into()),
            dry_run: false,
        },
    )
    .await;
    assert_eq!(unwrap_err_code(bad_undo), ErrorCode::ErrConfigConflict);

    let undo_ok = unwrap_ok(
        send_rpc(
            &daemon.socket_path,
            Some("undo-good"),
            Command::UndoAuditEntry {
                tx_id,
                expected_sha256: Some(sha_after),
                dry_run: false,
            },
        )
        .await,
    );
    assert_eq!(undo_ok["enabled"], true);
    assert!(fs::read_to_string(&cursor_json)
        .unwrap()
        .contains("undo_srv"));

    // 4. `PauseAutoWrap24h` survives daemon restart cleanly (`daemon_meta`).
    let _ = unwrap_ok(
        send_rpc(
            &daemon.socket_path,
            Some("pause-24h"),
            Command::PauseAutoWrap24h {
                client: None,
                resume: false,
                idempotency_key: Some("pause-24h".into()),
            },
        )
        .await,
    );
    daemon.shutdown().await;

    let daemon2 = spawn_daemon_for_test(test_daemon_cfg(home)).await.unwrap();
    let snap2: FullSnapshotDto = serde_json::from_value(unwrap_ok(
        send_rpc(&daemon2.socket_path, None, Command::GetSnapshot).await,
    ))
    .unwrap();
    assert!(
        snap2
            .auto_wrap
            .as_ref()
            .and_then(|a| a.global_paused_until_wall_unix)
            .is_some(),
        "PauseAutoWrap24h must survive daemon restart via daemon_meta"
    );

    let _ = HmacKey::load_or_create(&paths.hmac_key_path).unwrap();
    daemon2.shutdown().await;
}

#[test]
fn test_sleep_wake_tracker_throttles_db_writes_to_60s_while_detecting_wake_instantly() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::resolve_with_home(tmp.path()).unwrap();
    let db = StateDb::open(&paths.state_db_path).unwrap();

    let mut tracker = SleepWakeTracker::load(&db);
    let boot = tracker.boot_uuid.clone();

    // Initial observation persists immediately.
    assert_eq!(
        tracker.observe_pair_values(
            &db,
            boot.clone(),
            1_000,
            1_000,
            1_700_000_000,
            1_700_000_000_000
        ),
        None
    );
    let r1 = SleepWakeTracker::load(&db);
    assert_eq!(r1.last_mono_secs, Some(1_000));
    assert_eq!(r1.last_uptime_secs, Some(1_000));

    // Normal ticks <60s later update in-memory state WITHOUT writing SQLite.
    for delta in [2u64, 20, 58] {
        assert_eq!(
            tracker.observe_pair_values(
                &db,
                boot.clone(),
                1_000 + delta,
                1_000 + delta,
                1_700_000_000 + delta as i64,
                1_700_000_000_000 + delta * 1_000,
            ),
            None
        );
        assert_eq!(tracker.last_mono_secs, Some(1_000 + delta));
        assert_eq!(tracker.last_uptime_secs, Some(1_000 + delta));
        let persisted = SleepWakeTracker::load(&db);
        assert_eq!(
            persisted.last_mono_secs,
            Some(1_000),
            "DB must not be rewritten before 60s throttle elapses (delta={delta})"
        );
    }

    // At >=60s elapsed, DB persists the fresh pair.
    assert_eq!(
        tracker.observe_pair_values(
            &db,
            boot.clone(),
            1_060,
            1_060,
            1_700_000_060,
            1_700_000_060_000
        ),
        None
    );
    let r2 = SleepWakeTracker::load(&db);
    assert_eq!(r2.last_mono_secs, Some(1_060));
    assert_eq!(r2.last_uptime_secs, Some(1_060));

    // Sleep-wake clock jump (>30s gap) detected even when <60s mono elapsed since last DB persist:
    // mono advances +50s (1060 -> 1110) while uptime advances +10s (1060 -> 1070) => 40s sleep gap!
    let armed = tracker.observe_pair_values(
        &db,
        boot.clone(),
        1_110,
        1_070,
        1_700_000_110,
        1_700_000_110_000,
    );
    assert_eq!(armed, Some(1_070 + 120));
    assert!(tracker.is_post_wake_grace_active());
    let r3 = SleepWakeTracker::load(&db);
    assert_eq!(
        r3.last_mono_secs,
        Some(1_110),
        "sleep-wake jump must persist immediately despite <60s since last DB write"
    );
    assert_eq!(r3.last_uptime_secs, Some(1_070));
}

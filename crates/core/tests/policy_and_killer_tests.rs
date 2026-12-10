use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use mcp_pulse_core::macos::proc_collect::{hash_args, verify_pid_identity, ProcessIdentity};
use mcp_pulse_core::policy::circuit_breaker::{BreakerState, CircuitBreaker};
use mcp_pulse_core::policy::denylist::{CallerKind, KillTarget, PolicyEngine};
use mcp_pulse_core::policy::killer::{execute_leaf_first_kill, KillPidOutcome};
use mcp_pulse_core::policy::profiles::ProfileStore;
use mcp_pulse_core::CoreError;
use tempfile::TempDir;
use uuid::Uuid;

fn dummy_target(
    pid: u32,
    start_abstime: u64,
    exe_path: &str,
    comm: &str,
    args: Vec<&str>,
) -> KillTarget {
    let args_vec: Vec<String> = args.into_iter().map(String::from).collect();
    let identity = ProcessIdentity {
        pid,
        ppid: 1,
        pgid: pid,
        uid: unsafe { libc::getuid() },
        start_abstime,
        exe_path: exe_path.to_string(),
        args_sha256: hash_args(&args_vec),
    };
    KillTarget::from_identity(identity, comm, args_vec)
}

#[test]
fn test_hard_denylist_blocks_cli_and_reaper_unconditionally() {
    let mut engine = PolicyEngine::new();
    let cli = CallerKind::CliOrAgent {
        peer_pid: 9999,
        peer_exe: Some("/usr/local/bin/opencode".into()),
    };
    let reaper = CallerKind::AutoReaper;

    let protected_targets = [
        dummy_target(1, 1, "/sbin/launchd", "launchd", vec!["/sbin/launchd"]),
        dummy_target(200, 100, "", "kernel_task", vec![]),
        dummy_target(
            201,
            101,
            "/System/Library/PrivateFrameworks/SkyLight.framework/Resources/WindowServer",
            "WindowServer",
            vec![],
        ),
        dummy_target(
            202,
            102,
            "/System/Library/CoreServices/loginwindow.app/Contents/MacOS/loginwindow",
            "loginwindow",
            vec![],
        ),
        dummy_target(
            203,
            103,
            "/opt/homebrew/bin/opencode-cli",
            "opencode-cli",
            vec!["opencode-cli", "serve", "--port", "4096"],
        ),
        dummy_target(
            204,
            104,
            "/Applications/Antigravity.app/Contents/Frameworks/Antigravity Helper (Renderer).app/Contents/MacOS/Antigravity Helper (Renderer)",
            "Antigravity Helper",
            vec![],
        ),
        dummy_target(
            205,
            105,
            "/Applications/OpenCode.app/Contents/MacOS/OpenCode",
            "OpenCode",
            vec![],
        ),
        dummy_target(
            206,
            106,
            "/Applications/Claude.app/Contents/MacOS/Claude",
            "Claude",
            vec![],
        ),
        dummy_target(
            207,
            107,
            "/Applications/Codex.app/Contents/MacOS/Codex",
            "Codex",
            vec![],
        ),
        dummy_target(
            208,
            108,
            "/Users/someone/.local/bin/mcp-pulsed",
            "mcp-pulsed",
            vec![],
        ),
        dummy_target(
            209,
            109,
            "/Users/someone/Applications/MCPPulse.app/Contents/MacOS/MCPPulse",
            "MCPPulse",
            vec![],
        ),
    ];

    for target in &protected_targets {
        let err_cli = engine
            .check_kill_allowed(target, &cli, None)
            .expect_err("CLI must never kill protected target");
        assert!(
            matches!(err_cli, CoreError::ForbiddenProtectedTarget(_)),
            "expected ForbiddenProtectedTarget for {}, got {err_cli:?}",
            target.comm
        );

        let err_reaper = engine
            .check_kill_allowed(target, &reaper, None)
            .expect_err("AutoReaper must never kill protected target");
        assert!(
            matches!(err_reaper, CoreError::ForbiddenProtectedTarget(_)),
            "expected ForbiddenProtectedTarget for {}, got {err_reaper:?}",
            target.comm
        );
    }

    // Non-UI callers cannot mint UI confirmation nonces either.
    let err_mint = engine
        .mint_ui_confirm_nonce(203, 103, "kill_protected", &cli)
        .expect_err("CLI must not mint UI confirm nonce");
    assert!(matches!(err_mint, CoreError::ForbiddenProtectedTarget(_)));

    // Normal unprotected MCP process IS allowed for CLI/Reaper.
    let normal_mcp = dummy_target(
        5555,
        8888,
        "/opt/homebrew/bin/node",
        "node",
        vec!["node", "/path/to/context7-mcp/index.js"],
    );
    assert!(engine.check_kill_allowed(&normal_mcp, &cli, None).is_ok());
    assert!(engine
        .check_kill_allowed(&normal_mcp, &reaper, None)
        .is_ok());
}

#[test]
fn test_ui_confirm_nonce_single_use_target_bound_and_ttl() {
    let mut engine = PolicyEngine::new();
    let ui_session_1 = CallerKind::UiSession {
        session_id: Uuid::new_v4(),
        bundle_id: "dev.mcppulse.app".into(),
    };
    let ui_session_2 = CallerKind::UiSession {
        session_id: Uuid::new_v4(),
        bundle_id: "dev.mcppulse.app".into(),
    };

    let opencode_serve = dummy_target(
        4001,
        90001,
        "/opt/homebrew/bin/opencode-cli",
        "opencode-cli",
        vec!["opencode-cli", "serve"],
    );
    let other_pid_target = dummy_target(
        4002,
        90002,
        "/opt/homebrew/bin/opencode-cli",
        "opencode-cli",
        vec!["opencode-cli", "serve"],
    );

    // Without nonce, even verified UI cannot kill protected AI host.
    let no_nonce = engine
        .check_kill_allowed_at(&opencode_serve, &ui_session_1, None, 1_000)
        .expect_err("UI without nonce must fail");
    assert!(matches!(no_nonce, CoreError::ForbiddenProtectedTarget(_)));

    // Mint 128-bit hex nonce at t = 1_000.
    let minted = engine
        .mint_ui_confirm_nonce_at(4001, 90001, "kill_protected", &ui_session_1, 1_000)
        .expect("verified UI should mint nonce");
    assert_eq!(minted.nonce.len(), 32);
    assert!(minted.nonce.bytes().all(|b| b.is_ascii_hexdigit()));

    // Wrong PID must fail and NOT consume valid nonce.
    let wrong_pid = engine
        .check_kill_allowed_at(&other_pid_target, &ui_session_1, Some(&minted.nonce), 1_010)
        .expect_err("nonce bound to PID 4001 must fail for PID 4002");
    assert!(matches!(wrong_pid, CoreError::ForbiddenProtectedTarget(_)));

    // Wrong UI session must fail and NOT consume valid nonce.
    let wrong_session = engine
        .check_kill_allowed_at(&opencode_serve, &ui_session_2, Some(&minted.nonce), 1_010)
        .expect_err("nonce bound to ui_session_1 must fail for ui_session_2");
    assert!(matches!(
        wrong_session,
        CoreError::ForbiddenProtectedTarget(_)
    ));

    // Exact match within 60s succeeds ONCE.
    assert!(engine
        .check_kill_allowed_at(&opencode_serve, &ui_session_1, Some(&minted.nonce), 1_059)
        .is_ok());

    // Replay of same nonce fails!
    let replay = engine
        .check_kill_allowed_at(&opencode_serve, &ui_session_1, Some(&minted.nonce), 1_059)
        .expect_err("replayed nonce must fail");
    assert!(matches!(replay, CoreError::ForbiddenProtectedTarget(_)));

    // Expired nonce (>60s) specifically returns NonceExpired!
    let expiring = engine
        .mint_ui_confirm_nonce_at(4001, 90001, "kill_protected", &ui_session_1, 2_000)
        .unwrap();
    let expired_err = engine
        .check_kill_allowed_at(&opencode_serve, &ui_session_1, Some(&expiring.nonce), 2_061)
        .expect_err("expired nonce must fail");
    assert!(
        matches!(expired_err, CoreError::NonceExpired),
        "expected CoreError::NonceExpired, got {expired_err:?}"
    );

    // Absolute system/self targets (launchd, kernel_task, mcp-pulsed) are NEVER killable even by UI.
    let launchd = dummy_target(1, 1, "/sbin/launchd", "launchd", vec![]);
    assert!(matches!(
        engine.check_kill_allowed_at(&launchd, &ui_session_1, None, 3_000),
        Err(CoreError::ForbiddenProtectedTarget(_))
    ));
    assert!(matches!(
        engine.mint_ui_confirm_nonce_at(1, 1, "kill_protected", &ui_session_1, 3_000),
        Err(CoreError::ForbiddenProtectedTarget(_))
    ));
    let mcp_pulsed = dummy_target(888, 1234, "/usr/local/bin/mcp-pulsed", "mcp-pulsed", vec![]);
    let dummy_nonce = engine
        .mint_ui_confirm_nonce_at(888, 1234, "kill_protected", &ui_session_1, 3_000)
        .unwrap();
    assert!(matches!(
        engine.check_kill_allowed_at(&mcp_pulsed, &ui_session_1, Some(&dummy_nonce.nonce), 3_001),
        Err(CoreError::ForbiddenProtectedTarget(_))
    ));
}

#[test]
fn test_circuit_breaker_trips_on_fourth_kill_in_ten_minutes() {
    let mut breaker = CircuitBreaker::new();
    let key = "antigravity:context7";

    assert_eq!(
        breaker.record_kill_at(key, 1_000),
        BreakerState::Closed { recent_kills: 1 }
    );
    assert!(!breaker.is_locked(key));
    assert_eq!(
        breaker.record_kill_at(key, 1_100),
        BreakerState::Closed { recent_kills: 2 }
    );
    assert_eq!(
        breaker.record_kill_at(key, 1_200),
        BreakerState::Closed { recent_kills: 3 }
    );
    assert!(!breaker.is_locked(key));

    // 4th kill within 10 minutes (600s) trips breaker into LockedHostManaged.
    assert_eq!(
        breaker.record_kill_at(key, 1_300),
        BreakerState::LockedHostManaged
    );
    assert!(breaker.is_locked(key));

    // Stays locked even hours later until manually reset.
    assert_eq!(
        breaker.state_at(key, 10_000),
        BreakerState::LockedHostManaged
    );
    breaker.reset(key);
    assert!(!breaker.is_locked(key));
    assert_eq!(
        breaker.state_at(key, 10_000),
        BreakerState::Closed { recent_kills: 0 }
    );

    // Kills spaced > 10 minutes apart do not trip.
    let key2 = "codex:codegraph";
    assert_eq!(
        breaker.record_kill_at(key2, 100),
        BreakerState::Closed { recent_kills: 1 }
    );
    assert_eq!(
        breaker.record_kill_at(key2, 200),
        BreakerState::Closed { recent_kills: 2 }
    );
    assert_eq!(
        breaker.record_kill_at(key2, 300),
        BreakerState::Closed { recent_kills: 3 }
    );
    assert_eq!(
        breaker.record_kill_at(key2, 701),
        BreakerState::Closed { recent_kills: 3 }
    );
}

#[test]
fn test_live_subprocess_leaf_first_kill_dry_run_and_pid_reused_guard() {
    // Spawn a real parent shell (`/bin/sh -c "/bin/sleep 30 & echo $!; read _"`) creating a parent + child tree.
    let mut parent_child = Command::new("/bin/sh")
        .args(["-c", "/bin/sleep 30 & echo $!; read _"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn /bin/sh tree");

    use std::io::BufRead;
    let stdout = parent_child.stdout.take().unwrap();
    let mut reader = std::io::BufReader::new(stdout);
    let mut child_pid_line = String::new();
    reader
        .read_line(&mut child_pid_line)
        .expect("read child sleep pid");
    let leaf_pid: u32 = child_pid_line.trim().parse().expect("parse leaf sleep pid");
    let root_pid = parent_child.id();

    thread::sleep(Duration::from_millis(50));

    let leaf_id = verify_pid_identity(leaf_pid)
        .unwrap()
        .expect("leaf sleep process identity");
    let root_id = verify_pid_identity(root_pid)
        .unwrap()
        .expect("root sh process identity");

    // 1. Dry-run preview must return subtree in leaf-first order without killing anything!
    let preview = execute_leaf_first_kill(&[root_id.clone(), leaf_id.clone()], false, true);
    assert!(preview.dry_run);
    assert_eq!(preview.planned_pids, vec![leaf_pid, root_pid]);
    assert!(preview.killed_pids.is_empty());
    assert!(verify_pid_identity(leaf_pid).unwrap().is_some());
    assert!(verify_pid_identity(root_pid).unwrap().is_some());

    // 2. PID reuse guard: mismatched start_abstime aborts with PidReused without sending SIGTERM!
    let mut forged = leaf_id.clone();
    forged.start_abstime = leaf_id.start_abstime.wrapping_add(12345);
    let reused_report = execute_leaf_first_kill(&[forged], false, false);
    assert!(reused_report.killed_pids.is_empty());
    assert_eq!(
        reused_report.outcomes.get(&leaf_pid),
        Some(&KillPidOutcome::PidReused)
    );
    // Leaf process must STILL be alive!
    assert!(verify_pid_identity(leaf_pid).unwrap().is_some());

    // 3. Real leaf-first SIGTERM kill terminates leaf first, then root.
    let report = execute_leaf_first_kill(&[root_id, leaf_id], false, false);
    assert!(!report.dry_run);
    assert_eq!(report.killed_pids, vec![leaf_pid, root_pid]);
    assert_eq!(
        report.outcomes.get(&leaf_pid),
        Some(&KillPidOutcome::KilledSigterm)
    );
    assert_eq!(
        report.outcomes.get(&root_pid),
        Some(&KillPidOutcome::KilledSigterm)
    );

    let _ = parent_child.wait();
    // Reap check: neither process remains running.
    thread::sleep(Duration::from_millis(30));
    assert!(
        verify_pid_identity(leaf_pid).unwrap().is_none()
            || unsafe { libc::kill(leaf_pid as i32, 0) } != 0
    );
}

#[test]
fn test_profile_store_defaults_and_custom_round_trip() {
    let dir = TempDir::new().unwrap();
    let path: PathBuf = dir.path().join("profiles.toml");

    let mut store = ProfileStore::load_or_init_defaults(&path).unwrap();
    assert!(path.exists());
    let names: Vec<&str> = store.list().iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names.len(), 2);
    assert!(names.contains(&"memory_saver"));
    assert!(names.contains(&"all_enabled"));

    store
        .upsert_custom(
            "focus-rust",
            "Tập trung Rust",
            "Chỉ bật codegraph và context7",
            vec!["codegraph".into(), "context7".into()],
            vec!["chrome-devtools".into()],
        )
        .unwrap();
    store.set_active("focus-rust").unwrap();
    store.save(&path).unwrap();

    let reloaded = ProfileStore::load_or_init_defaults(&path).unwrap();
    assert_eq!(reloaded.active_profile(), "focus-rust");
    let custom = reloaded.get("focus-rust").expect("custom profile saved");
    assert!(!custom.builtin);
    assert_eq!(custom.enabled_servers, vec!["codegraph", "context7"]);
    assert_eq!(custom.disabled_servers, vec!["chrome-devtools"]);
}

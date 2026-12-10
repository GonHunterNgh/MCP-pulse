use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use mcp_pulse_core::config::flag_verifier::current_mach_abstime;
use mcp_pulse_core::macos::fd_probe::{
    FdSummary, SocketFdSummary, SOCKINFO_TCP, SOCKINFO_UN, SOI_S_ISCONNECTED, TSI_S_ESTABLISHED,
    TSI_S_LISTEN, TSI_S_TIME_WAIT,
};
use mcp_pulse_core::macos::proc_collect::{verify_pid_identity, ProcessIdentity, RawProcess};
use mcp_pulse_core::policy::opencode_sleep::{
    execute_opencode_sleep, find_late_spawned_children, OpenCodeSleepBlockReason,
    OpenCodeSleepConfig, OpenCodeSleepDecision, OpenCodeSleepGuard,
};
use tempfile::TempDir;

#[allow(clippy::too_many_arguments)]
fn make_proc(
    pid: u32,
    ppid: u32,
    start_abstime: u64,
    comm: &str,
    exe_path: &str,
    args: &[&str],
    user_time_ns: u64,
    sys_time_ns: u64,
    disk_read_bytes: u64,
    disk_write_bytes: u64,
    has_controlling_tty: bool,
) -> RawProcess {
    RawProcess {
        pid,
        ppid,
        pgid: pid,
        uid: 501,
        start_abstime,
        comm: comm.to_string(),
        exe_path: exe_path.to_string(),
        args: args.iter().map(|s| (*s).to_string()).collect(),
        cwd: None,
        env_pairs_redacted_handle: Vec::new(),
        phys_footprint_bytes: 50_000_000,
        resident_bytes: 50_000_000,
        user_time_ns,
        sys_time_ns,
        disk_read_bytes,
        disk_write_bytes,
        has_controlling_tty,
    }
}

fn serve_proc(pid: u32, ppid: u32, user_ns: u64, disk_r: u64, has_ctty: bool) -> RawProcess {
    make_proc(
        pid,
        ppid,
        10_000,
        "opencode-cli",
        "/opt/homebrew/bin/opencode-cli",
        &["opencode-cli", "serve", "--service", "--port", "4096"],
        user_ns,
        0,
        disk_r,
        0,
        has_ctty,
    )
}

fn clean_listen_fds() -> FdSummary {
    FdSummary {
        pipes: vec![],
        sockets: vec![SocketFdSummary {
            fd: 3,
            family: 2,
            sock_type: 1,
            soi_kind: SOCKINFO_TCP,
            soi_state: 0,
            tcp_state: Some(TSI_S_LISTEN),
            local_port: Some(4096),
            remote_port: None,
            unix_path: None,
            is_connected: false,
            is_listening: true,
            peer_closed_read: false,
        }],
        vnodes: vec![],
        total_fds: 1,
    }
}

#[test]
fn test_opencode_sleep_defaults_disabled_and_dry_run_and_5_blocking_conditions() {
    let default_cfg = OpenCodeSleepConfig::default();
    assert!(!default_cfg.enabled);
    assert!(default_cfg.dry_run);
    assert_eq!(default_cfg.idle_minutes, 15);

    // 0. Disabled by default -> Blocked(Disabled)
    let mut guard = OpenCodeSleepGuard::new(default_cfg);
    let serve = serve_proc(100, 1, 0, 0, false);
    let fds = clean_listen_fds();
    assert_eq!(
        guard.observe_tick(1_000, std::slice::from_ref(&serve), Some(&fds)),
        OpenCodeSleepDecision::Blocked(OpenCodeSleepBlockReason::Disabled)
    );

    // Enable with dry_run = true (default)
    let mut guard = OpenCodeSleepGuard::new(OpenCodeSleepConfig {
        enabled: true,
        ..OpenCodeSleepConfig::default()
    });

    // 1. Blocks when OpenCode.app is active
    let opencode_app = make_proc(
        50,
        1,
        50,
        "OpenCode",
        "/Applications/OpenCode.app/Contents/MacOS/OpenCode",
        &["OpenCode"],
        0,
        0,
        0,
        0,
        false,
    );
    assert!(matches!(
        guard.observe_tick(1_000, &[serve.clone(), opencode_app], Some(&fds)),
        OpenCodeSleepDecision::Blocked(OpenCodeSleepBlockReason::OpenCodeAppRunning { pid: 50 })
    ));

    // 2a. Blocks when controlling tty is attached
    let serve_tty = serve_proc(100, 1, 0, 0, true);
    assert!(matches!(
        guard.observe_tick(1_002, &[serve_tty], Some(&fds)),
        OpenCodeSleepDecision::Blocked(OpenCodeSleepBlockReason::HasControllingTty { pid: 100 })
    ));

    // 2b. Blocks when parent is a shell (zsh, bash, fish, sh)
    for shell in ["zsh", "bash", "fish", "sh"] {
        let shell_proc = make_proc(
            90,
            1,
            90,
            shell,
            &format!("/bin/{shell}"),
            &[shell],
            0,
            0,
            0,
            0,
            false,
        );
        let serve_under_shell = serve_proc(100, 90, 0, 0, false);
        assert!(matches!(
            guard.observe_tick(1_004, &[shell_proc, serve_under_shell], Some(&fds)),
            OpenCodeSleepDecision::Blocked(OpenCodeSleepBlockReason::ShellParent { .. })
        ));
    }

    // 2c. Blocks when `opencode-cli serve` lacks `--service`
    let serve_non_service = make_proc(
        101,
        1,
        101,
        "opencode-cli",
        "/opt/homebrew/bin/opencode-cli",
        &["opencode-cli", "serve", "--port", "4096"],
        0,
        0,
        0,
        0,
        false,
    );
    assert!(matches!(
        guard.observe_tick(1_006, &[serve_non_service], Some(&fds)),
        OpenCodeSleepDecision::Blocked(
            OpenCodeSleepBlockReason::NonServiceArgs { .. }
                | OpenCodeSleepBlockReason::NoServeProcess
        )
    ));

    // 3a. Blocks when ESTABLISHED TCP socket is present
    let est_tcp_fds = FdSummary {
        pipes: vec![],
        sockets: vec![SocketFdSummary {
            fd: 5,
            family: 2,
            sock_type: 1,
            soi_kind: SOCKINFO_TCP,
            soi_state: SOI_S_ISCONNECTED,
            tcp_state: Some(TSI_S_ESTABLISHED),
            local_port: Some(4096),
            remote_port: Some(55000),
            unix_path: None,
            is_connected: true,
            is_listening: false,
            peer_closed_read: false,
        }],
        vnodes: vec![],
        total_fds: 1,
    };
    assert!(matches!(
        guard.observe_tick(1_008, std::slice::from_ref(&serve), Some(&est_tcp_fds)),
        OpenCodeSleepDecision::Blocked(OpenCodeSleepBlockReason::ActiveSocketConnections {
            established_tcp: 1,
            connected_unix: 0
        })
    ));

    // 3b. Blocks when connected Unix socket is present
    let est_unix_fds = FdSummary {
        pipes: vec![],
        sockets: vec![SocketFdSummary {
            fd: 6,
            family: 1,
            sock_type: 1,
            soi_kind: SOCKINFO_UN,
            soi_state: SOI_S_ISCONNECTED,
            tcp_state: None,
            local_port: None,
            remote_port: None,
            unix_path: Some("/tmp/opencode.sock".into()),
            is_connected: true,
            is_listening: false,
            peer_closed_read: false,
        }],
        vnodes: vec![],
        total_fds: 1,
    };
    assert!(matches!(
        guard.observe_tick(1_010, std::slice::from_ref(&serve), Some(&est_unix_fds)),
        OpenCodeSleepDecision::Blocked(OpenCodeSleepBlockReason::ActiveSocketConnections {
            established_tcp: 0,
            connected_unix: 1
        })
    ));
}

#[test]
fn test_time_wait_non_blocking_bridge_history_and_cpu_io_spike_reset_and_2pass_confirm() {
    let mut guard = OpenCodeSleepGuard::new(OpenCodeSleepConfig {
        enabled: true,
        dry_run: true,
        idle_minutes: 15,
    });

    let serve0 = serve_proc(100, 1, 100_000_000, 10_000, false);
    let mcp_child0 = make_proc(
        200,
        100,
        10_001,
        "codegraph-mcp",
        "/usr/local/bin/codegraph-mcp",
        &["codegraph-mcp", "--stdio"],
        50_000_000,
        0,
        0,
        0,
        false,
    );

    // TIME_WAIT only (NO ESTABLISHED) -> MUST NOT block sleep (VF4)!
    let time_wait_fds = FdSummary {
        pipes: vec![],
        sockets: vec![
            SocketFdSummary {
                fd: 3,
                family: 2,
                sock_type: 1,
                soi_kind: SOCKINFO_TCP,
                soi_state: 0,
                tcp_state: Some(TSI_S_LISTEN),
                local_port: Some(4096),
                remote_port: None,
                unix_path: None,
                is_connected: false,
                is_listening: true,
                peer_closed_read: false,
            },
            SocketFdSummary {
                fd: 7,
                family: 2,
                sock_type: 1,
                soi_kind: SOCKINFO_TCP,
                soi_state: 0,
                tcp_state: Some(TSI_S_TIME_WAIT),
                local_port: Some(4096),
                remote_port: Some(59000),
                unix_path: None,
                is_connected: false,
                is_listening: false,
                peer_closed_read: true,
            },
        ],
        vnodes: vec![],
        total_fds: 2,
    };

    // t=0: baseline
    assert!(matches!(
        guard.observe_tick(
            0,
            &[serve0.clone(), mcp_child0.clone()],
            Some(&time_wait_fds)
        ),
        OpenCodeSleepDecision::Blocked(OpenCodeSleepBlockReason::WarmingIdleWindow { .. })
    ));

    // t=600: idle for 10 min, still warming (< 15 min)
    assert!(matches!(
        guard.observe_tick(
            600,
            &[serve0.clone(), mcp_child0.clone()],
            Some(&time_wait_fds)
        ),
        OpenCodeSleepDecision::Blocked(OpenCodeSleepBlockReason::WarmingIdleWindow { .. })
    ));

    // t=602: 0.5s RPC bumps serve CPU by 20ms over 2s (1.0% >= 0.2%) -> MUST reset idle timer (RH2)!
    let serve_rpc = serve_proc(100, 1, 120_000_000, 10_000, false);
    assert!(matches!(
        guard.observe_tick(
            602,
            &[serve_rpc.clone(), mcp_child0.clone()],
            Some(&time_wait_fds)
        ),
        OpenCodeSleepDecision::Blocked(OpenCodeSleepBlockReason::ActivityDetectedReset { .. })
    ));

    // t=902: only 5 min since spike (would have been >15m from t=0!) -> still WarmingIdleWindow!
    assert!(matches!(
        guard.observe_tick(
            902,
            &[serve_rpc.clone(), mcp_child0.clone()],
            Some(&time_wait_fds)
        ),
        OpenCodeSleepDecision::Blocked(OpenCodeSleepBlockReason::WarmingIdleWindow { .. })
    ));

    // t=1400: observe opencode_bridge.py briefly while serve is quiet
    let bridge = make_proc(
        300,
        1,
        14_000,
        "python3",
        "/usr/bin/python3",
        &["python3", "/Users/dev/scripts/opencode_bridge.py", "run"],
        0,
        0,
        0,
        0,
        false,
    );
    assert!(matches!(
        guard.observe_tick(
            1_400,
            &[serve_rpc.clone(), mcp_child0.clone(), bridge],
            Some(&time_wait_fds)
        ),
        OpenCodeSleepDecision::Blocked(
            OpenCodeSleepBlockReason::BridgeOrInteractiveCliRecent { .. }
        )
    ));

    // t=1520: 15m elapsed since t=602 spike (918s >= 900s), BUT bridge ran 120s ago (< 300s) -> STILL blocked!
    assert!(matches!(
        guard.observe_tick(
            1_520,
            &[serve_rpc.clone(), mcp_child0.clone()],
            Some(&time_wait_fds)
        ),
        OpenCodeSleepDecision::Blocked(OpenCodeSleepBlockReason::BridgeOrInteractiveCliRecent {
            last_seen_secs_ago: 120
        })
    ));

    // t=1700: 300s since bridge, 1098s since CPU spike -> 1st confirmation pass (PendingConfirm)
    let pass1 = guard.observe_tick(
        1_700,
        &[serve_rpc.clone(), mcp_child0.clone()],
        Some(&time_wait_fds),
    );
    assert_eq!(
        pass1,
        OpenCodeSleepDecision::PendingConfirm {
            serve_pid: 100,
            serve_start_abstime: 10_000,
            first_confirmed_at: 1_700,
            time_wait_sockets: 1,
        }
    );

    // t=1730 (< 60s since pass1) -> still PendingConfirm
    let too_early = guard.observe_tick(
        1_730,
        &[serve_rpc.clone(), mcp_child0.clone()],
        Some(&time_wait_fds),
    );
    assert!(matches!(
        too_early,
        OpenCodeSleepDecision::PendingConfirm {
            first_confirmed_at: 1_700,
            ..
        }
    ));

    // t=1760 (>= 60s since pass1) with dry_run=true -> ReadyDryRun!
    let pass2 = guard.observe_tick(
        1_760,
        &[serve_rpc.clone(), mcp_child0.clone()],
        Some(&time_wait_fds),
    );
    assert_eq!(
        pass2,
        OpenCodeSleepDecision::ReadyDryRun {
            serve_pid: 100,
            serve_start_abstime: 10_000,
            child_pids: vec![200],
            time_wait_sockets: 1,
        }
    );

    // Switch dry_run = false -> ReadyToSleep!
    let mut cfg = guard.config();
    cfg.dry_run = false;
    guard.set_config(cfg);
    let pass_live = guard.observe_tick(1_762, &[serve_rpc, mcp_child0], Some(&time_wait_fds));
    assert_eq!(
        pass_live,
        OpenCodeSleepDecision::ReadyToSleep {
            serve_pid: 100,
            serve_start_abstime: 10_000,
            child_pids: vec![200],
            time_wait_sockets: 1,
        }
    );
}

#[test]
fn test_execute_opencode_sleep_dry_run_live_kill_and_late_child_rescan_helper() {
    // Part A: Pure post-SIGTERM late-spawned child detection helper (H3)
    let pre_snapshot_ts = 50_000u64;
    let pre_children: Vec<ProcessIdentity> = vec![];

    let late_mcp = make_proc(
        9001,
        1,      // reparented to init after serve exited
        50_100, // >= pre_snapshot_ts
        "node",
        "/opt/homebrew/bin/node",
        &["node", "/opt/mcp/codegraph-mcp.js"],
        0,
        0,
        0,
        0,
        false,
    );
    let old_unrelated_mcp = make_proc(
        9002,
        1,
        10_000, // < pre_snapshot_ts (existed before snapshot, not under serve!)
        "node",
        "/opt/homebrew/bin/node",
        &["node", "/opt/mcp/context7-mcp.js"],
        0,
        0,
        0,
        0,
        false,
    );
    let late_protected_host = make_proc(
        9003,
        1,
        50_200,
        "Antigravity",
        "/Applications/Antigravity.app/Contents/MacOS/Antigravity",
        &["Antigravity"],
        0,
        0,
        0,
        0,
        false,
    );

    let caught = find_late_spawned_children(
        8000,
        pre_snapshot_ts,
        &pre_children,
        &[late_mcp, old_unrelated_mcp, late_protected_host],
    );
    assert_eq!(caught.len(), 1);
    assert_eq!(caught[0].pid, 9001);

    // Part B: Real subprocess Dry-Run leaves process alive; Live Sleep kills process cleanly.
    let tmp = TempDir::new().unwrap();
    let _guard = tmp.path();
    let mut serve_child = Command::new("/bin/sleep")
        .arg("30")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    thread::sleep(Duration::from_millis(50));

    let pid = serve_child.id();
    let ident = verify_pid_identity(pid).unwrap().unwrap();
    let _now = current_mach_abstime();

    let dry_report = execute_opencode_sleep(pid, ident.start_abstime, &[], true);
    assert!(dry_report.dry_run);
    assert!(!dry_report.serve_killed);
    assert!(dry_report.planned_pids.contains(&pid));
    assert!(
        verify_pid_identity(pid).unwrap().is_some(),
        "dry_run MUST NOT kill serve"
    );

    let live_report = execute_opencode_sleep(pid, ident.start_abstime, &[], false);
    assert!(!live_report.dry_run);
    assert!(live_report.serve_killed);
    let _ = serve_child.wait();
}

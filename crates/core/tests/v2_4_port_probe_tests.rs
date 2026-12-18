use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::unix::fs::{symlink, MetadataExt};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use mcp_pulse_core::macos::fd_probe::{
    probe_process_listening_tcp_fds, SOCKINFO_TCP, TSI_S_LISTEN,
};
use mcp_pulse_core::macos::port_probe::{
    build_pre_signal_baseline_from_scan, capture_pre_signal_baseline,
    classify_runtime_hint_from_tokens, collect_live_descendants_from_tree, dev_port_scan_count,
    probe_process_listening_meta, scan_listening_tcp_ports, scan_listening_tcp_ports_with_limits,
    scan_port_listeners, BindExposure, DevPortGroup, DevPortOwner, DevPortSocket, IpFamily,
    ListeningPortScanResult, PartialScanReason, ProcessTreeNode, RuntimeHint, ScannedProcessMeta,
    SingleProcessProbeOutcome, VerificationCompleteness, DISPLAY_OTHER_PORTS_CAP, MAX_FDS_PER_PID,
    SCAN_TIMEOUT_MS,
};
use mcp_pulse_core::macos::proc_collect::{hash_args, ProcessIdentity};
use mcp_pulse_core::policy::denylist::{is_absolute_hard_denied, KillTarget};
use mcp_pulse_core::policy::port_policy::{
    build_peer_ancestry_cache, check_per_owner_consent_regression, compute_port_risk_digest,
    discover_launch_agent_hints_in_dirs, discover_launch_agent_hints_in_dirs_bounded,
    evaluate_kill_port_plan, evaluate_owner_policy, evaluate_plan_consent_regression,
    evaluate_scan_groups, filter_default_dev_groups, ConsentedOwnerSnapshot,
    CurrentOwnerProbeState, CurrentOwnerSnapshot, KnownProcessIdentity, ManagedMcpRegistryState,
    OwnerConsentVerdict, PlanConsentVerdict, PortOwnerId, PortPolicyContext,
    ProtectionCompleteness, ProtectionTier, SupervisorTier, ANCESTOR_WALK_DEPTH_CAP,
    LAUNCH_AGENT_DISCOVERY_DEADLINE_MS, MAX_LAUNCH_AGENT_PLISTS, MAX_LAUNCH_AGENT_PLIST_BYTES,
};
use mcp_pulse_core::storage::state_db::{
    is_db_busy_or_locked, PortKillClaimOutcome, StateDb, STATE_DB_SCHEMA_VERSION,
};
use tempfile::TempDir;

static SCAN_TEST_LOCK: Mutex<()> = Mutex::new(());

fn dummy_meta(
    pid: u32,
    ppid: u32,
    start_abstime: u64,
    exe_path: &str,
    exe_basename: &str,
) -> ScannedProcessMeta {
    ScannedProcessMeta {
        pid,
        ppid,
        uid: unsafe { libc::geteuid() },
        start_abstime,
        comm: exe_basename.to_string(),
        exe_path: exe_path.to_string(),
        canonical_exe_path: Some(exe_path.to_string()),
        exe_basename: exe_basename.to_string(),
        exe_dev: Some(100),
        exe_ino: Some(u64::from(pid) * 10 + 1),
        exe_identity_readable: true,
        bundle_id: None,
        host_app_name: None,
        signing_id: None,
        rss_mb: 64,
        uptime_secs: 30,
        has_controlling_tty: true,
        runtime_hint: classify_runtime_hint_from_tokens(exe_basename, exe_basename, None, &[]),
        fd_truncated: false,
    }
}

fn default_tree_for(metas: &[&ScannedProcessMeta]) -> BTreeMap<u32, ProcessTreeNode> {
    let mut tree = BTreeMap::new();
    for m in metas {
        tree.insert(
            m.pid,
            ProcessTreeNode {
                pid: m.pid,
                ppid: m.ppid,
                uid: m.uid,
                start_abstime: m.start_abstime,
            },
        );
    }
    tree
}

fn make_dev_owner(meta: ScannedProcessMeta, port: u16, other_ports: &[u16]) -> DevPortOwner {
    let mut all_listening_endpoints = BTreeSet::new();
    all_listening_endpoints.insert((port, "127.0.0.1".to_string(), IpFamily::Ipv4));
    for &p in other_ports {
        all_listening_endpoints.insert((p, "127.0.0.1".to_string(), IpFamily::Ipv4));
    }
    let distinct_other: BTreeSet<u16> =
        other_ports.iter().copied().filter(|&p| p != port).collect();
    let collateral_ports_count = distinct_other.len();
    let other_listening_ports: Vec<u16> = distinct_other
        .iter()
        .copied()
        .take(DISPLAY_OTHER_PORTS_CAP)
        .collect();
    let other_listening_ports_truncated = collateral_ports_count > DISPLAY_OTHER_PORTS_CAP;

    DevPortOwner {
        pid: meta.pid,
        start_abstime: meta.start_abstime,
        ppid: meta.ppid,
        parent_in_same_port_group: None,
        runtime_hint: meta.runtime_hint,
        meta,
        all_listening_endpoints,
        collateral_ports_count,
        other_listening_ports,
        other_listening_ports_truncated,
        cwd_snippet: None,
    }
}

#[test]
fn test_real_loopback_and_wildcard_tcp_listeners_and_non_listen_filtered() {
    let _scan_guard = SCAN_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let before_scans = dev_port_scan_count();

    let l_v4 = TcpListener::bind("127.0.0.1:0").unwrap();
    let port_v4 = l_v4.local_addr().unwrap().port();

    let l_v6 = TcpListener::bind("[::1]:0").unwrap();
    let port_v6 = l_v6.local_addr().unwrap().port();

    let l_any_v4 = TcpListener::bind("0.0.0.0:0").unwrap();
    let port_any_v4 = l_any_v4.local_addr().unwrap().port();

    // Non-LISTEN ESTABLISHED loopback connection + UDP socket MUST NOT appear as listening ports
    let client_est = TcpStream::connect(SocketAddr::from((Ipv4Addr::LOCALHOST, port_v4))).unwrap();
    let (_accepted, _) = l_v4.accept().unwrap();
    let client_ephemeral_port = client_est.local_addr().unwrap().port();
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let udp_port = udp.local_addr().unwrap().port();

    // Direct per-PID FD fast-path check
    let self_pid = std::process::id();
    let fd_probe = probe_process_listening_tcp_fds(self_pid, MAX_FDS_PER_PID).unwrap();
    assert!(!fd_probe.truncated);
    for sock in &fd_probe.sockets {
        assert_eq!(sock.soi_kind, SOCKINFO_TCP);
        assert_eq!(sock.tcp_state, Some(TSI_S_LISTEN));
        assert!(sock.is_listening);
        assert!(sock.local_addr.is_some());
    }
    assert!(
        fd_probe
            .sockets
            .iter()
            .any(|s| s.local_port == Some(port_v4)
                && s.local_addr == Some(Ipv4Addr::LOCALHOST.into()))
    );
    assert!(
        fd_probe
            .sockets
            .iter()
            .any(|s| s.local_port == Some(port_v6)
                && s.local_addr == Some(Ipv6Addr::LOCALHOST.into()))
    );
    assert!(fd_probe
        .sockets
        .iter()
        .any(|s| s.local_port == Some(port_any_v4)
            && s.local_addr == Some(Ipv4Addr::UNSPECIFIED.into())));
    assert!(!fd_probe
        .sockets
        .iter()
        .any(|s| s.local_port == Some(client_ephemeral_port)));
    assert!(!fd_probe
        .sockets
        .iter()
        .any(|s| s.local_port == Some(udp_port)));

    // Per-PID fresh probe does NOT increment DEV_PORT_SCAN_COUNT
    let single_outcome = probe_process_listening_meta(self_pid, None);
    assert_eq!(dev_port_scan_count(), before_scans);
    let SingleProcessProbeOutcome::Alive {
        meta: self_meta,
        all_listening_endpoints,
        fd_truncated,
    } = single_outcome
    else {
        panic!("expected self process alive");
    };
    assert!(!fd_truncated);
    assert!(self_meta.exe_identity_readable);
    assert!(all_listening_endpoints.contains(&(port_v4, "127.0.0.1".into(), IpFamily::Ipv4)));
    assert!(all_listening_endpoints.contains(&(port_v6, "::1".into(), IpFamily::Ipv6)));
    assert!(all_listening_endpoints.contains(&(port_any_v4, "0.0.0.0".into(), IpFamily::Ipv4)));

    // Full scan via scan_listening_tcp_ports increments DEV_PORT_SCAN_COUNT and finds all 3 listeners
    let start = Instant::now();
    let scan = scan_listening_tcp_ports(start + Duration::from_millis(SCAN_TIMEOUT_MS)).unwrap();
    assert_eq!(dev_port_scan_count(), before_scans + 1);
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "full scan took {:?}",
        start.elapsed()
    );
    // Root / other-UID skipped processes NEVER degrade SameUidComplete to SameUidPartial
    assert!(
        scan.other_uid_pids_skipped > 0,
        "macOS host should have skipped root/system UID PIDs"
    );
    if !scan.partial_reasons.iter().any(|r| {
        matches!(
            r,
            PartialScanReason::FdCapExceeded
                | PartialScanReason::SameUidEperm
                | PartialScanReason::ListenerCapExceeded
                | PartialScanReason::ScanTimeout
        )
    }) {
        assert_eq!(
            scan.verification_completeness,
            VerificationCompleteness::SameUidComplete
        );
    }

    let g_v4 = scan.groups.iter().find(|g| g.port == port_v4).unwrap();
    assert_eq!(g_v4.sockets[0].exposure, BindExposure::Loopback);
    assert!(!g_v4.any_lan_exposed);

    let g_any = scan.groups.iter().find(|g| g.port == port_any_v4).unwrap();
    assert_eq!(g_any.sockets[0].exposure, BindExposure::AllInterfaces);
    assert!(g_any.any_lan_exposed);

    let g_v6 = scan.groups.iter().find(|g| g.port == port_v6).unwrap();
    assert_eq!(g_v6.sockets[0].bind_addr, "::1");
    assert_eq!(g_v6.sockets[0].family, IpFamily::Ipv6);

    // ScanTimeout on already-expired deadline
    let timeout_scan = scan_listening_tcp_ports(Instant::now() - Duration::from_millis(1)).unwrap();
    assert_eq!(
        timeout_scan.verification_completeness,
        VerificationCompleteness::SameUidPartial
    );
    assert!(timeout_scan
        .partial_reasons
        .contains(&PartialScanReason::ScanTimeout));
}

#[test]
fn test_real_dual_stack_reuseport_children_and_pre_signal_baseline() {
    let _scan_guard = SCAN_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    // Spawn two Python3 processes sharing a port via SO_REUSEPORT (and dual endpoints)
    let tmp = TempDir::new().unwrap();
    let port_file = tmp.path().join("port.txt");
    let ready_a = tmp.path().join("ready_a");
    let ready_b = tmp.path().join("ready_b");

    // Pick a free ephemeral port first, then drop listener so children bind with SO_REUSEPORT
    let probe_l = TcpListener::bind("127.0.0.1:0").unwrap();
    let shared_port = probe_l.local_addr().unwrap().port();
    drop(probe_l);

    let script_a = format!(
        "import socket, time, pathlib\n\
         s1 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n\
         s1.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n\
         s1.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)\n\
         s1.bind(('127.0.0.1', {shared_port}))\n\
         s1.listen(4)\n\
         s2 = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)\n\
         s2.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)\n\
         s2.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n\
         s2.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)\n\
         s2.bind(('::1', {shared_port}))\n\
         s2.listen(4)\n\
         pathlib.Path(r'{}').write_text('ok')\n\
         time.sleep(20)\n",
        ready_a.display()
    );
    let script_b = format!(
        "import socket, time, pathlib\n\
         s1 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n\
         s1.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n\
         s1.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)\n\
         s1.bind(('127.0.0.1', {shared_port}))\n\
         s1.listen(4)\n\
         pathlib.Path(r'{}').write_text('ok')\n\
         time.sleep(20)\n",
        ready_b.display()
    );
    let _ = fs::write(&port_file, shared_port.to_string());

    let mut child_a = Command::new("/usr/bin/python3")
        .args(["-c", &script_a])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut child_b = Command::new("/usr/bin/python3")
        .args(["-c", &script_b])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    for _ in 0..80 {
        if ready_a.exists() && ready_b.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(
        ready_a.exists() && ready_b.exists(),
        "python children failed to bind"
    );

    let scan =
        scan_port_listeners(shared_port, Instant::now() + Duration::from_millis(2000)).unwrap();
    let group = scan
        .groups
        .iter()
        .find(|g| g.port == shared_port)
        .expect("shared SO_REUSEPORT port group must be discovered");

    // Sockets sorted strictly by `(bind_addr, family)`: "127.0.0.1" then "::1"
    assert_eq!(group.sockets.len(), 2);
    assert_eq!(group.sockets[0].bind_addr, "127.0.0.1");
    assert_eq!(group.sockets[0].family, IpFamily::Ipv4);
    assert_eq!(group.sockets[0].owners.len(), 2);
    assert_eq!(group.sockets[1].bind_addr, "::1");
    assert_eq!(group.sockets[1].family, IpFamily::Ipv6);
    assert_eq!(group.sockets[1].owners.len(), 1);

    let pid_a = child_a.id();
    let pid_b = child_b.id();
    let start_a = group.sockets[1].owners[0].start_abstime;
    let owner_b = group.sockets[0]
        .owners
        .iter()
        .find(|o| o.pid == pid_b)
        .unwrap();
    let start_b = owner_b.start_abstime;

    // Evaluate plan selecting ONLY child_a: must aggregate BOTH 127.0.0.1 and ::1 for child_a
    // AND flag `subset_leaves_remaining_owners == true` because child_b remains on 127.0.0.1!
    let mut selected = BTreeSet::new();
    selected.insert((pid_a, start_a));
    let eval = evaluate_kill_port_plan(
        shared_port,
        &selected,
        false,
        &scan,
        &PortPolicyContext::default(),
    )
    .unwrap();
    assert!(eval.subset_leaves_remaining_owners);
    assert!(eval.plan.subset_leaves_remaining_owners);
    assert_eq!(eval.plan.verified_owners.len(), 1);
    assert_eq!(eval.plan.verified_owners[0].target_endpoints.len(), 2);
    assert_eq!(eval.plan.risk_digest.len(), 16);

    // Pre-signal baseline must record child_b in `baseline_unselected_owners`
    let baseline = capture_pre_signal_baseline(
        shared_port,
        &selected,
        Instant::now() + Duration::from_millis(2000),
    )
    .unwrap();
    assert!(baseline.baseline_unselected_owners.contains(&(
        pid_b,
        start_b,
        "127.0.0.1".to_string(),
        IpFamily::Ipv4
    )));

    let _ = child_a.kill();
    let _ = child_b.kill();
    let _ = child_a.wait();
    let _ = child_b.wait();
}

#[test]
fn test_real_fd_cap_truncation_after_finding_target_sets_collateral_unknown() {
    let _scan_guard = SCAN_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    // Open several pipe FDs so total FDs in self exceeds max_fds=6
    let mut fds = Vec::new();
    for _ in 0..8 {
        let mut p = [-1 as libc::c_int; 2];
        assert_eq!(unsafe { libc::pipe(p.as_mut_ptr()) }, 0);
        fds.push(p[0]);
        fds.push(p[1]);
    }

    let scan =
        scan_listening_tcp_ports_with_limits(Instant::now() + Duration::from_millis(2000), 6, 1024)
            .unwrap();

    for fd in fds {
        unsafe { libc::close(fd) };
    }
    drop(listener);

    assert_eq!(
        scan.verification_completeness,
        VerificationCompleteness::SameUidPartial
    );
    assert!(scan
        .partial_reasons
        .contains(&PartialScanReason::FdCapExceeded));

    // Even if target socket wasn't within first 6 FDs or WAS within first 6 FDs, verify synthetic
    // "found target + fd_truncated == true" sets CollateralUnknown!
    let mut meta = dummy_meta(5001, 500, 1000, "/opt/homebrew/bin/node", "node");
    meta.fd_truncated = true;
    let mut eps = BTreeSet::new();
    eps.insert((port, "127.0.0.1".into(), IpFamily::Ipv4));
    let parent = dummy_meta(500, 1, 100, "/bin/zsh", "zsh");
    let tree = default_tree_for(&[&meta, &parent]);
    let ctx = PortPolicyContext::default();
    let peer_anc = build_peer_ancestry_cache(&ctx, &tree);

    let eval = evaluate_owner_policy(&meta, &eps, port, false, &tree, &peer_anc, &ctx);
    assert_eq!(eval.protection, ProtectionTier::Unprotected);
    assert_eq!(
        eval.protection_completeness,
        ProtectionCompleteness::CollateralUnknown
    );
}

#[test]
fn test_ppid1_supervisor_tiers_and_launch_agent_plist_parsing() {
    let tmp = TempDir::new().unwrap();
    let plist_dir = tmp.path().join("LaunchAgents");
    fs::create_dir_all(&plist_dir).unwrap();

    // LaunchAgent pointing to generic `node` with a secret script arg that MUST NOT leak
    fs::write(
        plist_dir.join("com.user.dev.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
        <plist version="1.0"><dict>
            <key>Label</key><string>com.user.dev</string>
            <key>ProgramArguments</key>
            <array>
                <string>/opt/homebrew/bin/node</string>
                <string>/Users/example/secret_token_path/server.js</string>
            </array>
        </dict></plist>"#,
    )
    .unwrap();

    let custom_service_bin = tmp.path().join("my-custom-service");
    fs::write(&custom_service_bin, b"#!/bin/sh\n").unwrap();
    fs::write(
        plist_dir.join("com.user.svc.plist"),
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
            <plist version="1.0"><dict>
                <key>Label</key><string>com.user.svc</string>
                <key>Program</key><string>{}</string>
            </dict></plist>"#,
            custom_service_bin.display()
        ),
    )
    .unwrap();

    let (generic_rts, confirmed_exes) = discover_launch_agent_hints_in_dirs(&[&plist_dir]);
    assert!(generic_rts.contains("node"));
    assert!(!generic_rts.iter().any(|s| s.contains("secret_token_path")));
    let canon_svc = fs::canonicalize(&custom_service_bin)
        .unwrap()
        .to_string_lossy()
        .into_owned();
    assert!(confirmed_exes.contains(&canon_svc));

    // Oversized plist (> MAX_LAUNCH_AGENT_PLIST_BYTES) & invalid UTF-8 plist are skipped safely;
    // directory inspection is capped at MAX_LAUNCH_AGENT_PLISTS.
    let mut oversized = String::from(
        r#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>Program</key><string>/usr/local/bin/oversized-launchd-svc</string><key>Pad</key><string>"#,
    );
    oversized.push_str(&"A".repeat(MAX_LAUNCH_AGENT_PLIST_BYTES + 1024));
    oversized.push_str("</string></dict></plist>");
    fs::write(plist_dir.join("com.user.oversized.plist"), oversized).unwrap();
    fs::write(
        plist_dir.join("com.user.invalidutf8.plist"),
        b"\xff\xfe<plist><key>Program</key><string>/usr/local/bin/badutf8-svc</string>",
    )
    .unwrap();
    let (_g2, conf2) = discover_launch_agent_hints_in_dirs(&[&plist_dir]);
    assert!(conf2.contains(&canon_svc));
    assert!(!conf2
        .iter()
        .any(|s| s.contains("oversized-launchd-svc") || s.contains("badutf8-svc")));

    let cap_dir = tmp.path().join("LaunchAgentsCap");
    fs::create_dir_all(&cap_dir).unwrap();
    for idx in 0..(MAX_LAUNCH_AGENT_PLISTS + 12) {
        fs::write(
            cap_dir.join(format!("com.user.cap.{idx:03}.plist")),
            format!(
                r#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>Program</key><string>/usr/local/bin/cap-svc-{idx:03}</string></dict></plist>"#
            ),
        )
        .unwrap();
    }
    let (_g_cap, conf_cap) = discover_launch_agent_hints_in_dirs(&[&cap_dir]);
    assert_eq!(conf_cap.len(), MAX_LAUNCH_AGENT_PLISTS);

    // 1. ConfirmedSupervisor (verified launchd service path or /Library/)
    let mut m_conf = dummy_meta(
        601,
        1,
        1000,
        "/Library/Application Support/Foo/daemon",
        "daemon",
    );
    m_conf.has_controlling_tty = false;
    let mut eps_conf = BTreeSet::new();
    eps_conf.insert((4500, "127.0.0.1".into(), IpFamily::Ipv4));
    let tree = default_tree_for(&[&m_conf]);
    let ctx = PortPolicyContext::default();
    let peer_anc = build_peer_ancestry_cache(&ctx, &tree);
    let eval_conf = evaluate_owner_policy(&m_conf, &eps_conf, 4500, false, &tree, &peer_anc, &ctx);
    assert_eq!(
        eval_conf.supervisor_tier,
        SupervisorTier::ConfirmedSupervisor
    );
    assert_eq!(
        eval_conf.protection,
        ProtectionTier::ProtectedOverrideableByUi
    );
    assert_eq!(
        eval_conf.supervisor_hint_code.as_deref(),
        Some("use_launchctl_bootout")
    );

    // 2. SuspectedSupervisor: ppid == 1 + no controlling TTY + generic runtime (`node`/`python3`)
    let mut m_susp = dummy_meta(602, 1, 1001, "/opt/homebrew/bin/python3", "python3");
    m_susp.has_controlling_tty = false;
    let eval_susp = evaluate_owner_policy(&m_susp, &eps_conf, 4500, false, &tree, &peer_anc, &ctx);
    assert_eq!(
        eval_susp.supervisor_tier,
        SupervisorTier::SuspectedSupervisor
    );
    assert_eq!(
        eval_susp.supervisor_hint_code.as_deref(),
        Some("suspected_supervisor")
    );
    assert_eq!(eval_susp.protection, ProtectionTier::Unprotected);

    // 2b. SuspectedSupervisor via LaunchAgent generic runtime match even with TTY
    let mut m_la = dummy_meta(603, 1, 1002, "/opt/homebrew/bin/node", "node");
    m_la.has_controlling_tty = true;
    let ctx_la = PortPolicyContext {
        launch_agent_generic_runtime_exes: generic_rts,
        ..Default::default()
    };
    let eval_la = evaluate_owner_policy(&m_la, &eps_conf, 4500, false, &tree, &peer_anc, &ctx_la);
    assert_eq!(eval_la.supervisor_tier, SupervisorTier::SuspectedSupervisor);

    // 3. OrphanDevCandidate: ppid == 1 + user dev runtime + loopback bind + no supervisor evidence
    let mut m_orph = dummy_meta(604, 1, 1003, "/opt/homebrew/bin/node", "node");
    m_orph.has_controlling_tty = true;
    let eval_orph = evaluate_owner_policy(&m_orph, &eps_conf, 4500, false, &tree, &peer_anc, &ctx);
    assert_eq!(
        eval_orph.supervisor_tier,
        SupervisorTier::OrphanDevCandidate
    );
    assert_eq!(eval_orph.protection, ProtectionTier::Unprotected);
    assert_eq!(
        eval_orph.supervisor_hint_code.as_deref(),
        Some("orphan_or_background_process")
    );

    // 4. Normal: ppid > 1
    let mut m_norm = dummy_meta(605, 606, 1004, "/opt/homebrew/bin/node", "node");
    let m_parent = dummy_meta(606, 1, 500, "/bin/zsh", "zsh");
    let tree_norm = default_tree_for(&[&m_norm, &m_parent]);
    m_norm.has_controlling_tty = false;
    let eval_norm =
        evaluate_owner_policy(&m_norm, &eps_conf, 4500, false, &tree_norm, &peer_anc, &ctx);
    assert_eq!(eval_norm.supervisor_tier, SupervisorTier::Normal);
    assert_eq!(eval_norm.protection, ProtectionTier::Unprotected);
}

#[test]
fn test_full_protection_matrix_collateral_port17_and_fail_closed_states() {
    let mut ctx = PortPolicyContext::default();
    ctx.set_user_protected_apps(["my-custom-app"]);

    let parent_shell = dummy_meta(900, 1, 100, "/bin/zsh", "zsh");

    // 1. Chrome :9222 -> ProtectedOverrideableByUi
    let mut chrome = dummy_meta(
        901,
        1,
        200,
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "Google Chrome",
    );
    chrome.bundle_id = Some("com.google.Chrome".into());
    let eps_9222 = BTreeSet::from([(9222, "127.0.0.1".into(), IpFamily::Ipv4)]);
    let tree = default_tree_for(&[&parent_shell, &chrome]);
    let peer_anc = build_peer_ancestry_cache(&ctx, &tree);
    let ev_chrome = evaluate_owner_policy(&chrome, &eps_9222, 9222, false, &tree, &peer_anc, &ctx);
    assert_eq!(
        ev_chrome.protection,
        ProtectionTier::ProtectedOverrideableByUi
    );
    assert_eq!(
        ev_chrome.protection_reason_code.as_deref(),
        Some("browser_or_debug_port")
    );

    // Even plain `node` listening on :9222 defaults to ProtectedOverrideableByUi
    let node_9222 = dummy_meta(902, 900, 201, "/opt/homebrew/bin/node", "node");
    let tree2 = default_tree_for(&[&parent_shell, &node_9222]);
    let ev_n9222 =
        evaluate_owner_policy(&node_9222, &eps_9222, 9222, false, &tree2, &peer_anc, &ctx);
    assert_eq!(
        ev_n9222.protection,
        ProtectionTier::ProtectedOverrideableByUi
    );

    // 2. Docker & Postgres
    let mut docker = dummy_meta(
        903,
        1,
        202,
        "/Applications/Docker.app/Contents/MacOS/Docker",
        "com.docker.backend",
    );
    docker.bundle_id = Some("com.docker.docker".into());
    let eps_3000 = BTreeSet::from([(3000, "127.0.0.1".into(), IpFamily::Ipv4)]);
    let tree3 = default_tree_for(&[&parent_shell, &docker]);
    let ev_docker = evaluate_owner_policy(&docker, &eps_3000, 3000, false, &tree3, &peer_anc, &ctx);
    assert_eq!(
        ev_docker.protection,
        ProtectionTier::ProtectedOverrideableByUi
    );
    assert_eq!(
        ev_docker.supervisor_hint_code.as_deref(),
        Some("use_docker_stop")
    );

    let pg = dummy_meta(
        904,
        1,
        203,
        "/opt/homebrew/opt/postgresql@16/bin/postgres",
        "postgres",
    );
    let eps_5432 = BTreeSet::from([(5432, "127.0.0.1".into(), IpFamily::Ipv4)]);
    let tree4 = default_tree_for(&[&parent_shell, &pg]);
    let ev_pg = evaluate_owner_policy(&pg, &eps_5432, 5432, false, &tree4, &peer_anc, &ctx);
    assert_eq!(ev_pg.protection, ProtectionTier::ProtectedOverrideableByUi);
    assert_eq!(
        ev_pg.supervisor_hint_code.as_deref(),
        Some("use_brew_services_stop")
    );

    // 3. ControlCenter :5000 vs Node :5000
    let mut cc = dummy_meta(
        905,
        1,
        204,
        "/System/Library/CoreServices/ControlCenter.app/Contents/MacOS/ControlCenter",
        "ControlCenter",
    );
    cc.bundle_id = Some("com.apple.controlcenter".into());
    // Use non-/System path to specifically exercise ControlCenter :5000 rule
    cc.exe_path = "/Applications/ControlCenter.app/Contents/MacOS/ControlCenter".into();
    cc.canonical_exe_path = Some(cc.exe_path.clone());
    let eps_5000 = BTreeSet::from([(5000, "0.0.0.0".into(), IpFamily::Ipv4)]);
    let tree_cc = default_tree_for(&[&cc]);
    let ev_cc = evaluate_owner_policy(&cc, &eps_5000, 5000, false, &tree_cc, &peer_anc, &ctx);
    assert_eq!(ev_cc.protection, ProtectionTier::ProtectedOverrideableByUi);

    let node_5000 = dummy_meta(906, 900, 205, "/opt/homebrew/bin/node", "node");
    let tree_n5 = default_tree_for(&[&parent_shell, &node_5000]);
    let ev_n5 = evaluate_owner_policy(
        &node_5000, &eps_5000, 5000, false, &tree_n5, &peer_anc, &ctx,
    );
    assert_eq!(ev_n5.protection, ProtectionTier::Unprotected);

    // 4. Self-protection (denylist.rs + port_policy.rs, including renamed binary by inode/signing ID)
    for self_name in ["mcp-pulsed", "mcp-pulse-broker", "mcp-pulse"] {
        let target = KillTarget::from_identity(
            ProcessIdentity {
                pid: 9999,
                ppid: 1,
                pgid: 9999,
                uid: 501,
                start_abstime: 500,
                exe_path: format!("/usr/local/bin/{self_name}"),
                args_sha256: hash_args(&[]),
            },
            self_name,
            vec![],
        );
        assert!(
            is_absolute_hard_denied(&target),
            "{self_name} must be AbsoluteHardDeny in denylist.rs"
        );
    }

    let mut renamed_self = dummy_meta(907, 1, 206, "/tmp/renamed-daemon", "renamed-daemon");
    renamed_self.exe_dev = Some(777);
    renamed_self.exe_ino = Some(888);
    let mut ctx_self = ctx.clone();
    ctx_self.self_identities.push(KnownProcessIdentity {
        pid: 12345,
        start_abstime: 999,
        canonical_exe_path: Some("/tmp/different-path".into()),
        exe_dev: Some(777),
        exe_ino: Some(888),
        bundle_or_signing_id: None,
    });
    let tree_self = default_tree_for(&[&renamed_self]);
    let ev_self = evaluate_owner_policy(
        &renamed_self,
        &eps_3000,
        3000,
        false,
        &tree_self,
        &peer_anc,
        &ctx_self,
    );
    assert_eq!(ev_self.protection, ProtectionTier::AbsoluteHardDeny);
    assert_eq!(
        ev_self.protection_reason_code.as_deref(),
        Some("self_protection")
    );

    // 5. Managed MCP root + descendant -> AbsoluteHardDeny (`managed_mcp_use_mcp_tab`)
    let mcp_root = dummy_meta(910, 900, 300, "/opt/homebrew/bin/node", "node");
    let mcp_child = dummy_meta(911, 910, 301, "/opt/homebrew/bin/python3", "python3");
    let mut ctx_mcp = ctx.clone();
    ctx_mcp.managed_mcp_roots.insert((910, 300));
    let tree_mcp = default_tree_for(&[&parent_shell, &mcp_root, &mcp_child]);
    let ev_mcp_desc = evaluate_owner_policy(
        &mcp_child, &eps_3000, 3000, false, &tree_mcp, &peer_anc, &ctx_mcp,
    );
    assert_eq!(ev_mcp_desc.protection, ProtectionTier::AbsoluteHardDeny);
    assert_eq!(
        ev_mcp_desc.protection_reason_code.as_deref(),
        Some("managed_mcp_use_mcp_tab")
    );

    // 6. Protected peer ancestor + self descendant -> AbsoluteHardDeny
    let cli_peer = dummy_meta(912, 900, 302, "/opt/homebrew/bin/mcp-pulse", "mcp-pulse");
    let tree_peer = default_tree_for(&[&parent_shell, &cli_peer]);
    let mut ctx_peer = ctx.clone();
    ctx_peer.protected_peer_roots.push(PortOwnerId {
        pid: 912,
        start_abstime: 302,
    });
    let peer_anc_full = build_peer_ancestry_cache(&ctx_peer, &tree_peer);
    let ev_anc = evaluate_owner_policy(
        &parent_shell,
        &eps_3000,
        3000,
        false,
        &tree_peer,
        &peer_anc_full,
        &ctx_peer,
    );
    assert_eq!(ev_anc.protection, ProtectionTier::AbsoluteHardDeny);
    assert_eq!(
        ev_anc.protection_reason_code.as_deref(),
        Some("protected_peer_ancestor")
    );

    // 7. Ancestry cycle / depth cap(32) / broken link / stale managed registry -> IdentityOrRegistryUnknown (never overrideable!)
    let cyc_a = dummy_meta(920, 921, 400, "/opt/homebrew/bin/node", "node");
    let cyc_b = dummy_meta(921, 920, 400, "/opt/homebrew/bin/node", "node");
    let tree_cyc = default_tree_for(&[&cyc_a, &cyc_b]);
    let ev_cyc = evaluate_owner_policy(&cyc_a, &eps_3000, 3000, false, &tree_cyc, &peer_anc, &ctx);
    assert_eq!(ev_cyc.protection, ProtectionTier::AbsoluteHardDeny);
    assert_eq!(
        ev_cyc.protection_completeness,
        ProtectionCompleteness::IdentityOrRegistryUnknown
    );

    // Stale managed registry -> IdentityOrRegistryUnknown even for normal node
    let mut ctx_stale = ctx.clone();
    ctx_stale.managed_registry_state = ManagedMcpRegistryState::StaleOrUnreadable;
    let ev_stale = evaluate_owner_policy(
        &node_5000, &eps_3000, 3000, false, &tree_n5, &peer_anc, &ctx_stale,
    );
    assert_eq!(ev_stale.protection, ProtectionTier::AbsoluteHardDeny);
    assert_eq!(
        ev_stale.protection_completeness,
        ProtectionCompleteness::IdentityOrRegistryUnknown
    );

    // 8. Protected port #17 beyond display cap 16 MUST escalate aggregate protection!
    let mut other_17: Vec<u16> = (4001..=4016).collect();
    other_17.push(9222); // #17 (or privileged port < 1024) beyond the 16-item display slice
    let owner_17 = make_dev_owner(node_5000.clone(), 3000, &other_17);
    assert_eq!(owner_17.collateral_ports_count, 17);
    assert_eq!(owner_17.other_listening_ports.len(), 16);
    assert!(owner_17.other_listening_ports_truncated);
    assert!(!owner_17.other_listening_ports.contains(&9222));

    let fake_scan = ListeningPortScanResult {
        groups: vec![DevPortGroup {
            port: 3000,
            sockets: vec![DevPortSocket {
                bind_addr: "127.0.0.1".into(),
                family: IpFamily::Ipv4,
                exposure: BindExposure::Loopback,
                owners: vec![owner_17],
            }],
            total_rss_mb: 64,
            any_lan_exposed: false,
            is_known_dev_port_hint: true,
        }],
        verification_completeness: VerificationCompleteness::SameUidComplete,
        partial_reasons: vec![],
        other_uid_pids_skipped: 0,
        total_listeners_observed: 18,
        scan_truncated_globally: false,
        processes_by_pid: BTreeMap::from([(node_5000.pid, node_5000.clone())]),
        process_tree: tree_n5,
    };
    let mut sel = BTreeSet::new();
    sel.insert((node_5000.pid, node_5000.start_abstime));
    let plan_17 = evaluate_kill_port_plan(3000, &sel, false, &fake_scan, &ctx).unwrap();
    assert_eq!(
        plan_17.plan.aggregate_protection,
        ProtectionTier::ProtectedOverrideableByUi
    );
    assert_eq!(
        plan_17.plan.verified_owners[0].protected_collateral_ports,
        vec![9222]
    );
    assert_eq!(plan_17.plan.verified_owners[0].collateral_ports_count, 17);
    assert!(plan_17.plan.verified_owners[0].other_listening_ports_truncated);
}

#[test]
fn test_runtime_hint_closed_allowlist_never_leaks_script_names() {
    assert_eq!(
        classify_runtime_hint_from_tokens("node", "node", None, &["vite"]),
        RuntimeHint::Vite
    );
    assert_eq!(
        classify_runtime_hint_from_tokens("python3.12", "python3.12", None, &["uvicorn"]),
        RuntimeHint::Uvicorn
    );
    assert_eq!(
        classify_runtime_hint_from_tokens("node", "node", None, &["my_secret_token_script.js"]),
        RuntimeHint::Node
    );
    assert_eq!(
        classify_runtime_hint_from_tokens("custom-secret-bin", "custom-secret-bin", None, &[]),
        RuntimeHint::Unknown
    );
}

#[test]
fn test_canonical_risk_digest_and_per_owner_consent_regression_precedence() {
    let ep_v4 = ("127.0.0.1".to_string(), IpFamily::Ipv4);
    let ep_v6 = ("::1".to_string(), IpFamily::Ipv6);
    let consented = ConsentedOwnerSnapshot {
        exe_dev: 10,
        exe_ino: 20,
        target_endpoints: BTreeSet::from([ep_v4.clone(), ep_v6.clone()]),
        protection: ProtectionTier::ProtectedOverrideableByUi,
        protection_reason_code: Some("browser_or_debug_port".into()),
        supervisor_tier: SupervisorTier::Normal,
        completeness: ProtectionCompleteness::Complete,
        collateral_endpoints: BTreeSet::from([(5432, "127.0.0.1".into(), IpFamily::Ipv4)]),
    };

    let map1 = BTreeMap::from([((100, 1000), consented.clone())]);
    let d1 = compute_port_risk_digest(
        3000,
        false,
        ProtectionTier::ProtectedOverrideableByUi,
        ProtectionCompleteness::Complete,
        &map1,
    );
    assert_eq!(d1.len(), 16);
    assert!(d1
        .chars()
        .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));

    // Different immediate_kill or collateral changes digest
    let d2 = compute_port_risk_digest(
        3000,
        true,
        ProtectionTier::ProtectedOverrideableByUi,
        ProtectionCompleteness::Complete,
        &map1,
    );
    assert_ne!(d1, d2);

    let baseline_cur = CurrentOwnerSnapshot {
        exe_dev: Some(10),
        exe_ino: Some(20),
        target_endpoints: BTreeSet::from([ep_v4.clone(), ep_v6.clone()]),
        target_probe_complete: true,
        protection: ProtectionTier::ProtectedOverrideableByUi,
        protection_reason_code: Some("browser_or_debug_port".into()),
        supervisor_tier: SupervisorTier::Normal,
        completeness: ProtectionCompleteness::Complete,
        collateral_endpoints: BTreeSet::from([(5432, "127.0.0.1".into(), IpFamily::Ipv4)]),
    };

    // Exact match -> Proceed
    assert_eq!(
        check_per_owner_consent_regression(
            &consented,
            &CurrentOwnerProbeState::Alive(baseline_cur.clone()),
            false
        ),
        OwnerConsentVerdict::Proceed
    );

    // Collateral subset (5432 closed) -> Proceed
    let mut cur_col_closed = baseline_cur.clone();
    cur_col_closed.collateral_endpoints.clear();
    assert_eq!(
        check_per_owner_consent_regression(
            &consented,
            &CurrentOwnerProbeState::Alive(cur_col_closed),
            false
        ),
        OwnerConsentVerdict::Proceed
    );

    // Collateral swap ({5432} -> {6379}) -> AbortOwnerChanged
    let mut cur_col_swap = baseline_cur.clone();
    cur_col_swap.collateral_endpoints =
        BTreeSet::from([(6379, "127.0.0.1".into(), IpFamily::Ipv4)]);
    assert!(matches!(
        check_per_owner_consent_regression(
            &consented,
            &CurrentOwnerProbeState::Alive(cur_col_swap),
            false
        ),
        OwnerConsentVerdict::AbortOwnerChanged { .. }
    ));

    // execve changed (exe_dev, exe_ino) EVEN WITH empty target_endpoints -> MUST abort AbortOwnerChanged BEFORE SocketClosedBeforeKill!
    let mut cur_execve_closed = baseline_cur.clone();
    cur_execve_closed.exe_ino = Some(9999);
    cur_execve_closed.target_endpoints.clear();
    assert!(matches!(
        check_per_owner_consent_regression(
            &consented,
            &CurrentOwnerProbeState::Alive(cur_execve_closed),
            false
        ),
        OwnerConsentVerdict::AbortOwnerChanged { .. }
    ));

    // Reason swap while still protected -> AbortOwnerChanged
    let mut cur_reason_swap = baseline_cur.clone();
    cur_reason_swap.protection_reason_code = Some("database_server".into());
    assert!(matches!(
        check_per_owner_consent_regression(
            &consented,
            &CurrentOwnerProbeState::Alive(cur_reason_swap),
            false
        ),
        OwnerConsentVerdict::AbortOwnerChanged { .. }
    ));

    // Escalation Unprotected -> ProtectedOverrideableByUi -> AbortProtected
    let mut unprot_consented = consented.clone();
    unprot_consented.protection = ProtectionTier::Unprotected;
    unprot_consented.protection_reason_code = None;
    let mut escalated_cur = baseline_cur.clone();
    escalated_cur.protection = ProtectionTier::ProtectedOverrideableByUi;
    escalated_cur.protection_reason_code = Some("user_protected_app".into());
    assert!(matches!(
        check_per_owner_consent_regression(
            &unprot_consented,
            &CurrentOwnerProbeState::Alive(escalated_cur),
            false
        ),
        OwnerConsentVerdict::AbortProtected { .. }
    ));

    // Downgrade to Unprotected is allowed (and reason clears)
    let mut cur_downgrade = baseline_cur.clone();
    cur_downgrade.protection = ProtectionTier::Unprotected;
    cur_downgrade.protection_reason_code = None;
    assert_eq!(
        check_per_owner_consent_regression(
            &consented,
            &CurrentOwnerProbeState::Alive(cur_downgrade),
            false
        ),
        OwnerConsentVerdict::Proceed
    );

    // Target endpoint partial subset ({127.0.0.1, ::1} -> {127.0.0.1}) -> AbortOwnerChanged
    let mut cur_partial_ep = baseline_cur.clone();
    cur_partial_ep.target_endpoints = BTreeSet::from([ep_v4.clone()]);
    assert!(matches!(
        check_per_owner_consent_regression(
            &consented,
            &CurrentOwnerProbeState::Alive(cur_partial_ep),
            false
        ),
        OwnerConsentVerdict::AbortOwnerChanged { .. }
    ));

    // Empty target_endpoints with complete probe -> ExcludeSocketClosedBeforeKill
    let mut cur_closed = baseline_cur.clone();
    cur_closed.target_endpoints.clear();
    assert_eq!(
        check_per_owner_consent_regression(
            &consented,
            &CurrentOwnerProbeState::Alive(cur_closed),
            false
        ),
        OwnerConsentVerdict::ExcludeSocketClosedBeforeKill
    );

    // Empty target_endpoints with INCOMPLETE probe -> NEVER ExcludeSocketClosedBeforeKill!
    let mut cur_incomplete = baseline_cur.clone();
    cur_incomplete.target_endpoints.clear();
    cur_incomplete.target_probe_complete = false;
    assert!(matches!(
        check_per_owner_consent_regression(
            &consented,
            &CurrentOwnerProbeState::Alive(cur_incomplete),
            true
        ),
        OwnerConsentVerdict::AbortPartialScan { .. }
    ));

    // Matching target_endpoints with INCOMPLETE probe MUST STILL abort with AbortPartialScan EVEN WITH allow_collateral_unknown_override == true (R2 #4)!
    let mut consented_col_unk = consented.clone();
    consented_col_unk.completeness = ProtectionCompleteness::CollateralUnknown;
    let mut cur_incomplete_matching = baseline_cur.clone();
    cur_incomplete_matching.completeness = ProtectionCompleteness::CollateralUnknown;
    cur_incomplete_matching.target_probe_complete = false;
    assert!(matches!(
        check_per_owner_consent_regression(
            &consented_col_unk,
            &CurrentOwnerProbeState::Alive(cur_incomplete_matching),
            true
        ),
        OwnerConsentVerdict::AbortPartialScan { .. }
    ));

    // Incomplete probe with expanded target_endpoints -> AbortOwnerChanged even with override!
    let mut cur_incomplete_expanded = baseline_cur.clone();
    cur_incomplete_expanded
        .target_endpoints
        .insert(("0.0.0.0".to_string(), IpFamily::Ipv4));
    cur_incomplete_expanded.target_probe_complete = false;
    assert!(matches!(
        check_per_owner_consent_regression(
            &consented,
            &CurrentOwnerProbeState::Alive(cur_incomplete_expanded),
            true
        ),
        OwnerConsentVerdict::AbortOwnerChanged { .. }
    ));

    // CollateralUnknown WITH target_probe_complete == true:
    // - allow_collateral_unknown_override == true -> Proceed!
    // - allow_collateral_unknown_override == false -> AbortPartialScan!
    let mut cur_col_unk_complete = baseline_cur.clone();
    cur_col_unk_complete.completeness = ProtectionCompleteness::CollateralUnknown;
    cur_col_unk_complete.target_probe_complete = true;
    assert_eq!(
        check_per_owner_consent_regression(
            &consented_col_unk,
            &CurrentOwnerProbeState::Alive(cur_col_unk_complete.clone()),
            true
        ),
        OwnerConsentVerdict::Proceed
    );
    assert!(matches!(
        check_per_owner_consent_regression(
            &consented_col_unk,
            &CurrentOwnerProbeState::Alive(cur_col_unk_complete),
            false
        ),
        OwnerConsentVerdict::AbortPartialScan { .. }
    ));

    // IdentityOrRegistryUnknown / AbsoluteHardDeny -> AbortProtected
    let mut cur_id_unk = baseline_cur.clone();
    cur_id_unk.completeness = ProtectionCompleteness::IdentityOrRegistryUnknown;
    assert!(matches!(
        check_per_owner_consent_regression(
            &consented,
            &CurrentOwnerProbeState::Alive(cur_id_unk),
            true
        ),
        OwnerConsentVerdict::AbortProtected { .. }
    ));

    // Multi-owner plan precedence: Owner 1 exited, Owner 2 owner-changed -> whole plan AbortOwnerChanged
    let mut consented_map = BTreeMap::new();
    consented_map.insert((100, 1000), consented.clone());
    consented_map.insert((200, 2000), consented.clone());
    let mut current_map = BTreeMap::new();
    current_map.insert((100, 1000), CurrentOwnerProbeState::Exited);
    let mut cur2_changed = baseline_cur;
    cur2_changed.exe_dev = Some(77);
    current_map.insert((200, 2000), CurrentOwnerProbeState::Alive(cur2_changed));

    assert!(matches!(
        evaluate_plan_consent_regression(&consented_map, &current_map, false),
        PlanConsentVerdict::AbortOwnerChanged { .. }
    ));
}

#[test]
fn test_sqlite_v5_db_cas_idempotency_aba_and_busy_timeout_guard() {
    const { assert!(STATE_DB_SCHEMA_VERSION >= 5) };
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("state.db");
    let db = StateDb::open(&db_path).unwrap();

    // 1. Claim in_progress
    let outcome = db
        .claim_port_kill_in_progress(
            "kill-key-1",
            "cli:501:10:20",
            "payload-sha-1",
            "exec-uuid-1",
            "plan-hash-1",
            "boot-uuid-A",
            1_700_000_000,
            86_400,
        )
        .unwrap();
    assert_eq!(outcome, PortKillClaimOutcome::Claimed);

    // Lookup parses redacted_summary_json fields cleanly
    let row = db
        .lookup_port_kill_idempotency("kill-key-1")
        .unwrap()
        .expect("claimed row must exist");
    assert_eq!(row.execution_id.as_deref(), Some("exec-uuid-1"));
    assert_eq!(row.plan_hash.as_deref(), Some("plan-hash-1"));
    assert_eq!(row.caller_identity.as_deref(), Some("cli:501:10:20"));
    assert_eq!(row.payload_sha256.as_deref(), Some("payload-sha-1"));
    assert_eq!(row.status, "in_progress");
    assert_eq!(row.lease_boot_uuid.as_deref(), Some("boot-uuid-A"));
    assert_eq!(row.response_json, None);

    // Duplicate claim returns AlreadyExists without clobbering
    let dup = db
        .claim_port_kill_in_progress(
            "kill-key-1",
            "cli:501:10:20",
            "payload-sha-1",
            "exec-uuid-2",
            "plan-hash-2",
            "boot-uuid-A",
            1_700_000_001,
            86_400,
        )
        .unwrap();
    assert!(matches!(dup, PortKillClaimOutcome::AlreadyExists(_)));

    // Wrong execution_id NEVER commits, expires, or deletes exec-uuid-1's row!
    assert_eq!(
        db.commit_port_kill_completed_cas("kill-key-1", "exec-uuid-OLD", "{}")
            .unwrap(),
        0
    );
    assert_eq!(
        db.rollback_port_kill_in_progress_cas("kill-key-1", "exec-uuid-OLD")
            .unwrap(),
        0
    );
    assert_eq!(
        db.expire_port_kill_in_progress_cas("kill-key-1", "exec-uuid-OLD")
            .unwrap(),
        0
    );
    assert_eq!(
        db.lookup_port_kill_idempotency("kill-key-1")
            .unwrap()
            .unwrap()
            .status,
        "in_progress"
    );

    // Commit completed with matching execution_id
    assert_eq!(
        db.commit_port_kill_completed_cas("kill-key-1", "exec-uuid-1", r#"{"kind":"ok"}"#)
            .unwrap(),
        1
    );

    // Guard Drop / late expire / rollback AFTER completed MUST return rows_affected == 0 and NEVER clobber completed!
    assert_eq!(
        db.expire_port_kill_in_progress_cas("kill-key-1", "exec-uuid-1")
            .unwrap(),
        0
    );
    assert_eq!(
        db.rollback_port_kill_in_progress_cas("kill-key-1", "exec-uuid-1")
            .unwrap(),
        0
    );
    let completed_row = db
        .lookup_port_kill_idempotency("kill-key-1")
        .unwrap()
        .unwrap();
    assert_eq!(completed_row.status, "completed");
    assert_eq!(
        completed_row.response_json.as_deref(),
        Some(r#"{"kind":"ok"}"#)
    );

    // Pre-signal rollback with matching execution_id deletes in_progress row cleanly
    assert_eq!(
        db.claim_port_kill_in_progress(
            "kill-key-rb",
            "ui:501:10:20",
            "payload-sha-rb",
            "exec-rb-1",
            "plan-rb-1",
            "boot-uuid-A",
            1_700_000_010,
            86_400,
        )
        .unwrap(),
        PortKillClaimOutcome::Claimed
    );
    assert_eq!(
        db.rollback_port_kill_in_progress_cas("kill-key-rb", "exec-rb-1")
            .unwrap(),
        1
    );
    assert!(db
        .lookup_port_kill_idempotency("kill-key-rb")
        .unwrap()
        .is_none());

    // Bounded 500 ms busy_timeout under external write lock + restore to 5000 ms
    let holder = rusqlite::Connection::open(&db_path).unwrap();
    holder.execute_batch("BEGIN IMMEDIATE;").unwrap();

    let t0 = Instant::now();
    let busy_err = db
        .claim_port_kill_in_progress(
            "kill-key-busy",
            "cli:501:10:20",
            "payload-sha-busy",
            "exec-busy",
            "plan-busy",
            "boot-uuid-A",
            1_700_000_020,
            86_400,
        )
        .unwrap_err();
    let elapsed = t0.elapsed();
    assert!(
        is_db_busy_or_locked(&busy_err),
        "expected SQLITE_BUSY error, got {busy_err:?}"
    );
    assert!(
        elapsed < Duration::from_millis(2500),
        "expected ~500ms bounded timeout (not 5000ms!), took {elapsed:?}"
    );

    // Verify busy_timeout restored to 5000 ms on Drop!
    let restored_timeout: i64 = db
        .conn()
        .query_row("PRAGMA busy_timeout", [], |r| r.get(0))
        .unwrap();
    assert_eq!(restored_timeout, 5000);
    holder.execute_batch("ROLLBACK;").unwrap();

    // Verify real process metadata helper doesn't fail on self inode check
    let cur_exe = std::env::current_exe().unwrap();
    let cur_meta = fs::metadata(&cur_exe).unwrap();
    let SingleProcessProbeOutcome::Alive { meta, .. } =
        probe_process_listening_meta(std::process::id(), None)
    else {
        panic!("self must be alive");
    };
    assert_eq!(meta.exe_dev, Some(cur_meta.dev()));
    assert_eq!(meta.exe_ino, Some(cur_meta.ino()));
    let _unused: PathBuf = cur_exe;
}

#[test]
fn test_ipv6_wildcard_listener_cap_descendant_pid_reuse_and_depth32_fail_closed() {
    let _scan_guard = SCAN_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    // 1. Real [::]:0 listener + ListenerCapExceeded
    let l_v6_any = TcpListener::bind("[::]:0").unwrap();
    let p_v6_any = l_v6_any.local_addr().unwrap().port();
    let l_extra = TcpListener::bind("127.0.0.1:0").unwrap();
    let _p_extra = l_extra.local_addr().unwrap().port();

    let scan_v6 =
        scan_port_listeners(p_v6_any, Instant::now() + Duration::from_millis(2000)).unwrap();
    let g6 = scan_v6.groups.iter().find(|g| g.port == p_v6_any).unwrap();
    assert_eq!(g6.sockets[0].bind_addr, "::");
    assert_eq!(g6.sockets[0].family, IpFamily::Ipv6);
    assert_eq!(g6.sockets[0].exposure, BindExposure::AllInterfaces);

    let cap_scan = scan_listening_tcp_ports_with_limits(
        Instant::now() + Duration::from_millis(2000),
        MAX_FDS_PER_PID,
        1,
    )
    .unwrap();
    assert_eq!(
        cap_scan.verification_completeness,
        VerificationCompleteness::SameUidPartial
    );
    assert!(cap_scan
        .partial_reasons
        .contains(&PartialScanReason::ListenerCapExceeded));
    assert!(cap_scan.scan_truncated_globally);

    // 2. Descendant collection & PID-reuse guard
    let tree = BTreeMap::from([
        (
            100,
            ProcessTreeNode {
                pid: 100,
                ppid: 1,
                uid: 501,
                start_abstime: 500,
            },
        ),
        (
            101,
            ProcessTreeNode {
                pid: 101,
                ppid: 100,
                uid: 501,
                start_abstime: 600,
            },
        ),
        (
            102,
            ProcessTreeNode {
                pid: 102,
                ppid: 101,
                uid: 501,
                start_abstime: 700,
            },
        ),
        // Stale/reused child that started BEFORE target 100
        (
            103,
            ProcessTreeNode {
                pid: 103,
                ppid: 100,
                uid: 501,
                start_abstime: 400,
            },
        ),
    ]);
    let target_ok = BTreeSet::from([(100, 500)]);
    let desc = collect_live_descendants_from_tree(&tree, &target_ok);
    assert_eq!(desc, BTreeSet::from([(101, 600), (102, 700)]));

    // Target start_abstime mismatch -> 0 descendants attributed!
    let target_reused = BTreeSet::from([(100, 999)]);
    assert!(collect_live_descendants_from_tree(&tree, &target_reused).is_empty());

    // 3. Depth cap (32) ancestry walk -> fail-closed IdentityOrRegistryUnknown
    let mut deep_tree = BTreeMap::new();
    for depth in 0..=(ANCESTOR_WALK_DEPTH_CAP as u32 + 2) {
        let pid = 2000 + depth;
        let ppid = if depth == 0 { 1 } else { 2000 + depth - 1 };
        deep_tree.insert(
            pid,
            ProcessTreeNode {
                pid,
                ppid,
                uid: 501,
                start_abstime: 100 + u64::from(depth),
            },
        );
    }
    let deep_leaf_pid = 2000 + ANCESTOR_WALK_DEPTH_CAP as u32 + 2;
    let deep_meta = dummy_meta(
        deep_leaf_pid,
        deep_leaf_pid - 1,
        100 + u64::from(ANCESTOR_WALK_DEPTH_CAP as u32 + 2),
        "/opt/homebrew/bin/node",
        "node",
    );
    let ctx = PortPolicyContext::default();
    let peer_anc = build_peer_ancestry_cache(&ctx, &deep_tree);
    let eps = BTreeSet::from([(3000, "127.0.0.1".into(), IpFamily::Ipv4)]);
    let ev_deep = evaluate_owner_policy(&deep_meta, &eps, 3000, false, &deep_tree, &peer_anc, &ctx);
    assert_eq!(ev_deep.protection, ProtectionTier::AbsoluteHardDeny);
    assert_eq!(
        ev_deep.protection_completeness,
        ProtectionCompleteness::IdentityOrRegistryUnknown
    );

    // 4. evaluate_scan_groups + filter_default_dev_groups + build_pre_signal_baseline_from_scan
    let m_dev = dummy_meta(3001, 3000, 500, "/opt/homebrew/bin/node", "node");
    let m_shell = dummy_meta(3000, 1, 100, "/bin/zsh", "zsh");
    let small_tree = default_tree_for(&[&m_dev, &m_shell]);
    let scan = ListeningPortScanResult {
        groups: vec![
            DevPortGroup {
                port: 5173,
                sockets: vec![DevPortSocket {
                    bind_addr: "127.0.0.1".into(),
                    family: IpFamily::Ipv4,
                    exposure: BindExposure::Loopback,
                    owners: vec![make_dev_owner(m_dev.clone(), 5173, &[])],
                }],
                total_rss_mb: 64,
                any_lan_exposed: false,
                is_known_dev_port_hint: true,
            },
            DevPortGroup {
                port: 49999,
                sockets: vec![DevPortSocket {
                    bind_addr: "127.0.0.1".into(),
                    family: IpFamily::Ipv4,
                    exposure: BindExposure::Loopback,
                    owners: vec![make_dev_owner(m_shell.clone(), 49999, &[])],
                }],
                total_rss_mb: 64,
                any_lan_exposed: false,
                is_known_dev_port_hint: false,
            },
        ],
        verification_completeness: VerificationCompleteness::SameUidComplete,
        partial_reasons: vec![],
        other_uid_pids_skipped: 0,
        total_listeners_observed: 2,
        scan_truncated_globally: false,
        processes_by_pid: BTreeMap::from([(3001, m_dev), (3000, m_shell)]),
        process_tree: small_tree,
    };
    let evaluated = evaluate_scan_groups(&scan, &ctx);
    assert_eq!(evaluated.len(), 2);
    let filtered = filter_default_dev_groups(evaluated);
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].port, 5173);

    let baseline = build_pre_signal_baseline_from_scan(5173, &BTreeSet::from([(3001, 500)]), &scan);
    assert!(baseline.baseline_unselected_owners.is_empty());
    assert_eq!(
        baseline.baseline_completeness,
        VerificationCompleteness::SameUidComplete
    );
}

#[test]
fn test_launch_agent_discovery_skips_fifo_nonblocking_supports_symlink_and_enforces_deadline() {
    let tmp = TempDir::new().unwrap();
    let la_dir = tmp.path().join("LaunchAgents");
    let ext_dir = tmp.path().join("HomebrewCellar");
    fs::create_dir_all(&la_dir).unwrap();
    fs::create_dir_all(&ext_dir).unwrap();

    // 1. Create a real FIFO named `evil.plist` with NO writer (would hang `File::open` indefinitely!).
    let fifo_path = la_dir.join("evil.plist");
    let c_fifo = std::ffi::CString::new(fifo_path.to_str().unwrap()).unwrap();
    let rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };
    assert_eq!(rc, 0, "mkfifo failed: {}", std::io::Error::last_os_error());

    // 2. Create a valid regular `good.plist`.
    let good_bin = tmp.path().join("good-launchd-bin");
    fs::write(&good_bin, b"#!/bin/sh\n").unwrap();
    fs::write(
        la_dir.join("good.plist"),
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>Program</key><string>{}</string></dict></plist>"#,
            good_bin.display()
        ),
    )
    .unwrap();

    // 3. Create a Homebrew-style symlink plist pointing to a regular plist file outside `la_dir`.
    let brew_bin = tmp.path().join("brew-redis-bin");
    fs::write(&brew_bin, b"#!/bin/sh\n").unwrap();
    let brew_target_plist = ext_dir.join("homebrew.mxcl.custom.plist");
    fs::write(
        &brew_target_plist,
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>ProgramArguments</key><array><string>{}</string></array></dict></plist>"#,
            brew_bin.display()
        ),
    )
    .unwrap();
    symlink(
        &brew_target_plist,
        la_dir.join("homebrew.mxcl.custom.plist"),
    )
    .unwrap();

    let t0 = Instant::now();
    let (gen_rt, conf_exes) = discover_launch_agent_hints_in_dirs_bounded(
        &[&la_dir],
        Duration::from_millis(LAUNCH_AGENT_DISCOVERY_DEADLINE_MS),
    )
    .expect("bounded LaunchAgent discovery must succeed without blocking on FIFO");
    let elapsed = t0.elapsed();
    assert!(
        elapsed < Duration::from_millis(200),
        "discovery took too long ({elapsed:?}), FIFO may have blocked"
    );
    assert!(gen_rt.is_empty());

    let canon_good = fs::canonicalize(&good_bin)
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let canon_brew = fs::canonicalize(&brew_bin)
        .unwrap()
        .to_string_lossy()
        .into_owned();
    assert!(conf_exes.contains(&canon_good));
    assert!(conf_exes.contains(&canon_brew));

    // 4. Zero deadline must fail deterministically instead of silently returning empty.
    let err = discover_launch_agent_hints_in_dirs_bounded(&[&la_dir], Duration::ZERO)
        .expect_err("zero deadline must fail");
    assert!(err.contains("deadline"));
}

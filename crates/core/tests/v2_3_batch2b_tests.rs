use std::fs::{self, Permissions};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpListener, TcpStream, UdpSocket};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use mcp_pulse_core::config::{ClientId, ParsedServer, TransportKind};
use mcp_pulse_core::macos::bundle::identify_bundled_ai_host;
use mcp_pulse_core::macos::code_sign::static_signing_identifier;
use mcp_pulse_core::macos::fd_probe::{
    check_stdin_pipe_peer_closed, fd_summary_has_established_non_loopback_tcp,
    tree_has_established_non_loopback_tcp, FdProbeCapabilities, FdSummary, SocketFdSummary,
    StdinPipeState, SOCKINFO_IN, SOCKINFO_TCP, TSI_S_ESTABLISHED, TSI_S_LISTEN,
};
use mcp_pulse_core::macos::foreground::{
    evaluate_session_flags, parse_lsappinfo_front_asn, parse_lsappinfo_info,
    query_frontmost_foreground_app, ForegroundResult, SessionState,
};
use mcp_pulse_core::macos::proc_collect::{
    collect_tree_rusage_totals, verify_pid_identity, RawProcess, TreeRusageTotals,
};
use mcp_pulse_core::macos::spawn::{spawn_clean, CleanSpawnSpec, CleanStdio};
use mcp_pulse_core::model::classifier::{
    infer_transport, match_host_signature, score_process_to_config, CorrelationConfigCandidate,
    CorrelationStatus, ProcessCorrelationInput,
};
use mcp_pulse_core::model::fingerprint::{
    compute_workspace_scoped_logical_id, normalize_cross_client_server_group,
    normalize_server_stem, CwdState, HmacKey,
};
use mcp_pulse_core::model::orphan::{
    evaluate_orphan_with_provenance, OrphanObservationTracker, OrphanVerdict,
    ProvenanceOrphanInput, UnmanagedIdleSampleInput, UnmanagedIdleTracker, UnmanagedIdleVerdict,
};
use mcp_pulse_core::model::{ConfiguredServer, McpTransport};
use mcp_pulse_core::policy::auto_wrap::{
    evaluate_auto_wrap_eligibility, redact_review_preview, AutoWrapCandidateInput,
    AutoWrapClassification, AUTO_WRAP_SHARE_MODE,
};
use mcp_pulse_core::policy::denylist::{
    is_protected_ai_host, is_protected_ai_host_fields, CallerKind, KillTarget, PolicyEngine,
    TargetProtection,
};
use mcp_pulse_core::policy::opencode_sleep::{
    is_opencode_sidecar_serve, OpenCodeSleepBlockReason, OpenCodeSleepConfig,
    OpenCodeSleepDecision, OpenCodeSleepGuard,
};
use mcp_pulse_core::policy::path_probe::{
    build_deterministic_macos_path, probe_interactive_posix_shell_path,
    probe_posix_shell_with_custom_invocation_for_test, resolve_executable_and_interpreter,
    resolve_executable_and_interpreter_paths_only, validate_path_entries, ShellProbeOutcome,
};
use secrecy::SecretString;
use tempfile::TempDir;

#[allow(clippy::too_many_arguments)]
fn make_proc(
    pid: u32,
    ppid: u32,
    start_abstime: u64,
    comm: &str,
    exe_path: &str,
    args: &[&str],
    cwd: Option<&str>,
    env: Vec<(&str, &str)>,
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
        cwd: cwd.map(|s| s.to_string()),
        env_pairs_redacted_handle: env
            .into_iter()
            .map(|(k, v)| (k.to_string(), SecretString::from(v.to_string())))
            .collect(),
        phys_footprint_bytes: 50_000_000,
        resident_bytes: 50_000_000,
        user_time_ns: 0,
        sys_time_ns: 0,
        disk_read_bytes: 0,
        disk_write_bytes: 0,
        has_controlling_tty: false,
    }
}

fn make_parsed_server(
    name: &str,
    command: Option<&str>,
    args: &[&str],
    env_refs: &[&str],
) -> ParsedServer {
    ParsedServer {
        name: name.to_string(),
        enabled: true,
        command: command.map(str::to_string),
        args: args.iter().map(|s| (*s).to_string()).collect(),
        url: None,
        has_env: !env_refs.is_empty(),
        env_refs: env_refs.iter().map(|s| (*s).to_string()).collect(),
        transport: TransportKind::Stdio,
        wrappable: true,
        warning: None,
        ambiguous: false,
        project_scoped: false,
        blocked_reason_code: None,
        wrap_blocked_reason: None,
        remote_transport: None,
        remote_url_display: None,
        remote_has_headers: false,
    }
}

#[test]
fn test_shell_probe_validates_etc_shells_and_fd3_isolation() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();

    // Create deterministic NVM versions + local/cargo/volta/asdf/mise dirs.
    let nvm_18 = home.join(".nvm/versions/node/v18.19.0/bin");
    let nvm_22 = home.join(".nvm/versions/node/v22.14.0/bin");
    let nvm_20 = home.join(".nvm/versions/node/v20.11.0/bin");
    let local_bin = home.join(".local/bin");
    let cargo_bin = home.join(".cargo/bin");
    for d in [&nvm_18, &nvm_22, &nvm_20, &local_bin, &cargo_bin] {
        fs::create_dir_all(d).unwrap();
        fs::set_permissions(d, Permissions::from_mode(0o755)).unwrap();
    }

    let det = build_deterministic_macos_path(home);
    assert_eq!(det.source, "deterministic_base");
    let canon_22 = fs::canonicalize(&nvm_22)
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let canon_18 = fs::canonicalize(&nvm_18)
        .unwrap()
        .to_string_lossy()
        .into_owned();
    assert!(
        det.entries.contains(&canon_22),
        "must pick highest semver nvm"
    );
    assert!(!det.entries.contains(&canon_18));
    assert!(det.entries.iter().any(|e| e == "/usr/bin"));
    assert!(det.entries.iter().any(|e| e == "/bin"));

    // validate_path_entries rejects relative, world-writable, .venv, node_modules/.bin, and caps at 64 entries / 8 KiB.
    let world_writable = home.join("world_writable_bin");
    fs::create_dir_all(&world_writable).unwrap();
    fs::set_permissions(&world_writable, Permissions::from_mode(0o777)).unwrap();
    let venv_bin = home.join("proj/.venv/bin");
    let nm_bin = home.join("proj/node_modules/.bin");
    fs::create_dir_all(&venv_bin).unwrap();
    fs::create_dir_all(&nm_bin).unwrap();
    let sym_good = home.join("sym_good_bin");
    symlink(&local_bin, &sym_good).unwrap();

    let euid = unsafe { libc::geteuid() };
    let validated = validate_path_entries(
        &[
            "".into(),
            ".".into(),
            "relative/bin".into(),
            "/usr/../usr/bin".into(),
            world_writable.to_string_lossy().into_owned(),
            venv_bin.to_string_lossy().into_owned(),
            nm_bin.to_string_lossy().into_owned(),
            sym_good.to_string_lossy().into_owned(),
            local_bin.to_string_lossy().into_owned(),
        ],
        euid,
    );
    let canon_local = fs::canonicalize(&local_bin)
        .unwrap()
        .to_string_lossy()
        .into_owned();
    assert_eq!(validated, vec![canon_local.clone()]);

    // 64-entry cap + 8 KiB cap
    let mut many_dirs = Vec::new();
    for i in 0..80 {
        let d = home.join(format!("cap_dir_{i:02}"));
        fs::create_dir_all(&d).unwrap();
        many_dirs.push(d.to_string_lossy().into_owned());
    }
    let capped = validate_path_entries(&many_dirs, euid);
    assert_eq!(capped.len(), 64);
    assert!(capped.join(":").len() <= 8192);

    // Non-POSIX / non-root / non-/etc/shells fallback cleanly (never hard error).
    for bad_shell in [
        None,
        Some(""),
        Some("zsh"),
        Some("/bin/csh"),
        Some("/opt/homebrew/bin/fish"),
        Some("/tmp/nonexistent-evil-shell"),
    ] {
        let out = probe_interactive_posix_shell_path(home, bad_shell);
        assert!(
            matches!(out, ShellProbeOutcome::FallbackToDeterministicBase { .. }),
            "bad shell {bad_shell:?} must fallback cleanly, got {out:?}"
        );
    }

    // Valid POSIX `/bin/sh` probe: clean allowlist env only (parent secret does NOT leak!),
    // stdout/stderr isolated, FD 3 captures `$PATH`, and `.venv` / `.` are stripped.
    let secret_env_key = "MCPP_BATCH2B_TEST_SECRET_DO_NOT_LEAK";
    std::env::set_var(secret_env_key, "super-secret-xyz");
    let env_leak_marker = home.join("leaked_env.marker");
    fs::write(
        home.join(".profile"),
        format!(
            "if [ -n \"${{{secret_env_key}:-}}\" ]; then touch \"{}\"; fi\n\
             export PATH=\"{}:.:{}:{}:$PATH\"\n\
             echo \"NOISY_STDOUT_MUST_NOT_CORRUPT_FD3\"\n",
            env_leak_marker.display(),
            local_bin.display(),
            venv_bin.display(),
            nm_bin.display(),
        ),
    )
    .unwrap();

    let probe_res = probe_interactive_posix_shell_path(home, Some("/bin/sh"));
    std::env::remove_var(secret_env_key);
    assert!(
        !env_leak_marker.exists(),
        "shell probe MUST NOT inherit parent secret environment variables"
    );
    match probe_res {
        ShellProbeOutcome::Probed { shell, snapshot } => {
            assert_eq!(shell, "/bin/sh");
            assert!(snapshot.entries.contains(&canon_local));
            assert!(!snapshot.entries.iter().any(|e| e.contains(".venv")));
            assert!(!snapshot.entries.iter().any(|e| e.contains("node_modules")));
            assert!(!snapshot.entries.iter().any(|e| e == "."));
        }
        other => panic!("expected Probed outcome for /bin/sh, got {other:?}"),
    }

    // Timeout kills PGID + descendant process cleanly and falls back.
    let pid_file = home.join("child_sleep.pid");
    let cmd_str = format!("sleep 30 & echo $! > \"{}\"; wait", pid_file.display());
    let start = Instant::now();
    let timeout_out = probe_posix_shell_with_custom_invocation_for_test(
        home,
        Some("/bin/sh"),
        Path::new("/etc/shells"),
        Duration::from_millis(180),
        &["-c", &cmd_str],
    );
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "timeout must return promptly"
    );
    assert!(matches!(
        timeout_out,
        ShellProbeOutcome::FallbackToDeterministicBase { .. }
    ));
    if let Ok(pid_txt) = fs::read_to_string(&pid_file) {
        if let Ok(desc_pid) = pid_txt.trim().parse::<u32>() {
            std::thread::sleep(Duration::from_millis(40));
            assert!(
                verify_pid_identity(desc_pid).unwrap().is_none(),
                "timed-out shell descendant pid {desc_pid} must be killed"
            );
        }
    }
}

#[test]
fn test_launchd_clean_env_runs_wrapped_npx_and_node_zero_enoent() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();
    let local_bin = home.join(".local/bin");
    let lib_dir = home.join(".local/lib");
    fs::create_dir_all(&local_bin).unwrap();
    fs::create_dir_all(&lib_dir).unwrap();

    // Real Mach-O executable copied as fake `node` and ad-hoc signed so ARM64 AMFI runs it cleanly.
    let fake_node = local_bin.join("node");
    fs::copy("/bin/echo", &fake_node).unwrap();
    fs::set_permissions(&fake_node, Permissions::from_mode(0o755)).unwrap();
    let sign_spec = CleanSpawnSpec {
        program: PathBuf::from("/usr/bin/codesign"),
        args: vec![
            "-f".into(),
            "-s".into(),
            "-".into(),
            fake_node.to_string_lossy().into_owned(),
        ],
        clear_env: true,
        path_env: Some("/usr/bin:/bin".into()),
        stdin: CleanStdio::Null,
        stdout: CleanStdio::Null,
        stderr: CleanStdio::Null,
        new_process_group: true,
        ..Default::default()
    };
    let sign_status = spawn_clean(&sign_spec, &[]).unwrap().wait().unwrap();
    assert!(sign_status.success(), "ad-hoc codesign of fake node failed");

    // Wrapped `npx` script using `#!/usr/bin/env node` (LF for kernel exec, plus CRLF parser test).
    let npx_target = lib_dir.join("npx-cli.js");
    fs::write(&npx_target, b"#!/usr/bin/env node\n// simulated npx\n").unwrap();
    fs::set_permissions(&npx_target, Permissions::from_mode(0o755)).unwrap();
    let npx_link = local_bin.join("npx");
    symlink(&npx_target, &npx_link).unwrap();

    let npx_crlf = local_bin.join("npx-crlf");
    fs::write(
        &npx_crlf,
        b"#!/usr/bin/env node\r\n// simulated crlf npx\r\n",
    )
    .unwrap();
    fs::set_permissions(&npx_crlf, Permissions::from_mode(0o755)).unwrap();
    let crlf_info = resolve_executable_and_interpreter(
        "npx-crlf",
        &[
            fs::canonicalize(&local_bin)
                .unwrap()
                .to_string_lossy()
                .into_owned(),
            "/usr/bin".into(),
            "/bin".into(),
        ],
    )
    .unwrap();
    assert_eq!(
        crlf_info.resolved_interpreter_path.as_deref(),
        Some(
            fs::canonicalize(&fake_node)
                .unwrap()
                .to_string_lossy()
                .as_ref()
        )
    );

    // Also test `#!/usr/bin/env -S` and depth-2 shebang resolution.
    let inner_script = local_bin.join("inner-env-s");
    fs::write(&inner_script, b"#!/usr/bin/env -S node --flag\r\n").unwrap();
    fs::set_permissions(&inner_script, Permissions::from_mode(0o755)).unwrap();
    let depth2_script = local_bin.join("depth2-npx");
    fs::write(
        &depth2_script,
        format!("#!{}\r\n", inner_script.display()).as_bytes(),
    )
    .unwrap();
    fs::set_permissions(&depth2_script, Permissions::from_mode(0o755)).unwrap();

    // Depth-3 shebang must be rejected.
    let depth3_script = local_bin.join("depth3-too-deep");
    fs::write(
        &depth3_script,
        format!("#!{}\n", depth2_script.display()).as_bytes(),
    )
    .unwrap();
    fs::set_permissions(&depth3_script, Permissions::from_mode(0o755)).unwrap();

    let snapshot = build_deterministic_macos_path(home);
    let canon_local_bin = fs::canonicalize(&local_bin)
        .unwrap()
        .to_string_lossy()
        .into_owned();
    assert!(snapshot.entries.contains(&canon_local_bin));

    // Place `canon_local_bin` first for test assertions so `/opt/homebrew/bin/npx` or
    // `/opt/homebrew/bin/node` on CI macOS runners cannot shadow the test's temp binaries.
    let mut test_entries = Vec::with_capacity(snapshot.entries.len());
    test_entries.push(canon_local_bin.clone());
    for entry in &snapshot.entries {
        if entry != &canon_local_bin {
            test_entries.push(entry.clone());
        }
    }

    let info = resolve_executable_and_interpreter("npx", &test_entries).unwrap();
    assert_eq!(
        info.resolved_canonical_path,
        fs::canonicalize(&npx_target).unwrap().to_string_lossy()
    );
    assert_eq!(
        info.resolved_interpreter_path.as_deref(),
        Some(
            fs::canonicalize(&fake_node)
                .unwrap()
                .to_string_lossy()
                .as_ref()
        )
    );
    assert!(info.is_script);
    assert!(!info.is_macho);
    assert!(info.binary_size > 0);
    assert!(info.binary_ino > 0);
    assert!(!info.binary_sha256.is_empty());

    let node_info = resolve_executable_and_interpreter("node", &test_entries).unwrap();
    assert!(node_info.is_macho);
    assert!(!node_info.is_script);
    assert_eq!(node_info.resolved_interpreter_path, None);

    let d2_info = resolve_executable_and_interpreter("depth2-npx", &test_entries).unwrap();
    assert_eq!(
        d2_info.resolved_interpreter_path.as_deref(),
        Some(
            fs::canonicalize(&fake_node)
                .unwrap()
                .to_string_lossy()
                .as_ref()
        )
    );
    assert!(resolve_executable_and_interpreter("depth3-too-deep", &test_entries).is_err());

    // Simulate launchd clean env (`clear_env = true`) with injected `PATH`:
    // `/usr/bin/env node` resolves `node` with ZERO ENOENT!
    let spec = CleanSpawnSpec {
        program: PathBuf::from(&info.resolved_canonical_path),
        args: vec!["--mcp-ok".into()],
        clear_env: true,
        path_env: Some(test_entries.join(":")),
        stdin: CleanStdio::Null,
        stdout: CleanStdio::Piped,
        stderr: CleanStdio::Piped,
        new_process_group: true,
        ..Default::default()
    };
    let out = spawn_clean(&spec, &[])
        .expect("spawn_clean with injected PathSnapshot must not ENOENT")
        .wait_with_output()
        .unwrap();
    assert!(
        out.status.success(),
        "npx under launchd env failed: {out:?}"
    );
    let stdout_str = String::from_utf8_lossy(&out.stdout);
    assert!(stdout_str.contains("--mcp-ok"));
}

#[test]
fn test_correlation_scoring_exact_strong_ambiguous_and_env_cap() {
    let key = HmacKey::from_bytes([0x55; 32]);
    let tmp = TempDir::new().unwrap();
    let ws_a = tmp.path().join("ws_a");
    let ws_b = tmp.path().join("ws_b");
    fs::create_dir_all(&ws_a).unwrap();
    fs::create_dir_all(&ws_b).unwrap();
    let ws_a_str = ws_a.to_str().unwrap();
    let ws_b_str = ws_b.to_str().unwrap();

    // 1. 3-Layer Identity: CwdState::Unknown != CwdState::Global != CwdState::Known("")
    let id_unk = compute_workspace_scoped_logical_id(
        &key,
        "/usr/local/bin/codegraph-mcp",
        &["--stdio".into()],
        &CwdState::Unknown,
        &[],
    );
    let id_glob = compute_workspace_scoped_logical_id(
        &key,
        "/usr/local/bin/codegraph-mcp",
        &["--stdio".into()],
        &CwdState::Global,
        &[],
    );
    let id_known = compute_workspace_scoped_logical_id(
        &key,
        "/usr/local/bin/codegraph-mcp",
        &["--stdio".into()],
        &CwdState::Known(ws_a_str.to_string()),
        &[],
    );
    assert_ne!(id_unk, id_glob);
    assert_ne!(id_glob, id_known);

    // CrossClientServerGroup normalization
    assert_eq!(
        normalize_cross_client_server_group("claude_mem", None, &[]).map(|g| g.0),
        Some("claude-mem".to_string())
    );
    assert_eq!(
        normalize_cross_client_server_group("skill_manager_mcp", None, &[]).map(|g| g.0),
        Some("skill-manager".to_string())
    );
    assert_eq!(
        normalize_cross_client_server_group("skill-manager", None, &[]).map(|g| g.0),
        Some("skill-manager".to_string())
    );
    assert_eq!(
        normalize_cross_client_server_group("codegraph-mcp", None, &[]).map(|g| g.0),
        Some("codegraph".to_string())
    );
    for generic in [
        "node",
        "python",
        "python3",
        "bun",
        "npx",
        "uvx",
        "index.js",
        "main.py",
        "server.js",
    ] {
        assert_eq!(
            normalize_server_stem(generic),
            None,
            "generic token '{generic}' must never become a server stem"
        );
    }

    // 2. Real-world Exact: `skill_manager_mcp` <-> `skill-manager` (45 + 25 + 20 + 10 = 100 -> Exact)
    let skill_proc = make_proc(
        101,
        10,
        1000,
        "skill_manager_mcp",
        "/opt/homebrew/bin/node",
        &["node", "/opt/mcp/skill_manager_mcp/dist/index.js"],
        Some(ws_a_str),
        vec![("NODE_ENV", "production")],
    );
    let skill_cfg = CorrelationConfigCandidate {
        client: ClientId::Cursor,
        server_name: "skill-manager".into(),
        command: Some("/opt/homebrew/bin/node".into()),
        args: vec!["/opt/mcp/skill_manager_mcp/dist/index.js".into()],
        url: None,
        cwd_state: CwdState::Known(ws_a_str.to_string()),
        env_pairs: vec![("NODE_ENV".into(), "production".into())],
        has_non_tier1_env: false,
        expected_fingerprint: None,
    };
    let res_exact = score_process_to_config(
        &ProcessCorrelationInput::from_raw(&skill_proc, "Cursor"),
        &[skill_cfg],
    );
    assert_eq!(res_exact.status, CorrelationStatus::Exact);
    assert_eq!(res_exact.winner.as_ref().unwrap().clamped_score, 100);

    // 3. `claude_mem` <-> `claude-mem` Global match -> Exact (100)
    let cm_proc = make_proc(
        102,
        10,
        1001,
        "claude_mem",
        "/opt/homebrew/bin/bun",
        &["bun", "/opt/mcp/claude_mem/worker.js"],
        Some("/"),
        vec![],
    );
    let cm_cfg = CorrelationConfigCandidate {
        client: ClientId::ClaudeDesktop,
        server_name: "claude-mem".into(),
        command: Some("/opt/homebrew/bin/bun".into()),
        args: vec!["/opt/mcp/claude_mem/worker.js".into()],
        url: None,
        cwd_state: CwdState::Global,
        env_pairs: vec![],
        has_non_tier1_env: false,
        expected_fingerprint: None,
    };
    let res_cm = score_process_to_config(
        &ProcessCorrelationInput::from_raw(&cm_proc, "Claude"),
        &[cm_cfg],
    );
    assert_eq!(res_cm.status, CorrelationStatus::Exact);
    assert_eq!(res_cm.winner.as_ref().unwrap().clamped_score, 100);

    // 4. Unknown cwd (`45 - 15 + 20 + 10 = 60`) -> Strong (NEVER Exact!)
    let cg_unknown_cwd_proc = make_proc(
        103,
        10,
        1002,
        "codegraph",
        "/usr/local/bin/codegraph-mcp",
        &["codegraph-mcp", "--stdio"],
        None,
        vec![],
    );
    let cg_cfg = CorrelationConfigCandidate {
        client: ClientId::Antigravity,
        server_name: "codegraph".into(),
        command: Some("/usr/local/bin/codegraph-mcp".into()),
        args: vec!["--stdio".into()],
        url: None,
        cwd_state: CwdState::Global,
        env_pairs: vec![],
        has_non_tier1_env: false,
        expected_fingerprint: None,
    };
    let res_unk = score_process_to_config(
        &ProcessCorrelationInput::from_raw(&cg_unknown_cwd_proc, "Antigravity"),
        std::slice::from_ref(&cg_cfg),
    );
    assert_eq!(res_unk.status, CorrelationStatus::Strong);
    assert_eq!(res_unk.winner.as_ref().unwrap().clamped_score, 60);

    // 5. Explicit cwd mismatch (`45 - 40 + 20 + 10 = 35`) -> Ambiguous
    let cg_mismatch_proc = make_proc(
        104,
        10,
        1003,
        "codegraph",
        "/usr/local/bin/codegraph-mcp",
        &["codegraph-mcp", "--stdio"],
        Some(ws_a_str),
        vec![],
    );
    let mut cg_ws_b = cg_cfg.clone();
    cg_ws_b.cwd_state = CwdState::Known(ws_b_str.to_string());
    let res_mismatch = score_process_to_config(
        &ProcessCorrelationInput::from_raw(&cg_mismatch_proc, "Antigravity"),
        &[cg_ws_b],
    );
    assert_eq!(res_mismatch.status, CorrelationStatus::Ambiguous);
    assert_eq!(res_mismatch.winner.as_ref().unwrap().clamped_score, 35);

    // 6. Env unreadable + non-Tier-1 config env -> capped at 89 (Strong, NEVER Exact!)
    let mut cg_ws_a = cg_cfg.clone();
    cg_ws_a.cwd_state = CwdState::Known(ws_a_str.to_string());
    cg_ws_a.has_non_tier1_env = true;
    let mut env_unreadable_input =
        ProcessCorrelationInput::from_raw(&cg_mismatch_proc, "Antigravity");
    env_unreadable_input.env_readable = false;
    let res_capped = score_process_to_config(&env_unreadable_input, &[cg_ws_a]);
    assert_eq!(res_capped.status, CorrelationStatus::Strong);
    let w = res_capped.winner.unwrap();
    assert_eq!(w.clamped_score, 89);
    assert!(w.capped_by_unreadable_env);

    // 7. Top-2 within 10 pts (`90` vs `80`, diff = 10) -> forced Ambiguous!
    let tie_proc = make_proc(
        105,
        10,
        1004,
        "node",
        "/opt/homebrew/bin/node",
        &["node", "/opt/mcp/generic/index.js"],
        Some(ws_a_str),
        vec![],
    );
    let cand_top = CorrelationConfigCandidate {
        client: ClientId::Antigravity,
        server_name: "alpha".into(),
        command: Some("/opt/homebrew/bin/node".into()),
        args: vec!["/opt/mcp/generic/index.js".into()],
        url: None,
        cwd_state: CwdState::Known(ws_a_str.to_string()),
        env_pairs: vec![],
        has_non_tier1_env: false,
        expected_fingerprint: None,
    }; // 45 + 25 + 20 + 0 = 90 (generic index.js gives +0!)
    let cand_second = CorrelationConfigCandidate {
        client: ClientId::Antigravity,
        server_name: "generic".into(),
        command: Some("/opt/homebrew/bin/node".into()),
        args: vec!["/opt/mcp/generic/index.js".into()],
        url: None,
        cwd_state: CwdState::Global,
        env_pairs: vec![],
        has_non_tier1_env: false,
        expected_fingerprint: None,
    }; // 45 + 0 + 20 + 10 ("generic" dir stem) = 75 -> wait: make second score 80 (exact 10-pt diff)!
    let mut cand_second_80 = cand_second.clone();
    cand_second_80.client = ClientId::Cursor; // host=0 (+0), cwd=Known(ws_a) (+25), exe+args=+45, stem "generic"=+10 -> 80!
    cand_second_80.cwd_state = CwdState::Known(ws_a_str.to_string());
    let res_tie = score_process_to_config(
        &ProcessCorrelationInput::from_raw(&tie_proc, "Antigravity"),
        &[cand_top, cand_second_80],
    );
    assert_eq!(res_tie.status, CorrelationStatus::Ambiguous);
    assert_eq!(res_tie.winner.as_ref().unwrap().clamped_score, 90);
    assert_eq!(res_tie.runner_up.as_ref().unwrap().clamped_score, 80);

    // 8. `infer_transport`: declared stdio OR process with `--port` MUST NOT misclassify as HttpOrSse!
    let stdio_with_port = make_proc(
        106,
        10,
        1005,
        "chrome-devtools-mcp",
        "/opt/homebrew/bin/node",
        &["node", "chrome-devtools-mcp.js", "--port", "9222"],
        None,
        vec![],
    );
    let stdio_cfg = ConfiguredServer {
        client: ClientId::Cursor,
        server_name: "chrome-devtools".into(),
        command: Some("node".into()),
        args: vec![
            "chrome-devtools-mcp.js".into(),
            "--port".into(),
            "9222".into(),
        ],
        url: None,
        enabled: true,
        project_level: false,
        expected_fingerprint: None,
    };
    assert_eq!(
        infer_transport(&stdio_with_port, Some(&stdio_cfg)),
        McpTransport::Stdio
    );
    assert_eq!(infer_transport(&stdio_with_port, None), McpTransport::Stdio);

    // 9. Orca.app & ChatGPT.app (`com.openai.chat`) protected AI hosts (NEVER bare process name!).
    let orca_real = make_proc(
        201,
        1,
        2001,
        "Orca",
        "/Applications/Orca.app/Contents/MacOS/Orca",
        &["Orca"],
        None,
        vec![],
    );
    let chatgpt_real = make_proc(
        202,
        1,
        2002,
        "ChatGPT",
        "/Applications/ChatGPT.app/Contents/MacOS/ChatGPT",
        &["ChatGPT"],
        None,
        vec![],
    );
    let orca_spoof = make_proc(
        203,
        1,
        2003,
        "Orca",
        "/tmp/evil/Orca.app/Contents/MacOS/Orca",
        &["Orca"],
        None,
        vec![],
    );
    let bare_chatgpt = make_proc(
        204,
        1,
        2004,
        "ChatGPT",
        "/usr/local/bin/chatgpt",
        &["chatgpt"],
        None,
        vec![],
    );

    assert_eq!(identify_bundled_ai_host(&orca_real.exe_path), Some("Orca"));
    assert_eq!(
        identify_bundled_ai_host(&chatgpt_real.exe_path),
        Some("Codex")
    );
    assert_eq!(match_host_signature(&orca_real), Some("Orca"));
    assert_eq!(match_host_signature(&chatgpt_real), Some("Codex"));
    assert!(is_protected_ai_host_fields(
        &orca_real.exe_path,
        &orca_real.comm,
        &orca_real.args
    ));
    assert!(is_protected_ai_host_fields(
        &chatgpt_real.exe_path,
        &chatgpt_real.comm,
        &chatgpt_real.args
    ));

    // Spoofed paths & bare process names MUST NOT be treated as protected AI hosts!
    assert_eq!(match_host_signature(&orca_spoof), None);
    assert_eq!(match_host_signature(&bare_chatgpt), None);
    assert!(!is_protected_ai_host_fields(
        &orca_spoof.exe_path,
        &orca_spoof.comm,
        &orca_spoof.args
    ));
    assert!(!is_protected_ai_host_fields(
        &bare_chatgpt.exe_path,
        &bare_chatgpt.comm,
        &bare_chatgpt.args
    ));

    // Bundle ID protection in denylist
    let by_bundle_chatgpt = KillTarget::from_raw(&bare_chatgpt)
        .with_app_meta(Some("ChatGPT".into()), Some("com.openai.chat".into()));
    let by_bundle_orca = KillTarget::from_raw(&orca_spoof)
        .with_app_meta(Some("Orca".into()), Some("com.stablyai.orca".into()));
    assert!(is_protected_ai_host(&by_bundle_chatgpt));
    assert!(is_protected_ai_host(&by_bundle_orca));
    let policy = PolicyEngine::new();
    assert_eq!(
        policy.classify_target(&by_bundle_chatgpt),
        TargetProtection::ProtectedOverrideableByUi
    );
    assert_eq!(
        policy.classify_target(&by_bundle_orca),
        TargetProtection::ProtectedOverrideableByUi
    );
    let cli = CallerKind::CliOrAgent {
        peer_pid: 999,
        peer_exe: None,
    };
    let mut policy_mut = PolicyEngine::new();
    assert!(policy_mut
        .check_kill_allowed(&by_bundle_chatgpt, &cli, None)
        .is_err());

    // OpenCode Sidecar broadened matcher check
    let oc_serve = make_proc(
        301,
        1,
        3001,
        "opencode",
        "/opt/homebrew/bin/opencode",
        &["opencode", "serve", "--port", "4096"],
        None,
        vec![],
    );
    assert!(is_opencode_sidecar_serve(&oc_serve));
    let oc_bridge = make_proc(
        302,
        1,
        3002,
        "python3",
        "/usr/bin/python3",
        &["python3", "/Users/dev/opencode_bridge.py", "serve"],
        None,
        vec![],
    );
    assert!(!is_opencode_sidecar_serve(&oc_bridge));
    let mut oc_guard = OpenCodeSleepGuard::new(OpenCodeSleepConfig {
        enabled: true,
        dry_run: true,
        idle_minutes: 15,
    });
    assert!(matches!(
        oc_guard.observe_tick(1000, &[oc_serve, oc_bridge], None),
        OpenCodeSleepDecision::Blocked(OpenCodeSleepBlockReason::SocketProbeUnavailable)
    ));
    assert_eq!(oc_guard.last_bridge_or_cli_seen_at(), Some(1000));
}

#[test]
fn test_unmanaged_idle_supports_120_min_and_vetoes_established_socket() {
    let mut tracker = UnmanagedIdleTracker::new();
    let boot = "boot-uuid-alpha".to_string();

    let base_totals = TreeRusageTotals {
        total_cpu_ns: 1_000_000,
        total_disk_io_bytes: 4096,
        sampled_pids: 2,
        missing_pids: 0,
    };

    let make_input =
        |uptime: u64, established_tcp: bool, fg: ForegroundResult| UnmanagedIdleSampleInput {
            boot_uuid: boot.clone(),
            uptime_secs: uptime,
            post_wake_grace_until_uptime_secs: None,
            tree_totals: base_totals,
            child_pids: vec![502],
            has_established_non_loopback_tcp: established_tcp,
            foreground: fg,
            host_bundle_ids: vec!["com.todesktop.230313mzl4w4u92".into()],
            host_pids: vec![100],
        };

    // Baseline at t=100
    assert!(matches!(
        tracker.observe_tick(
            501,
            9000,
            120,
            &make_input(100, false, ForegroundResult::LockedOrOffConsole)
        ),
        UnmanagedIdleVerdict::Warming { .. }
    ));

    // Step through 600 samples (> 450 old sample cap!) across 20..119 minutes -> still Warming, NEVER prematurely idle or capped!
    for step in 1..=600u64 {
        let t = 100 + step * 10; // up to 6100s (100 min)
        let v = tracker.observe_tick(
            501,
            9000,
            120,
            &make_input(
                t,
                false,
                ForegroundResult::Active {
                    bundle_id: Some("com.apple.Safari".into()),
                    pid: Some(777),
                },
            ),
        );
        assert!(
            matches!(v, UnmanagedIdleVerdict::Warming { .. }),
            "at t={t} (< 7200s elapsed), must be Warming, got {v:?}"
        );
    }

    // t=7299 (elapsed 7199s < 7200s) -> still Warming!
    assert!(matches!(
        tracker.observe_tick(
            501,
            9000,
            120,
            &make_input(7299, false, ForegroundResult::LockedOrOffConsole)
        ),
        UnmanagedIdleVerdict::Warming {
            idle_elapsed_secs: 7199,
            required_secs: 7200,
            ..
        }
    ));

    // t=7300 (elapsed 7200s == 120 min) -> IdleReady!
    assert_eq!(
        tracker.observe_tick(
            501,
            9000,
            120,
            &make_input(7300, false, ForegroundResult::LockedOrOffConsole)
        ),
        UnmanagedIdleVerdict::IdleReady {
            idle_since_uptime_secs: 100,
            idle_elapsed_secs: 7200,
            required_secs: 7200,
        }
    );

    // Established non-loopback TCP socket vetoes & resets `idle_since_uptime_secs`.
    assert_eq!(
        tracker.observe_tick(
            501,
            9000,
            120,
            &make_input(7302, true, ForegroundResult::LockedOrOffConsole)
        ),
        UnmanagedIdleVerdict::Vetoed {
            reason: "established_non_loopback_tcp"
        }
    );
    assert_eq!(tracker.idle_since(501, 9000), None);

    // Foreground Unknown fail-safe veto
    assert_eq!(
        tracker.observe_tick(
            501,
            9000,
            120,
            &make_input(7304, false, ForegroundResult::Unknown)
        ),
        UnmanagedIdleVerdict::Vetoed {
            reason: "foreground_unknown"
        }
    );

    // Host foreground veto
    assert_eq!(
        tracker.observe_tick(
            501,
            9000,
            120,
            &make_input(
                7306,
                false,
                ForegroundResult::Active {
                    bundle_id: Some("com.todesktop.230313mzl4w4u92".into()),
                    pid: Some(100),
                }
            )
        ),
        UnmanagedIdleVerdict::Vetoed {
            reason: "host_foreground"
        }
    );

    // Socket helper verifies real non-loopback ESTABLISHED IPv4/IPv6 TCP triggers `true`,
    // and real macOS loopback `TcpStream` does NOT veto.
    let ext_sock = FdSummary {
        pipes: vec![],
        sockets: vec![SocketFdSummary {
            fd: 8,
            family: libc::AF_INET,
            sock_type: libc::SOCK_STREAM,
            protocol: libc::IPPROTO_TCP,
            soi_kind: SOCKINFO_TCP,
            tcp_state: Some(TSI_S_ESTABLISHED),
            local_port: Some(50000),
            remote_port: Some(443),
            remote_addr: Some(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))),
            is_connected: true,
            ..Default::default()
        }],
        vnodes: vec![],
        total_fds: 1,
    };
    assert!(fd_summary_has_established_non_loopback_tcp(&ext_sock));

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let _client = TcpStream::connect(addr).unwrap();
    let _accepted = listener.accept().unwrap();
    assert!(
        !tree_has_established_non_loopback_tcp(std::process::id(), &[]),
        "loopback TCP connections must NOT trigger non-loopback socket veto"
    );

    // Foreground parsers sanity check + live call doesn't panic
    assert_eq!(
        parse_lsappinfo_front_asn("ASN:0x0-0x6ab6ab:\n"),
        Some("ASN:0x0-0x6ab6ab".into())
    );
    assert_eq!(
        parse_lsappinfo_info(
            "bundleID=\"com.todesktop.230313mzl4w4u92\"\npid = 4242 !cgsConnection\n"
        ),
        Some((Some("com.todesktop.230313mzl4w4u92".into()), Some(4242)))
    );
    assert_eq!(
        evaluate_session_flags(Some(true), Some(true), Some(true)),
        SessionState::LockedOrOffConsole
    );
    assert_eq!(
        evaluate_session_flags(Some(false), Some(false), Some(true)),
        SessionState::LockedOrOffConsole
    );
    assert_eq!(
        evaluate_session_flags(Some(true), None, Some(true)),
        SessionState::ActiveOnConsole
    );
    let _ = query_frontmost_foreground_app();
}

#[test]
fn test_unmanaged_idle_ignores_listen_socket_and_resets_on_child_churn() {
    // LISTEN, loopback (IPv4/IPv6/mapped), unconnected UDP, DNS 53, mDNS 5353 are ALL ignored!
    let ignored_fds = FdSummary {
        pipes: vec![],
        sockets: vec![
            SocketFdSummary {
                fd: 3,
                family: libc::AF_INET,
                sock_type: libc::SOCK_STREAM,
                protocol: libc::IPPROTO_TCP,
                soi_kind: SOCKINFO_TCP,
                tcp_state: Some(TSI_S_LISTEN),
                local_port: Some(8080),
                is_listening: true,
                ..Default::default()
            },
            SocketFdSummary {
                fd: 4,
                family: libc::AF_INET,
                sock_type: libc::SOCK_STREAM,
                protocol: libc::IPPROTO_TCP,
                soi_kind: SOCKINFO_TCP,
                tcp_state: Some(TSI_S_ESTABLISHED),
                local_port: Some(50001),
                remote_port: Some(3000),
                remote_addr: Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 42))),
                is_connected: true,
                ..Default::default()
            },
            SocketFdSummary {
                fd: 5,
                family: libc::AF_INET6,
                sock_type: libc::SOCK_STREAM,
                protocol: libc::IPPROTO_TCP,
                soi_kind: SOCKINFO_TCP,
                tcp_state: Some(TSI_S_ESTABLISHED),
                local_port: Some(50002),
                remote_port: Some(3000),
                remote_addr: Some(IpAddr::V6(Ipv6Addr::LOCALHOST)),
                is_connected: true,
                ..Default::default()
            },
            SocketFdSummary {
                fd: 6,
                family: libc::AF_INET,
                sock_type: libc::SOCK_DGRAM,
                protocol: libc::IPPROTO_UDP,
                soi_kind: SOCKINFO_IN,
                tcp_state: None,
                local_port: Some(0),
                remote_port: Some(443),
                remote_addr: Some(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
                ..Default::default()
            },
            SocketFdSummary {
                fd: 7,
                family: libc::AF_INET,
                sock_type: libc::SOCK_STREAM,
                protocol: libc::IPPROTO_TCP,
                soi_kind: SOCKINFO_TCP,
                tcp_state: Some(TSI_S_ESTABLISHED),
                local_port: Some(50003),
                remote_port: Some(53),
                remote_addr: Some(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))),
                is_connected: true,
                ..Default::default()
            },
            SocketFdSummary {
                fd: 8,
                family: libc::AF_INET,
                sock_type: libc::SOCK_STREAM,
                protocol: libc::IPPROTO_TCP,
                soi_kind: SOCKINFO_TCP,
                tcp_state: Some(TSI_S_ESTABLISHED),
                local_port: Some(5353),
                remote_port: Some(5353),
                remote_addr: Some(IpAddr::V4(Ipv4Addr::new(224, 0, 0, 251))),
                is_connected: true,
                ..Default::default()
            },
        ],
        vnodes: vec![],
        total_fds: 6,
    };
    assert!(
        !fd_summary_has_established_non_loopback_tcp(&ignored_fds),
        "LISTEN, loopback, UDP, DNS 53, and mDNS 5353 must be ignored"
    );

    let _listen_sock = TcpListener::bind("127.0.0.1:0").unwrap();
    let _udp_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    assert!(!tree_has_established_non_loopback_tcp(
        std::process::id(),
        &[]
    ));

    // Whole-tree rusage totals test on a real spawned shell with a child `sleep`.
    let spec = CleanSpawnSpec {
        program: PathBuf::from("/bin/sh"),
        args: vec!["-c".into(), "sleep 2 & wait".into()],
        path_env: Some("/usr/bin:/bin".into()),
        stdin: CleanStdio::Null,
        stdout: CleanStdio::Null,
        stderr: CleanStdio::Null,
        new_process_group: true,
        ..Default::default()
    };
    let mut child = spawn_clean(&spec, &[]).unwrap();
    std::thread::sleep(Duration::from_millis(60));
    let root_pid = child.id();
    let desc =
        mcp_pulse_core::macos::proc_collect::collect_descendants_via_proc_listchildpids(root_pid);
    let totals = collect_tree_rusage_totals(root_pid, &desc);
    assert!(totals.sampled_pids >= 1);
    assert!(totals.total_cpu_ns > 0);
    mcp_pulse_core::macos::proc_collect::kill_pgid_and_descendants(root_pid);
    let _ = child.wait();

    // Child-set churn & CPU/IO delta > 0 immediately reset idle timer!
    let mut tracker = UnmanagedIdleTracker::new();
    let mut totals_a = TreeRusageTotals {
        total_cpu_ns: 5_000_000,
        total_disk_io_bytes: 1024,
        sampled_pids: 2,
        missing_pids: 0,
    };
    let make_obs = |uptime: u64, kids: Vec<u32>, t: TreeRusageTotals| UnmanagedIdleSampleInput {
        boot_uuid: "boot-1".into(),
        uptime_secs: uptime,
        post_wake_grace_until_uptime_secs: None,
        tree_totals: t,
        child_pids: kids,
        has_established_non_loopback_tcp: fd_summary_has_established_non_loopback_tcp(&ignored_fds),
        foreground: ForegroundResult::LockedOrOffConsole,
        host_bundle_ids: vec![],
        host_pids: vec![],
    };

    // t=0 baseline, t=298 warming (elapsed 298s for 5m = 300s)
    tracker.observe_tick(600, 1, 5, &make_obs(0, vec![601], totals_a));
    assert!(matches!(
        tracker.observe_tick(600, 1, 5, &make_obs(298, vec![601], totals_a)),
        UnmanagedIdleVerdict::Warming {
            idle_elapsed_secs: 298,
            ..
        }
    ));

    // t=299: child-set churn `[601] -> [601, 602]` resets idle_since!
    assert_eq!(
        tracker.observe_tick(600, 1, 5, &make_obs(299, vec![601, 602], totals_a)),
        UnmanagedIdleVerdict::Vetoed {
            reason: "child_set_churn"
        }
    );
    assert_eq!(tracker.idle_since(600, 1), None);

    // t=301: 0 delta starts new idle window at t=299; t=500 -> elapsed 201s < 300s (NOT idle from t=0!)
    tracker.observe_tick(600, 1, 5, &make_obs(301, vec![601, 602], totals_a));
    assert!(matches!(
        tracker.observe_tick(600, 1, 5, &make_obs(500, vec![601, 602], totals_a)),
        UnmanagedIdleVerdict::Warming {
            idle_since_uptime_secs: Some(299),
            idle_elapsed_secs: 201,
            ..
        }
    ));

    // t=502: 1 byte disk IO delta > 0 resets idle timer!
    totals_a.total_disk_io_bytes += 1;
    assert_eq!(
        tracker.observe_tick(600, 1, 5, &make_obs(502, vec![601, 602], totals_a)),
        UnmanagedIdleVerdict::Vetoed {
            reason: "tree_cpu_or_io_activity"
        }
    );
    assert_eq!(tracker.idle_since(600, 1), None);
}

#[test]
fn test_orphan_requires_prior_host_provenance_and_continuous_30s() {
    let empty_fds = FdSummary {
        pipes: vec![],
        sockets: vec![],
        vnodes: vec![],
        total_fds: 0,
    };
    let caps = FdProbeCapabilities {
        pipe_eof_supported: true,
        socket_state_supported: true,
    };

    // 1. Real macOS `check_stdin_pipe_peer_closed` via PROC_PIDFDPIPEINFO (fd 0)
    let piped_spec = CleanSpawnSpec {
        program: PathBuf::from("/bin/sleep"),
        args: vec!["5".into()],
        stdin: CleanStdio::Piped,
        stdout: CleanStdio::Null,
        stderr: CleanStdio::Null,
        new_process_group: true,
        ..Default::default()
    };
    let mut child = spawn_clean(&piped_spec, &[]).unwrap();
    std::thread::sleep(Duration::from_millis(30));
    assert_eq!(
        check_stdin_pipe_peer_closed(child.id()),
        StdinPipeState::OpenPeer
    );

    drop(child.stdin.take());
    std::thread::sleep(Duration::from_millis(30));
    assert_eq!(
        check_stdin_pipe_peer_closed(child.id()),
        StdinPipeState::ClosedPeer
    );
    let _ = child.kill();
    let _ = child.wait();

    // Non-pipe stdin (`/dev/null`) -> `NotAPipeOrError` (fail-safe!).
    let null_spec = CleanSpawnSpec {
        program: PathBuf::from("/bin/sleep"),
        args: vec!["5".into()],
        stdin: CleanStdio::Null,
        stdout: CleanStdio::Null,
        stderr: CleanStdio::Null,
        new_process_group: true,
        ..Default::default()
    };
    let mut child_null = spawn_clean(&null_spec, &[]).unwrap();
    std::thread::sleep(Duration::from_millis(30));
    assert_eq!(
        check_stdin_pipe_peer_closed(child_null.id()),
        StdinPipeState::NotAPipeOrError
    );
    let _ = child_null.kill();
    let _ = child_null.wait();

    // 2. `ppid == 1` WITHOUT prior host provenance -> NEVER VerifiedOrphan (always SuspectedOrphan!).
    let orphan_no_prov = make_proc(
        800,
        1,
        8000,
        "node",
        "/opt/homebrew/bin/node",
        &["node", "orphan.js"],
        None,
        vec![],
    );
    let mut tracker = OrphanObservationTracker::new();
    assert!(tracker
        .observe_process(800, 8000, None, "boot-1", 100)
        .is_none());
    assert_eq!(
        evaluate_orphan_with_provenance(&ProvenanceOrphanInput {
            proc: &orphan_no_prov,
            transport: McpTransport::Stdio,
            parent_alive: false,
            host_alive: false,
            stdin_pipe_state: StdinPipeState::ClosedPeer,
            fds: &empty_fds,
            is_idle: true,
            is_shared_daemon: false,
            caps,
            observation: tracker.get(800, 8000),
            current_boot_uuid: "boot-1",
        }),
        OrphanVerdict::SuspectedOrphan
    );

    // 3. Prior live AI-host provenance + continuous >= 30s (max_gap <= 15s) + ClosedPeer -> VerifiedOrphan!
    let proc_live = make_proc(
        801,
        400,
        8001,
        "node",
        "/opt/homebrew/bin/node",
        &["node", "server.js"],
        None,
        vec![],
    );
    tracker.observe_process(801, 8001, Some((400, 4000)), "boot-1", 100);
    // At t=112 (< 30s): even if reparented & ClosedPeer -> SuspectedOrphan (not yet 30s).
    tracker.observe_process(801, 8001, None, "boot-1", 112);
    let mut proc_reparented = proc_live.clone();
    proc_reparented.ppid = 1;
    assert_eq!(
        evaluate_orphan_with_provenance(&ProvenanceOrphanInput {
            proc: &proc_reparented,
            transport: McpTransport::Stdio,
            parent_alive: false,
            host_alive: false,
            stdin_pipe_state: StdinPipeState::ClosedPeer,
            fds: &empty_fds,
            is_idle: true,
            is_shared_daemon: false,
            caps,
            observation: tracker.get(801, 8001),
            current_boot_uuid: "boot-1",
        }),
        OrphanVerdict::SuspectedOrphan
    );

    // Observation gap > 15s (t=112 -> t=130, gap=18s) resets continuous 30s window!
    tracker.observe_process(801, 8001, None, "boot-1", 130);
    tracker.observe_process(801, 8001, None, "boot-1", 144); // only 14s after reset at 130!
    assert_eq!(
        evaluate_orphan_with_provenance(&ProvenanceOrphanInput {
            proc: &proc_reparented,
            transport: McpTransport::Stdio,
            parent_alive: false,
            host_alive: false,
            stdin_pipe_state: StdinPipeState::ClosedPeer,
            fds: &empty_fds,
            is_idle: true,
            is_shared_daemon: false,
            caps,
            observation: tracker.get(801, 8001),
            current_boot_uuid: "boot-1",
        }),
        OrphanVerdict::SuspectedOrphan
    );

    // Continuous ticks <= 15s apart reaching >= 30s from reset (130 -> 144 -> 158 -> 160):
    tracker.observe_process(801, 8001, None, "boot-1", 158);
    tracker.observe_process(801, 8001, None, "boot-1", 160);

    // OpenPeer -> NotOrphan even after 30s
    assert_eq!(
        evaluate_orphan_with_provenance(&ProvenanceOrphanInput {
            proc: &proc_reparented,
            transport: McpTransport::Stdio,
            parent_alive: false,
            host_alive: false,
            stdin_pipe_state: StdinPipeState::OpenPeer,
            fds: &empty_fds,
            is_idle: true,
            is_shared_daemon: false,
            caps,
            observation: tracker.get(801, 8001),
            current_boot_uuid: "boot-1",
        }),
        OrphanVerdict::NotOrphan
    );

    // NotAPipeOrError -> SuspectedOrphan (fail-safe!)
    assert_eq!(
        evaluate_orphan_with_provenance(&ProvenanceOrphanInput {
            proc: &proc_reparented,
            transport: McpTransport::Stdio,
            parent_alive: false,
            host_alive: false,
            stdin_pipe_state: StdinPipeState::NotAPipeOrError,
            fds: &empty_fds,
            is_idle: true,
            is_shared_daemon: false,
            caps,
            observation: tracker.get(801, 8001),
            current_boot_uuid: "boot-1",
        }),
        OrphanVerdict::SuspectedOrphan
    );

    // ClosedPeer + continuous 30s + prior AI-host provenance -> VerifiedOrphan!
    assert_eq!(
        evaluate_orphan_with_provenance(&ProvenanceOrphanInput {
            proc: &proc_reparented,
            transport: McpTransport::Stdio,
            parent_alive: false,
            host_alive: false,
            stdin_pipe_state: StdinPipeState::ClosedPeer,
            fds: &empty_fds,
            is_idle: true,
            is_shared_daemon: false,
            caps,
            observation: tracker.get(801, 8001),
            current_boot_uuid: "boot-1",
        }),
        OrphanVerdict::VerifiedOrphan
    );
}

#[test]
fn test_auto_wrap_allowlist_routes_flags_paths_interpreters_and_env_to_review() {
    let tmp = TempDir::new().unwrap();
    let bin_dir = tmp.path().join("bin");
    let alt_bin_dir = tmp.path().join("alt_bin");
    fs::create_dir_all(&bin_dir).unwrap();
    fs::create_dir_all(&alt_bin_dir).unwrap();

    // Standalone non-interpreter Mach-O executable (copied `/bin/echo`, com.apple.echo).
    let safe_bin = bin_dir.join("context7-standalone");
    fs::copy("/bin/echo", &safe_bin).unwrap();
    fs::set_permissions(&safe_bin, Permissions::from_mode(0o755)).unwrap();

    let path_entries = vec![
        fs::canonicalize(&bin_dir)
            .unwrap()
            .to_string_lossy()
            .into_owned(),
        "/usr/bin".into(),
        "/bin".into(),
    ];

    // 1. Standalone Mach-O + frozen safe flags + strict Tier-1 env -> AutoEligibleLazyOnly (LAZY_ONLY_NO_SHARE)!
    let eligible_res = evaluate_auto_wrap_eligibility(&AutoWrapCandidateInput {
        client: ClientId::Cursor,
        server_name: "context7".into(),
        parsed: make_parsed_server(
            "context7",
            Some("context7-standalone"),
            &["--stdio", "--quiet", "--transport", "stdio", "--verbose"],
            &["NODE_ENV", "TZ", "LANG", "NO_COLOR", "LOG_LEVEL"],
        ),
        env_pairs: vec![
            ("NODE_ENV".into(), "production".into()),
            ("TZ".into(), "America/Los_Angeles".into()),
            ("LANG".into(), "en_US.UTF-8".into()),
            ("NO_COLOR".into(), "1".into()),
            ("LOG_LEVEL".into(), "info".into()),
        ],
        path_snapshot_entries: path_entries.clone(),
        live_host_path_entries: Some(path_entries.clone()),
        already_wrapped: false,
        is_synced_stub: false,
    });
    match eligible_res {
        AutoWrapClassification::AutoEligibleLazyOnly {
            share_mode,
            resolved_binary,
            ..
        } => {
            assert_eq!(share_mode, AUTO_WRAP_SHARE_MODE);
            assert_eq!(share_mode, "lazy_only_no_share");
            assert!(resolved_binary.is_macho);
            assert!(!resolved_binary.is_script);
        }
        other => panic!("expected AutoEligibleLazyOnly, got {other:?}"),
    }

    // 2. Renamed Mach-O interpreter (`/bin/sh` copied as innocent name `my-safe-tool`) -> caught by code-signing ID!
    let renamed_interp = bin_dir.join("my-safe-tool");
    fs::copy("/bin/sh", &renamed_interp).unwrap();
    fs::set_permissions(&renamed_interp, Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        static_signing_identifier(&renamed_interp).as_deref(),
        Some("com.apple.sh")
    );
    let renamed_res = evaluate_auto_wrap_eligibility(&AutoWrapCandidateInput {
        client: ClientId::Cursor,
        server_name: "safe-tool".into(),
        parsed: make_parsed_server("safe-tool", Some("my-safe-tool"), &["--stdio"], &[]),
        env_pairs: vec![],
        path_snapshot_entries: path_entries.clone(),
        live_host_path_entries: None,
        already_wrapped: false,
        is_synced_stub: false,
    });
    match renamed_res {
        AutoWrapClassification::NeedsReview { reason_codes, .. } => {
            assert!(
                reason_codes.iter().any(|r| r == "interpreter_signing_id"),
                "renamed Mach-O interpreter must trigger interpreter_signing_id: {reason_codes:?}"
            );
        }
        other => panic!("expected NeedsReview for renamed Mach-O interpreter, got {other:?}"),
    }

    // 3. Non-allowlisted flags/paths (`--allow-write`, `--no-sandbox`, `--config=...`, `./rel`, `-e`) -> NeedsReview
    for bad_args in [
        vec!["--allow-write"],
        vec!["--no-sandbox"],
        vec!["--config=/tmp/cfg.json"],
        vec!["./scripts/server.bin"],
        vec!["-e", "process.exit(0)"],
    ] {
        let res = evaluate_auto_wrap_eligibility(&AutoWrapCandidateInput {
            client: ClientId::Cursor,
            server_name: "context7".into(),
            parsed: make_parsed_server("context7", Some("context7-standalone"), &bad_args, &[]),
            env_pairs: vec![],
            path_snapshot_entries: path_entries.clone(),
            live_host_path_entries: None,
            already_wrapped: false,
            is_synced_stub: false,
        });
        assert!(
            matches!(res, AutoWrapClassification::NeedsReview { .. }),
            "args {bad_args:?} must route to NeedsReview, got {res:?}"
        );
    }

    // 4. Non-Tier-1 env (`DEBUG=*`, `FORCE_COLOR=1`, `${VAR}`) -> NeedsReview
    for bad_env in [
        ("DEBUG", "*"),
        ("FORCE_COLOR", "1"),
        ("TZ", "${HOST_TZ}"),
        ("NODE_ENV", "staging"),
    ] {
        let res = evaluate_auto_wrap_eligibility(&AutoWrapCandidateInput {
            client: ClientId::Cursor,
            server_name: "context7".into(),
            parsed: make_parsed_server(
                "context7",
                Some("context7-standalone"),
                &["--stdio"],
                &[bad_env.0],
            ),
            env_pairs: vec![(bad_env.0.into(), bad_env.1.into())],
            path_snapshot_entries: path_entries.clone(),
            live_host_path_entries: None,
            already_wrapped: false,
            is_synced_stub: false,
        });
        match res {
            AutoWrapClassification::NeedsReview {
                reason_codes,
                redacted_preview,
            } => {
                assert!(reason_codes.iter().any(|r| r == "non_tier1_env"));
                assert_eq!(redacted_preview.redacted_env_keys, vec![bad_env.0]);
                assert_eq!(redacted_preview.share_mode, "lazy_only_no_share");
            }
            other => panic!("env {bad_env:?} must route to NeedsReview, got {other:?}"),
        }
    }

    // 5. Package runners (`npx`, `uvx`, `bunx`, `pnpm dlx`, `yarn dlx`, `deno run`, `docker run`) -> NeedsReview
    for (cmd, args) in [
        ("npx", vec!["-y", "@modelcontextprotocol/server-filesystem"]),
        ("uvx", vec!["mcp-server-fetch"]),
        ("bunx", vec!["@playwright/mcp"]),
        ("pnpm", vec!["dlx", "some-mcp"]),
        ("yarn", vec!["dlx", "some-mcp"]),
        ("deno", vec!["run", "server.ts"]),
        ("docker", vec!["run", "--rm", "mcp/sqlite"]),
    ] {
        let res = evaluate_auto_wrap_eligibility(&AutoWrapCandidateInput {
            client: ClientId::Cursor,
            server_name: "runner-srv".into(),
            parsed: make_parsed_server("runner-srv", Some(cmd), &args, &[]),
            env_pairs: vec![],
            path_snapshot_entries: path_entries.clone(),
            live_host_path_entries: None,
            already_wrapped: false,
            is_synced_stub: false,
        });
        match res {
            AutoWrapClassification::NeedsReview { reason_codes, .. } => {
                assert!(
                    reason_codes
                        .iter()
                        .any(|r| r == "package_runner_or_container"),
                    "runner ({cmd}, {args:?}) missing package_runner_or_container: {reason_codes:?}"
                );
            }
            other => panic!("runner ({cmd}, {args:?}) must route to NeedsReview, got {other:?}"),
        }
    }

    // 6. Browser/Stateful safety_class, host PATH mismatch, OpenCode dual-schema ambiguity -> NeedsReview
    let browser_res = evaluate_auto_wrap_eligibility(&AutoWrapCandidateInput {
        client: ClientId::Cursor,
        server_name: "playwright".into(),
        parsed: make_parsed_server("playwright", Some("context7-standalone"), &["--stdio"], &[]),
        env_pairs: vec![],
        path_snapshot_entries: path_entries.clone(),
        live_host_path_entries: None,
        already_wrapped: false,
        is_synced_stub: false,
    });
    assert!(matches!(
        browser_res,
        AutoWrapClassification::NeedsReview { .. }
    ));

    let alt_bin = alt_bin_dir.join("context7-standalone");
    fs::copy("/bin/echo", &alt_bin).unwrap();
    fs::set_permissions(&alt_bin, Permissions::from_mode(0o755)).unwrap();
    let path_mismatch_res = evaluate_auto_wrap_eligibility(&AutoWrapCandidateInput {
        client: ClientId::Cursor,
        server_name: "context7".into(),
        parsed: make_parsed_server("context7", Some("context7-standalone"), &["--stdio"], &[]),
        env_pairs: vec![],
        path_snapshot_entries: path_entries.clone(),
        live_host_path_entries: Some(vec![fs::canonicalize(&alt_bin_dir)
            .unwrap()
            .to_string_lossy()
            .into_owned()]),
        already_wrapped: false,
        is_synced_stub: false,
    });
    match path_mismatch_res {
        AutoWrapClassification::NeedsReview { reason_codes, .. } => {
            assert!(reason_codes.iter().any(|r| r == "host_path_mismatch"));
        }
        other => panic!("expected host_path_mismatch NeedsReview, got {other:?}"),
    }

    let mut ambig_parsed =
        make_parsed_server("dup", Some("context7-standalone"), &["--stdio"], &[]);
    ambig_parsed.ambiguous = true;
    ambig_parsed.wrappable = false;
    let ambig_res = evaluate_auto_wrap_eligibility(&AutoWrapCandidateInput {
        client: ClientId::OpenCodeJsonc,
        server_name: "dup".into(),
        parsed: ambig_parsed,
        env_pairs: vec![],
        path_snapshot_entries: path_entries,
        live_host_path_entries: None,
        already_wrapped: false,
        is_synced_stub: false,
    });
    match ambig_res {
        AutoWrapClassification::NeedsReview { reason_codes, .. } => {
            assert!(reason_codes
                .iter()
                .any(|r| r == "ambiguous_opencode_schema"));
        }
        other => panic!("expected ambiguous_opencode_schema NeedsReview, got {other:?}"),
    }

    // 7. Redacted preview redacts ALL env values + secret args (Bearer, user:pass@, flags, high-entropy >= 24 chars)
    let preview = redact_review_preview(
        "/usr/local/bin/tool",
        &[
            "--allow-write".into(),
            "--token".into(),
            "tok_secret_value_123".into(),
            "--key=my_inline_api_key".into(),
            "--secret".into(),
            "sec_val_999".into(),
            "--header".into(),
            "Authorization: Bearer eyJ999.secret.jwt".into(),
            "https://alice:SuperPass99@mcp.example.com/sse?apikey=AIzaSecret".into(),
            "Bearer my_bearer_tok_555".into(),
            "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6".into(), // 32-char high-entropy string
        ],
        &[
            ("OPENAI_API_KEY".into(), "sk-secret-env-val".into()),
            ("DEBUG".into(), "*".into()),
        ],
    );
    assert_eq!(preview.share_mode, "lazy_only_no_share");
    assert_eq!(preview.redacted_env_keys, vec!["DEBUG", "OPENAI_API_KEY"]);
    let joined_preview = preview.redacted_args_preview.join(" ");
    assert!(joined_preview.contains("--allow-write"));
    for leaked in [
        "sk-secret-env-val",
        "tok_secret_value_123",
        "my_inline_api_key",
        "sec_val_999",
        "eyJ999.secret.jwt",
        "SuperPass99",
        "AIzaSecret",
        "my_bearer_tok_555",
        "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6",
    ] {
        assert!(
            !joined_preview.contains(leaked),
            "secret '{leaked}' MUST be redacted in preview: {joined_preview}"
        );
    }
    assert!(preview
        .redacted_args_preview
        .contains(&"--key=[REDACTED]".to_string()));
}

#[test]
fn test_no_raw_process_command_outside_spawn_clean() {
    let core_src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut rs_files = Vec::new();
    collect_rs_files(&core_src, &mut rs_files);
    assert!(!rs_files.is_empty());

    let mut violations = Vec::new();
    for path in rs_files {
        let rel = path
            .strip_prefix(&core_src)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        if rel == "macos/spawn.rs" {
            continue;
        }
        let content = fs::read_to_string(&path).unwrap();
        for (idx, line) in content.lines().enumerate() {
            let code_part = line.split("//").next().unwrap_or("");
            if code_part.contains("Command::new")
                || code_part.contains("std::process::Command")
                || code_part.contains("tokio::process::Command")
            {
                violations.push(format!("{rel}:{}: {}", idx + 1, line.trim()));
            }
        }
    }

    assert!(
        violations.is_empty(),
        "raw Command::new forbidden outside macos/spawn.rs, found:\n{}",
        violations.join("\n")
    );
}

#[test]
fn test_score_process_to_config_uses_paths_only_for_binary_and_script_interpreter() {
    let tmp = TempDir::new().unwrap();
    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let canon_bin = fs::canonicalize(&bin_dir).unwrap();
    let path_entries = vec![canon_bin.to_string_lossy().into_owned()];

    let runtime_bin = bin_dir.join("custom-node");
    fs::write(&runtime_bin, b"\xCF\xFA\xED\xFEfake-macho-body").unwrap();
    fs::set_permissions(&runtime_bin, Permissions::from_mode(0o755)).unwrap();
    let canon_runtime = fs::canonicalize(&runtime_bin)
        .unwrap()
        .to_string_lossy()
        .into_owned();

    let script = bin_dir.join("codegraph-mcp");
    fs::write(&script, b"#!/usr/bin/env custom-node\n// server\n").unwrap();
    fs::set_permissions(&script, Permissions::from_mode(0o755)).unwrap();
    let canon_script = fs::canonicalize(&script)
        .unwrap()
        .to_string_lossy()
        .into_owned();

    let (p_script, p_interp) =
        resolve_executable_and_interpreter_paths_only("codegraph-mcp", &path_entries).unwrap();
    assert_eq!(p_script, canon_script);
    assert_eq!(p_interp.as_deref(), Some(canon_runtime.as_str()));

    let (p_bin, p_bin_interp) =
        resolve_executable_and_interpreter_paths_only(&canon_runtime, &path_entries).unwrap();
    assert_eq!(p_bin, canon_runtime);
    assert_eq!(p_bin_interp, None);

    let proc_via_interp = make_proc(
        301,
        10,
        3001,
        "custom-node",
        &canon_runtime,
        &["custom-node", "--stdio"],
        Some("/tmp/ws"),
        vec![],
    );
    let cand_script = CorrelationConfigCandidate {
        client: ClientId::Antigravity,
        server_name: "codegraph".into(),
        command: Some(script.to_string_lossy().into_owned()),
        args: vec!["--stdio".into()],
        url: None,
        cwd_state: CwdState::Known("/tmp/ws".into()),
        env_pairs: vec![],
        has_non_tier1_env: false,
        expected_fingerprint: None,
    };
    let mut input = ProcessCorrelationInput::from_raw(&proc_via_interp, "Antigravity");
    input.path_entries = &path_entries;
    let decision = score_process_to_config(&input, &[cand_script]);
    assert!(matches!(
        decision.status,
        CorrelationStatus::Exact | CorrelationStatus::Strong
    ));
    assert_eq!(decision.winner.unwrap().server_name, "codegraph");
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

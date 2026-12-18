use mcp_pulse_core::config::ClientId;
use mcp_pulse_core::macos::fd_probe::FdProbeCapabilities;
use mcp_pulse_core::macos::proc_collect::RawProcess;
use mcp_pulse_core::model::classifier::{classify_snapshot_with_options, ClassifyOptions};
use mcp_pulse_core::model::fingerprint::{
    compute_logical_fingerprint, compute_secret_scope_digest, redact_log_line,
};
use mcp_pulse_core::model::orphan::LineageTracker;
use mcp_pulse_core::model::{ConfiguredServer, McpStatus};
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
    footprint: u64,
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
        phys_footprint_bytes: footprint,
        resident_bytes: footprint,
        user_time_ns: 0,
        sys_time_ns: 0,
        disk_read_bytes: 0,
        disk_write_bytes: 0,
        has_controlling_tty: false,
    }
}

fn default_caps() -> FdProbeCapabilities {
    FdProbeCapabilities {
        pipe_eof_supported: true,
        socket_state_supported: true,
    }
}

#[test]
fn test_real_host_attribution_all_hosts_and_unknown_never_guesses() {
    let salt = [7u8; 32];
    let live_dir = TempDir::new().unwrap();
    let live_cwd = live_dir.path().to_str().unwrap();

    // Configured puts Antigravity FIRST — OpenCode MCP MUST still attribute to OpenCode!
    let configured = vec![
        ConfiguredServer {
            client: ClientId::Antigravity,
            server_name: "codegraph".into(),
            command: Some("/usr/local/bin/codegraph-mcp".into()),
            args: vec!["--stdio".into()],
            url: None,
            enabled: true,
            project_level: false,
            expected_fingerprint: None,
        },
        ConfiguredServer {
            client: ClientId::OpenCodeJsonc,
            server_name: "codegraph".into(),
            command: Some("/usr/local/bin/codegraph-mcp".into()),
            args: vec!["--stdio".into()],
            url: None,
            enabled: true,
            project_level: false,
            expected_fingerprint: None,
        },
    ];

    let opencode_serve = make_proc(
        100,
        1,
        100,
        "opencode-cli",
        "/opt/homebrew/bin/opencode-cli",
        &["opencode-cli", "serve", "--service"],
        None,
        vec![],
        50_000_000,
    );
    let opencode_mcp = make_proc(
        101,
        100,
        101,
        "codegraph-mcp",
        "/usr/local/bin/codegraph-mcp",
        &["codegraph-mcp", "--stdio"],
        Some(live_cwd),
        vec![],
        60_000_000,
    );

    let antigravity_app = make_proc(
        200,
        1,
        200,
        "Antigravity",
        "/Applications/Antigravity.app/Contents/MacOS/Antigravity",
        &["Antigravity"],
        None,
        vec![],
        200_000_000,
    );
    let antigravity_ls = make_proc(
        201,
        200,
        201,
        "language_server",
        "/Applications/Antigravity.app/Contents/Resources/app/bin/language_server_macos_arm",
        &["language_server_macos_arm"],
        None,
        vec![],
        100_000_000,
    );
    let antigravity_mcp = make_proc(
        202,
        201,
        202,
        "context7",
        "/opt/homebrew/bin/node",
        &["node", "/opt/mcp/context7-mcp/index.js"],
        Some(live_cwd),
        vec![],
        40_000_000,
    );

    let hermes_py = make_proc(
        300,
        1,
        300,
        "python3.12",
        "/Users/dev/.hermes/venv/bin/python3",
        &["python3", "/Users/dev/.hermes/hermes-agent/run.py"],
        None,
        vec![],
        80_000_000,
    );
    let hermes_mcp = make_proc(
        301,
        300,
        301,
        "node",
        "/opt/homebrew/bin/node",
        &["node", "/opt/mcp/custom-helper-mcp.js"],
        Some(live_cwd),
        vec![],
        30_000_000,
    );

    let claude_app = make_proc(
        400,
        1,
        400,
        "Claude",
        "/Applications/Claude.app/Contents/MacOS/Claude",
        &["Claude"],
        None,
        vec![],
        150_000_000,
    );
    let claude_mcp = make_proc(
        401,
        400,
        401,
        "node",
        "/opt/homebrew/bin/node",
        &["node", "/opt/mcp/memory-mcp.js"],
        Some(live_cwd),
        vec![],
        20_000_000,
    );

    let codex_app = make_proc(
        500,
        1,
        500,
        "ChatGPT",
        "/Applications/ChatGPT.app/Contents/MacOS/ChatGPT",
        &["ChatGPT"],
        None,
        vec![],
        150_000_000,
    );
    let codex_mcp = make_proc(
        501,
        500,
        501,
        "node",
        "/opt/homebrew/bin/node",
        &["node", "/opt/mcp/node-repl-mcp.js"],
        Some(live_cwd),
        vec![],
        25_000_000,
    );

    let vscode_helper = make_proc(
        600,
        1,
        600,
        "Code Helper (Plugin)",
        "/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper (Plugin).app/Contents/MacOS/Code Helper (Plugin)",
        &["Code Helper (Plugin)"],
        None,
        vec![],
        120_000_000,
    );
    let vscode_mcp = make_proc(
        601,
        600,
        601,
        "node",
        "/opt/homebrew/bin/node",
        &["node", "/opt/mcp/figma-mcp.js"],
        Some(live_cwd),
        vec![],
        25_000_000,
    );

    // Unknown parent: even though `codegraph` is configured in Antigravity/OpenCode,
    // real_host MUST be "Unknown" (NEVER guess first config client!).
    let unknown_mcp = make_proc(
        701,
        1,
        701,
        "multi-model-mcp",
        "/opt/homebrew/bin/node",
        &["node", "/opt/mcp/multi-model-mcp.js"],
        Some(live_cwd),
        vec![],
        15_000_000,
    );

    let mut lineage = LineageTracker::new();
    let snap = classify_snapshot_with_options(
        &[
            opencode_serve,
            opencode_mcp,
            antigravity_app,
            antigravity_ls,
            antigravity_mcp,
            hermes_py,
            hermes_mcp,
            claude_app,
            claude_mcp,
            codex_app,
            codex_mcp,
            vscode_helper,
            vscode_mcp,
            unknown_mcp,
        ],
        &configured,
        &mut lineage,
        default_caps(),
        ClassifyOptions {
            salt,
            include_system: false,
        },
    );

    let find = |pid: u32| snap.mcps.iter().find(|m| m.root_pid == pid).unwrap();
    assert_eq!(find(101).real_host, "OpenCode");
    assert_eq!(find(101).client, Some(ClientId::OpenCodeJsonc));
    assert_eq!(find(202).real_host, "Antigravity");
    assert_eq!(find(301).real_host, "Hermes");
    assert_eq!(find(401).real_host, "Claude");
    assert_eq!(find(501).real_host, "Codex");
    assert_eq!(find(601).real_host, "VS Code");
    assert_eq!(find(701).real_host, "Unknown");
}

#[test]
fn test_reparented_mcp_uses_first_seen_ppid_lineage_for_real_host() {
    let salt = [9u8; 32];
    let opencode = make_proc(
        100,
        1,
        100,
        "opencode-cli",
        "/opt/homebrew/bin/opencode-cli",
        &["opencode-cli", "serve", "--service"],
        None,
        vec![],
        50_000_000,
    );
    let wrapper = make_proc(
        101,
        100,
        101,
        "sh",
        "/bin/sh",
        &["sh", "-c", "codegraph-mcp"],
        None,
        vec![],
        2_000_000,
    );
    let mcp_t0 = make_proc(
        102,
        101,
        102,
        "codegraph-mcp",
        "/usr/local/bin/codegraph-mcp",
        &["codegraph-mcp", "--stdio"],
        None,
        vec![],
        50_000_000,
    );

    let mut lineage = LineageTracker::new();
    let _ = classify_snapshot_with_options(
        &[opencode.clone(), wrapper, mcp_t0],
        &[],
        &mut lineage,
        default_caps(),
        ClassifyOptions {
            salt,
            include_system: false,
        },
    );

    // Intermediate wrapper exited and mcp was reparented to PID 1 while opencode lives
    let mcp_t1 = make_proc(
        102,
        1,
        102,
        "codegraph-mcp",
        "/usr/local/bin/codegraph-mcp",
        &["codegraph-mcp", "--stdio"],
        None,
        vec![],
        50_000_000,
    );
    let snap_t1 = classify_snapshot_with_options(
        &[opencode, mcp_t1],
        &[],
        &mut lineage,
        default_caps(),
        ClassifyOptions {
            salt,
            include_system: false,
        },
    );
    assert_eq!(snap_t1.mcps.len(), 1);
    assert_eq!(snap_t1.mcps[0].real_host, "OpenCode");
}

#[test]
fn test_6_cwd_logical_duplicate_grouping_profile_separation_and_stale_cwd() {
    let salt = [21u8; 32];
    let live_dirs: Vec<TempDir> = (0..5).map(|_| TempDir::new().unwrap()).collect();
    let deleted_dir = "/tmp/mcp-pulse-nonexistent-workspace-deleted-99999";

    let opencode = make_proc(
        100,
        1,
        100,
        "opencode-cli",
        "/opt/homebrew/bin/opencode-cli",
        &["opencode-cli", "serve", "--service"],
        None,
        vec![],
        50_000_000,
    );

    let mut procs = vec![opencode];
    // 6 codegraph instances across 6 different cwds and path/cwd/workspace flags
    for (i, cwd_str) in live_dirs
        .iter()
        .map(|d| d.path().to_str().unwrap())
        .chain(std::iter::once(deleted_dir))
        .enumerate()
    {
        let p = match i % 4 {
            0 => make_proc(
                200 + i as u32,
                100,
                200 + i as u64,
                "codegraph-mcp",
                "/usr/local/bin/codegraph-mcp",
                &["codegraph-mcp", "--path", cwd_str],
                Some(cwd_str),
                vec![("OPENAI_API_KEY", "sk-shared-codegraph")],
                80_000_000,
            ),
            1 => make_proc(
                200 + i as u32,
                100,
                200 + i as u64,
                "codegraph-mcp",
                "/usr/local/bin/codegraph-mcp",
                &["codegraph-mcp", &format!("--path={cwd_str}")],
                Some(cwd_str),
                vec![("OPENAI_API_KEY", "sk-shared-codegraph")],
                80_000_000,
            ),
            2 => make_proc(
                200 + i as u32,
                100,
                200 + i as u64,
                "codegraph-mcp",
                "/usr/local/bin/codegraph-mcp",
                &["codegraph-mcp", "--cwd", cwd_str],
                Some(cwd_str),
                vec![("OPENAI_API_KEY", "sk-shared-codegraph")],
                80_000_000,
            ),
            _ => make_proc(
                200 + i as u32,
                100,
                200 + i as u64,
                "codegraph-mcp",
                "/usr/local/bin/codegraph-mcp",
                &["codegraph-mcp", "--workspace", cwd_str],
                Some(cwd_str),
                vec![("OPENAI_API_KEY", "sk-shared-codegraph")],
                80_000_000,
            ),
        };
        procs.push(p);
    }

    // Also add 2 browser profiles with distinct BROWSER_PROFILE_DIR — MUST stay distinct logical_fingerprint!
    let profile_a = make_proc(
        301,
        100,
        301,
        "node",
        "/opt/homebrew/bin/node",
        &["node", "/opt/mcp/browser-mcp-server.mjs"],
        Some(live_dirs[0].path().to_str().unwrap()),
        vec![("BROWSER_PROFILE_DIR", "/Users/dev/.profile-a")],
        40_000_000,
    );
    let profile_b = make_proc(
        302,
        100,
        302,
        "node",
        "/opt/homebrew/bin/node",
        &["node", "/opt/mcp/browser-mcp-server.mjs"],
        Some(live_dirs[1].path().to_str().unwrap()),
        vec![("BROWSER_PROFILE_DIR", "/Users/dev/.profile-b")],
        40_000_000,
    );
    procs.push(profile_a);
    procs.push(profile_b);

    let mut lineage = LineageTracker::new();
    let snap = classify_snapshot_with_options(
        &procs,
        &[],
        &mut lineage,
        default_caps(),
        ClassifyOptions {
            salt,
            include_system: false,
        },
    );

    let codegraphs: Vec<_> = snap
        .mcps
        .iter()
        .filter(|m| m.root_pid >= 200 && m.root_pid < 300)
        .collect();
    assert_eq!(codegraphs.len(), 6);

    let first_lfp = &codegraphs[0].logical_fingerprint;
    for cg in &codegraphs {
        assert_eq!(cg.real_host, "OpenCode");
        assert_eq!(&cg.logical_fingerprint, first_lfp);
        assert_eq!(cg.logical_duplicate_count, 6);
        assert_eq!(cg.status, McpStatus::Duplicate);
    }
    // Deleted workspace marks stale_cwd = true, live workspaces false
    assert!(!codegraphs[0].stale_cwd);
    assert!(codegraphs[5].stale_cwd);

    // Distinct instance fingerprints across different cwds
    assert_ne!(codegraphs[0].fingerprint, codegraphs[1].fingerprint);

    let m1 = snap.mcps.iter().find(|m| m.root_pid == 301).unwrap();
    let m2 = snap.mcps.iter().find(|m| m.root_pid == 302).unwrap();
    assert_ne!(m1.logical_fingerprint, m2.logical_fingerprint);
    assert_eq!(m1.logical_duplicate_count, 1);
    assert_eq!(m2.logical_duplicate_count, 1);
    assert_eq!(m1.status, McpStatus::Active);
    assert_eq!(m2.status, McpStatus::Active);
    assert!(!m1.stale_cwd);

    // Direct test on compute_logical_fingerprint with --cwd= form
    let lfp_eq = compute_logical_fingerprint(
        "/usr/local/bin/codegraph-mcp",
        &["codegraph-mcp".into(), "--cwd=/tmp/a".into()],
        &[],
        &salt,
    );
    let lfp_space = compute_logical_fingerprint(
        "/usr/local/bin/codegraph-mcp",
        &["codegraph-mcp".into(), "--cwd".into(), "/tmp/b".into()],
        &[],
        &salt,
    );
    assert_eq!(lfp_eq, lfp_space);
}

#[test]
fn test_secret_scope_digest_and_central_log_redactor() {
    let salt = [33u8; 32];

    // No secret envs -> None
    let no_secrets = vec![(
        "BROWSER_PROFILE_DIR".to_string(),
        SecretString::from("/tmp/m"),
    )];
    assert_eq!(compute_secret_scope_digest(&no_secrets, &salt), None);

    // Identical secret scope regardless of order and non-secret vars
    let env_a = vec![
        ("PORT".to_string(), SecretString::from("3000")),
        (
            "OPENAI_API_KEY".to_string(),
            SecretString::from("sk-same-123"),
        ),
        ("GITHUB_TOKEN".to_string(), SecretString::from("ghp-abc")),
    ];
    let env_b = vec![
        ("GITHUB_TOKEN".to_string(), SecretString::from("ghp-abc")),
        ("PORT".to_string(), SecretString::from("4000")),
        (
            "OPENAI_API_KEY".to_string(),
            SecretString::from("sk-same-123"),
        ),
    ];
    let env_c = vec![
        (
            "OPENAI_API_KEY".to_string(),
            SecretString::from("sk-different"),
        ),
        ("GITHUB_TOKEN".to_string(), SecretString::from("ghp-abc")),
    ];

    let dig_a = compute_secret_scope_digest(&env_a, &salt).unwrap();
    let dig_b = compute_secret_scope_digest(&env_b, &salt).unwrap();
    let dig_c = compute_secret_scope_digest(&env_c, &salt).unwrap();
    assert_eq!(dig_a, dig_b);
    assert_ne!(dig_a, dig_c);
    assert!(!dig_a.contains("sk-same-123"));
    assert!(!dig_a.contains("ghp-abc"));

    // Central log redactor (RM2)
    let home = "/Users/example";
    let line = concat!(
        "2026-12-07 WARN fail /Users/example/work/proj ",
        "Authorization: Bearer sk-proj-999888777 ",
        "https://api.example.com/v1?key=AIzaSySecret123&token=tok_xyz999 ",
        "secret=my_top_secret password=\"p@ss w0rd\" ",
        "Authorization: Basic dXNlcjpzZWNyZXQ= ",
        "{\"apiKey\": \"sk-ant-123456\"} ",
        "ask-me-later keyword=ok"
    );
    let redacted = redact_log_line(line, home);

    assert!(!redacted.contains("/Users/example"));
    assert!(redacted.contains("$HOME/work/proj"));
    assert!(!redacted.contains("sk-proj-999888777"));
    assert!(!redacted.contains("AIzaSySecret123"));
    assert!(!redacted.contains("tok_xyz999"));
    assert!(!redacted.contains("my_top_secret"));
    assert!(!redacted.contains("p@ss w0rd"));
    assert!(!redacted.contains("dXNlcjpzZWNyZXQ="));
    assert!(!redacted.contains("sk-ant-123456"));
    // Non-secret substrings preserved
    assert!(redacted.contains("ask-me-later"));
    assert!(redacted.contains("keyword=ok"));
    // UTF-8 safety
    let utf8 = redact_log_line(
        "Lỗi kết nối tại /Users/example/dự_án với token=abc_123",
        home,
    );
    assert!(utf8.contains("$HOME/dự_án"));
    assert!(!utf8.contains("abc_123"));
}

#[test]
fn test_antigravity_ide_and_agy_cli_host_attribution_and_denylist() {
    use mcp_pulse_core::policy::denylist::is_protected_ai_host_fields;

    let tmp = TempDir::new().unwrap();
    let live_cwd = tmp.path().to_str().unwrap();

    let agy_ide_helper = make_proc(
        900,
        1,
        900,
        "Antigravity IDE Helper",
        "/Applications/Antigravity IDE.app/Contents/Frameworks/Antigravity IDE Helper.app/Contents/MacOS/Antigravity IDE Helper",
        &["Antigravity IDE Helper"],
        None,
        vec![],
        100_000_000,
    );
    let agy_cli = make_proc(
        901,
        900,
        901,
        "agy",
        "/Users/example/.gemini/bin/agy",
        &["agy"],
        None,
        vec![],
        50_000_000,
    );
    let child_mcp = make_proc(
        902,
        901,
        902,
        "node",
        "/Users/example/.codegraph/versions/v1.6.2/node",
        &["node", "/Users/example/.codegraph/server.js", "mcp"],
        Some(live_cwd),
        vec![],
        60_000_000,
    );

    assert!(is_protected_ai_host_fields(
        &agy_ide_helper.exe_path,
        &agy_ide_helper.comm,
        &agy_ide_helper.args
    ));
    assert!(is_protected_ai_host_fields(
        &agy_cli.exe_path,
        &agy_cli.comm,
        &agy_cli.args
    ));

    let mut lineage = LineageTracker::new();
    let snap = classify_snapshot_with_options(
        &[agy_ide_helper, agy_cli, child_mcp],
        &[],
        &mut lineage,
        default_caps(),
        ClassifyOptions {
            salt: [0x42u8; 32],
            include_system: false,
        },
    );
    let mcp = snap
        .mcps
        .iter()
        .find(|m| m.root_pid == 902)
        .expect("child_mcp");
    assert_eq!(mcp.real_host, "Antigravity");
}

#[test]
fn test_v2_5_vscode_insiders_gemini_cli_and_cline_roo_host_attribution() {
    use mcp_pulse_core::macos::bundle::{map_bundle_id_to_host, VSCODE_INSIDERS_BUNDLE_ID};

    assert_eq!(
        map_bundle_id_to_host(VSCODE_INSIDERS_BUNDLE_ID),
        Some("VS Code Insiders")
    );

    let tmp = TempDir::new().unwrap();
    let live_cwd = tmp.path().to_str().unwrap();

    let configured = vec![
        ConfiguredServer {
            client: ClientId::VsCode,
            server_name: "codegraph".into(),
            command: Some("/usr/local/bin/codegraph-mcp".into()),
            args: vec!["--stdio".into()],
            url: None,
            enabled: true,
            project_level: false,
            expected_fingerprint: None,
        },
        ConfiguredServer {
            client: ClientId::VsCodeInsiders,
            server_name: "codegraph".into(),
            command: Some("/usr/local/bin/codegraph-mcp".into()),
            args: vec!["--stdio".into()],
            url: None,
            enabled: true,
            project_level: false,
            expected_fingerprint: None,
        },
        ConfiguredServer {
            client: ClientId::GeminiCli,
            server_name: "gemini-tool".into(),
            command: Some("/usr/local/bin/gemini-tool-mcp".into()),
            args: vec![],
            url: None,
            enabled: true,
            project_level: false,
            expected_fingerprint: None,
        },
        ConfiguredServer {
            client: ClientId::Cline,
            server_name: "cline-tool".into(),
            command: Some("/usr/local/bin/cline-tool-mcp".into()),
            args: vec![],
            url: None,
            enabled: true,
            project_level: false,
            expected_fingerprint: None,
        },
    ];

    let insiders_helper = make_proc(
        1100,
        1,
        1100,
        "Code - Insiders Helper (Plugin)",
        "/Applications/Visual Studio Code - Insiders.app/Contents/Frameworks/Code - Insiders Helper (Plugin).app/Contents/MacOS/Code - Insiders Helper (Plugin)",
        &["Code - Insiders Helper (Plugin)"],
        None,
        vec![],
        120_000_000,
    );
    let insiders_mcp = make_proc(
        1101,
        1100,
        1101,
        "codegraph-mcp",
        "/usr/local/bin/codegraph-mcp",
        &["codegraph-mcp", "--stdio"],
        Some(live_cwd),
        vec![],
        30_000_000,
    );

    let gemini_cli = make_proc(
        1200,
        1,
        1200,
        "node",
        "/opt/homebrew/bin/node",
        &[
            "node",
            "/opt/homebrew/lib/node_modules/@google/gemini-cli/dist/index.js",
        ],
        None,
        vec![],
        90_000_000,
    );
    let gemini_mcp = make_proc(
        1201,
        1200,
        1201,
        "gemini-tool-mcp",
        "/usr/local/bin/gemini-tool-mcp",
        &["gemini-tool-mcp"],
        Some(live_cwd),
        vec![],
        20_000_000,
    );

    let vscode_helper = make_proc(
        1300,
        1,
        1300,
        "Code Helper (Plugin)",
        "/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper (Plugin).app/Contents/MacOS/Code Helper (Plugin)",
        &["Code Helper (Plugin)"],
        None,
        vec![],
        120_000_000,
    );
    let cline_mcp = make_proc(
        1301,
        1300,
        1301,
        "cline-tool-mcp",
        "/usr/local/bin/cline-tool-mcp",
        &["cline-tool-mcp"],
        Some(live_cwd),
        vec![],
        20_000_000,
    );

    let mut lineage = LineageTracker::new();
    let snap = classify_snapshot_with_options(
        &[
            insiders_helper,
            insiders_mcp,
            gemini_cli,
            gemini_mcp,
            vscode_helper,
            cline_mcp,
        ],
        &configured,
        &mut lineage,
        default_caps(),
        ClassifyOptions {
            salt: [0x55u8; 32],
            include_system: false,
        },
    );

    let find = |pid: u32| snap.mcps.iter().find(|m| m.root_pid == pid).unwrap();
    assert_eq!(find(1101).real_host, "VS Code Insiders");
    assert_eq!(find(1101).client, Some(ClientId::VsCodeInsiders));
    assert_eq!(find(1201).real_host, "Gemini CLI");
    assert_eq!(find(1201).client, Some(ClientId::GeminiCli));
    assert_eq!(find(1301).real_host, "VS Code");
    assert_eq!(find(1301).client, Some(ClientId::Cline));
}

#[test]
fn test_r1_gemini_cli_entrypoint_matching_and_vscode_native_vs_extension_tie_break() {
    let tmp = TempDir::new().unwrap();
    let live_cwd = tmp.path().to_str().unwrap();

    // 1. `node check-dependency.js @google/gemini-cli` MUST NOT be classified as Gemini CLI!
    let unrelated_node = make_proc(
        2100,
        1,
        2100,
        "node",
        "/opt/homebrew/bin/node",
        &["node", "check-dependency.js", "@google/gemini-cli"],
        Some(live_cwd),
        vec![],
        50_000_000,
    );
    let unrelated_child = make_proc(
        2101,
        2100,
        2101,
        "dummy-mcp",
        "/usr/local/bin/dummy-mcp",
        &["dummy-mcp"],
        Some(live_cwd),
        vec![],
        20_000_000,
    );

    // Direct `gemini` executable AND `npx -y @google/gemini-cli@latest` MUST match Gemini CLI.
    let direct_gemini = make_proc(
        2200,
        1,
        2200,
        "gemini",
        "/opt/homebrew/bin/gemini",
        &["gemini"],
        Some(live_cwd),
        vec![],
        60_000_000,
    );
    let direct_gemini_mcp = make_proc(
        2201,
        2200,
        2201,
        "gemini-mcp-a",
        "/usr/local/bin/gemini-mcp-a",
        &["gemini-mcp-a"],
        Some(live_cwd),
        vec![],
        20_000_000,
    );

    let npx_gemini = make_proc(
        2300,
        1,
        2300,
        "npx",
        "/opt/homebrew/bin/npx",
        &["npx", "-y", "@google/gemini-cli@latest"],
        Some(live_cwd),
        vec![],
        60_000_000,
    );
    let npx_gemini_mcp = make_proc(
        2301,
        2300,
        2301,
        "gemini-mcp-b",
        "/usr/local/bin/gemini-mcp-b",
        &["gemini-mcp-b"],
        Some(live_cwd),
        vec![],
        20_000_000,
    );

    // 2. Identical VS Code native + Cline + RooCode definitions for `shared-fs`
    let vscode_helper = make_proc(
        2400,
        1,
        2400,
        "Code Helper (Plugin)",
        "/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper (Plugin).app/Contents/MacOS/Code Helper (Plugin)",
        &["Code Helper (Plugin)"],
        None,
        vec![],
        120_000_000,
    );
    let native_vscode_mcp = make_proc(
        2401,
        2400,
        2401,
        "shared-fs",
        "/usr/local/bin/shared-fs",
        &["shared-fs", "--stdio"],
        Some(live_cwd),
        vec![],
        20_000_000,
    );
    // Same server launched with explicit Cline extension evidence MUST attribute to Cline!
    let cline_evidenced_mcp = make_proc(
        2402,
        2400,
        2402,
        "shared-fs",
        "/usr/local/bin/shared-fs",
        &[
            "shared-fs",
            "--stdio",
            "--state=/home/dev/.vscode/globalStorage/saoudrizwan.claude-dev/mcp",
        ],
        Some(live_cwd),
        vec![],
        20_000_000,
    );

    let make_configured =
        |client: ClientId, server_name: &str, command: &str, args: &[&str]| -> ConfiguredServer {
            ConfiguredServer {
                client,
                server_name: server_name.into(),
                command: Some(command.into()),
                args: args.iter().map(|s| (*s).to_string()).collect(),
                url: None,
                enabled: true,
                project_level: false,
                expected_fingerprint: None,
            }
        };

    let configured = vec![
        make_configured(
            ClientId::GeminiCli,
            "gemini-mcp-a",
            "/usr/local/bin/gemini-mcp-a",
            &[],
        ),
        make_configured(
            ClientId::GeminiCli,
            "gemini-mcp-b",
            "/usr/local/bin/gemini-mcp-b",
            &[],
        ),
        make_configured(
            ClientId::VsCode,
            "shared-fs",
            "/usr/local/bin/shared-fs",
            &["--stdio"],
        ),
        make_configured(
            ClientId::Cline,
            "shared-fs",
            "/usr/local/bin/shared-fs",
            &["--stdio"],
        ),
        make_configured(
            ClientId::RooCode,
            "shared-fs",
            "/usr/local/bin/shared-fs",
            &["--stdio"],
        ),
    ];

    let mut lineage = LineageTracker::new();
    let snap = classify_snapshot_with_options(
        &[
            unrelated_node,
            unrelated_child,
            direct_gemini,
            direct_gemini_mcp,
            npx_gemini,
            npx_gemini_mcp,
            vscode_helper,
            native_vscode_mcp,
            cline_evidenced_mcp,
        ],
        &configured,
        &mut lineage,
        default_caps(),
        ClassifyOptions {
            salt: [0x66u8; 32],
            include_system: false,
        },
    );

    let find = |pid: u32| snap.mcps.iter().find(|m| m.root_pid == pid).unwrap();
    assert_ne!(find(2101).real_host, "Gemini CLI");
    assert_eq!(find(2201).real_host, "Gemini CLI");
    assert_eq!(find(2201).client, Some(ClientId::GeminiCli));
    assert_eq!(find(2301).real_host, "Gemini CLI");
    assert_eq!(find(2301).client, Some(ClientId::GeminiCli));

    // Native VS Code attribution MUST be preserved when no extension-specific evidence exists!
    assert_eq!(find(2401).real_host, "VS Code");
    assert_eq!(find(2401).client, Some(ClientId::VsCode));
    assert_eq!(find(2401).server_name, "shared-fs");

    // Extension-specific evidence (`saoudrizwan.claude-dev`) MUST attribute to Cline!
    assert_eq!(find(2402).real_host, "VS Code");
    assert_eq!(find(2402).client, Some(ClientId::Cline));
}

#[test]
fn test_r2_vscode_workspace_named_cline_or_roo_preserves_native_vscode_attribution() {
    let vscode_helper = make_proc(
        3400,
        1,
        3400,
        "Code Helper (Plugin)",
        "/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper (Plugin).app/Contents/MacOS/Code Helper (Plugin)",
        &["Code Helper (Plugin)", "--type=extensionHost"],
        Some("/home/dev/cline/project"),
        vec![],
        80_000_000,
    );
    let native_in_cline_repo = make_proc(
        3401,
        3400,
        3401,
        "shared-fs",
        "/usr/local/bin/shared-fs",
        &["shared-fs", "--stdio", "--root=/home/dev/cline/project"],
        Some("/home/dev/cline/project"),
        vec![],
        20_000_000,
    );
    let native_in_roo_repo = make_proc(
        3402,
        3400,
        3402,
        "shared-fs",
        "/usr/local/bin/shared-fs",
        &["shared-fs", "--stdio", "--root=/home/dev/roo-code/project"],
        Some("/home/dev/roo-code/project"),
        vec![],
        20_000_000,
    );
    let explicit_roo_ext = make_proc(
        3403,
        3400,
        3403,
        "shared-fs",
        "/usr/local/bin/shared-fs",
        &[
            "shared-fs",
            "--stdio",
            "--state=/home/dev/.vscode/globalStorage/rooveterinaryinc.roo-cline/mcp",
        ],
        Some("/home/dev/work/app"),
        vec![],
        20_000_000,
    );

    let configured = vec![
        ConfiguredServer {
            client: ClientId::VsCode,
            server_name: "shared-fs".into(),
            command: Some("/usr/local/bin/shared-fs".into()),
            args: vec!["--stdio".into()],
            url: None,
            enabled: true,
            project_level: false,
            expected_fingerprint: None,
        },
        ConfiguredServer {
            client: ClientId::Cline,
            server_name: "shared-fs".into(),
            command: Some("/usr/local/bin/shared-fs".into()),
            args: vec!["--stdio".into()],
            url: None,
            enabled: true,
            project_level: false,
            expected_fingerprint: None,
        },
        ConfiguredServer {
            client: ClientId::RooCode,
            server_name: "shared-fs".into(),
            command: Some("/usr/local/bin/shared-fs".into()),
            args: vec!["--stdio".into()],
            url: None,
            enabled: true,
            project_level: false,
            expected_fingerprint: None,
        },
    ];

    let mut lineage = LineageTracker::new();
    let snap = classify_snapshot_with_options(
        &[
            vscode_helper,
            native_in_cline_repo,
            native_in_roo_repo,
            explicit_roo_ext,
        ],
        &configured,
        &mut lineage,
        default_caps(),
        ClassifyOptions {
            salt: [0x77u8; 32],
            include_system: false,
        },
    );
    let find = |pid: u32| snap.mcps.iter().find(|m| m.root_pid == pid).unwrap();

    // Workspace paths containing `/cline/` or `/roo-code/` MUST NOT steal native VS Code attribution.
    assert_eq!(find(3401).client, Some(ClientId::VsCode));
    assert_eq!(find(3402).client, Some(ClientId::VsCode));
    // Explicit Roo Code extension ID (`rooveterinaryinc.roo-cline`) MUST still attribute to RooCode.
    assert_eq!(find(3403).client, Some(ClientId::RooCode));

    // Non-path argument naming `saoudrizwan.claude-dev` (e.g. `--package=saoudrizwan.claude-dev`)
    // MUST NOT steal native VS Code attribution, while `extensions/saoudrizwan.claude-dev-...` DOES!
    let vscode_helper_r3 = make_proc(
        3500,
        1,
        3500,
        "Code Helper (Plugin)",
        "/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper (Plugin).app/Contents/MacOS/Code Helper (Plugin)",
        &["Code Helper (Plugin)", "--type=extensionHost"],
        Some("/home/dev/work/app"),
        vec![],
        80_000_000,
    );
    let native_pkg_arg = make_proc(
        3501,
        3500,
        3501,
        "shared-fs",
        "/usr/local/bin/shared-fs",
        &[
            "shared-fs",
            "--stdio",
            "--package=saoudrizwan.claude-dev",
            "--repo=/home/dev/project/extensions/saoudrizwan.claude-dev",
        ],
        Some("/home/dev/project/extensions/saoudrizwan.claude-dev"),
        vec![],
        20_000_000,
    );
    let real_cline_ext_dir = make_proc(
        3502,
        3500,
        3502,
        "shared-fs",
        "/usr/local/bin/shared-fs",
        &[
            "shared-fs",
            "--stdio",
            "--state=/home/dev/.vscode/extensions/saoudrizwan.claude-dev-3.8.0/dist",
        ],
        Some("/home/dev/work/app"),
        vec![],
        20_000_000,
    );
    let real_cline_app_support = make_proc(
        3503,
        3500,
        3503,
        "shared-fs",
        "/usr/local/bin/shared-fs",
        &["shared-fs", "--stdio"],
        Some("/home/dev/Library/Application Support/Code/User/globalStorage/saoudrizwan.claude-dev/settings"),
        vec![],
        20_000_000,
    );
    let mut lineage2 = LineageTracker::new();
    let snap2 = classify_snapshot_with_options(
        &[
            vscode_helper_r3,
            native_pkg_arg,
            real_cline_ext_dir,
            real_cline_app_support,
        ],
        &configured,
        &mut lineage2,
        default_caps(),
        ClassifyOptions {
            salt: [0x78u8; 32],
            include_system: false,
        },
    );
    let find2 = |pid: u32| snap2.mcps.iter().find(|m| m.root_pid == pid).unwrap();
    assert_eq!(find2(3501).client, Some(ClientId::VsCode));
    assert_eq!(find2(3502).client, Some(ClientId::Cline));
    assert_eq!(find2(3503).client, Some(ClientId::Cline));

    // Round 5: Configured VS Code extension roots (`--extensions-dir`, `VSCODE_EXTENSIONS`,
    // `--user-data-dir`) MUST be recognized on the actual host ancestry while generic workspace
    // `extensions/<id>` paths still stay attributed to native VS Code!
    let vscode_custom_ext_host = make_proc(
        3600,
        1,
        3600,
        "Electron",
        "/Applications/Visual Studio Code.app/Contents/MacOS/Electron",
        &[
            "/Applications/Visual Studio Code.app/Contents/MacOS/Electron",
            "--extensions-dir=/opt/company/extensions",
            "--user-data-dir",
            "/opt/company/userdata",
        ],
        Some("/home/dev"),
        vec![],
        300_000_000,
    );
    let cline_under_flag_root = make_proc(
        3601,
        3600,
        3601,
        "shared-fs",
        "/usr/local/bin/shared-fs",
        &[
            "shared-fs",
            "--stdio",
            "--state=/opt/company/extensions/saoudrizwan.claude-dev-3.8.0/dist",
        ],
        Some("/home/dev/work/app"),
        vec![],
        20_000_000,
    );
    let cline_under_userdata_root = make_proc(
        3602,
        3600,
        3602,
        "shared-fs",
        "/usr/local/bin/shared-fs",
        &["shared-fs", "--stdio"],
        Some("/opt/company/userdata/User/globalStorage/saoudrizwan.claude-dev/settings"),
        vec![],
        20_000_000,
    );
    let workspace_still_native = make_proc(
        3603,
        3600,
        3603,
        "shared-fs",
        "/usr/local/bin/shared-fs",
        &["shared-fs", "--stdio"],
        Some("/home/dev/project/extensions/saoudrizwan.claude-dev"),
        vec![],
        20_000_000,
    );
    let cline_under_env_root = make_proc(
        3604,
        3500,
        3604,
        "shared-fs",
        "/usr/local/bin/shared-fs",
        &[
            "shared-fs",
            "--stdio",
            "--state=/opt/env-ext/saoudrizwan.claude-dev-4.0.0/dist",
        ],
        Some("/home/dev/work/app"),
        vec![("VSCODE_EXTENSIONS", "/opt/env-ext")],
        20_000_000,
    );
    let vscode_default_host_for_env = make_proc(
        3500,
        1,
        3500,
        "Code Helper (Plugin)",
        "/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper (Plugin).app/Contents/MacOS/Code Helper (Plugin)",
        &["Code Helper (Plugin)"],
        Some("/home/dev"),
        vec![],
        200_000_000,
    );
    // Round 6: An unrelated intermediate wrapper process passing its own `--extensions-dir` MUST
    // NOT be treated as the VS Code host's configured extension root!
    let unrelated_wrapper = make_proc(
        3650,
        3500,
        3650,
        "my-wrapper",
        "/usr/local/bin/my-wrapper",
        &[
            "/usr/local/bin/my-wrapper",
            "--extensions-dir=/home/dev/wrapper-ext",
        ],
        Some("/home/dev/work/app"),
        vec![],
        10_000_000,
    );
    let child_under_wrapper = make_proc(
        3651,
        3650,
        3651,
        "shared-fs",
        "/usr/local/bin/shared-fs",
        &[
            "shared-fs",
            "--stdio",
            "--state=/home/dev/wrapper-ext/saoudrizwan.claude-dev-3.8.0/dist",
        ],
        Some("/home/dev/work/app"),
        vec![],
        20_000_000,
    );
    let mut lineage3 = LineageTracker::new();
    let snap3 = classify_snapshot_with_options(
        &[
            vscode_custom_ext_host,
            vscode_default_host_for_env,
            cline_under_flag_root,
            cline_under_userdata_root,
            workspace_still_native,
            cline_under_env_root,
            unrelated_wrapper,
            child_under_wrapper,
        ],
        &configured,
        &mut lineage3,
        default_caps(),
        ClassifyOptions {
            salt: [0x79u8; 32],
            include_system: false,
        },
    );
    let find3 = |pid: u32| snap3.mcps.iter().find(|m| m.root_pid == pid).unwrap();
    assert_eq!(find3(3601).client, Some(ClientId::Cline));
    assert_eq!(find3(3602).client, Some(ClientId::Cline));
    assert_eq!(find3(3603).client, Some(ClientId::VsCode));
    assert_eq!(find3(3604).client, Some(ClientId::Cline));
    assert_eq!(
        find3(3651).client,
        Some(ClientId::VsCode),
        "unrelated wrapper's --extensions-dir must NOT attribute child to Cline"
    );
}

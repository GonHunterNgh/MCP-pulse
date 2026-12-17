use std::os::unix::fs::PermissionsExt;

use mcp_pulse_core::config::ClientId;
use mcp_pulse_core::macos::fd_probe::{
    FdProbeCapabilities, FdSummary, PipeFdSummary, SocketFdSummary,
};
use mcp_pulse_core::macos::proc_collect::RawProcess;
use mcp_pulse_core::model::catalog_vi::describe_server;
use mcp_pulse_core::model::classifier::{classify_snapshot_with_options, ClassifyOptions};
use mcp_pulse_core::model::fingerprint::{
    compute_fingerprint, describe_env_for_fingerprint, load_or_create_salt, EnvClassification,
};
use mcp_pulse_core::model::orphan::{
    evaluate_orphan, ActivitySample, LineageTracker, OrphanVerdict,
};
use mcp_pulse_core::model::{ConfiguredServer, McpStatus, McpTransport};
use secrecy::SecretString;
use tempfile::TempDir;

#[allow(clippy::too_many_arguments)]
fn make_raw_proc(
    pid: u32,
    ppid: u32,
    uid: u32,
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
        uid,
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

#[test]
fn test_distinct_profile_env_vars_not_duplicate() {
    let salt = [7u8; 32];
    let p1 = make_raw_proc(
        101,
        10,
        501,
        1000,
        "node",
        "/opt/homebrew/bin/node",
        &["node", "/opt/mcp/browser-mcp-server.mjs"],
        Some("/Users/dev/work"),
        vec![("BROWSER_PROFILE_DIR", "/Users/dev/.browser-profile-a")],
        40_000_000,
    );
    let p2 = make_raw_proc(
        102,
        11,
        501,
        1001,
        "node",
        "/opt/homebrew/bin/node",
        &["node", "/opt/mcp/browser-mcp-server.mjs"],
        Some("/Users/dev/work"),
        vec![("BROWSER_PROFILE_DIR", "/Users/dev/.browser-profile-b")],
        42_000_000,
    );

    let fp1 = compute_fingerprint(
        &p1.exe_path,
        &p1.args,
        p1.cwd.as_deref(),
        &p1.env_pairs_redacted_handle,
        &salt,
    );
    let fp2 = compute_fingerprint(
        &p2.exe_path,
        &p2.args,
        p2.cwd.as_deref(),
        &p2.env_pairs_redacted_handle,
        &salt,
    );
    assert_ne!(
        fp1, fp2,
        "distinct profile env dirs MUST have distinct fingerprints"
    );

    let configured = vec![
        ConfiguredServer {
            client: ClientId::Antigravity,
            server_name: "browser-profile-a".into(),
            command: Some("/opt/homebrew/bin/node".into()),
            args: vec!["/opt/mcp/browser-mcp-server.mjs".into()],
            url: None,
            enabled: true,
            project_level: false,
            expected_fingerprint: Some(fp1.clone()),
        },
        ConfiguredServer {
            client: ClientId::Antigravity,
            server_name: "browser-profile-b".into(),
            command: Some("/opt/homebrew/bin/node".into()),
            args: vec!["/opt/mcp/browser-mcp-server.mjs".into()],
            url: None,
            enabled: true,
            project_level: false,
            expected_fingerprint: Some(fp2.clone()),
        },
    ];

    let mut lineage = LineageTracker::new();
    let snap = classify_snapshot_with_options(
        &[p1, p2],
        &configured,
        &mut lineage,
        FdProbeCapabilities {
            pipe_eof_supported: true,
            socket_state_supported: true,
        },
        ClassifyOptions {
            salt,
            include_system: false,
        },
    );

    assert_eq!(snap.mcps.len(), 2);
    assert!(
        snap.mcps.iter().all(|m| m.status != McpStatus::Duplicate),
        "distinct profile servers must NOT be flagged DUPLICATE: {:?}",
        snap.mcps
    );

    // Identical duplicate MCPs SHOULD be flagged DUPLICATE.
    let dup_a = make_raw_proc(
        201,
        10,
        501,
        2000,
        "codegraph",
        "/usr/local/bin/codegraph-mcp",
        &["codegraph-mcp", "--stdio"],
        Some("/Users/dev/repo"),
        vec![],
        60_000_000,
    );
    let dup_b = make_raw_proc(
        202,
        11,
        501,
        2001,
        "codegraph",
        "/usr/local/bin/codegraph-mcp",
        &["codegraph-mcp", "--stdio"],
        Some("/Users/dev/repo"),
        vec![],
        61_000_000,
    );
    let snap_dup = classify_snapshot_with_options(
        &[dup_a, dup_b],
        &[],
        &mut lineage,
        FdProbeCapabilities {
            pipe_eof_supported: true,
            socket_state_supported: true,
        },
        ClassifyOptions {
            salt,
            include_system: false,
        },
    );
    assert_eq!(snap_dup.mcps.len(), 2);
    assert!(snap_dup
        .mcps
        .iter()
        .all(|m| m.status == McpStatus::Duplicate));
}

#[test]
fn test_fingerprint_denylist_beats_allowlist_and_url_userinfo() {
    let salt = [42u8; 32];

    let (class_api_dir, desc_api_dir) =
        describe_env_for_fingerprint("API_KEY_DIR", &SecretString::from("/foo"), &salt);
    assert_eq!(
        class_api_dir,
        EnvClassification::Secret,
        "Denylist MUST override *_DIR allowlist"
    );
    assert!(!desc_api_dir.contains("/foo"));

    let (class_url, desc_url) = describe_env_for_fingerprint(
        "BACKEND_URL",
        &SecretString::from("https://user:pass@host.example.com/mcp"),
        &salt,
    );
    assert_eq!(class_url, EnvClassification::Secret);
    assert!(!desc_url.contains("pass"));
    assert!(!desc_url.contains("user"));

    let (class_query, desc_query) = describe_env_for_fingerprint(
        "SSE_ENDPOINT",
        &SecretString::from("https://host.example.com/sse?token=topsecret99"),
        &salt,
    );
    assert_eq!(class_query, EnvClassification::Secret);
    assert!(!desc_query.contains("topsecret99"));

    let (class_public_url, _) = describe_env_for_fingerprint(
        "DOCS_URL",
        &SecretString::from("https://example.com/docs"),
        &salt,
    );
    assert_eq!(class_public_url, EnvClassification::KeyOnly);

    let (class_dir, _) = describe_env_for_fingerprint(
        "BROWSER_PROFILE_DIR",
        &SecretString::from("/tmp/profile-a"),
        &salt,
    );
    assert_eq!(class_dir, EnvClassification::IdentityAllowlist);

    let dir = TempDir::new().unwrap();
    let salt_path = dir.path().join("fingerprint.salt");
    let created = load_or_create_salt(&salt_path).expect("create salt");
    let loaded = load_or_create_salt(&salt_path).expect("load salt");
    assert_eq!(created, loaded);
    let mode = std::fs::metadata(&salt_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
}

#[test]
fn test_fingerprint_distinct_secrets_hmac_no_plaintext_leak() {
    let salt = [99u8; 32];
    let env_a = vec![(
        "OPENAI_API_KEY".to_string(),
        SecretString::from("sk-super-secret-alpha"),
    )];
    let env_b = vec![(
        "OPENAI_API_KEY".to_string(),
        SecretString::from("sk-super-secret-beta"),
    )];

    let fp_a = compute_fingerprint(
        "/usr/local/bin/mcp-server",
        &["mcp-server".into()],
        Some("/tmp"),
        &env_a,
        &salt,
    );
    let fp_b = compute_fingerprint(
        "/usr/local/bin/mcp-server",
        &["mcp-server".into()],
        Some("/tmp"),
        &env_b,
        &salt,
    );

    assert_ne!(fp_a, fp_b);
    assert!(!fp_a.contains("sk-super-secret-alpha"));
    assert!(!fp_b.contains("sk-super-secret-beta"));
}

#[test]
fn test_chromium_headless_ancestor_attribution_vs_user_chrome() {
    let salt = [11u8; 32];
    let mcp_root = make_raw_proc(
        300,
        10,
        501,
        3000,
        "node",
        "/opt/homebrew/bin/node",
        &[
            "node",
            "/usr/local/lib/node_modules/chrome-devtools-mcp/build/index.js",
        ],
        Some("/Users/dev/proj"),
        vec![],
        30_000_000,
    );
    let mcp_wrapper = make_raw_proc(
        301,
        300,
        501,
        3001,
        "sh",
        "/bin/sh",
        &["sh", "-c", "chromium"],
        Some("/Users/dev/proj"),
        vec![],
        2_000_000,
    );
    let mcp_chromium = make_raw_proc(
        302,
        301,
        501,
        3002,
        "Chromium",
        "/Users/dev/.cache/ms-playwright/chromium/Chromium.app/Contents/MacOS/Chromium",
        &[
            "Chromium",
            "--headless=new",
            "--user-data-dir=/var/folders/xx/yy/T/puppeteer_dev_profile-123",
        ],
        Some("/Users/dev/proj"),
        vec![],
        120_000_000,
    );
    let mcp_renderer = make_raw_proc(
        303,
        302,
        501,
        3003,
        "Chromium Helper",
        "/Users/dev/.cache/ms-playwright/chromium/Chromium.app/Contents/Frameworks/Chromium Framework.framework/Helpers/Chromium Helper (Renderer).app/Contents/MacOS/Chromium Helper (Renderer)",
        &["Chromium Helper (Renderer)", "--type=renderer"],
        Some("/Users/dev/proj"),
        vec![],
        90_000_000,
    );

    // User Chrome instances that MUST be strictly excluded from MCP subtree:
    let user_chrome = make_raw_proc(
        400,
        1,
        501,
        4000,
        "Google Chrome",
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        &["Google Chrome"],
        Some("/Users/dev"),
        vec![],
        300_000_000,
    );
    // Even if spawned under MCP ancestor chain, persistent profile or missing --user-data-dir MUST be excluded!
    let debug_chrome_dotdir = make_raw_proc(
        401,
        300,
        501,
        4001,
        "Google Chrome",
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        &[
            "Google Chrome",
            "--headless",
            "--user-data-dir=/Users/dev/.chrome-debug-profile",
        ],
        Some("/Users/dev"),
        vec![],
        250_000_000,
    );
    let chrome_beta_app_support = make_raw_proc(
        402,
        300,
        501,
        4002,
        "Google Chrome Beta",
        "/Applications/Google Chrome Beta.app/Contents/MacOS/Google Chrome Beta",
        &[
            "Google Chrome Beta",
            "--headless=new",
            "--user-data-dir=/Users/dev/Library/Application Support/Google/Chrome Beta",
        ],
        Some("/Users/dev"),
        vec![],
        200_000_000,
    );
    let brave_no_udd = make_raw_proc(
        403,
        300,
        501,
        4003,
        "Brave Browser",
        "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
        &["Brave Browser", "--headless"],
        Some("/Users/dev"),
        vec![],
        180_000_000,
    );
    let edge_persistent_child = make_raw_proc(
        404,
        402,
        501,
        4004,
        "Chrome Beta Helper",
        "/Applications/Google Chrome Beta.app/Contents/Frameworks/Google Chrome Framework.framework/Helpers/Google Chrome Helper (Renderer).app/Contents/MacOS/Google Chrome Helper (Renderer)",
        &["Google Chrome Helper (Renderer)", "--type=renderer"],
        Some("/Users/dev"),
        vec![],
        70_000_000,
    );

    let mut lineage = LineageTracker::new();
    let snap = classify_snapshot_with_options(
        &[
            mcp_root,
            mcp_wrapper,
            mcp_chromium,
            mcp_renderer,
            user_chrome,
            debug_chrome_dotdir,
            chrome_beta_app_support,
            brave_no_udd,
            edge_persistent_child,
        ],
        &[],
        &mut lineage,
        FdProbeCapabilities {
            pipe_eof_supported: true,
            socket_state_supported: true,
        },
        ClassifyOptions {
            salt,
            include_system: false,
        },
    );

    assert_eq!(snap.mcps.len(), 1);
    let mcp = &snap.mcps[0];
    let mcp_pids: Vec<u32> = std::iter::once(mcp.root_pid)
        .chain(mcp.children.iter().map(|c| c.pid))
        .collect();
    assert!(mcp_pids.contains(&300));
    assert!(mcp_pids.contains(&301));
    assert!(mcp_pids.contains(&302));
    assert!(mcp_pids.contains(&303));
    assert!(!mcp_pids.contains(&400));
    assert!(!mcp_pids.contains(&401));
    assert!(!mcp_pids.contains(&402));
    assert!(!mcp_pids.contains(&403));
    assert!(!mcp_pids.contains(&404));

    let app_pids: Vec<u32> = snap
        .user_apps
        .iter()
        .flat_map(|g| g.processes.iter().map(|p| p.pid))
        .collect();
    assert!(app_pids.contains(&400));
    assert!(app_pids.contains(&401));
    assert!(app_pids.contains(&402));
    assert!(app_pids.contains(&403));
    assert!(app_pids.contains(&404));
    assert!(!app_pids.contains(&302));
    assert!(!app_pids.contains(&303));
}

#[test]
fn test_app_bundle_grouping_excludes_mcp_and_hides_system_by_default() {
    let salt = [5u8; 32];
    let chrome_main = make_raw_proc(
        500,
        1,
        501,
        5000,
        "Google Chrome",
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        &["Google Chrome"],
        None,
        vec![],
        200_000_000,
    );
    let mut procs = vec![chrome_main];
    for i in 1..=4u32 {
        procs.push(make_raw_proc(
            500 + i,
            500,
            501,
            5000 + i as u64,
            "Google Chrome Helper",
            "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Helpers/Google Chrome Helper (Renderer).app/Contents/MacOS/Google Chrome Helper (Renderer)",
            &["Google Chrome Helper", "--type=renderer"],
            None,
            vec![],
            50_000_000 * i as u64,
        ));
    }

    // Add an MCP inside an unrelated path + system daemons
    procs.push(make_raw_proc(
        600,
        10,
        501,
        6000,
        "claude-mem",
        "/opt/homebrew/bin/bun",
        &["bun", "claude-mem-worker.js"],
        None,
        vec![],
        80_000_000,
    ));
    procs.push(make_raw_proc(
        0,
        0,
        0,
        1,
        "kernel_task",
        "/System/Library/Kernels/kernel",
        &[],
        None,
        vec![],
        1_000_000_000,
    ));
    procs.push(make_raw_proc(
        1,
        0,
        0,
        2,
        "launchd",
        "/sbin/launchd",
        &["/sbin/launchd"],
        None,
        vec![],
        20_000_000,
    ));
    procs.push(make_raw_proc(
        70,
        1,
        501,
        70,
        "Finder",
        "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder",
        &["Finder"],
        None,
        vec![],
        90_000_000,
    ));
    procs.push(make_raw_proc(
        71,
        1,
        0,
        71,
        "root_daemon",
        "/Library/PrivilegedHelperTools/customd",
        &["customd"],
        None,
        vec![],
        10_000_000,
    ));

    let mut lineage = LineageTracker::new();
    let snap = classify_snapshot_with_options(
        &procs,
        &[],
        &mut lineage,
        FdProbeCapabilities {
            pipe_eof_supported: true,
            socket_state_supported: true,
        },
        ClassifyOptions {
            salt,
            include_system: false,
        },
    );

    assert_eq!(snap.mcps.len(), 1);
    assert_eq!(snap.user_apps.len(), 1);
    let chrome = &snap.user_apps[0];
    assert_eq!(chrome.app_name, "Google Chrome");
    assert_eq!(chrome.processes.len(), 5);
    assert_eq!(chrome.self_phys_footprint_bytes, 200_000_000);
    assert_eq!(
        chrome.tree_upper_bound_bytes,
        200_000_000 + 50_000_000 + 100_000_000 + 150_000_000 + 200_000_000
    );
    assert_eq!(chrome.processes[1].self_phys_footprint_bytes, 50_000_000);
    assert_eq!(snap.hidden_system_count, 4);
    assert!(snap.system_processes.is_empty());

    let snap_with_sys = classify_snapshot_with_options(
        &procs,
        &[],
        &mut lineage,
        FdProbeCapabilities {
            pipe_eof_supported: true,
            socket_state_supported: true,
        },
        ClassifyOptions {
            salt,
            include_system: true,
        },
    );
    assert_eq!(snap_with_sys.hidden_system_count, 0);
    assert_eq!(snap_with_sys.system_processes.len(), 4);
}

#[test]
fn test_orphan_lineage_thresholds_shared_daemon_and_poc_failsafe() {
    let mut tracker = LineageTracker::new();
    let proc_t0 = make_raw_proc(
        800,
        400,
        501,
        8888,
        "node",
        "/usr/local/bin/node",
        &["node", "some-mcp.js"],
        None,
        vec![],
        30_000_000,
    );
    tracker.observe(&[proc_t0]);
    assert_eq!(tracker.first_seen_ppid(800, 8888), Some(400));

    // Parent died, OS reparented to PID 1.
    let proc_t1 = make_raw_proc(
        800,
        1,
        501,
        8888,
        "node",
        "/usr/local/bin/node",
        &["node", "some-mcp.js"],
        None,
        vec![],
        30_000_000,
    );
    tracker.observe(std::slice::from_ref(&proc_t1));
    assert_eq!(
        tracker.first_seen_ppid(800, 8888),
        Some(400),
        "observed_lineage MUST keep first_seen_ppid after reparenting to PID 1"
    );

    let idle_sample = ActivitySample {
        cpu_pct: 0.05,
        disk_io_delta_bytes: 2048,
    };
    let active_sample = ActivitySample {
        cpu_pct: 0.2,
        disk_io_delta_bytes: 0,
    };

    let eof_fds = FdSummary {
        pipes: vec![PipeFdSummary {
            fd: 0,
            pipe_handle: 1,
            pipe_peerhandle: 2,
            pipe_status: 0x080,
            is_eof: true,
        }],
        sockets: vec![],
        vnodes: vec![],
        total_fds: 1,
    };

    // Fewer than 5 samples -> NotOrphan
    assert_eq!(
        evaluate_orphan(
            &proc_t1,
            McpTransport::Stdio,
            &tracker,
            false,
            &eof_fds,
            &[idle_sample; 4],
            false,
            FdProbeCapabilities {
                pipe_eof_supported: true,
                socket_state_supported: true,
            },
        ),
        OrphanVerdict::NotOrphan
    );

    // 5 samples with one busy -> NotOrphan
    let mut mixed_samples = vec![idle_sample; 4];
    mixed_samples.push(active_sample);
    assert_eq!(
        evaluate_orphan(
            &proc_t1,
            McpTransport::Stdio,
            &tracker,
            false,
            &eof_fds,
            &mixed_samples,
            false,
            FdProbeCapabilities {
                pipe_eof_supported: true,
                socket_state_supported: true,
            },
        ),
        OrphanVerdict::NotOrphan
    );

    // 5 idle samples + PoC pipe_eof_supported == false -> strictly capped at SuspectedOrphan
    assert_eq!(
        evaluate_orphan(
            &proc_t1,
            McpTransport::Stdio,
            &tracker,
            false,
            &eof_fds,
            &[idle_sample; 5],
            false,
            FdProbeCapabilities {
                pipe_eof_supported: false,
                socket_state_supported: true,
            },
        ),
        OrphanVerdict::SuspectedOrphan
    );

    // 5 idle samples + PoC pipe_eof_supported == true + EOF -> VerifiedOrphan
    assert_eq!(
        evaluate_orphan(
            &proc_t1,
            McpTransport::Stdio,
            &tracker,
            false,
            &eof_fds,
            &[idle_sample; 5],
            false,
            FdProbeCapabilities {
                pipe_eof_supported: true,
                socket_state_supported: true,
            },
        ),
        OrphanVerdict::VerifiedOrphan
    );

    // SHARED_DAEMON excludes BOTH stdio and HTTP/SSE symmetrically
    assert_eq!(
        evaluate_orphan(
            &proc_t1,
            McpTransport::Stdio,
            &tracker,
            false,
            &eof_fds,
            &[idle_sample; 5],
            true,
            FdProbeCapabilities {
                pipe_eof_supported: true,
                socket_state_supported: true,
            },
        ),
        OrphanVerdict::NotOrphan
    );

    let closed_http_fds = FdSummary {
        pipes: vec![],
        sockets: vec![SocketFdSummary {
            fd: 4,
            family: 2,
            sock_type: 1,
            protocol: libc::IPPROTO_TCP,
            soi_kind: 2,
            soi_state: 0x0020,
            tcp_state: Some(5),
            local_port: Some(37777),
            local_addr: None,
            remote_port: Some(54000),
            remote_addr: None,
            unix_path: None,
            is_connected: false,
            is_listening: false,
            peer_closed_read: true,
        }],
        vnodes: vec![],
        total_fds: 1,
    };

    assert_eq!(
        evaluate_orphan(
            &proc_t1,
            McpTransport::HttpOrSse,
            &tracker,
            false,
            &closed_http_fds,
            &[idle_sample; 5],
            true,
            FdProbeCapabilities {
                pipe_eof_supported: true,
                socket_state_supported: true,
            },
        ),
        OrphanVerdict::NotOrphan
    );

    // HTTP PoC fail-safe when socket_state_supported == false -> SuspectedOrphan
    assert_eq!(
        evaluate_orphan(
            &proc_t1,
            McpTransport::HttpOrSse,
            &tracker,
            false,
            &closed_http_fds,
            &[idle_sample; 5],
            false,
            FdProbeCapabilities {
                pipe_eof_supported: true,
                socket_state_supported: false,
            },
        ),
        OrphanVerdict::SuspectedOrphan
    );

    // HTTP verified when socket_state_supported == true
    assert_eq!(
        evaluate_orphan(
            &proc_t1,
            McpTransport::HttpOrSse,
            &tracker,
            false,
            &closed_http_fds,
            &[idle_sample; 5],
            false,
            FdProbeCapabilities {
                pipe_eof_supported: true,
                socket_state_supported: true,
            },
        ),
        OrphanVerdict::VerifiedOrphan
    );
}

#[test]
fn test_catalog_vi_known_and_fallback() {
    for name in [
        "claude-mem",
        "codegraph",
        "chrome-devtools",
        "context7",
        "context-monitor",
        "node_repl",
        "chatgpt",
        "playwright",
        "filesystem",
    ] {
        let desc = describe_server(name, "node", &[]);
        assert!(!desc.short_title.is_empty());
        assert!(!desc.summary.is_empty());
    }
    let cg = describe_server("codegraph", "node", &[]);
    let pw = describe_server("playwright", "node", &[]);
    assert_ne!(cg.short_title, pw.short_title);

    let heuristic = describe_server("my-sqlite-helper", "npx", &["@mcp/sqlite".into()]);
    assert!(heuristic.short_title.contains("cơ sở dữ liệu"));
}

#[test]
fn test_classifier_bfs_excludes_self_system_and_ai_hosts_from_mcp_children() {
    let salt = [19u8; 32];
    let mcp_root = make_raw_proc(
        1000,
        10,
        501,
        10_000,
        "node",
        "/opt/homebrew/bin/node",
        &["node", "/opt/mcp/context7-mcp/index.js"],
        Some("/Users/dev/repo"),
        vec![],
        50_000_000,
    );
    let legit_worker = make_raw_proc(
        1001,
        1000,
        501,
        10_001,
        "worker",
        "/usr/local/bin/worker",
        &["worker"],
        Some("/Users/dev/repo"),
        vec![],
        10_000_000,
    );
    let self_daemon = make_raw_proc(
        1002,
        1000,
        501,
        10_002,
        "mcp-pulsed",
        "/usr/local/bin/mcp-pulsed",
        &["mcp-pulsed"],
        None,
        vec![],
        20_000_000,
    );
    let system_child = make_raw_proc(
        1003,
        1000,
        501,
        10_003,
        "Finder",
        "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder",
        &["Finder"],
        None,
        vec![],
        30_000_000,
    );
    let opencode_serve = make_raw_proc(
        1004,
        1000,
        501,
        10_004,
        "opencode-cli",
        "/opt/homebrew/bin/opencode-cli",
        &["opencode-cli", "serve", "--port", "4096"],
        None,
        vec![],
        40_000_000,
    );
    let antigravity_host = make_raw_proc(
        1005,
        1000,
        501,
        10_005,
        "Antigravity",
        "/Applications/Antigravity.app/Contents/MacOS/Antigravity",
        &["Antigravity"],
        None,
        vec![],
        45_000_000,
    );
    let opencode_host = make_raw_proc(
        1006,
        1000,
        501,
        10_006,
        "OpenCode",
        "/Applications/OpenCode.app/Contents/MacOS/OpenCode",
        &["OpenCode"],
        None,
        vec![],
        46_000_000,
    );
    let claude_host = make_raw_proc(
        1007,
        1000,
        501,
        10_007,
        "Claude",
        "/Applications/Claude.app/Contents/MacOS/Claude",
        &["Claude"],
        None,
        vec![],
        47_000_000,
    );
    let codex_host = make_raw_proc(
        1008,
        1000,
        501,
        10_008,
        "Codex",
        "/Applications/Codex.app/Contents/MacOS/Codex",
        &["Codex"],
        None,
        vec![],
        48_000_000,
    );

    let mut lineage = LineageTracker::new();
    let snap = classify_snapshot_with_options(
        &[
            mcp_root,
            legit_worker,
            self_daemon,
            system_child,
            opencode_serve,
            antigravity_host,
            opencode_host,
            claude_host,
            codex_host,
        ],
        &[],
        &mut lineage,
        FdProbeCapabilities {
            pipe_eof_supported: true,
            socket_state_supported: true,
        },
        ClassifyOptions {
            salt,
            include_system: true,
        },
    );

    assert_eq!(snap.mcps.len(), 1);
    let child_pids: Vec<u32> = snap.mcps[0].children.iter().map(|c| c.pid).collect();
    assert_eq!(
        child_pids,
        vec![1001],
        "only non-protected worker should be absorbed into mcp.children"
    );
    assert!(snap.system_processes.iter().any(|p| p.pid == 1003));
    assert!(snap.ai_hosts.iter().any(|h| h.root_pid == 1004));
    assert!(snap.ai_hosts.iter().any(|h| h.root_pid == 1005));
    assert!(snap.ai_hosts.iter().any(|h| h.root_pid == 1006));
    assert!(snap.ai_hosts.iter().any(|h| h.root_pid == 1007));
    assert!(snap.ai_hosts.iter().any(|h| h.root_pid == 1008));
}

#[test]
fn test_classify_snapshot_reuses_lineage_path_cache_and_invalidates_cleanly() {
    use std::os::unix::fs::symlink;
    use tempfile::TempDir;

    let tmp = TempDir::new().unwrap();
    let real_bin_a = tmp.path().join("mcp-alpha-bin");
    let real_bin_b = tmp.path().join("mcp-beta-bin");
    std::fs::write(&real_bin_a, b"#!/bin/sh\necho a\n").unwrap();
    std::fs::write(&real_bin_b, b"#!/bin/sh\necho b\n").unwrap();
    let link_cmd = tmp.path().join("active-mcp-link");
    symlink(&real_bin_a, &link_cmd).unwrap();

    let mut configured: Vec<ConfiguredServer> = (0..25)
        .map(|i| ConfiguredServer {
            client: ClientId::Cursor,
            server_name: format!("srv-{i}"),
            enabled: true,
            command: Some(format!("/nonexistent/bin/fake-mcp-{i}")),
            args: vec![format!("--id={i}")],
            url: None,
            project_level: false,
            expected_fingerprint: None,
        })
        .collect();
    configured.push(ConfiguredServer {
        client: ClientId::Cursor,
        server_name: "symlinked-srv".into(),
        enabled: true,
        command: Some(link_cmd.display().to_string()),
        args: vec!["--serve".into()],
        url: None,
        project_level: false,
        expected_fingerprint: None,
    });

    let mut procs: Vec<RawProcess> = (2000..2400)
        .map(|pid| RawProcess {
            pid,
            ppid: 1,
            pgid: pid,
            uid: 501,
            start_abstime: u64::from(pid) * 10,
            comm: "worker".into(),
            exe_path: "/usr/bin/true".into(),
            args: vec!["/usr/bin/true".into()],
            cwd: Some("/tmp".into()),
            phys_footprint_bytes: 2 * 1024 * 1024,
            resident_bytes: 2 * 1024 * 1024,
            user_time_ns: 0,
            sys_time_ns: 0,
            disk_read_bytes: 0,
            disk_write_bytes: 0,
            has_controlling_tty: false,
            env_pairs_redacted_handle: vec![],
        })
        .collect();

    let canon_a = std::fs::canonicalize(&real_bin_a)
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let canon_b = std::fs::canonicalize(&real_bin_b)
        .unwrap()
        .to_string_lossy()
        .into_owned();
    procs.push(RawProcess {
        pid: 9001,
        ppid: 1,
        pgid: 9001,
        uid: 501,
        start_abstime: 90010,
        comm: "mcp-alpha-bin".into(),
        exe_path: canon_a,
        args: vec!["mcp-alpha-bin".into(), "--serve".into()],
        cwd: Some("/".into()),
        phys_footprint_bytes: 10 * 1024 * 1024,
        resident_bytes: 10 * 1024 * 1024,
        user_time_ns: 0,
        sys_time_ns: 0,
        disk_read_bytes: 0,
        disk_write_bytes: 0,
        has_controlling_tty: false,
        env_pairs_redacted_handle: vec![],
    });

    let mut lineage = LineageTracker::new();
    let caps = FdProbeCapabilities {
        pipe_eof_supported: true,
        socket_state_supported: true,
    };
    let opts = ClassifyOptions {
        salt: [7u8; 32],
        include_system: true,
    };

    // Cold tick populates LineageTracker's bounded path cache.
    let snap1 = classify_snapshot_with_options(&procs, &configured, &mut lineage, caps, opts);
    assert!(
        snap1
            .mcps
            .iter()
            .any(|m| m.root_pid == 9001 && m.server_name == "symlinked-srv"),
        "symlinked configured command must match canonical running exe"
    );

    // Warm tick reuses cached canonicalizations & precomputed configs.
    let snap2 = classify_snapshot_with_options(&procs, &configured, &mut lineage, caps, opts);
    assert_eq!(snap2.mcps.len(), snap1.mcps.len());

    // Retarget symlink -> real_bin_b and explicitly clear path cache -> must match pid 9002 on canon_b.
    std::fs::remove_file(&link_cmd).unwrap();
    symlink(&real_bin_b, &link_cmd).unwrap();
    lineage.clear_path_cache();
    procs.last_mut().unwrap().pid = 9002;
    procs.last_mut().unwrap().comm = "mcp-beta-bin".into();
    procs.last_mut().unwrap().exe_path = canon_b;
    procs.last_mut().unwrap().args = vec!["mcp-beta-bin".into(), "--serve".into()];

    let snap3 = classify_snapshot_with_options(&procs, &configured, &mut lineage, caps, opts);
    assert!(
        snap3
            .mcps
            .iter()
            .any(|m| m.root_pid == 9002 && m.server_name == "symlinked-srv"),
        "clear_path_cache() must invalidate symlink targets immediately"
    );
}

use std::fs;
use std::os::unix::fs::PermissionsExt;

use mcp_pulse_core::config::stash::{Plaintext0600Stash, StashCodec};
use mcp_pulse_core::config::wal::WalEngine;
use mcp_pulse_core::config::wrap::wrap_denylist_reason;
use mcp_pulse_core::config::{adapter_for, ClientId, DisableStrategy, ParsedServer, TransportKind};
use mcp_pulse_core::macos::proc_collect::RawProcess;
use mcp_pulse_core::model::catalog_vi::{describe_server, describe_server_en};
use mcp_pulse_core::model::classifier::classify_snapshot_with_options;
use mcp_pulse_core::model::orphan::LineageTracker;
use mcp_pulse_core::model::ClassifyOptions;
use mcp_pulse_core::paths::AppPaths;
use mcp_pulse_core::policy::denylist::is_protected_ai_host_fields;
use mcp_pulse_core::policy::profiles::ProfileStore;
use mcp_pulse_core::storage::audit_log::AuditLog;
use mcp_pulse_core::storage::state_db::{StateDb, STATE_DB_SCHEMA_VERSION};
use mcp_pulse_core::CoreError;
use tempfile::TempDir;

fn make_proc(
    pid: u32,
    ppid: u32,
    comm: &str,
    exe_path: &str,
    args: &[&str],
    cwd: Option<&str>,
) -> RawProcess {
    RawProcess {
        pid,
        ppid,
        pgid: pid,
        uid: 501,
        start_abstime: 1_000 + u64::from(pid),
        comm: comm.to_string(),
        exe_path: exe_path.to_string(),
        args: args.iter().map(|s| s.to_string()).collect(),
        cwd: cwd.map(|s| s.to_string()),
        env_pairs_redacted_handle: Vec::new(),
        phys_footprint_bytes: 32_000_000,
        resident_bytes: 32_000_000,
        user_time_ns: 0,
        sys_time_ns: 0,
        disk_read_bytes: 0,
        disk_write_bytes: 0,
        has_controlling_tty: false,
    }
}

#[test]
fn test_cursor_and_windsurf_jsonc_adapters_and_remote_truth_table() {
    let cursor_jsonc = r#"{
        // Cursor global MCP config with comments & trailing comma
        "mcpServers": {
            "local_stdio": {
                "command": "npx",
                "args": ["-y", "@modelcontextprotocol/server-filesystem", "/tmp"],
                "url": "https://docs.example.com/info-only"
            },
            "remote_sse": {
                "url": "https://mcp.example.com/sse",
                "headers": { "Authorization": "Bearer secret-tok" }
            },
            "remote_typed_http": {
                "type": "streamable-http",
                "command": "ignored-when-type-remote",
                "url": "https://mcp.example.com/http"
            },
            "bad_args_string": {
                "command": "node",
                "args": "server.js"
            },
            "empty_entry": {},
        }
    }"#;

    let cursor_adapter = adapter_for(ClientId::Cursor);
    let parsed = cursor_adapter.list_servers(cursor_jsonc).unwrap();
    let by_name = |name: &str| parsed.iter().find(|s| s.name == name).unwrap();

    // Stdio with doc `url` stays Stdio & wrappable.
    let stdio = by_name("local_stdio");
    assert_eq!(stdio.transport, TransportKind::Stdio);
    assert!(stdio.wrappable);
    assert!(wrap_denylist_reason(stdio).is_none());

    // Remote entries (url only, or explicit remote type) -> Remote & non-wrappable.
    let sse = by_name("remote_sse");
    assert_eq!(sse.transport, TransportKind::Remote);
    assert!(!sse.wrappable);
    assert!(wrap_denylist_reason(sse).is_some());

    let typed = by_name("remote_typed_http");
    assert_eq!(typed.transport, TransportKind::Remote);
    assert!(!typed.wrappable);

    // Non-array `args` parses non-fatally with wrappable = false.
    let bad_args = by_name("bad_args_string");
    assert_eq!(bad_args.transport, TransportKind::Stdio);
    assert!(!bad_args.wrappable);

    // Empty entry parses non-fatally and is skipped cleanly (InvalidOrEmpty).
    assert!(parsed.iter().all(|s| s.name != "empty_entry"));

    // Windsurf `serverUrl` remote entry -> Remote & non-wrappable.
    let windsurf_json = r#"{
        "mcpServers": {
            "ws_remote": {
                "serverUrl": "https://cascade.example.com/sse"
            },
            "ws_local": {
                "command": "python3",
                "args": ["mcp_server.py"]
            }
        }
    }"#;
    let ws_adapter = adapter_for(ClientId::Windsurf);
    let ws_parsed = ws_adapter.list_servers(windsurf_json).unwrap();
    let ws_remote = ws_parsed.iter().find(|s| s.name == "ws_remote").unwrap();
    assert_eq!(ws_remote.transport, TransportKind::Remote);
    assert!(!ws_remote.wrappable);
    let ws_local = ws_parsed.iter().find(|s| s.name == "ws_local").unwrap();
    assert_eq!(ws_local.transport, TransportKind::Stdio);
    assert!(ws_local.wrappable);

    // Self-wrap and `opencode serve` blocked by wrap denylist.
    let self_wrap = ParsedServer {
        name: "loop".into(),
        enabled: true,
        command: Some("/Users/example/.local/bin/mcp-pulse".into()),
        args: vec![
            "proxy".into(),
            "--server-id".into(),
            "cursor__loop".into(),
            "--client".into(),
            "cursor".into(),
        ],
        url: None,
        has_env: false,
        env_refs: vec![],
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
    };
    assert!(wrap_denylist_reason(&self_wrap).is_some());

    let opencode_serve = ParsedServer {
        name: "oc".into(),
        enabled: true,
        command: Some("opencode-cli".into()),
        args: vec!["serve".into(), "--service".into()],
        url: None,
        has_env: false,
        env_refs: vec![],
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
    };
    assert!(wrap_denylist_reason(&opencode_serve).is_some());

    // Malformed JSONC returns ConfigParse error (never panics or overwrites).
    let malformed = cursor_adapter.list_servers("{ \"mcpServers\": { broken ");
    assert!(matches!(malformed, Err(CoreError::ConfigParse { .. })));

    // Verify default disable strategies & global paths.
    assert_eq!(
        ClientId::Cursor.default_strategy(),
        DisableStrategy::StashAndRemove
    );
    assert_eq!(
        ClientId::Windsurf.default_strategy(),
        DisableStrategy::StashAndRemove
    );
}

#[test]
fn test_stash_restore_conflict_and_time_machine_exclusion_xattr() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::resolve_with_home(tmp.path()).unwrap();

    // Verify Time Machine exclusion xattr is applied on both stash/ and backups/.
    let xattr_name =
        std::ffi::CString::new("com.apple.metadata:com_apple_backup_excludeItem").unwrap();
    for dir in [&paths.stash_dir, &paths.backups_dir] {
        let c_path = std::ffi::CString::new(dir.to_string_lossy().as_bytes()).unwrap();
        let len = unsafe {
            libc::getxattr(
                c_path.as_ptr(),
                xattr_name.as_ptr(),
                std::ptr::null_mut(),
                0,
                0,
                0,
            )
        };
        assert!(
            len > 0,
            "expected Time Machine exclusion xattr on {}",
            dir.display()
        );
    }

    // Seed Cursor config, disable via WAL (moves entry to stash), then manually re-add same name -> restore MUST fail with ServerAlreadyExists!
    let cursor_cfg = ClientId::Cursor.default_config_path(tmp.path());
    fs::create_dir_all(cursor_cfg.parent().unwrap()).unwrap();
    fs::write(
        &cursor_cfg,
        "{\n  \"mcpServers\": {\n    \"demo\": {\n      \"command\": \"node\",\n      \"args\": [\"demo.js\"]\n    }\n  }\n}\n",
    )
    .unwrap();

    let db = StateDb::open(&paths.state_db_path).unwrap();
    let audit = AuditLog::new(paths.audit_dir.clone());
    let stash = Plaintext0600Stash::new(paths.stash_dir.clone(), paths.backups_dir.clone());
    let wal = WalEngine::new(&paths.journal_path, &stash, &db, &audit);

    wal.execute_disable(
        "tx-dis-1",
        ClientId::Cursor,
        "demo",
        &cursor_cfg,
        "test",
        1_700_000_000,
    )
    .unwrap();
    assert!(stash
        .read_stash(ClientId::Cursor, "demo")
        .unwrap()
        .is_some());

    // Simulate user manually re-adding `demo` to ~/.cursor/mcp.json.
    fs::write(
        &cursor_cfg,
        "{\n  \"mcpServers\": {\n    \"demo\": {\n      \"command\": \"python3\",\n      \"args\": [\"new_demo.py\"]\n    }\n  }\n}\n",
    )
    .unwrap();

    let err = wal
        .execute_enable(
            "tx-en-1",
            ClientId::Cursor,
            "demo",
            &cursor_cfg,
            "test",
            1_700_000_010,
        )
        .unwrap_err();
    assert!(
        matches!(err, CoreError::ServerAlreadyExists { .. }),
        "expected ServerAlreadyExists when restoring over manually added server, got: {err:?}"
    );
}

#[test]
fn test_12_level_electron_ancestor_chain_and_spoof_rejection() {
    let tmp = TempDir::new().unwrap();
    let live_cwd = tmp.path().to_str().unwrap();

    // Build a 12-level ancestor chain: Cursor.app -> Helper -> ... -> sh -> node -> npx -> mcp!
    let mut procs = vec![make_proc(
        100,
        1,
        "Cursor",
        "/Applications/Cursor.app/Contents/MacOS/Cursor",
        &["Cursor"],
        None,
    )];
    for level in 1..=11u32 {
        let pid = 100 + level;
        let ppid = 100 + level - 1;
        let (comm, exe) = if level < 6 {
            (
                "Cursor Helper",
                "/Applications/Cursor.app/Contents/Frameworks/Cursor Helper.app/Contents/MacOS/Cursor Helper",
            )
        } else {
            ("sh", "/bin/sh")
        };
        procs.push(make_proc(pid, ppid, comm, exe, &[comm], None));
    }
    procs.push(make_proc(
        112,
        111,
        "node",
        "/opt/homebrew/bin/node",
        &["node", "/opt/mcp/deep-cursor-mcp.js"],
        Some(live_cwd),
    ));

    // Windsurf ancestor chain
    procs.push(make_proc(
        200,
        1,
        "Windsurf",
        "/Applications/Windsurf.app/Contents/MacOS/Windsurf",
        &["Windsurf"],
        None,
    ));
    procs.push(make_proc(
        201,
        200,
        "node",
        "/opt/homebrew/bin/node",
        &["node", "/opt/mcp/windsurf-mcp.js"],
        Some(live_cwd),
    ));

    // Spoofed `/tmp/evil/Cursor.app/` MUST NOT be attributed to Cursor!
    procs.push(make_proc(
        300,
        1,
        "Cursor",
        "/tmp/evil/Cursor.app/Contents/MacOS/Cursor",
        &["Cursor"],
        None,
    ));
    procs.push(make_proc(
        301,
        300,
        "node",
        "/opt/homebrew/bin/node",
        &["node", "/opt/mcp/spoofed-mcp.js"],
        Some(live_cwd),
    ));

    // Hard denylist protects real Cursor.app & Windsurf.app hosts.
    assert!(is_protected_ai_host_fields(
        "/Applications/Cursor.app/Contents/MacOS/Cursor",
        "Cursor",
        &["Cursor".into()]
    ));
    assert!(is_protected_ai_host_fields(
        "/Applications/Windsurf.app/Contents/MacOS/Windsurf",
        "Windsurf",
        &["Windsurf".into()]
    ));

    let mut lineage = LineageTracker::new();
    let snap = classify_snapshot_with_options(
        &procs,
        &[],
        &mut lineage,
        mcp_pulse_core::macos::fd_probe::FdProbeCapabilities {
            pipe_eof_supported: true,
            socket_state_supported: true,
        },
        ClassifyOptions {
            salt: [0x11u8; 32],
            include_system: false,
        },
    );

    let deep = snap
        .mcps
        .iter()
        .find(|m| m.root_pid == 112)
        .expect("12-level cursor mcp");
    assert_eq!(deep.real_host, "Cursor");

    let ws = snap
        .mcps
        .iter()
        .find(|m| m.root_pid == 201)
        .expect("windsurf mcp");
    assert_eq!(ws.real_host, "Windsurf");

    let spoofed = snap
        .mcps
        .iter()
        .find(|m| m.root_pid == 301)
        .expect("spoofed mcp");
    assert_eq!(spoofed.real_host, "Unknown");
}

#[test]
fn test_state_db_v2_to_v3_migration_creates_backup_and_preserves_data() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("state.db");

    // Create a legacy v2 SQLite DB manually with PRAGMA user_version = 2.
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch(
            r#"
            PRAGMA user_version = 2;
            CREATE TABLE wrapped_servers (
                server_id TEXT PRIMARY KEY,
                client_host TEXT NOT NULL,
                config_source TEXT NOT NULL,
                server_name TEXT NOT NULL,
                original_raw_node TEXT NOT NULL,
                original_command_json TEXT NOT NULL,
                original_args_json TEXT NOT NULL,
                original_env_json TEXT NOT NULL,
                wrapped_node_sha256 TEXT NOT NULL,
                config_version INTEGER NOT NULL DEFAULT 1,
                share_mode TEXT NOT NULL,
                idle_minutes INTEGER NOT NULL DEFAULT 10,
                call_timeout_secs INTEGER NOT NULL DEFAULT 120,
                wrapped_at INTEGER NOT NULL
            );
            INSERT INTO wrapped_servers VALUES (
                'cursor__legacy', 'cursor', '/tmp/mcp.json', 'legacy',
                '{"command":"node"}', '"node"', '[]', '{}',
                'sha123', 1, 'lazy_only', 10, 120, 1700000000
            );
            "#,
        )
        .unwrap();
    }

    // Opening with StateDb::open MUST create a 0600 timestamped v2 backup BEFORE migrating to v3!
    let db = StateDb::open(&db_path).unwrap();
    let backups: Vec<_> = fs::read_dir(tmp.path())
        .unwrap()
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with(&format!("state.db.pre-v{STATE_DB_SCHEMA_VERSION}."))
        })
        .collect();
    assert_eq!(
        backups.len(),
        1,
        "expected exactly 1 v2 backup before migration"
    );
    let bak_mode = fs::metadata(backups[0].path())
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(bak_mode, 0o600);

    let ver: u32 = {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap()
    };
    assert_eq!(ver, STATE_DB_SCHEMA_VERSION);

    let rec = db.get_wrapped_server("cursor__legacy").unwrap().unwrap();
    assert_eq!(rec.client, ClientId::Cursor);
    assert!(!rec.host_was_running_at_wrap);
    assert!(
        rec.restart_banner_dismissed,
        "legacy migrated rows default banner_dismissed=true"
    );

    db.update_wrap_host_tracking(
        "cursor__legacy",
        1_700_000_000_000,
        2,
        true,
        Some(4242),
        Some(999),
    )
    .unwrap();
    let updated = db.get_wrapped_server("cursor__legacy").unwrap().unwrap();
    assert!(updated.host_was_running_at_wrap);
    assert!(!updated.restart_banner_dismissed);
    assert_eq!(updated.host_main_pid_at_wrap, Some(4242));
    assert_eq!(updated.wrapped_config_version, 2);
}

#[test]
fn test_catalog_and_profiles_dual_language_en_vi() {
    let vi = describe_server("codegraph", "codegraph", &[]);
    let en = describe_server_en("codegraph", "codegraph", &[]);
    assert!(!vi.summary.is_empty());
    assert!(!en.summary.is_empty());
    assert_ne!(vi.summary, en.summary);

    let store = ProfileStore::defaults();
    for p in store.list() {
        assert!(!p.display_name_vi.is_empty());
        assert!(
            !p.display_name_en.is_empty(),
            "profile {} missing EN title",
            p.name
        );
        assert!(
            !p.description_en.is_empty(),
            "profile {} missing EN description",
            p.name
        );
    }
}

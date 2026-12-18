use std::fs;
use std::os::unix::fs::PermissionsExt;

use mcp_pulse_core::config::stash::Plaintext0600Stash;
use mcp_pulse_core::config::wal::{
    RecoveryOutcome, WalEngine, WalJournal, WalOpKind, WalState, EMPTY_NEW_FILE_SHA,
    JOURNAL_SCHEMA_VERSION,
};
use mcp_pulse_core::config::wrap::{scan_dangling_proxy_entries, SyncConflictInfo, WrapEngine};
use mcp_pulse_core::config::{adapter_for, resolve_opencode_target, ClientId, StubRemovalOutcome};
use mcp_pulse_core::model::classifier::{classify_safety_class, SafetyClass};
use mcp_pulse_core::model::ConfiguredServer;
use mcp_pulse_core::paths::AppPaths;
use mcp_pulse_core::policy::profiles::{UserProfileEntry, UserProfileStore};
use mcp_pulse_core::storage::audit_log::{AuditAction, AuditLog};
use mcp_pulse_core::storage::state_db::{
    StateDb, SyncedLinkRecord, WrappedServerRecord, STATE_DB_SCHEMA_VERSION,
};
use mcp_pulse_core::CoreError;
use secrecy::SecretString;
use tempfile::TempDir;

struct TestHarness {
    tmp: TempDir,
    paths: AppPaths,
    stash: Plaintext0600Stash,
    db: StateDb,
    audit: AuditLog,
}

impl TestHarness {
    fn new() -> Self {
        let tmp = TempDir::new().unwrap();
        let paths = AppPaths::resolve_with_home(tmp.path()).unwrap();
        let stash = Plaintext0600Stash::new(paths.stash_dir.clone(), paths.backups_dir.clone());
        let db = StateDb::open(&paths.state_db_path).unwrap();
        let audit = AuditLog::new(paths.audit_dir.clone());
        Self {
            tmp,
            paths,
            stash,
            db,
            audit,
        }
    }

    fn engine(&self) -> WrapEngine<'_> {
        let proxy_bin = self.tmp.path().join(".local").join("bin").join("mcp-pulse");
        WrapEngine::new(
            &self.paths.journal_path,
            &self.stash,
            &self.db,
            &self.audit,
            proxy_bin,
        )
    }

    fn wal(&self) -> WalEngine<'_> {
        WalEngine::new(&self.paths.journal_path, &self.stash, &self.db, &self.audit)
    }
}

#[test]
fn test_safety_class_classifier_and_wrap_persists_safety_class() {
    // Browser keyword & env key rules
    assert_eq!(
        classify_safety_class("playwright", Some("npx"), &[], &[]),
        SafetyClass::Browser
    );
    assert_eq!(
        classify_safety_class(
            "web-auto",
            Some("node"),
            &["/opt/puppeteer-mcp/index.js".into()],
            &[]
        ),
        SafetyClass::Browser
    );
    assert_eq!(
        classify_safety_class(
            "custom-cdp",
            Some("node"),
            &["server.js".into()],
            &["BROWSER_PROFILE_DIR".into()]
        ),
        SafetyClass::Browser
    );
    assert_eq!(
        classify_safety_class(
            "custom-cdp-2",
            Some("node"),
            &[],
            &["chrome_headless_port".into()]
        ),
        SafetyClass::Browser
    );
    assert_eq!(
        classify_safety_class("my-browser", Some("webkit-driver"), &[], &[]),
        SafetyClass::Browser
    );
    assert!(SafetyClass::Browser.requires_single_consumer_lock());
    assert_eq!(SafetyClass::Browser.as_str(), "browser");

    // Stateful keyword & env key rules
    assert_eq!(
        classify_safety_class(
            "sqlite-local",
            Some("uvx"),
            &["mcp-server-sqlite".into()],
            &[]
        ),
        SafetyClass::Stateful
    );
    assert_eq!(
        classify_safety_class("db", Some("postgres-mcp"), &[], &[]),
        SafetyClass::Stateful
    );
    assert_eq!(
        classify_safety_class(
            "custom-kv",
            Some("node"),
            &["index.js".into()],
            &["SESSION_ID".into()]
        ),
        SafetyClass::Stateful
    );
    assert_eq!(
        classify_safety_class("cache", Some("node"), &[], &["APP_STORAGE_DIR".into()]),
        SafetyClass::Stateful
    );
    assert!(SafetyClass::Stateful.requires_single_consumer_lock());
    assert_eq!(SafetyClass::Stateful.as_str(), "stateful");

    // Stateless default
    assert_eq!(
        classify_safety_class(
            "context7",
            Some("npx"),
            &["-y".into(), "@upstash/context7-mcp".into()],
            &["OPENAI_API_KEY".into()]
        ),
        SafetyClass::Stateless
    );
    assert!(!SafetyClass::Stateless.requires_single_consumer_lock());
    assert_eq!(SafetyClass::Stateless.as_str(), "stateless");

    assert_eq!(SafetyClass::from_str_lossy("browser"), SafetyClass::Browser);
    assert_eq!(
        SafetyClass::from_str_lossy("STATEFUL"),
        SafetyClass::Stateful
    );
    assert_eq!(
        SafetyClass::from_str_lossy("unknown"),
        SafetyClass::Stateless
    );

    // Browser overrides stateful when both match
    assert_eq!(
        classify_safety_class("playwright", Some("node"), &["--session=1".into()], &[]),
        SafetyClass::Browser
    );

    // WrapEngine persists classified safety_class into state.db
    let h = TestHarness::new();
    let ag_path = ClientId::Antigravity.default_config_path(h.tmp.path());
    fs::create_dir_all(ag_path.parent().unwrap()).unwrap();
    fs::write(
        &ag_path,
        r#"{
  "mcpServers": {
    "pw": {
      "command": "npx",
      "args": ["-y", "@playwright/mcp@latest"],
      "env": { "BROWSER_PROFILE_DIR": "/tmp/p1" }
    },
    "sqlite_srv": {
      "command": "uvx",
      "args": ["mcp-server-sqlite", "--db-path", "/tmp/a.db"]
    },
    "context7": {
      "command": "npx",
      "args": ["-y", "@upstash/context7-mcp"]
    }
  }
}"#,
    )
    .unwrap();

    let engine = h.engine();
    let w_pw = engine
        .wrap_server(ClientId::Antigravity, "pw", &ag_path, false)
        .unwrap();
    let w_sq = engine
        .wrap_server(ClientId::Antigravity, "sqlite_srv", &ag_path, false)
        .unwrap();
    let w_c7 = engine
        .wrap_server(ClientId::Antigravity, "context7", &ag_path, false)
        .unwrap();

    assert_eq!(
        h.db.get_wrapped_server(&w_pw.server_id)
            .unwrap()
            .unwrap()
            .safety_class,
        "browser"
    );
    assert_eq!(
        h.db.get_wrapped_server(&w_sq.server_id)
            .unwrap()
            .unwrap()
            .safety_class,
        "stateful"
    );
    assert_eq!(
        h.db.get_wrapped_server(&w_c7.server_id)
            .unwrap()
            .unwrap()
            .safety_class,
        "stateless"
    );
}

#[test]
fn test_sqlite_v3_to_v4_atomic_migration_backup_backfill_and_synced_links_crud() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("state.db");

    // Create a v3 SQLite DB manually with 3 wrapped servers
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch(
            r#"
            PRAGMA user_version = 3;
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
                share_mode TEXT NOT NULL DEFAULT 'isolate_per_cwd',
                idle_minutes INTEGER NOT NULL DEFAULT 10,
                call_timeout_secs INTEGER NOT NULL DEFAULT 120,
                wrapped_at INTEGER NOT NULL,
                wrapped_at_ms INTEGER NOT NULL DEFAULT 0,
                wrapped_config_version INTEGER NOT NULL DEFAULT 1,
                host_was_running_at_wrap INTEGER NOT NULL DEFAULT 0,
                host_main_pid_at_wrap INTEGER,
                host_main_start_abstime_at_wrap INTEGER,
                restart_banner_dismissed INTEGER NOT NULL DEFAULT 0
            );
            INSERT INTO wrapped_servers (
                server_id, client_host, config_source, server_name,
                original_raw_node, original_command_json, original_args_json, original_env_json,
                wrapped_node_sha256, config_version, share_mode, idle_minutes, call_timeout_secs,
                wrapped_at
            ) VALUES
                ('antigravity__pw', 'antigravity', '/tmp/ag.json', 'pw',
                 '{"command":"npx"}', '"npx"', '["-y","@playwright/mcp"]', '{}',
                 'sha-pw', 1, 'LAZY_ONLY_NO_SHARE', 10, 300, 1700000001),
                ('cursor__mem', 'cursor', '/tmp/cur.json', 'custom-mem',
                 '{"command":"node"}', '"node"', '["server.js"]', '{"SESSION_KEY":"s1"}',
                 'sha-mem', 1, 'ISOLATE_PER_CWD', 10, 120, 1700000002),
                ('codex__c7', 'codex', '/tmp/codex.toml', 'context7',
                 'command = "npx"', '"npx"', '["-y","context7"]', '{}',
                 'sha-c7', 1, 'ISOLATE_PER_CWD', 10, 120, 1700000003);
            "#,
        )
        .unwrap();
    }

    let db = StateDb::open(&db_path).unwrap();

    // Verify collision-proof backup state.db.v3.<ts>.<pid>.bak with 0600 permissions
    let pid_suffix = format!(".{}.pinned.bak", std::process::id());
    let backups: Vec<_> = fs::read_dir(tmp.path())
        .unwrap()
        .flatten()
        .filter(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            name.starts_with(&format!("state.db.pre-v{STATE_DB_SCHEMA_VERSION}."))
                && name.ends_with(&pid_suffix)
        })
        .collect();
    assert_eq!(backups.len(), 1, "expected exactly 1 v3 backup");
    let bak_mode = fs::metadata(backups[0].path())
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(bak_mode, 0o600);

    // Verify schema version bumped to 4 and existing wrapped rows preserved & backfilled
    let ver: u32 = {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap()
    };
    assert_eq!(ver, STATE_DB_SCHEMA_VERSION);
    const { assert!(STATE_DB_SCHEMA_VERSION >= 5) };

    assert_eq!(
        db.get_wrapped_server("antigravity__pw")
            .unwrap()
            .unwrap()
            .safety_class,
        "browser"
    );
    assert_eq!(
        db.get_wrapped_server("cursor__mem")
            .unwrap()
            .unwrap()
            .safety_class,
        "stateful"
    );
    assert_eq!(
        db.get_wrapped_server("codex__c7")
            .unwrap()
            .unwrap()
            .safety_class,
        "stateless"
    );

    // Enforce synced_links UNIQUE constraint & test all 7 CRUD methods
    let link1 = SyncedLinkRecord {
        link_id: "link-1".into(),
        source_server_id: "antigravity__pw".into(),
        target_client: ClientId::Cursor,
        target_server_name: "pw".into(),
        injected_node_sha256: "abc123".into(),
        created_at: 1_700_000_010,
        suspended_by_profile: false,
        tombstoned_tx_id: None,
    };
    let link2 = SyncedLinkRecord {
        link_id: "link-2".into(),
        source_server_id: "antigravity__pw".into(),
        target_client: ClientId::Codex,
        target_server_name: "pw-shared".into(),
        injected_node_sha256: "def456".into(),
        created_at: 1_700_000_020,
        suspended_by_profile: false,
        tombstoned_tx_id: None,
    };
    db.insert_synced_link(&link1).unwrap();
    db.insert_synced_link(&link2).unwrap();

    // Duplicate (source_server_id, target_client, target_server_name) with distinct link_id MUST fail UNIQUE!
    let dup = SyncedLinkRecord {
        link_id: "link-dup".into(),
        ..link1.clone()
    };
    assert!(
        matches!(db.insert_synced_link(&dup), Err(CoreError::Db(_))),
        "expected UNIQUE constraint violation on duplicate synced_link"
    );

    assert_eq!(db.list_synced_links().unwrap().len(), 2);
    assert_eq!(
        db.list_synced_links_for_source("antigravity__pw")
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        db.find_synced_link_at_target(ClientId::Cursor, "pw")
            .unwrap()
            .as_ref(),
        Some(&link1)
    );
    assert!(db
        .delete_synced_link("antigravity__pw", ClientId::Cursor, "pw")
        .unwrap());
    assert!(!db
        .delete_synced_link("antigravity__pw", ClientId::Cursor, "pw")
        .unwrap());
    assert!(db.delete_synced_link_by_id("link-2").unwrap());
    assert!(db.list_synced_links().unwrap().is_empty());

    db.insert_synced_link(&link1).unwrap();
    db.insert_synced_link(&link2).unwrap();
    assert_eq!(
        db.delete_synced_links_for_source("antigravity__pw")
            .unwrap(),
        2
    );
    assert!(db.list_synced_links().unwrap().is_empty());
}

#[test]
fn test_user_profiles_crud_builtin_protection_and_idempotent_v1_to_v2_migration() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::resolve_with_home(tmp.path()).unwrap();
    assert_eq!(
        paths.user_profiles_path,
        paths.config_dir.join("user_profiles.toml")
    );

    // Pre-populate user_profiles.toml with an existing v2 snapshot to ensure migration preserves it!
    let mut initial_user = UserProfileStore::defaults();
    initial_user
        .save_snapshot(
            "existing_v2",
            "User v2 snapshot",
            vec![UserProfileEntry {
                client: "cursor".into(),
                server_name: "codegraph".into(),
                enabled: true,
                wrapped: true,
            }],
            false,
            1_700_000_000,
        )
        .unwrap();
    initial_user.save(&paths.user_profiles_path).unwrap();
    let up_mode = fs::metadata(&paths.user_profiles_path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(up_mode, 0o600);

    // Create a legacy v1 profiles.toml (no schema_version, containing legacy minimal/dev/custom)
    let legacy_toml = r#"active_profile = "dev"

[profiles.minimal]
display_name_vi = "Tối thiểu"
description_vi = "Legacy minimal"
builtin = true
enabled_servers = ["codegraph"]
disabled_servers = ["playwright", "missing-srv"]

[profiles.dev]
display_name_en = "Dev Focus"
description_en = "Code + Context7"
builtin = false
enabled_servers = ["*"]
disabled_servers = ["playwright"]

[profiles.memory_saver]
display_name_en = "Memory Saver"
description_en = "Builtin"
builtin = true
enabled_servers = []
disabled_servers = ["playwright"]
"#;
    fs::write(&paths.profiles_path, legacy_toml).unwrap();

    let configured = vec![
        ConfiguredServer {
            client: ClientId::Antigravity,
            server_name: "codegraph".into(),
            command: Some("codegraph-mcp".into()),
            args: vec![],
            url: None,
            enabled: true,
            project_level: false,
            expected_fingerprint: None,
        },
        ConfiguredServer {
            client: ClientId::Cursor,
            server_name: "playwright".into(),
            command: Some("npx".into()),
            args: vec!["@playwright/mcp".into()],
            url: None,
            enabled: true,
            project_level: false,
            expected_fingerprint: None,
        },
    ];

    let (p_store, mut u_store, warnings) = UserProfileStore::load_or_init_with_migration(
        &paths.profiles_path,
        &paths.user_profiles_path,
        &configured,
    )
    .unwrap();

    // Backup profiles.toml.v1.<ts>.<pid>.bak (0600) created
    let pid_suffix = format!(".{}.bak", std::process::id());
    let baks: Vec<_> = fs::read_dir(&paths.config_dir)
        .unwrap()
        .flatten()
        .filter(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            n.starts_with("profiles.toml.v1.") && n.ends_with(&pid_suffix)
        })
        .collect();
    assert_eq!(baks.len(), 1);
    assert_eq!(
        fs::metadata(baks[0].path()).unwrap().permissions().mode() & 0o777,
        0o600
    );

    // Explicit warning emitted for missing-srv
    assert!(
        warnings.iter().any(|w| w.contains("missing-srv")),
        "expected warning for missing-srv, got {warnings:?}"
    );

    // Existing v2 profile preserved + Legacy (minimal) and Legacy (dev) migrated
    assert!(u_store.migrated_from_v1);
    assert!(u_store.get("existing_v2").is_some());
    let leg_min = u_store.get("Legacy (minimal)").expect("Legacy (minimal)");
    assert_eq!(leg_min.entries.len(), 2);
    assert!(leg_min
        .entries
        .iter()
        .any(|e| e.client == "antigravity" && e.server_name == "codegraph" && e.enabled));
    assert!(leg_min
        .entries
        .iter()
        .any(|e| e.client == "cursor" && e.server_name == "playwright" && !e.enabled));

    let leg_dev = u_store.get("Legacy (dev)").expect("Legacy (dev)");
    assert!(leg_dev
        .entries
        .iter()
        .any(|e| e.server_name == "codegraph" && e.enabled));
    assert!(leg_dev
        .entries
        .iter()
        .any(|e| e.server_name == "playwright" && !e.enabled));

    // profiles.toml now has schema_version = 2 and ONLY the 2 universal builtins
    let p_names: Vec<&str> = p_store.list().iter().map(|p| p.name.as_str()).collect();
    assert_eq!(p_names.len(), 2);
    assert!(p_names.contains(&"memory_saver"));
    assert!(p_names.contains(&"all_enabled"));
    assert_eq!(p_store.active_profile(), "all_enabled");
    assert!(fs::read_to_string(&paths.profiles_path)
        .unwrap()
        .contains("schema_version = 2"));

    // Crash replay test: rewrite legacy v1 profiles.toml (simulating crash between step 4 & step 5)
    fs::write(&paths.profiles_path, legacy_toml).unwrap();
    let (_, u_replayed, _) = UserProfileStore::load_or_init_with_migration(
        &paths.profiles_path,
        &paths.user_profiles_path,
        &configured,
    )
    .unwrap();
    assert_eq!(
        u_replayed
            .list()
            .iter()
            .filter(|p| p.name == "Legacy (minimal)")
            .count(),
        1,
        "crash replay must deduplicate Legacy (minimal)"
    );
    assert_eq!(u_replayed.list().len(), 3);

    // Builtin protection & duplicate/overwrite/delete CRUD
    assert!(matches!(
        u_store.save_snapshot("memory_saver", "hack", vec![], true, 1),
        Err(CoreError::ForbiddenProtectedTarget(_))
    ));
    assert!(matches!(
        u_store.save_snapshot("all_enabled", "hack", vec![], false, 1),
        Err(CoreError::ForbiddenProtectedTarget(_))
    ));
    assert!(matches!(
        u_store.delete_profile("memory_saver"),
        Err(CoreError::ForbiddenProtectedTarget(_))
    ));
    assert!(matches!(
        u_store.save_snapshot("existing_v2", "dup", vec![], false, 2),
        Err(CoreError::ServerAlreadyExists { ref client, ref server })
            if client == "user_profiles" && server == "existing_v2"
    ));
    assert!(matches!(
        u_store.save_snapshot("   ", "empty", vec![], false, 2),
        Err(CoreError::InvalidState(_))
    ));

    u_store
        .save_snapshot("existing_v2", "overwritten", vec![], true, 3)
        .unwrap();
    assert_eq!(
        u_store.get("existing_v2").unwrap().description,
        "overwritten"
    );
    assert!(u_store.delete_profile("existing_v2").unwrap());
    assert!(!u_store.delete_profile("existing_v2").unwrap());
    u_store.save(&paths.user_profiles_path).unwrap();

    let reloaded = UserProfileStore::load(&paths.user_profiles_path).unwrap();
    assert!(reloaded.get("existing_v2").is_none());
    assert!(reloaded.get("Legacy (dev)").is_some());
}

#[test]
fn test_uniform_opencode_dual_file_rule_and_parsed_env_refs() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();

    // 1. Neither exists -> OpenCodeJsonc
    assert_eq!(
        resolve_opencode_target(home, "opencode", Some("cg")).unwrap(),
        (ClientId::OpenCodeJsonc, None)
    );

    // 2. Only opencode.json exists -> OpenCodeJson
    let oc_json = ClientId::OpenCodeJson.default_config_path(home);
    fs::create_dir_all(oc_json.parent().unwrap()).unwrap();
    fs::write(
        &oc_json,
        r#"{
  "mcp": {
    "cg": {
      "type": "local",
      "command": ["codegraph-mcp"],
      "environment": {
        "Z_TOKEN": "secret-z",
        "A_MODE": "fast"
      }
    }
  }
}"#,
    )
    .unwrap();
    assert_eq!(
        resolve_opencode_target(home, "opencode", Some("cg")).unwrap(),
        (ClientId::OpenCodeJson, None)
    );

    // Verify env_refs sorted & secret values excluded
    let parsed_oc = adapter_for(ClientId::OpenCodeJson)
        .list_servers(&fs::read_to_string(&oc_json).unwrap())
        .unwrap();
    assert_eq!(parsed_oc[0].env_refs, vec!["A_MODE", "Z_TOKEN"]);

    // 3. Both exist -> generic "opencode" errors with ConfigConflict; explicit slug warns when sibling defines server
    let oc_jsonc = ClientId::OpenCodeJsonc.default_config_path(home);
    fs::write(
        &oc_jsonc,
        r#"{"mcp":{"servers":{"cg":{"type":"local","command":["codegraph-mcp"]}}}}"#,
    )
    .unwrap();
    let conflict = resolve_opencode_target(home, "opencode", Some("cg")).unwrap_err();
    assert!(matches!(conflict, CoreError::ConfigConflict { .. }));

    let (chosen, warn) = resolve_opencode_target(home, "opencode_jsonc", Some("cg")).unwrap();
    assert_eq!(chosen, ClientId::OpenCodeJsonc);
    assert!(warn.unwrap().contains("cg"));

    let (chosen_other, no_warn) =
        resolve_opencode_target(home, "opencode_jsonc", Some("only_one")).unwrap();
    assert_eq!(chosen_other, ClientId::OpenCodeJsonc);
    assert!(no_warn.is_none());

    // 4. Only opencode.jsonc exists -> OpenCodeJsonc
    fs::remove_file(&oc_json).unwrap();
    assert_eq!(
        resolve_opencode_target(home, "opencode", None).unwrap(),
        (ClientId::OpenCodeJsonc, None)
    );

    // 5. Verify env_refs on Codex TOML & Hermes YAML
    let codex_parsed = adapter_for(ClientId::Codex)
        .list_servers(
            r#"[mcp_servers.demo]
command = "node"
[mcp_servers.demo.env]
ZZZ = "secret-val"
AAA = "1"
"#,
        )
        .unwrap();
    assert_eq!(codex_parsed[0].env_refs, vec!["AAA", "ZZZ"]);

    let hermes_parsed = adapter_for(ClientId::Hermes)
        .list_servers(
            "mcp_servers:\n  demo:\n    command: node\n    env:\n      BETA: s1\n      ALPHA: s2\n",
        )
        .unwrap();
    assert_eq!(hermes_parsed[0].env_refs, vec!["ALPHA", "BETA"]);
}

#[test]
fn test_cross_app_sync_unsync_all_formats_reformat_user_modified_conflicts_and_dangling_scan() {
    let h = TestHarness::new();
    let engine = h.engine();

    // Seed Antigravity source config with a secret env var
    let ag_path = ClientId::Antigravity.default_config_path(h.tmp.path());
    fs::create_dir_all(ag_path.parent().unwrap()).unwrap();
    fs::write(
        &ag_path,
        r#"{
  "mcpServers": {
    "codegraph": {
      "command": "codegraph-mcp",
      "args": ["--stdio"],
      "env": {
        "OPENAI_API_KEY": "sk-source-secret-never-copy"
      }
    }
  }
}
"#,
    )
    .unwrap();
    let wrapped = engine
        .wrap_server(ClientId::Antigravity, "codegraph", &ag_path, false)
        .unwrap();

    // Target paths
    let vs_path = ClientId::VsCode.default_config_path(h.tmp.path());
    let cur_path = ClientId::Cursor.default_config_path(h.tmp.path());
    let ws_path = ClientId::Windsurf.default_config_path(h.tmp.path());
    let oc_jsonc_path = ClientId::OpenCodeJsonc.default_config_path(h.tmp.path());
    let oc_json_path = ClientId::OpenCodeJson.default_config_path(h.tmp.path());
    let codex_path = ClientId::Codex.default_config_path(h.tmp.path());
    let hermes_path = ClientId::Hermes.default_config_path(h.tmp.path());

    for p in [
        &vs_path,
        &cur_path,
        &ws_path,
        &oc_json_path,
        &codex_path,
        &hermes_path,
    ] {
        fs::create_dir_all(p.parent().unwrap()).unwrap();
    }

    fs::write(
        &vs_path,
        r#"{
  "inputs": [{"id": "tok", "type": "promptString"}],
  "servers": {
    "existing_vs": {"command": "echo"}
  }
}"#,
    )
    .unwrap();
    fs::write(
        &cur_path,
        "{\n  // Cursor JSONC comment\n  \"mcpServers\": {\n    \"other\": {\"command\": \"echo\"},\n  }\n}\n",
    )
    .unwrap();
    fs::write(
        &ws_path,
        r#"{"mcpServers":{"codegraph":{"command":"user-custom"}}}"#,
    )
    .unwrap();
    fs::write(
        &oc_json_path,
        r#"{"mcp":{"other":{"type":"remote","url":"https://example.com"}}}"#,
    )
    .unwrap();
    fs::write(
        &codex_path,
        "# Codex comment\n[mcp_servers.alpha]\ncommand = \"alpha\"\n",
    )
    .unwrap();
    fs::write(&hermes_path, "mcp_servers:\n  a:\n    command: echo\n").unwrap();

    // 1. Hermes rejected cleanly with NO_SYNC_V2
    let hermes_err = engine
        .sync_server_to_client(
            "tx-sync-hermes",
            &wrapped.server_id,
            "codegraph",
            ClientId::Hermes,
            &hermes_path,
            "skip",
            false,
            "test",
            1_700_000_000,
        )
        .unwrap_err();
    assert!(matches!(
        hermes_err,
        CoreError::UnsupportedOperation { ref detail, .. } if detail.contains("NO_SYNC_V2")
    ));

    // 2. Sync to non-existent OpenCodeJsonc (creates file), OpenCodeJson, VsCode, Cursor, Codex
    let dry = engine
        .sync_server_to_client(
            "tx-sync-dry",
            &wrapped.server_id,
            "codegraph",
            ClientId::OpenCodeJsonc,
            &oc_jsonc_path,
            "skip",
            true,
            "test",
            1_700_000_001,
        )
        .unwrap()
        .unwrap();
    assert!(dry.dry_run);
    assert!(!oc_jsonc_path.exists());

    for (idx, (client, path)) in [
        (ClientId::OpenCodeJsonc, &oc_jsonc_path),
        (ClientId::OpenCodeJson, &oc_json_path),
        (ClientId::VsCode, &vs_path),
        (ClientId::Cursor, &cur_path),
        (ClientId::Codex, &codex_path),
    ]
    .into_iter()
    .enumerate()
    {
        let res = engine
            .sync_server_to_client(
                &format!("tx-sync-{idx}"),
                &wrapped.server_id,
                "codegraph",
                client,
                path,
                "skip",
                false,
                "test",
                1_700_000_010 + idx as i64,
            )
            .unwrap()
            .unwrap();
        assert!(!res.dry_run);
        assert!(!res.already_synced);
        let raw = fs::read_to_string(path).unwrap();
        assert!(!raw.contains("sk-source-secret-never-copy"));
        assert!(raw.contains(&wrapped.server_id));
    }

    // Verify OpenCode array form & Codex TOML & preserved comments/inputs
    let oc_json_raw = fs::read_to_string(&oc_json_path).unwrap();
    let oc_val: serde_json::Value = serde_json::from_str(&oc_json_raw).unwrap();
    assert_eq!(oc_val["mcp"]["codegraph"]["type"], "local");
    assert!(oc_val["mcp"]["codegraph"]["command"].is_array());
    assert_eq!(oc_val["mcp"]["codegraph"]["enabled"], true);

    assert!(fs::read_to_string(&cur_path)
        .unwrap()
        .contains("// Cursor JSONC comment"));
    assert!(fs::read_to_string(&vs_path).unwrap().contains("\"inputs\""));
    assert!(fs::read_to_string(&codex_path)
        .unwrap()
        .contains("# Codex comment"));

    // Idempotent 2nd sync on Cursor returns already_synced = true
    let idem = engine
        .sync_server_to_client(
            "tx-sync-idem",
            &wrapped.server_id,
            "codegraph",
            ClientId::Cursor,
            &cur_path,
            "skip",
            false,
            "test",
            1_700_000_020,
        )
        .unwrap()
        .unwrap();
    assert!(idem.already_synced);

    // 3. Conflict skip vs alias collision loop on Windsurf
    let skip_res = engine
        .sync_server_to_client(
            "tx-sync-ws-skip",
            &wrapped.server_id,
            "codegraph",
            ClientId::Windsurf,
            &ws_path,
            "skip",
            false,
            "test",
            1_700_000_030,
        )
        .unwrap();
    assert_eq!(
        skip_res,
        Err(SyncConflictInfo {
            target_client: ClientId::Windsurf,
            target_server_name: "codegraph".into(),
            existing_kind: "user_server".into(),
            existing_source_id: None,
        })
    );

    // Add codegraph-shared user server too so alias picks codegraph-shared-2!
    fs::write(
        &ws_path,
        r#"{"mcpServers":{"codegraph":{"command":"user-custom"},"codegraph-shared":{"command":"user-2"}}}"#,
    )
    .unwrap();
    let alias_res = engine
        .sync_server_to_client(
            "tx-sync-ws-alias",
            &wrapped.server_id,
            "codegraph",
            ClientId::Windsurf,
            &ws_path,
            "alias",
            false,
            "test",
            1_700_000_031,
        )
        .unwrap()
        .unwrap();
    assert_eq!(alias_res.link.target_server_name, "codegraph-shared-2");

    // Another source server trying to sync onto Windsurf `codegraph-shared-2` with `skip` -> other_pulse_link!
    let other_source_conflict = engine
        .sync_server_to_client(
            "tx-sync-other-src",
            "antigravity__different_src",
            "codegraph-shared-2",
            ClientId::Windsurf,
            &ws_path,
            "skip",
            false,
            "test",
            1_700_000_032,
        )
        .unwrap();
    assert_eq!(
        other_source_conflict,
        Err(SyncConflictInfo {
            target_client: ClientId::Windsurf,
            target_server_name: "codegraph-shared-2".into(),
            existing_kind: "other_pulse_link".into(),
            existing_source_id: Some(wrapped.server_id.clone()),
        })
    );

    // Verify scan_dangling_proxy_entries detects wrapped source + 6 synced entries!
    // (Remove oc_json_path first or keep both - scan checks all 9 wrappable files!)
    let dangling_before = scan_dangling_proxy_entries(h.tmp.path());
    assert_eq!(dangling_before.len(), 7);

    // 4. Reformatted-file removal: reformat VsCode JSON (reordered keys + compact whitespace)
    let vs_parsed: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&vs_path).unwrap()).unwrap();
    let reformatted_vs = format!(
        r#"{{"servers":{{"codegraph":{{"args":{},"command":{}}},"existing_vs":{{"command":"echo"}}}},"inputs":{}}}"#,
        serde_json::to_string(&vs_parsed["servers"]["codegraph"]["args"]).unwrap(),
        serde_json::to_string(&vs_parsed["servers"]["codegraph"]["command"]).unwrap(),
        serde_json::to_string(&vs_parsed["inputs"]).unwrap(),
    );
    fs::write(&vs_path, reformatted_vs).unwrap();

    let unsync_vs = engine
        .unsync_server(
            "tx-unsync-vs",
            &wrapped.server_id,
            ClientId::VsCode,
            "codegraph",
            &vs_path,
            false,
            "test",
            1_700_000_040,
        )
        .unwrap();
    assert!(unsync_vs.removed_from_config);
    assert!(!unsync_vs.skipped_user_modified);
    assert!(adapter_for(ClientId::VsCode)
        .list_servers(&fs::read_to_string(&vs_path).unwrap())
        .unwrap()
        .iter()
        .all(|s| s.name != "codegraph"));

    // 5. User-modified target protection: user replaces Cursor entry with custom server
    fs::write(
        &cur_path,
        r#"{"mcpServers":{"other":{"command":"echo"},"codegraph":{"command":"my-custom-bin","args":["--mine"]}}}"#,
    )
    .unwrap();
    let unsync_cur = engine
        .unsync_server(
            "tx-unsync-cur",
            &wrapped.server_id,
            ClientId::Cursor,
            "codegraph",
            &cur_path,
            false,
            "test",
            1_700_000_041,
        )
        .unwrap();
    assert!(!unsync_cur.removed_from_config);
    assert!(unsync_cur.skipped_user_modified);
    assert!(fs::read_to_string(&cur_path)
        .unwrap()
        .contains("my-custom-bin"));
    assert!(h
        .db
        .find_synced_link_at_target(ClientId::Cursor, "codegraph")
        .unwrap()
        .is_none());

    // Verify direct adapter canonical removal returns UserModifiedSkipped when server_id differs
    let cur_check = adapter_for(ClientId::Cursor)
        .patch_remove_proxy_stub_if_canonical(
            r#"{"mcpServers":{"x":{"command":"/usr/local/bin/mcp-pulse","args":["proxy","--server-id","other__id"]}}}"#,
            "x",
            "expected__id",
        )
        .unwrap();
    assert!(matches!(
        cur_check,
        StubRemovalOutcome::UserModifiedSkipped { .. }
    ));

    // Unsync remaining synced targets and unwrap source -> 0 dangling entries!
    for (idx, (client, srv_name, path)) in [
        (ClientId::OpenCodeJsonc, "codegraph", &oc_jsonc_path),
        (ClientId::OpenCodeJson, "codegraph", &oc_json_path),
        (ClientId::Codex, "codegraph", &codex_path),
        (ClientId::Windsurf, "codegraph-shared-2", &ws_path),
    ]
    .into_iter()
    .enumerate()
    {
        let u = engine
            .unsync_server(
                &format!("tx-unsync-rem-{idx}"),
                &wrapped.server_id,
                client,
                srv_name,
                path,
                false,
                "test",
                1_700_000_050 + idx as i64,
            )
            .unwrap();
        assert!(u.removed_from_config);
    }

    engine.unwrap_all(false).unwrap();
    assert!(scan_dangling_proxy_entries(h.tmp.path()).is_empty());
    assert!(h.db.list_synced_links().unwrap().is_empty());
}

#[test]
fn test_wal_two_phase_intent_written_and_target_renamed_recovery() {
    let h = TestHarness::new();
    let wal = h.wal();

    let cur_path = ClientId::Cursor.default_config_path(h.tmp.path());
    fs::create_dir_all(cur_path.parent().unwrap()).unwrap();
    let orig_cur = r#"{"mcpServers":{"alpha":{"command":"echo"}}}"#;
    let after_cur = r#"{"mcpServers":{"alpha":{"command":"echo"},"cg":{"command":"mcp-pulse","args":["proxy","--server-id","ag__cg","--client","cursor"]}}}"#;
    let sha_before = hex_sha(orig_cur.as_bytes());
    let sha_after = hex_sha(after_cur.as_bytes());

    h.db.upsert_wrapped_server(&WrappedServerRecord {
        server_id: "ag__cg".into(),
        client: ClientId::Antigravity,
        config_source: ClientId::Antigravity
            .default_config_path(h.tmp.path())
            .display()
            .to_string(),
        server_name: "cg".into(),
        original_raw_node: SecretString::from("{}".to_string()),
        original_command_json: "\"echo\"".into(),
        original_args_json: "[]".into(),
        original_env_json: SecretString::from("{}".to_string()),
        wrapped_node_sha256: "deadbeef".into(),
        config_version: 1,
        share_mode: "ISOLATE_PER_CWD".into(),
        idle_minutes: 10,
        call_timeout_secs: 120,
        wrapped_at: 1_700_000_000,
        wrapped_at_ms: 1_700_000_000_000,
        wrapped_config_version: 1,
        host_was_running_at_wrap: false,
        host_main_pid_at_wrap: None,
        host_main_start_abstime_at_wrap: None,
        restart_banner_dismissed: false,
        safety_class: "stateless".into(),
        resolved_command_path: None,
        resolved_interpreter_path: None,
        binary_dev: None,
        binary_ino: None,
        binary_size: None,
        binary_mtime_ns: None,
        binary_sha256: None,
        approved_arg_hashes_json: None,
        was_enabled_before_wrap: Some(true),
        auto_sleep_eligible: Some(false),
        shared_eligible: true,
        config_hmac: None,
        hmac_epoch: None,
        restart_state: "none".into(),
        unwrapping_tombstone: false,
        legacy_direct_pid: None,
        legacy_direct_start_abstime: None,
        pending_since_boot_uuid: None,
        pending_since_uptime_secs: None,
        pending_since_wall_unix: None,
        awaiting_since_boot_uuid: None,
        awaiting_since_uptime_secs: None,
        awaiting_since_wall_unix: None,
        host_instances_json: None,
    })
    .unwrap();

    // 1. IntentWritten + live SHA == before -> RolledBack, cleans .tmp.*, deletes partial DB row & journal
    fs::write(&cur_path, orig_cur).unwrap();
    let leftover_tmp = cur_path.with_file_name(".mcp.json.tmp.99999.0");
    fs::write(&leftover_tmp, b"partial").unwrap();

    h.db.insert_synced_link(&SyncedLinkRecord {
        link_id: "link-intent-1".into(),
        source_server_id: "ag__cg".into(),
        target_client: ClientId::Cursor,
        target_server_name: "cg".into(),
        injected_node_sha256: "sha".into(),
        created_at: 1_700_000_000,
        suspended_by_profile: false,
        tombstoned_tx_id: None,
    })
    .unwrap();

    let j_intent_ok = WalJournal {
        schema_version: JOURNAL_SCHEMA_VERSION,
        tx_id: "tx-intent-ok".into(),
        op: WalOpKind::SyncLink,
        state: WalState::IntentWritten,
        client: ClientId::Cursor,
        server_name: "cg".into(),
        target_path: cur_path.clone(),
        backup_path: None,
        stash_path: None,
        sha256_before: sha_before.clone(),
        sha256_after: sha_after.clone(),
        expected_server_exists_after: true,
        expected_enabled_after: None,
        caller_exe: "test".into(),
        created_at_epoch_secs: 1_700_000_000,
        wrap_server_id: None,
        sync_link_id: Some("link-intent-1".into()),
        previous_remote_links: Vec::new(),
        staged_path: None,
        staged_dev: None,
        staged_ino: None,
    };
    fs::write(
        &h.paths.journal_path,
        serde_json::to_vec(&j_intent_ok).unwrap(),
    )
    .unwrap();

    let r1 = wal.recover_on_startup().unwrap();
    assert_eq!(r1.outcome, RecoveryOutcome::RolledBack);
    assert!(!leftover_tmp.exists());
    assert!(!h.paths.journal_path.exists());
    assert!(h.db.list_synced_links().unwrap().is_empty());

    // 2. IntentWritten for brand-new missing file (EMPTY_NEW_FILE_SHA) -> RolledBack
    let oc_new = ClientId::OpenCodeJsonc.default_config_path(h.tmp.path());
    fs::create_dir_all(oc_new.parent().unwrap()).unwrap();
    let oc_tmp = oc_new.with_file_name(".opencode.jsonc.tmp.123.0");
    fs::write(&oc_tmp, b"partial").unwrap();
    let j_intent_new = WalJournal {
        target_path: oc_new.clone(),
        client: ClientId::OpenCodeJsonc,
        sha256_before: EMPTY_NEW_FILE_SHA.into(),
        sync_link_id: None,
        ..j_intent_ok.clone()
    };
    fs::write(
        &h.paths.journal_path,
        serde_json::to_vec(&j_intent_new).unwrap(),
    )
    .unwrap();
    let r2 = wal.recover_on_startup().unwrap();
    assert_eq!(r2.outcome, RecoveryOutcome::RolledBack);
    assert!(!oc_tmp.exists());
    assert!(!h.paths.journal_path.exists());

    // 3. IntentWritten + live SHA != before -> NeedsManualReview, preserves journal & backup!
    let bak_path = h
        .stash
        .create_backup(ClientId::Cursor, &cur_path, orig_cur.as_bytes())
        .unwrap();
    fs::write(&cur_path, r#"{"mcpServers":{"user_edited":{}}}"#).unwrap();
    let j_intent_conflict = WalJournal {
        tx_id: "tx-intent-conflict".into(),
        backup_path: Some(bak_path.clone()),
        ..j_intent_ok.clone()
    };
    fs::write(
        &h.paths.journal_path,
        serde_json::to_vec(&j_intent_conflict).unwrap(),
    )
    .unwrap();
    let r3 = wal.recover_on_startup().unwrap();
    assert!(matches!(
        r3.outcome,
        RecoveryOutcome::NeedsManualReview { .. }
    ));
    assert!(h.paths.journal_path.exists());
    assert!(bak_path.exists());
    fs::remove_file(&h.paths.journal_path).unwrap();

    // 4. TargetRenamed + live SHA == after + matching staged (dev, ino) -> restores backup atomically, deletes partial DB row, unlinks journal
    fs::write(&cur_path, after_cur).unwrap();
    let cur_after_meta = fs::metadata(&cur_path).unwrap();
    h.db.insert_synced_link(&SyncedLinkRecord {
        link_id: "link-tr-1".into(),
        source_server_id: "ag__cg".into(),
        target_client: ClientId::Cursor,
        target_server_name: "cg".into(),
        injected_node_sha256: "sha".into(),
        created_at: 1_700_000_005,
        suspended_by_profile: false,
        tombstoned_tx_id: None,
    })
    .unwrap();
    let j_renamed_ok = WalJournal {
        schema_version: JOURNAL_SCHEMA_VERSION,
        tx_id: "tx-tr-ok".into(),
        op: WalOpKind::SyncLink,
        state: WalState::TargetRenamed,
        client: ClientId::Cursor,
        server_name: "cg".into(),
        target_path: cur_path.clone(),
        backup_path: Some(bak_path.clone()),
        stash_path: None,
        sha256_before: sha_before.clone(),
        sha256_after: sha_after.clone(),
        expected_server_exists_after: true,
        expected_enabled_after: None,
        caller_exe: "test".into(),
        created_at_epoch_secs: 1_700_000_005,
        wrap_server_id: None,
        sync_link_id: Some("link-tr-1".into()),
        previous_remote_links: Vec::new(),
        staged_path: None,
        staged_dev: Some(std::os::unix::fs::MetadataExt::dev(&cur_after_meta)),
        staged_ino: Some(std::os::unix::fs::MetadataExt::ino(&cur_after_meta)),
    };
    fs::write(
        &h.paths.journal_path,
        serde_json::to_vec(&j_renamed_ok).unwrap(),
    )
    .unwrap();

    let r4 = wal.recover_on_startup().unwrap();
    assert_eq!(r4.outcome, RecoveryOutcome::RolledBack);
    assert_eq!(fs::read_to_string(&cur_path).unwrap(), orig_cur);
    assert!(!h.paths.journal_path.exists());
    assert!(h.db.list_synced_links().unwrap().is_empty());

    // 5. TargetRenamed for newly created file + matching staged (dev, ino) -> removes newly created file
    let new_file_content =
        r#"{"mcp":{"servers":{"cg":{"type":"local","command":["mcp-pulse"],"enabled":true}}}}"#;
    fs::write(&oc_new, new_file_content).unwrap();
    let oc_new_meta = fs::metadata(&oc_new).unwrap();
    let j_renamed_new = WalJournal {
        tx_id: "tx-tr-new".into(),
        client: ClientId::OpenCodeJsonc,
        target_path: oc_new.clone(),
        backup_path: None,
        sha256_before: EMPTY_NEW_FILE_SHA.into(),
        sha256_after: hex_sha(new_file_content.as_bytes()),
        sync_link_id: None,
        staged_dev: Some(std::os::unix::fs::MetadataExt::dev(&oc_new_meta)),
        staged_ino: Some(std::os::unix::fs::MetadataExt::ino(&oc_new_meta)),
        ..j_renamed_ok.clone()
    };
    fs::write(
        &h.paths.journal_path,
        serde_json::to_vec(&j_renamed_new).unwrap(),
    )
    .unwrap();
    let r5 = wal.recover_on_startup().unwrap();
    assert_eq!(r5.outcome, RecoveryOutcome::RolledBack);
    assert!(!oc_new.exists());
    assert!(!h.paths.journal_path.exists());

    // 6. TargetRenamed + live SHA matches neither before nor after -> NeedsManualReview, preserves journal & backup
    fs::write(&cur_path, r#"{"mcpServers":{"external":{}}}"#).unwrap();
    let j_renamed_conflict = WalJournal {
        tx_id: "tx-tr-conflict".into(),
        ..j_renamed_ok.clone()
    };
    fs::write(
        &h.paths.journal_path,
        serde_json::to_vec(&j_renamed_conflict).unwrap(),
    )
    .unwrap();
    let r6 = wal.recover_on_startup().unwrap();
    assert!(matches!(
        r6.outcome,
        RecoveryOutcome::NeedsManualReview { .. }
    ));
    assert!(h.paths.journal_path.exists());
    assert!(bak_path.exists());
    assert!(fs::read_to_string(&cur_path).unwrap().contains("external"));
    fs::remove_file(&h.paths.journal_path).unwrap();

    // 7. UnsyncLink TargetRenamed rollback restores stub AND keeps synced_links DB row intact
    fs::write(&cur_path, orig_cur).unwrap();
    let cur_unsync_meta = fs::metadata(&cur_path).unwrap();
    let bak_after = h
        .stash
        .create_backup(ClientId::Cursor, &cur_path, after_cur.as_bytes())
        .unwrap();
    h.db.insert_synced_link(&SyncedLinkRecord {
        link_id: "link-unsync-keep".into(),
        source_server_id: "ag__cg".into(),
        target_client: ClientId::Cursor,
        target_server_name: "cg".into(),
        injected_node_sha256: "sha".into(),
        created_at: 1_700_000_006,
        suspended_by_profile: false,
        tombstoned_tx_id: None,
    })
    .unwrap();
    let j_unsync_tr = WalJournal {
        tx_id: "tx-unsync-tr".into(),
        op: WalOpKind::UnsyncLink,
        state: WalState::TargetRenamed,
        backup_path: Some(bak_after),
        sha256_before: sha_after.clone(),
        sha256_after: sha_before.clone(),
        expected_server_exists_after: false,
        sync_link_id: Some("link-unsync-keep".into()),
        staged_dev: Some(std::os::unix::fs::MetadataExt::dev(&cur_unsync_meta)),
        staged_ino: Some(std::os::unix::fs::MetadataExt::ino(&cur_unsync_meta)),
        ..j_renamed_ok.clone()
    };
    fs::write(
        &h.paths.journal_path,
        serde_json::to_vec(&j_unsync_tr).unwrap(),
    )
    .unwrap();
    let r7 = wal.recover_on_startup().unwrap();
    assert_eq!(r7.outcome, RecoveryOutcome::RolledBack);
    assert_eq!(fs::read_to_string(&cur_path).unwrap(), after_cur);
    assert_eq!(h.db.list_synced_links().unwrap().len(), 1);

    // 8. Committed journal recovery completes idempotently & unlinks journal
    let j_committed = WalJournal {
        tx_id: "tx-sync-committed".into(),
        op: WalOpKind::SyncLink,
        state: WalState::Committed,
        ..j_renamed_ok
    };
    fs::write(
        &h.paths.journal_path,
        serde_json::to_vec(&j_committed).unwrap(),
    )
    .unwrap();
    let r8 = wal.recover_on_startup().unwrap();
    assert_eq!(r8.outcome, RecoveryOutcome::CompletedCommit);
    assert!(!h.paths.journal_path.exists());

    // Verify new AuditAction variants serialize cleanly
    let serialized_actions = serde_json::to_string(&[
        AuditAction::BreakLock,
        AuditAction::TxTimeout,
        AuditAction::CrossAppSync,
        AuditAction::CrossAppUnsync,
        AuditAction::ProfileSave,
        AuditAction::ProfileDelete,
    ])
    .unwrap();
    assert_eq!(
        serialized_actions,
        r#"["break_lock","tx_timeout","cross_app_sync","cross_app_unsync","profile_save","profile_delete"]"#
    );
}

fn hex_sha(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(bytes))
}

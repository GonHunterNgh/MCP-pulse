use std::fs;
use std::os::unix::fs::PermissionsExt;

use mcp_pulse_core::config::manifest_cache::{
    read_manifest_validated, write_manifest_atomic, DiskManifest, MANIFEST_CACHE_SCHEMA_VERSION,
};
use mcp_pulse_core::config::stash::Plaintext0600Stash;
use mcp_pulse_core::config::wal::{RecoveryOutcome, WalEngine, WalOpKind, WalState};
use mcp_pulse_core::config::wrap::{check_kill_switch_file, WrapEngine};
use mcp_pulse_core::config::{adapter_for, ClientId};
use mcp_pulse_core::paths::AppPaths;
use mcp_pulse_core::storage::audit_log::AuditLog;
use mcp_pulse_core::storage::state_db::{ServerManifestRecord, StateDb};
use mcp_pulse_core::CoreError;
use serde_json::json;
use tempfile::TempDir;

struct WrapHarness {
    _tmp: TempDir,
    paths: AppPaths,
    stash: Plaintext0600Stash,
    db: StateDb,
    audit: AuditLog,
}

impl WrapHarness {
    fn new() -> Self {
        let tmp = TempDir::new().unwrap();
        let paths = AppPaths::resolve_with_home(tmp.path()).unwrap();
        let stash = Plaintext0600Stash::new(paths.stash_dir.clone(), paths.backups_dir.clone());
        let db = StateDb::open(&paths.state_db_path).unwrap();
        let audit = AuditLog::new(paths.audit_dir.clone());
        Self {
            _tmp: tmp,
            paths,
            stash,
            db,
            audit,
        }
    }

    fn engine(&self) -> WrapEngine<'_> {
        let proxy_bin = self
            ._tmp
            .path()
            .join(".local")
            .join("bin")
            .join("mcp-pulse");
        WrapEngine::new(
            &self.paths.journal_path,
            &self.stash,
            &self.db,
            &self.audit,
            proxy_bin,
        )
    }
}

#[test]
fn test_opencode_jsonc_wrap_unwrap_verbatim_and_preserve_added_supabase() {
    let h = WrapHarness::new();
    let oc_path = ClientId::OpenCodeJsonc.default_config_path(h._tmp.path());
    fs::create_dir_all(oc_path.parent().unwrap()).unwrap();

    let original_jsonc = r#"{
  // Global OpenCode configuration
  "theme": "dark",
  "mcp": {
    /* MCP servers block comment */
    "servers": {
      // Remote server with https URL
      "context7": {
        "type": "remote",
        "url": "https://mcp.context7.com/mcp?v=2", // inline comment
        "enabled": true,
      },
      // Local codegraph with array command + secret env
      "codegraph": {
        // inner comment inside codegraph
        "type": "local",
        "command": ["codegraph-mcp", "--path", "/Users/dev/project"],
        "timeout": 30000,
        "enabled": true,
        "env": {
          "OPENAI_API_KEY": "sk-opencode-super-secret",
          "MODE": "fast"
        },
      },
    },
  },
}
"#;
    fs::write(&oc_path, original_jsonc).unwrap();

    let engine = h.engine();

    // Dry-run does not modify file or DB
    let dry = engine
        .wrap_server(ClientId::OpenCodeJsonc, "codegraph", &oc_path, true)
        .unwrap();
    assert!(dry.dry_run);
    assert_eq!(fs::read_to_string(&oc_path).unwrap(), original_jsonc);
    assert!(h.db.list_wrapped_servers().unwrap().is_empty());

    // Real wrap touches ONLY codegraph
    let wrapped = engine
        .wrap_server(ClientId::OpenCodeJsonc, "codegraph", &oc_path, false)
        .unwrap();
    assert!(!wrapped.dry_run);
    assert!(!wrapped.already_wrapped);

    let after_wrap = fs::read_to_string(&oc_path).unwrap();
    assert!(after_wrap.contains("// Global OpenCode configuration"));
    assert!(after_wrap.contains("/* MCP servers block comment */"));
    assert!(after_wrap.contains("https://mcp.context7.com/mcp?v=2"));
    assert!(after_wrap.contains("\"timeout\": 30000"));
    assert!(after_wrap.contains("\"enabled\": true"));
    // Secrets MUST NOT appear in wrapped config, and array-form command uses `--client opencode`
    assert!(!after_wrap.contains("sk-opencode-super-secret"));
    assert!(!after_wrap.contains("OPENAI_API_KEY"));
    assert!(
        after_wrap.contains("\"--client\", \"opencode\"")
            || after_wrap.contains("\"--client\",\"opencode\"")
    );

    let parsed = adapter_for(ClientId::OpenCodeJsonc)
        .list_servers(&after_wrap)
        .unwrap();
    let cg = parsed.iter().find(|s| s.name == "codegraph").unwrap();
    assert!(cg
        .command
        .as_deref()
        .unwrap()
        .ends_with("/.local/bin/mcp-pulse"));
    assert_eq!(
        cg.args,
        vec![
            "proxy",
            "--server-id",
            wrapped.server_id.as_str(),
            "--client",
            "opencode"
        ]
    );
    assert!(!cg.has_env);

    // Idempotent 2nd wrap MUST succeed without overwriting original_raw_node
    let idem = engine
        .wrap_server(ClientId::OpenCodeJsonc, "codegraph", &oc_path, false)
        .unwrap();
    assert!(idem.already_wrapped);
    assert_eq!(fs::read_to_string(&oc_path).unwrap(), after_wrap);

    // Verify Debug output of WrappedServerRecord never leaks secrets
    let rec =
        h.db.get_wrapped_server(&wrapped.server_id)
            .unwrap()
            .unwrap();
    let dbg = format!("{rec:?}");
    assert!(!dbg.contains("sk-opencode-super-secret"));

    // User adds a NEW server `supabase` after wrapping
    let with_supabase = after_wrap.replacen(
        "      \"context7\": {",
        "      \"supabase\": {\n        \"type\": \"remote\",\n        \"url\": \"https://mcp.supabase.com/mcp\",\n        \"enabled\": true,\n      },\n      \"context7\": {",
        1,
    );
    fs::write(&oc_path, &with_supabase).unwrap();

    // Unwrap restores codegraph byte-identically WITHOUT touching newly added supabase!
    let unwrapped = engine
        .unwrap_server(ClientId::OpenCodeJsonc, "codegraph", &oc_path, false)
        .unwrap();
    assert!(!unwrapped.dry_run);
    let after_unwrap = fs::read_to_string(&oc_path).unwrap();
    assert!(after_unwrap.contains("\"supabase\""));
    assert!(after_unwrap.contains("https://mcp.supabase.com/mcp"));

    let expected_after_unwrap = original_jsonc.replacen(
        "      \"context7\": {",
        "      \"supabase\": {\n        \"type\": \"remote\",\n        \"url\": \"https://mcp.supabase.com/mcp\",\n        \"enabled\": true,\n      },\n      \"context7\": {",
        1,
    );
    assert_eq!(after_unwrap, expected_after_unwrap);
    assert!(h.db.list_wrapped_servers().unwrap().is_empty());
}

#[test]
fn test_codex_toml_wrap_unwrap_verbatim_byte_identical() {
    let h = WrapHarness::new();
    let codex_path = ClientId::Codex.default_config_path(h._tmp.path());
    fs::create_dir_all(codex_path.parent().unwrap()).unwrap();

    let original_toml = r#"# Codex user configuration
model = "gpt-5"

[mcp_servers.alpha]
command = "alpha-mcp"
args = ["--stdio"]

# Node REPL with secret env subtable
[mcp_servers.node_repl]
command = "npx"
args = ["-y", "node-repl-mcp"]

[mcp_servers.node_repl.env]
NODE_ENV = "development"
SECRET_API_KEY = "sk-codex-999"

# Keep trailing server and comment
[mcp_servers.zeta]
command = "zeta-mcp"
"#;
    fs::write(&codex_path, original_toml).unwrap();

    let engine = h.engine();
    let wrapped = engine
        .wrap_server(ClientId::Codex, "node_repl", &codex_path, false)
        .unwrap();
    let after_wrap = fs::read_to_string(&codex_path).unwrap();
    assert!(!after_wrap.contains("sk-codex-999"));
    assert!(!after_wrap.contains("[mcp_servers.node_repl.env]"));
    assert!(after_wrap.contains("# Codex user configuration"));
    assert!(after_wrap.contains("# Node REPL with secret env subtable"));
    assert!(after_wrap.contains("# Keep trailing server and comment"));
    assert!(after_wrap.contains(&wrapped.server_id));

    engine
        .unwrap_server(ClientId::Codex, "node_repl", &codex_path, false)
        .unwrap();
    let after_unwrap = fs::read_to_string(&codex_path).unwrap();
    assert_eq!(after_unwrap, original_toml);
}

#[test]
fn test_antigravity_and_vscode_json_wrap_unwrap_verbatim_and_unwrap_all_and_kill_switch() {
    let h = WrapHarness::new();
    let ag_path = ClientId::Antigravity.default_config_path(h._tmp.path());
    let vs_path = ClientId::VsCode.default_config_path(h._tmp.path());
    fs::create_dir_all(ag_path.parent().unwrap()).unwrap();
    fs::create_dir_all(vs_path.parent().unwrap()).unwrap();

    let original_ag = r#"{
  "mcpServers": {
    "claude-mem": {
      "command": "bun",
      "args": ["mem.js"],
      "alwaysLoad": true,
      "env": {
        "ANTHROPIC_API_KEY": "sk-ant-ag-secret"
      }
    },
    "context7": {
      "command": "npx",
      "args": ["-y", "context7"]
    }
  }
}
"#;
    let original_vs = r#"{
  "inputs": [
    {
      "id": "api-token",
      "type": "promptString",
      "password": true
    }
  ],
  "servers": {
    "codegraph": {
      "type": "stdio",
      "command": "codegraph-mcp",
      "env": {
        "OPENAI_API_KEY": "sk-vs-secret"
      }
    }
  }
}
"#;
    fs::write(&ag_path, original_ag).unwrap();
    fs::write(&vs_path, original_vs).unwrap();

    let engine = h.engine();
    engine
        .wrap_server(ClientId::Antigravity, "claude-mem", &ag_path, false)
        .unwrap();
    engine
        .wrap_server(ClientId::VsCode, "codegraph", &vs_path, false)
        .unwrap();

    let ag_wrapped = fs::read_to_string(&ag_path).unwrap();
    let vs_wrapped = fs::read_to_string(&vs_path).unwrap();
    assert!(!ag_wrapped.contains("sk-ant-ag-secret"));
    assert!(ag_wrapped.contains("\"alwaysLoad\": true"));
    assert!(!vs_wrapped.contains("sk-vs-secret"));
    assert!(vs_wrapped.contains("\"inputs\""));
    assert!(vs_wrapped.contains("\"api-token\""));

    // Kill-switch check
    assert!(!check_kill_switch_file(&h.paths));
    fs::write(h.paths.disable_v2_path(), b"1").unwrap();
    assert!(check_kill_switch_file(&h.paths));

    // unwrap_all restores BOTH configs byte-identically
    let outcomes = engine.unwrap_all(false).unwrap();
    assert_eq!(outcomes.len(), 2);
    assert_eq!(fs::read_to_string(&ag_path).unwrap(), original_ag);
    assert_eq!(fs::read_to_string(&vs_path).unwrap(), original_vs);
    assert!(h.db.list_wrapped_servers().unwrap().is_empty());
}

#[test]
fn test_hermes_yaml_refused_with_no_wrap_v2_without_modifying_file() {
    let h = WrapHarness::new();
    let hermes_path = ClientId::Hermes.default_config_path(h._tmp.path());
    fs::create_dir_all(hermes_path.parent().unwrap()).unwrap();

    let original_yaml = r#"mcp_servers:
  codegraph:
    command: codegraph-mcp
    enabled: true
"#;
    fs::write(&hermes_path, original_yaml).unwrap();

    let err = h
        .engine()
        .wrap_server(ClientId::Hermes, "codegraph", &hermes_path, false)
        .unwrap_err();
    assert!(
        matches!(err, CoreError::UnsupportedOperation { ref detail, .. } if detail.contains("NO_WRAP_V2")),
        "expected NO_WRAP_V2 UnsupportedOperation, got {err:?}"
    );
    assert_eq!(fs::read_to_string(&hermes_path).unwrap(), original_yaml);
}

#[test]
fn test_state_db_readonly_wal_concurrent_lru_manifest_cap_and_disk_manifest_cache() {
    let h = WrapHarness::new();

    // 1. server_manifests LRU caps strictly at 2 latest protocol_version rows per server_id (M3)
    for (idx, ver) in ["2024-11-05", "2025-03-26", "2025-06-18"]
        .iter()
        .enumerate()
    {
        h.db.upsert_manifest(&ServerManifestRecord {
            server_id: "opencode_jsonc__codegraph".into(),
            protocol_version: (*ver).into(),
            cache_key_hmac: format!("key-hmac-{idx}"),
            hmac_epoch: 1,
            share_profile: "lazy_only".into(),
            config_hmac: "cfg-hmac-1".into(),
            binary_sha256: "bin-sha-1".into(),
            client_caps_hash: "caps-hash-1".into(),
            cwd_hash: "cwd-hash-1".into(),
            roots_hash: "roots-hash-1".into(),
            client_info_hash: "cinfo-hash-1".into(),
            server_info_json: None,
            instructions: None,
            capabilities_json: "{}".into(),
            tools_json: format!("[{{\"name\":\"tool_{idx}\"}}]"),
            prompts_json: "[]".into(),
            resources_json: "[]".into(),
            row_hmac: format!("row-hmac-{idx}"),
            captured_at: 1_700_000_000 + (idx as i64) * 100,
            supports_server_discover: None,
            list_meta_json: None,
        })
        .unwrap();
    }
    let manifests = h.db.list_manifests("opencode_jsonc__codegraph").unwrap();
    assert_eq!(
        manifests.len(),
        2,
        "LRU must cap at 2 protocol versions per server"
    );
    let vers: Vec<&str> = manifests
        .iter()
        .map(|m| m.protocol_version.as_str())
        .collect();
    assert!(vers.contains(&"2025-03-26"));
    assert!(vers.contains(&"2025-06-18"));
    assert!(!vers.contains(&"2024-11-05"));

    // 2. Wrap a server while RW StateDb holds WAL, then verify StateDb::open_readonly reads it!
    let ag_path = ClientId::Antigravity.default_config_path(h._tmp.path());
    fs::create_dir_all(ag_path.parent().unwrap()).unwrap();
    fs::write(
        &ag_path,
        r#"{"mcpServers":{"codegraph":{"command":"codegraph-mcp","env":{"KEY":"s1"}}}}"#,
    )
    .unwrap();
    let w = h
        .engine()
        .wrap_server(ClientId::Antigravity, "codegraph", &ag_path, false)
        .unwrap();

    let ro_db = StateDb::open_readonly(&h.paths.state_db_path).unwrap();
    let ro_rec = ro_db.get_wrapped_server(&w.server_id).unwrap().unwrap();
    assert_eq!(ro_rec.server_name, "codegraph");
    assert_eq!(ro_rec.client, ClientId::Antigravity);
    // Read-only DB refuses writes cleanly
    assert!(ro_db.delete_wrapped_server(&w.server_id).is_err());

    // 3. ManifestCache atomic 0600 write & validated read (fingerprint + protocol check)
    let cache_path = h.paths.manifest_cache_path(&w.server_id).unwrap();
    let dm = DiskManifest {
        schema_version: MANIFEST_CACHE_SCHEMA_VERSION,
        server_id: w.server_id.clone(),
        config_fingerprint: "fp-abc".into(),
        protocol_version: "2025-06-18".into(),
        captured_at: 1_700_000_500,
        capabilities: json!({"tools": {}}),
        tools: json!([{"name": "codegraph_explore"}]),
        prompts: json!([]),
        resources: json!([]),
        server_info: None,
        instructions: None,
        supports_server_discover: None,
        list_meta: None,
    };
    write_manifest_atomic(&cache_path, &dm).unwrap();
    let mode = fs::metadata(&cache_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    // Valid hit
    assert_eq!(
        read_manifest_validated(&cache_path, Some("fp-abc"), Some("2025-06-18"))
            .unwrap()
            .as_ref(),
        Some(&dm)
    );
    // Fingerprint mismatch invalidates cache -> None
    assert!(
        read_manifest_validated(&cache_path, Some("fp-stale"), Some("2025-06-18"))
            .unwrap()
            .is_none()
    );
    // Requested protocol mismatch -> None
    assert!(
        read_manifest_validated(&cache_path, Some("fp-abc"), Some("2024-11-05"))
            .unwrap()
            .is_none()
    );
}

#[test]
fn test_opencode_json_claude_desktop_claude_code_and_codex_with_added_server_and_wal_recovery() {
    let h = WrapHarness::new();
    let engine = h.engine();

    // 1. OpenCodeJson (array command + `environment` secret key), ClaudeDesktop, ClaudeCode
    let oc_json_path = ClientId::OpenCodeJson.default_config_path(h._tmp.path());
    let cd_path = ClientId::ClaudeDesktop.default_config_path(h._tmp.path());
    let cc_path = ClientId::ClaudeCode.default_config_path(h._tmp.path());
    for p in [&oc_json_path, &cd_path, &cc_path] {
        fs::create_dir_all(p.parent().unwrap()).unwrap();
    }

    let orig_oc_json = r#"{
  "mcp": {
    "codegraph": {
      "type": "local",
      "command": ["codegraph-mcp", "--path", "/Users/dev/x"],
      "environment": {
        "API_KEY": "sk-oc-json-secret"
      },
      "enabled": true
    }
  }
}
"#;
    let orig_cd = r#"{
  "mcpServers": {
    "claude-mem": {
      "command": "bun",
      "args": ["worker.js"],
      "env": { "MEM_SECRET": "cd-secret" }
    }
  }
}
"#;
    let orig_cc = r#"{
  "numStartups": 12,
  "mcpServers": {
    "aki": {
      "command": "aki-mcp",
      "env": { "AKI_TOKEN": "cc-secret" }
    }
  }
}
"#;
    fs::write(&oc_json_path, orig_oc_json).unwrap();
    fs::write(&cd_path, orig_cd).unwrap();
    fs::write(&cc_path, orig_cc).unwrap();

    let oc_w = engine
        .wrap_server(ClientId::OpenCodeJson, "codegraph", &oc_json_path, false)
        .unwrap();
    engine
        .wrap_server(ClientId::ClaudeDesktop, "claude-mem", &cd_path, false)
        .unwrap();
    engine
        .wrap_server(ClientId::ClaudeCode, "aki", &cc_path, false)
        .unwrap();

    let oc_after = fs::read_to_string(&oc_json_path).unwrap();
    assert!(!oc_after.contains("sk-oc-json-secret"));
    assert!(oc_after.contains("\"--client\", \"opencode\""));
    assert!(oc_after.contains(&oc_w.server_id));
    assert!(!fs::read_to_string(&cd_path).unwrap().contains("cd-secret"));
    let cc_after = fs::read_to_string(&cc_path).unwrap();
    assert!(!cc_after.contains("cc-secret"));
    assert!(cc_after.contains("\"numStartups\": 12"));

    engine.unwrap_all(false).unwrap();
    assert_eq!(fs::read_to_string(&oc_json_path).unwrap(), orig_oc_json);
    assert_eq!(fs::read_to_string(&cd_path).unwrap(), orig_cd);
    assert_eq!(fs::read_to_string(&cc_path).unwrap(), orig_cc);

    // 2. Codex TOML with added server [mcp_servers.supabase] after wrap
    let codex_path = ClientId::Codex.default_config_path(h._tmp.path());
    fs::create_dir_all(codex_path.parent().unwrap()).unwrap();
    let orig_toml = r#"[mcp_servers.node_repl]
command = "npx"
args = ["-y", "node-repl-mcp"]

[mcp_servers.node_repl.env]
KEY = "codex-val"

[mcp_servers.zeta]
command = "zeta"
"#;
    fs::write(&codex_path, orig_toml).unwrap();
    engine
        .wrap_server(ClientId::Codex, "node_repl", &codex_path, false)
        .unwrap();
    let mut wrapped_toml = fs::read_to_string(&codex_path).unwrap();
    wrapped_toml.push_str("\n[mcp_servers.supabase]\ncommand = \"supabase-mcp\"\n");
    fs::write(&codex_path, &wrapped_toml).unwrap();

    engine
        .unwrap_server(ClientId::Codex, "node_repl", &codex_path, false)
        .unwrap();
    let unwrapped_toml = fs::read_to_string(&codex_path).unwrap();
    assert_eq!(
        unwrapped_toml,
        format!("{orig_toml}\n[mcp_servers.supabase]\ncommand = \"supabase-mcp\"\n")
    );

    // 3. WAL recovery for interrupted WrapServer (target unchanged -> RolledBack + DB cleaned)
    let ag_path = ClientId::Antigravity.default_config_path(h._tmp.path());
    fs::create_dir_all(ag_path.parent().unwrap()).unwrap();
    let orig_ag = r#"{"mcpServers":{"cg":{"command":"codegraph-mcp"}}}"#;
    fs::write(&ag_path, orig_ag).unwrap();

    let w_outcome = engine
        .wrap_server(ClientId::Antigravity, "cg", &ag_path, false)
        .unwrap();
    // Re-insert a simulated interrupted WrapServer WAL journal while target is restored to orig_ag
    let rec =
        h.db.get_wrapped_server(&w_outcome.server_id)
            .unwrap()
            .unwrap();
    let j = serde_json::json!({
        "tx_id": "tx-wrap-crash-1",
        "op": "WRAP_SERVER",
        "state": "STASH_WRITTEN",
        "client": "antigravity",
        "server_name": "cg",
        "target_path": ag_path,
        "backup_path": null,
        "stash_path": null,
        "sha256_before": w_outcome.sha256_before,
        "sha256_after": w_outcome.sha256_after,
        "expected_server_exists_after": true,
        "expected_enabled_after": null,
        "caller_exe": "mcp-pulse",
        "created_at_epoch_secs": 1_700_000_000i64,
        "wrap_server_id": rec.server_id,
    });
    assert_eq!(WalOpKind::WrapServer as u8, WalOpKind::WrapServer as u8);
    assert_eq!(WalState::StashWritten as u8, WalState::StashWritten as u8);
    fs::write(&ag_path, orig_ag).unwrap();
    fs::write(&h.paths.journal_path, serde_json::to_vec(&j).unwrap()).unwrap();

    let wal = WalEngine::new(&h.paths.journal_path, &h.stash, &h.db, &h.audit);
    let report = wal.recover_on_startup().unwrap();
    assert_eq!(report.outcome, RecoveryOutcome::RolledBack);
    assert!(h
        .db
        .get_wrapped_server(&w_outcome.server_id)
        .unwrap()
        .is_none());
}

#[test]
fn test_unwrap_and_kill_switch_skip_user_modified_live_entry_and_preserve_vscode_jsonc() {
    let h = WrapHarness::new();
    let ag_path = ClientId::Antigravity.default_config_path(h._tmp.path());
    let vs_path = ClientId::VsCode.default_config_path(h._tmp.path());
    let cur_path = ClientId::Cursor.default_config_path(h._tmp.path());
    for p in [&ag_path, &vs_path, &cur_path] {
        fs::create_dir_all(p.parent().unwrap()).unwrap();
    }

    let orig_ag = r#"{
  "mcpServers": {
    "claude-mem": {
      "command": "bun",
      "args": ["mem.js"],
      "env": { "KEY": "ag-secret" }
    }
  }
}
"#;
    // VS Code config using JSONC comments and trailing commas
    let orig_vs_jsonc = r#"{
  // VS Code MCP servers
  "servers": {
    "codegraph": {
      "type": "stdio",
      "command": "codegraph-mcp",
      "args": ["--workspace", "/tmp/ws",],
      "env": {
        "API_KEY": "vs-secret",
      },
    },
  },
}
"#;
    let orig_cur = r#"{
  "mcpServers": {
    "context7": {
      "command": "npx",
      "args": ["-y", "@upstash/context7-mcp"]
    }
  }
}
"#;
    fs::write(&ag_path, orig_ag).unwrap();
    fs::write(&vs_path, orig_vs_jsonc).unwrap();
    fs::write(&cur_path, orig_cur).unwrap();

    let engine = h.engine();
    let ag_w = engine
        .wrap_server(ClientId::Antigravity, "claude-mem", &ag_path, false)
        .unwrap();
    let vs_w = engine
        .wrap_server(ClientId::VsCode, "codegraph", &vs_path, false)
        .unwrap();
    let cur_w = engine
        .wrap_server(ClientId::Cursor, "context7", &cur_path, false)
        .unwrap();

    // VS Code JSONC wrap must preserve comments while removing secrets
    let vs_wrapped = fs::read_to_string(&vs_path).unwrap();
    assert!(vs_wrapped.contains("// VS Code MCP servers"));
    assert!(!vs_wrapped.contains("vs-secret"));

    // 1. Unwrap unmodified VS Code JSONC first to confirm verbatim JSONC restore + status == "UNWRAPPED"
    let vs_unwrapped = engine
        .unwrap_server(ClientId::VsCode, "codegraph", &vs_path, false)
        .unwrap();
    assert_eq!(vs_unwrapped.status, "UNWRAPPED");
    assert_eq!(fs::read_to_string(&vs_path).unwrap(), orig_vs_jsonc);

    // Re-wrap VS Code so we can test manual edit guard on both command change and remote URL change
    let vs_w2 = engine
        .wrap_server(ClientId::VsCode, "codegraph", &vs_path, false)
        .unwrap();
    assert_eq!(vs_w.server_id, vs_w2.server_id);

    // User manually edits VS Code entry to a custom command (no longer mcp-pulse proxy)
    let user_edited_vs = r#"{
  // VS Code MCP servers
  "servers": {
    "codegraph": {
      "type": "stdio",
      "command": "node",
      "args": ["my-custom-codegraph.js"],
    },
  },
}
"#;
    fs::write(&vs_path, user_edited_vs).unwrap();

    // Dry-run unwrap MUST report USER_MODIFIED_SKIPPED without deleting DB row or touching file
    let dry_skip = engine
        .unwrap_server(ClientId::VsCode, "codegraph", &vs_path, true)
        .unwrap();
    assert_eq!(dry_skip.status, "USER_MODIFIED_SKIPPED");
    assert!(dry_skip.dry_run);
    assert_eq!(dry_skip.sha256_before, dry_skip.sha256_after);
    assert!(dry_skip.backup_path.is_none());
    assert!(h.db.get_wrapped_server(&vs_w2.server_id).unwrap().is_some());
    assert_eq!(fs::read_to_string(&vs_path).unwrap(), user_edited_vs);

    // Real unwrap MUST skip overwriting live config, clean stale DB row, and audit USER_MODIFIED_SKIPPED
    let live_skip = engine
        .unwrap_server_at(
            "tx-unwrap-user-mod-vs",
            ClientId::VsCode,
            "codegraph",
            &vs_path,
            false,
            "test-caller",
            1_700_000_000,
        )
        .unwrap();
    assert_eq!(live_skip.status, "USER_MODIFIED_SKIPPED");
    assert!(!live_skip.dry_run);
    assert_eq!(live_skip.sha256_before, live_skip.sha256_after);
    assert!(live_skip.backup_path.is_none());
    assert_eq!(fs::read_to_string(&vs_path).unwrap(), user_edited_vs);
    assert!(h.db.get_wrapped_server(&vs_w2.server_id).unwrap().is_none());
    let audit_entries = h.audit.read_entries_for_date("2023-11-14").unwrap();
    assert!(audit_entries
        .iter()
        .any(|e| e.tx_id == "tx-unwrap-user-mod-vs" && e.outcome == "USER_MODIFIED_SKIPPED"));

    // User manually migrates Cursor entry to a remote URL while leaving Antigravity unmodified;
    // activate disable-v2 kill-switch and run unwrap_all:
    let user_edited_cur = r#"{
  "mcpServers": {
    "context7": {
      "type": "remote",
      "url": "https://mcp.context7.com/mcp"
    }
  }
}
"#;
    fs::write(&cur_path, user_edited_cur).unwrap();
    fs::write(h.paths.disable_v2_path(), b"1").unwrap();

    let outcomes = engine.unwrap_all(false).unwrap();
    assert_eq!(outcomes.len(), 2);
    let ag_out = outcomes
        .iter()
        .find(|o| o.server_id == ag_w.server_id)
        .unwrap();
    let cur_out = outcomes
        .iter()
        .find(|o| o.server_id == cur_w.server_id)
        .unwrap();
    assert_eq!(ag_out.status, "UNWRAPPED");
    assert_eq!(cur_out.status, "USER_MODIFIED_SKIPPED");
    assert_eq!(cur_out.sha256_before, cur_out.sha256_after);

    // Antigravity restored verbatim; Cursor manual remote edit preserved untouched; DB clean!
    assert_eq!(fs::read_to_string(&ag_path).unwrap(), orig_ag);
    assert_eq!(fs::read_to_string(&cur_path).unwrap(), user_edited_cur);
    assert!(h.db.list_wrapped_servers().unwrap().is_empty());

    // Clear kill-switch and verify:
    // (a) Stashed wrapped entry unwraps with status == "UNWRAPPED_STASHED"
    // (b) ToggleFlag-disabled wrapped entry still matches canonical stub and unwraps with status == "UNWRAPPED"
    fs::remove_file(h.paths.disable_v2_path()).unwrap();
    let wal = WalEngine::new(&h.paths.journal_path, &h.stash, &h.db, &h.audit);

    engine
        .wrap_server(ClientId::Antigravity, "claude-mem", &ag_path, false)
        .unwrap();
    wal.execute_disable(
        "tx-stash-before-unwrap",
        ClientId::Antigravity,
        "claude-mem",
        &ag_path,
        "test",
        1_700_000_050,
    )
    .unwrap();
    let stashed_out = engine
        .unwrap_server(ClientId::Antigravity, "claude-mem", &ag_path, false)
        .unwrap();
    assert_eq!(stashed_out.status, "UNWRAPPED_STASHED");

    let oc_path = ClientId::OpenCodeJsonc.default_config_path(h._tmp.path());
    fs::create_dir_all(oc_path.parent().unwrap()).unwrap();
    fs::write(
        &oc_path,
        r#"{
  "mcp": {
    "pw": {
      "type": "local",
      "command": ["npx", "@playwright/mcp"],
      "enabled": true
    }
  }
}
"#,
    )
    .unwrap();
    engine
        .wrap_server(ClientId::OpenCodeJsonc, "pw", &oc_path, false)
        .unwrap();
    wal.execute_disable(
        "tx-oc-flag-disable",
        ClientId::OpenCodeJsonc,
        "pw",
        &oc_path,
        "test",
        1_700_000_060,
    )
    .unwrap();
    let oc_unwrapped = engine
        .unwrap_server(ClientId::OpenCodeJsonc, "pw", &oc_path, false)
        .unwrap();
    assert_eq!(oc_unwrapped.status, "UNWRAPPED");
    let oc_list = adapter_for(ClientId::OpenCodeJsonc)
        .list_servers(&fs::read_to_string(&oc_path).unwrap())
        .unwrap();
    assert_eq!(oc_list.len(), 1);
    assert!(!oc_list[0].enabled);
    assert_eq!(oc_list[0].command.as_deref(), Some("npx"));
}

#[test]
fn test_unwrap_recognizes_reordered_proxy_flags_and_retains_db_on_customized_proxy() {
    let h = WrapHarness::new();
    let vs_path = ClientId::VsCode.default_config_path(h._tmp.path());
    fs::create_dir_all(vs_path.parent().unwrap()).unwrap();

    let orig_vs = r#"{
  "servers": {
    "codegraph": {
      "type": "stdio",
      "command": "codegraph-mcp",
      "args": ["--stdio"],
      "env": { "TOKEN": "secret-tok" }
    }
  }
}
"#;
    fs::write(&vs_path, orig_vs).unwrap();

    let engine = h.engine();
    let proxy_bin = h
        ._tmp
        .path()
        .join(".local")
        .join("bin")
        .join("mcp-pulse")
        .display()
        .to_string();

    // 1. Reordered flags (`--client vscode --server-id <id>`) unwrap safely back to original.
    let w1 = engine
        .wrap_server(ClientId::VsCode, "codegraph", &vs_path, false)
        .unwrap();
    let reordered_cfg = serde_json::json!({
        "servers": {
            "codegraph": {
                "type": "stdio",
                "command": proxy_bin,
                "args": ["proxy", "--client", "vscode", "--server-id", w1.server_id]
            }
        }
    });
    fs::write(
        &vs_path,
        serde_json::to_string_pretty(&reordered_cfg).unwrap(),
    )
    .unwrap();

    let u1 = engine
        .unwrap_server(ClientId::VsCode, "codegraph", &vs_path, false)
        .unwrap();
    assert_eq!(u1.status, "UNWRAPPED");
    assert!(fs::read_to_string(&vs_path).unwrap().contains("secret-tok"));
    assert!(h.db.get_wrapped_server(&w1.server_id).unwrap().is_none());

    // 2. Equivalent `--flag=value` syntax in reverse order unwraps safely too.
    fs::write(&vs_path, orig_vs).unwrap();
    let w2 = engine
        .wrap_server(ClientId::VsCode, "codegraph", &vs_path, false)
        .unwrap();
    let eq_cfg = serde_json::json!({
        "servers": {
            "codegraph": {
                "type": "stdio",
                "command": proxy_bin,
                "args": [
                    "proxy",
                    "--client=vscode",
                    format!("--server-id={}", w2.server_id)
                ]
            }
        }
    });
    fs::write(&vs_path, serde_json::to_string_pretty(&eq_cfg).unwrap()).unwrap();

    let u2 = engine
        .unwrap_server(ClientId::VsCode, "codegraph", &vs_path, false)
        .unwrap();
    assert_eq!(u2.status, "UNWRAPPED");
    assert!(fs::read_to_string(&vs_path).unwrap().contains("secret-tok"));
    assert!(h.db.get_wrapped_server(&w2.server_id).unwrap().is_none());

    // 3. Customized proxy invocation (extra flag or non-canonical mcp-pulse binary) that STILL
    // targets this server's proxy MUST retain the wrapped_servers DB record and return ConfigConflict!
    fs::write(&vs_path, orig_vs).unwrap();
    let w3 = engine
        .wrap_server(ClientId::VsCode, "codegraph", &vs_path, false)
        .unwrap();
    let custom_extra_cfg = serde_json::to_string_pretty(&serde_json::json!({
        "servers": {
            "codegraph": {
                "type": "stdio",
                "command": proxy_bin,
                "args": [
                    "proxy",
                    "--client",
                    "vscode",
                    "--server-id",
                    w3.server_id,
                    "--verbose"
                ]
            }
        }
    }))
    .unwrap();
    fs::write(&vs_path, &custom_extra_cfg).unwrap();

    let err_dry = engine
        .unwrap_server(ClientId::VsCode, "codegraph", &vs_path, true)
        .unwrap_err();
    assert!(matches!(err_dry, CoreError::ConfigConflict { .. }));
    let err_live = engine
        .unwrap_server(ClientId::VsCode, "codegraph", &vs_path, false)
        .unwrap_err();
    assert!(matches!(err_live, CoreError::ConfigConflict { .. }));
    assert_eq!(fs::read_to_string(&vs_path).unwrap(), custom_extra_cfg);
    assert!(
        h.db.get_wrapped_server(&w3.server_id).unwrap().is_some(),
        "wrapped_servers DB record MUST be retained when live entry still invokes this server's proxy"
    );

    // Non-canonical custom mcp-pulse path with `--server-id=<id>` also retains DB record.
    let custom_bin_cfg = serde_json::to_string_pretty(&serde_json::json!({
        "servers": {
            "codegraph": {
                "type": "stdio",
                "command": "/tmp/custom-build/mcp-pulse",
                "args": ["proxy", format!("--server-id={}", w3.server_id)]
            }
        }
    }))
    .unwrap();
    fs::write(&vs_path, &custom_bin_cfg).unwrap();
    let err_custom_bin = engine
        .unwrap_server(ClientId::VsCode, "codegraph", &vs_path, false)
        .unwrap_err();
    assert!(matches!(err_custom_bin, CoreError::ConfigConflict { .. }));
    assert!(h.db.get_wrapped_server(&w3.server_id).unwrap().is_some());
    assert_eq!(fs::read_to_string(&vs_path).unwrap(), custom_bin_cfg);
}

#[test]
fn test_sync_rejects_dangling_symlink_in_preflight_and_clears_intent_on_pre_rename_failure() {
    use mcp_pulse_core::config::wrap::WrapMutationHookPoint;
    use std::os::unix::fs::symlink;

    let h = WrapHarness::new();
    let ag_path = ClientId::Antigravity.default_config_path(h._tmp.path());
    let cur_path = ClientId::Cursor.default_config_path(h._tmp.path());
    let vs_path = ClientId::VsCode.default_config_path(h._tmp.path());
    fs::create_dir_all(ag_path.parent().unwrap()).unwrap();
    fs::create_dir_all(cur_path.parent().unwrap()).unwrap();
    fs::create_dir_all(vs_path.parent().unwrap()).unwrap();

    fs::write(
        &ag_path,
        r#"{"mcpServers":{"claude-mem":{"command":"bun","args":["mem.js"]}}}"#,
    )
    .unwrap();
    fs::write(&vs_path, r#"{"servers":{}}"#).unwrap();

    let engine = h.engine();
    let wrapped = engine
        .wrap_server(ClientId::Antigravity, "claude-mem", &ag_path, false)
        .unwrap();

    // 1. Dangling symlink at sync target MUST fail during BOTH dry-run preflight and live sync,
    // without replacing the symlink or leaving any journal behind.
    let missing_dotfile = h._tmp.path().join("dotfiles").join("missing-cursor.json");
    symlink(&missing_dotfile, &cur_path).unwrap();

    let dry_err = engine
        .sync_server_to_client(
            "tx-sync-dangling-dry",
            &wrapped.server_id,
            "claude-mem",
            ClientId::Cursor,
            &cur_path,
            "skip",
            true,
            "test",
            1_700_000_700,
        )
        .unwrap_err();
    assert!(matches!(dry_err, CoreError::Io(_)));

    let live_err = engine
        .sync_server_to_client(
            "tx-sync-dangling-live",
            &wrapped.server_id,
            "claude-mem",
            ClientId::Cursor,
            &cur_path,
            "skip",
            false,
            "test",
            1_700_000_701,
        )
        .unwrap_err();
    assert!(matches!(live_err, CoreError::Io(_)));
    assert!(
        fs::symlink_metadata(&cur_path)
            .unwrap()
            .file_type()
            .is_symlink(),
        "dangling symlink must remain intact"
    );
    assert!(!h.paths.journal_path.exists());

    // 2. Confirmed pre-rename failure AFTER IntentWritten journal is persisted (target turns into
    // a dangling symlink during BeforeRename) MUST clear IntentWritten so later mutations succeed!
    fs::remove_file(&cur_path).unwrap();
    let cur_for_hook = cur_path.clone();
    let missing_for_hook = missing_dotfile.clone();
    let pre_rename_err = engine
        .sync_server_to_client_with_hooks(
            "tx-sync-pre-rename-fail",
            &wrapped.server_id,
            "claude-mem",
            ClientId::Cursor,
            &cur_path,
            "skip",
            false,
            "test",
            1_700_000_710,
            None,
            |pt| {
                if pt == WrapMutationHookPoint::BeforeRename {
                    symlink(&missing_for_hook, &cur_for_hook).unwrap();
                }
                Ok(())
            },
        )
        .unwrap_err();
    assert!(matches!(pre_rename_err, CoreError::CasMismatch { .. }));
    assert!(
        !h.paths.journal_path.exists(),
        "IntentWritten journal MUST be cleared on confirmed pre-rename failure"
    );

    // Subsequent sync to VS Code succeeds cleanly (never trapped in ErrTxInProgress).
    let next_sync = engine
        .sync_server_to_client(
            "tx-sync-after-cleanup",
            &wrapped.server_id,
            "claude-mem",
            ClientId::VsCode,
            &vs_path,
            "skip",
            false,
            "test",
            1_700_000_720,
        )
        .unwrap()
        .unwrap();
    assert!(!next_sync.dry_run);
    assert!(fs::read_to_string(&vs_path)
        .unwrap()
        .contains(&wrapped.server_id));

    // 3. Mid-tx symlink retarget (A -> B) during live sync BeforeRename leaves BOTH A and B intact
    // and unlinks IntentWritten journal.
    fs::remove_file(&cur_path).unwrap();
    let dotfiles_dir = h._tmp.path().join("dotfiles");
    fs::create_dir_all(&dotfiles_dir).unwrap();
    let file_a = dotfiles_dir.join("cursor-a.json");
    let file_b = dotfiles_dir.join("cursor-b.json");
    let orig_a = "{\"mcpServers\":{}}\n";
    let orig_b = "{\"mcpServers\":{\"other\":{\"command\":\"node\"}}}\n";
    fs::write(&file_a, orig_a).unwrap();
    fs::write(&file_b, orig_b).unwrap();
    symlink(&file_a, &cur_path).unwrap();

    let cur_retarget = cur_path.clone();
    let file_b_retarget = file_b.clone();
    let retarget_err = engine
        .sync_server_to_client_with_hooks(
            "tx-sync-retarget",
            &wrapped.server_id,
            "claude-mem",
            ClientId::Cursor,
            &cur_path,
            "skip",
            false,
            "test",
            1_700_000_730,
            None,
            |pt| {
                if pt == WrapMutationHookPoint::BeforeRename {
                    fs::remove_file(&cur_retarget).unwrap();
                    symlink(&file_b_retarget, &cur_retarget).unwrap();
                }
                Ok(())
            },
        )
        .unwrap_err();
    assert!(matches!(retarget_err, CoreError::CasMismatch { .. }));
    assert_eq!(fs::read_to_string(&file_a).unwrap(), orig_a);
    assert_eq!(fs::read_to_string(&file_b).unwrap(), orig_b);
    assert!(!h.paths.journal_path.exists());
}

#[test]
fn test_v2_5_manual_wrap_variable_guard_keychain_allow_and_unwrap_warning() {
    use mcp_pulse_core::config::detect_wrap_block_reason;
    use mcp_pulse_core::config::wrap::wrap_denylist_reason;

    // 1. Direct validator checks (including explicit allow for keychain://)
    assert_eq!(
        detect_wrap_block_reason(
            Some("node"),
            &["${workspaceFolder}/srv.js".into()],
            &[],
            false,
            false
        ),
        Some("unexpanded_host_vars")
    );
    assert_eq!(
        detect_wrap_block_reason(Some("node"), &[], &["${env:GITHUB_TOKEN}"], false, false),
        Some("unexpanded_host_vars")
    );
    assert_eq!(
        detect_wrap_block_reason(Some("node"), &[], &["{env:OPENAI_API_KEY}"], false, false),
        Some("unexpanded_host_vars")
    );
    assert_eq!(
        detect_wrap_block_reason(Some("node"), &[], &["{file:~/.secrets/key}"], false, false),
        Some("unexpanded_host_vars")
    );
    assert_eq!(
        detect_wrap_block_reason(Some("node"), &[], &[], true, false),
        Some("unsupported_env_file")
    );
    assert_eq!(
        detect_wrap_block_reason(Some("node"), &[], &[], false, true),
        Some("unsupported_codex_env_vars")
    );
    assert_eq!(
        detect_wrap_block_reason(
            Some("node"),
            &["server.js".into()],
            &[
                "keychain://dev.mcppulse.secrets/github_token",
                "keychain://openai_key"
            ],
            false,
            false
        ),
        None
    );

    // 2. End-to-end JSONC & Codex TOML fail-closed guard + keychain:// allow + unwrap warning
    let h = WrapHarness::new();
    let engine = h.engine();

    let vs_path = ClientId::VsCode.default_config_path(h._tmp.path());
    fs::create_dir_all(vs_path.parent().unwrap()).unwrap();
    let vs_orig = r#"{
  "servers": {
    "var_env": {
      "command": "node",
      "args": ["srv.js"],
      "env": { "TOKEN": "${input:api-token}" }
    },
    "has_env_file": {
      "command": "node",
      "args": ["srv.js"],
      "envFile": ".env"
    },
    "keychain_ok": {
      "command": "node",
      "args": ["srv.js"],
      "env": { "API_KEY": "keychain://dev.mcppulse.secrets/my_api_key" }
    }
  }
}
"#;
    fs::write(&vs_path, vs_orig).unwrap();

    let vs_adapter = adapter_for(ClientId::VsCode);
    let vs_list = vs_adapter.list_servers(vs_orig).unwrap();

    let var_env = vs_list.iter().find(|s| s.name == "var_env").unwrap();
    assert!(!var_env.wrappable);
    assert_eq!(
        var_env.wrap_blocked_reason.as_deref(),
        Some("unexpanded_host_vars")
    );
    assert!(wrap_denylist_reason(var_env).is_some());
    assert!(matches!(
        vs_adapter.patch_replace_server_node(vs_orig, "var_env", "id1", "/bin/mcp-pulse", "vscode"),
        Err(CoreError::UnsupportedOperation { .. })
    ));
    assert!(matches!(
        engine.wrap_server(ClientId::VsCode, "var_env", &vs_path, false),
        Err(CoreError::UnsupportedOperation { .. })
    ));

    let env_file = vs_list.iter().find(|s| s.name == "has_env_file").unwrap();
    assert!(!env_file.wrappable);
    assert_eq!(
        env_file.wrap_blocked_reason.as_deref(),
        Some("unsupported_env_file")
    );
    assert!(wrap_denylist_reason(env_file).is_some());
    assert!(matches!(
        engine.wrap_server(ClientId::VsCode, "has_env_file", &vs_path, false),
        Err(CoreError::UnsupportedOperation { .. })
    ));

    // Config unchanged after rejected wraps.
    assert_eq!(fs::read_to_string(&vs_path).unwrap(), vs_orig);

    // `keychain_ok` MUST be wrappable, wrap cleanly, and emit a non-fatal warning on unwrap!
    let kc = vs_list.iter().find(|s| s.name == "keychain_ok").unwrap();
    assert!(kc.wrappable);
    assert!(kc.wrap_blocked_reason.is_none());
    assert!(wrap_denylist_reason(kc).is_none());

    let wrapped = engine
        .wrap_server(ClientId::VsCode, "keychain_ok", &vs_path, false)
        .unwrap();
    assert!(!wrapped.already_wrapped);

    let unwrapped = engine
        .unwrap_server(ClientId::VsCode, "keychain_ok", &vs_path, false)
        .unwrap();
    assert_eq!(unwrapped.status, "UNWRAPPED");
    assert!(
        unwrapped
            .warning
            .as_deref()
            .is_some_and(|w| w.contains("keychain://")),
        "unwrap of keychain:// server must emit non-fatal warning, got: {:?}",
        unwrapped.warning
    );
    assert_eq!(fs::read_to_string(&vs_path).unwrap(), vs_orig);

    // 3. Codex TOML `env_vars` and `${VAR}` fail closed
    let codex_path = ClientId::Codex.default_config_path(h._tmp.path());
    fs::create_dir_all(codex_path.parent().unwrap()).unwrap();
    let codex_orig = r#"[mcp_servers.with_env_vars]
command = "node"
args = ["srv.js"]
env_vars = ["OPENAI_API_KEY"]

[mcp_servers.with_braced_arg]
command = "node"
args = ["${HOME}/srv.js"]
"#;
    fs::write(&codex_path, codex_orig).unwrap();

    let codex_adapter = adapter_for(ClientId::Codex);
    let codex_list = codex_adapter.list_servers(codex_orig).unwrap();
    let with_ev = codex_list
        .iter()
        .find(|s| s.name == "with_env_vars")
        .unwrap();
    assert!(!with_ev.wrappable);
    assert_eq!(
        with_ev.wrap_blocked_reason.as_deref(),
        Some("unsupported_codex_env_vars")
    );
    assert!(matches!(
        codex_adapter.patch_replace_server_node(
            codex_orig,
            "with_env_vars",
            "id2",
            "/bin/mcp-pulse",
            "codex"
        ),
        Err(CoreError::UnsupportedOperation { .. })
    ));
    assert!(matches!(
        engine.wrap_server(ClientId::Codex, "with_env_vars", &codex_path, false),
        Err(CoreError::UnsupportedOperation { .. })
    ));
    let with_arg = codex_list
        .iter()
        .find(|s| s.name == "with_braced_arg")
        .unwrap();
    assert!(!with_arg.wrappable);
    assert_eq!(
        with_arg.wrap_blocked_reason.as_deref(),
        Some("unexpanded_host_vars")
    );
    assert!(matches!(
        engine.wrap_server(ClientId::Codex, "with_braced_arg", &codex_path, false),
        Err(CoreError::UnsupportedOperation { .. })
    ));
}

#[test]
fn test_v2_5_remote_cross_app_sync_and_unsync_wal() {
    let h = WrapHarness::new();
    let engine = h.engine();

    let cursor_path = ClientId::Cursor.default_config_path(h._tmp.path());
    fs::create_dir_all(cursor_path.parent().unwrap()).unwrap();
    fs::write(
        &cursor_path,
        r#"{
  "mcpServers": {
    "linear": {
      "type": "streamable_http",
      "url": "https://mcp.linear.app/mcp",
      "headers": { "Authorization": "Bearer linear-secret-tok" }
    }
  }
}
"#,
    )
    .unwrap();

    let gem_path = ClientId::GeminiCli.default_config_path(h._tmp.path());
    let codex_path = ClientId::Codex.default_config_path(h._tmp.path());
    let cline_path = ClientId::Cline.default_config_path(h._tmp.path());
    let cd_path = ClientId::ClaudeDesktop.default_config_path(h._tmp.path());

    // Sync remote server from Cursor -> GeminiCli, Codex, Cline (ZERO wrapped_servers / synced_links!)
    let sync_gem = engine
        .sync_remote_server_to_client(
            "tx-rsync-gem-1",
            ClientId::Cursor,
            "linear",
            &cursor_path,
            ClientId::GeminiCli,
            &gem_path,
            "skip",
            false,
            "test",
            1_700_001_000,
        )
        .unwrap()
        .unwrap();
    assert!(!sync_gem.already_synced);
    assert_eq!(sync_gem.link.target_client, ClientId::GeminiCli);
    assert_eq!(sync_gem.link.target_server_name, "linear");
    assert!(h.db.list_wrapped_servers().unwrap().is_empty());
    assert!(h.db.list_synced_links().unwrap().is_empty());
    assert_eq!(h.db.list_remote_synced_links().unwrap().len(), 1);
    let gem_raw = fs::read_to_string(&gem_path).unwrap();
    assert!(gem_raw.contains("\"httpUrl\""));
    assert!(gem_raw.contains("https://mcp.linear.app/mcp"));

    // Idempotent re-sync -> already_synced = true
    let sync_gem_again = engine
        .sync_remote_server_to_client(
            "tx-rsync-gem-2",
            ClientId::Cursor,
            "linear",
            &cursor_path,
            ClientId::GeminiCli,
            &gem_path,
            "skip",
            false,
            "test",
            1_700_001_005,
        )
        .unwrap()
        .unwrap();
    assert!(sync_gem_again.already_synced);

    // Sync to Codex TOML & Cline JSON
    let sync_codex = engine
        .sync_remote_server_to_client(
            "tx-rsync-codex-1",
            ClientId::Cursor,
            "linear",
            &cursor_path,
            ClientId::Codex,
            &codex_path,
            "skip",
            false,
            "test",
            1_700_001_010,
        )
        .unwrap()
        .unwrap();
    assert!(!sync_codex.already_synced);
    let codex_raw = fs::read_to_string(&codex_path).unwrap();
    assert!(codex_raw.contains("http_headers"));

    // Pre-existing user server in Cline -> `skip` returns conflict, `alias` injects `linear-shared`
    fs::create_dir_all(cline_path.parent().unwrap()).unwrap();
    fs::write(
        &cline_path,
        "{\n  \"mcpServers\": {\n    \"linear\": { \"command\": \"node\", \"args\": [\"mine.js\"] }\n  }\n}\n",
    )
    .unwrap();
    let conflict = engine
        .sync_remote_server_to_client(
            "tx-rsync-cline-skip",
            ClientId::Cursor,
            "linear",
            &cursor_path,
            ClientId::Cline,
            &cline_path,
            "skip",
            false,
            "test",
            1_700_001_020,
        )
        .unwrap()
        .unwrap_err();
    assert_eq!(conflict.existing_kind, "user_server");

    let sync_cline = engine
        .sync_remote_server_to_client(
            "tx-rsync-cline-alias",
            ClientId::Cursor,
            "linear",
            &cursor_path,
            ClientId::Cline,
            &cline_path,
            "alias",
            false,
            "test",
            1_700_001_025,
        )
        .unwrap()
        .unwrap();
    assert_eq!(sync_cline.link.target_server_name, "linear-shared");

    // Claude Desktop rejected cleanly
    assert!(matches!(
        engine.sync_remote_server_to_client(
            "tx-rsync-cd",
            ClientId::Cursor,
            "linear",
            &cursor_path,
            ClientId::ClaudeDesktop,
            &cd_path,
            "skip",
            false,
            "test",
            1_700_001_030,
        ),
        Err(CoreError::UnsupportedOperation { .. })
    ));

    // Unsync GeminiCli removes injected node & DB row cleanly
    let unsync_gem = engine
        .unsync_remote_server(
            "tx-runsync-gem",
            ClientId::Cursor,
            "linear",
            ClientId::GeminiCli,
            "linear",
            &gem_path,
            false,
            "test",
            1_700_001_040,
        )
        .unwrap();
    assert!(unsync_gem.removed_from_config);
    assert!(adapter_for(ClientId::GeminiCli)
        .list_servers(&fs::read_to_string(&gem_path).unwrap())
        .unwrap()
        .is_empty());

    // Modify Codex entry manually -> unsync MUST skip user-modified entry!
    let modified_codex =
        codex_raw.replace("https://mcp.linear.app/mcp", "https://custom.local/mcp");
    fs::write(&codex_path, &modified_codex).unwrap();
    let unsync_codex = engine
        .unsync_remote_server(
            "tx-runsync-codex",
            ClientId::Cursor,
            "linear",
            ClientId::Codex,
            "linear",
            &codex_path,
            false,
            "test",
            1_700_001_050,
        )
        .unwrap();
    assert!(unsync_codex.skipped_user_modified);
    assert!(!unsync_codex.removed_from_config);
    assert_eq!(fs::read_to_string(&codex_path).unwrap(), modified_codex);
}

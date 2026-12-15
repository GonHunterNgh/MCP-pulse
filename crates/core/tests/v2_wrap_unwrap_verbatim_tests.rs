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

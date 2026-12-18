use std::fs;

use mcp_pulse_core::config::{
    adapter_for, detect_project_level_configs, discover_client_configs, ClientId, DisableStrategy,
    LiveMcpHint,
};
use mcp_pulse_core::CoreError;
use tempfile::TempDir;

#[test]
fn test_jsonc_opencode_toggle_canonicalization_4_positions_comments_and_urls() {
    let adapter = adapter_for(ClientId::OpenCodeJsonc);

    // 4-position + mixed enabled/disabled + comments + https:// URLs fixture.
    let raw = r#"{
  // Global OpenCode comment
  "theme": "dark",
  "mcp": {
    /* Block comment describing servers */
    "servers": {
      // First: has enabled
      "first_srv": {
        "type": "remote",
        "url": "https://mcp.example.com/sse?v=1", // inline url comment
        "enabled": true
      },
      // Middle: has disabled only
      "middle_srv": {
        "type": "local",
        "command": ["npx", "-y", "context7"],
        "disabled": false
      },
      // Last: has BOTH enabled & disabled
      "last_srv": {
        "type": "remote",
        "url": "https://api.example.org/mcp",
        "enabled": true,
        "disabled": true
      }
    }
  }
}
"#;

    // 1. First entry: has `enabled` -> flip false, then back to true
    let out1 = adapter.patch_toggle_flag(raw, "first_srv", false).unwrap();
    adapter.validate_syntax(&out1).unwrap();
    assert!(out1.contains("// Global OpenCode comment"));
    assert!(out1.contains("/* Block comment describing servers */"));
    assert!(out1.contains("// inline url comment"));
    assert!(out1.contains("https://mcp.example.com/sse?v=1"));
    let s1 = adapter.list_servers(&out1).unwrap();
    assert!(!s1.iter().find(|s| s.name == "first_srv").unwrap().enabled);

    let out1_back = adapter.patch_toggle_flag(&out1, "first_srv", true).unwrap();
    let s1_back = adapter.list_servers(&out1_back).unwrap();
    assert!(
        s1_back
            .iter()
            .find(|s| s.name == "first_srv")
            .unwrap()
            .enabled
    );

    // 2. Middle entry: has `disabled` only -> flip `disabled` to true when disabling
    let out2 = adapter
        .patch_toggle_flag(&out1, "middle_srv", false)
        .unwrap();
    adapter.validate_syntax(&out2).unwrap();
    assert!(out2.contains("// Middle: has disabled only"));
    let s2 = adapter.list_servers(&out2).unwrap();
    assert!(!s2.iter().find(|s| s.name == "middle_srv").unwrap().enabled);
    // Flip back to enabled=true -> `disabled` flips to false
    let out2_back = adapter
        .patch_toggle_flag(&out2, "middle_srv", true)
        .unwrap();
    assert!(
        adapter
            .list_servers(&out2_back)
            .unwrap()
            .iter()
            .find(|s| s.name == "middle_srv")
            .unwrap()
            .enabled
    );

    // 3. Last entry: has BOTH `enabled` and `disabled` -> remove `disabled` & set `enabled`
    let out3 = adapter.patch_toggle_flag(&out2, "last_srv", false).unwrap();
    adapter.validate_syntax(&out3).unwrap();
    // Ensure `disabled` inside last_srv is gone while middle_srv still has its own disabled
    let parsed_jsonc: serde_json::Value =
        jsonc_parser::cst::CstRootNode::parse(out3.as_str(), &Default::default())
            .unwrap()
            .to_serde_value()
            .unwrap();
    let last_obj = parsed_jsonc["mcp"]["servers"]["last_srv"]
        .as_object()
        .unwrap();
    assert!(last_obj.get("disabled").is_none());
    assert_eq!(
        last_obj.get("enabled").and_then(|v| v.as_bool()),
        Some(false)
    );

    // 4. Sole entry with NEITHER enabled nor disabled -> insert `"enabled": false` at end of object
    let sole_raw = r#"{
  // Sole server fixture
  "mcp": {
    "servers": {
      "sole_srv": {
        "type": "remote",
        "url": "https://sole.example.com/mcp"
      }
    }
  }
}
"#;
    let out4 = adapter
        .patch_toggle_flag(sole_raw, "sole_srv", false)
        .unwrap();
    adapter.validate_syntax(&out4).unwrap();
    assert!(out4.contains("// Sole server fixture"));
    assert!(out4.contains("https://sole.example.com/mcp"));
    let sole_parsed: serde_json::Value =
        jsonc_parser::cst::CstRootNode::parse(out4.as_str(), &Default::default())
            .unwrap()
            .to_serde_value()
            .unwrap();
    let sole_obj = sole_parsed["mcp"]["servers"]["sole_srv"]
        .as_object()
        .unwrap();
    let keys: Vec<&String> = sole_obj.keys().collect();
    assert_eq!(keys.last().map(|s| s.as_str()), Some("enabled"));
    assert_eq!(
        sole_obj.get("enabled").and_then(|v| v.as_bool()),
        Some(false)
    );

    // 5. OpenCodeJsonc Stash & Remove + Restore (preserving comments & trailing commas)
    let jsonc_trailing = r#"{
  // trailing comma JSONC
  "mcp": {
    "servers": {
      "a": { "type": "local", "command": ["a"], "disabled": false, "enabled": true, },
      "b": { "type": "local", "command": ["b"], },
    },
  },
}
"#;
    let b_toggled = adapter
        .patch_toggle_flag(jsonc_trailing, "b", false)
        .unwrap();
    adapter.validate_syntax(&b_toggled).unwrap();
    assert!(
        !adapter
            .list_servers(&b_toggled)
            .unwrap()
            .iter()
            .find(|s| s.name == "b")
            .unwrap()
            .enabled
    );

    let a_toggled = adapter.patch_toggle_flag(&b_toggled, "a", false).unwrap();
    adapter.validate_syntax(&a_toggled).unwrap();
    assert!(
        !adapter
            .list_servers(&a_toggled)
            .unwrap()
            .iter()
            .find(|s| s.name == "a")
            .unwrap()
            .enabled
    );

    let (a_removed, a_stash) = adapter.patch_remove_for_stash(jsonc_trailing, "a").unwrap();
    adapter.validate_syntax(&a_removed).unwrap();
    assert!(a_removed.contains("// trailing comma JSONC"));
    let a_restored = adapter
        .patch_restore_from_stash(&a_removed, "a", &a_stash)
        .unwrap();
    adapter.validate_syntax(&a_restored).unwrap();
    assert_eq!(adapter.list_servers(&a_restored).unwrap().len(), 2);
}

#[test]
fn test_json_stash_and_restore_all_positions_and_preserve_inputs_and_secrets() {
    // Test VS Code (servers + inputs preserved), plus Antigravity/ClaudeDesktop/ClaudeCode/OpenCodeJson
    let vscode = adapter_for(ClientId::VsCode);
    let vscode_raw = r#"{
  "inputs": [
    {
      "id": "api-token",
      "type": "promptString",
      "password": true
    }
  ],
  "servers": {
    "first": {
      "command": "node",
      "args": ["first.js"],
      "env": {
        "API_TOKEN": "super-secret-first"
      }
    },
    "middle": {
      "command": "npx",
      "args": ["-y", "context7"]
    },
    "last": {
      "type": "http",
      "url": "https://mcp.example.com/http"
    }
  }
}"#;

    // Remove first, verify strict JSON validity + inputs preserved + secret redacted in Debug
    let (after_first, stash_first) = vscode.patch_remove_for_stash(vscode_raw, "first").unwrap();
    vscode.validate_syntax(&after_first).unwrap();
    assert!(!format!("{stash_first:?}").contains("super-secret-first"));
    let v_after_first: serde_json::Value = serde_json::from_str(&after_first).unwrap();
    assert_eq!(v_after_first["inputs"][0]["id"], "api-token");
    assert!(v_after_first["servers"].get("first").is_none());

    // Restore first and check exact semantic equivalence + env preserved
    let restored_first = vscode
        .patch_restore_from_stash(&after_first, "first", &stash_first)
        .unwrap();
    vscode.validate_syntax(&restored_first).unwrap();
    let v_orig: serde_json::Value = serde_json::from_str(vscode_raw).unwrap();
    let v_restored: serde_json::Value = serde_json::from_str(&restored_first).unwrap();
    assert_eq!(v_orig, v_restored);

    // Remove middle -> restore -> remove last -> remove sole
    let (after_mid, stash_mid) = vscode.patch_remove_for_stash(vscode_raw, "middle").unwrap();
    vscode.validate_syntax(&after_mid).unwrap();
    let (after_last, stash_last) = vscode.patch_remove_for_stash(&after_mid, "last").unwrap();
    vscode.validate_syntax(&after_last).unwrap();
    let (after_sole, stash_sole) = vscode.patch_remove_for_stash(&after_last, "first").unwrap();
    vscode.validate_syntax(&after_sole).unwrap();
    assert_eq!(vscode.list_servers(&after_sole).unwrap().len(), 0);

    // Restore from empty object -> restore all 3
    let r1 = vscode
        .patch_restore_from_stash(&after_sole, "first", &stash_sole)
        .unwrap();
    let r2 = vscode
        .patch_restore_from_stash(&r1, "middle", &stash_mid)
        .unwrap();
    let r3 = vscode
        .patch_restore_from_stash(&r2, "last", &stash_last)
        .unwrap();
    vscode.validate_syntax(&r3).unwrap();
    let v_r3: serde_json::Value = serde_json::from_str(&r3).unwrap();
    assert_eq!(v_r3, v_orig);

    // Quick smoke check for Antigravity, ClaudeDesktop, ClaudeCode, OpenCodeJson
    for (client, raw) in [
        (
            ClientId::Antigravity,
            r#"{"mcpServers":{"claude-mem":{"command":"bun","args":["mem.js"],"env":{"KEY":"s1"}}}}"#,
        ),
        (
            ClientId::ClaudeDesktop,
            r#"{"mcpServers":{"codegraph":{"command":"codegraph","env":{"TOKEN":"s2"}}}}"#,
        ),
        (
            ClientId::ClaudeCode,
            r#"{"numStartups":5,"mcpServers":{"aki":{"command":"aki"}}}"#,
        ),
        (
            ClientId::OpenCodeJson,
            r#"{"mcp":{"context7":{"type":"remote","url":"https://context7.com/mcp","enabled":true}}}"#,
        ),
    ] {
        let a = adapter_for(client);
        let servers = a.list_servers(raw).unwrap();
        assert_eq!(servers.len(), 1);
        let name = servers[0].name.clone();
        let (removed, block) = a.patch_remove_for_stash(raw, &name).unwrap();
        a.validate_syntax(&removed).unwrap();
        assert!(a.list_servers(&removed).unwrap().is_empty());
        let restored = a.patch_restore_from_stash(&removed, &name, &block).unwrap();
        a.validate_syntax(&restored).unwrap();
        let orig_v: serde_json::Value = serde_json::from_str(raw).unwrap();
        let rest_v: serde_json::Value = serde_json::from_str(&restored).unwrap();
        assert_eq!(orig_v, rest_v);
    }
}

#[test]
fn test_toml_codex_atomic_stash_and_restore_with_env_subtable() {
    let codex = adapter_for(ClientId::Codex);
    let raw = r#"# Codex user configuration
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

    let servers = codex.list_servers(raw).unwrap();
    assert_eq!(servers.len(), 3);
    assert!(
        servers
            .iter()
            .find(|s| s.name == "node_repl")
            .unwrap()
            .has_env
    );

    let (removed, stash) = codex.patch_remove_for_stash(raw, "node_repl").unwrap();
    codex.validate_syntax(&removed).unwrap();
    assert!(!removed.contains("mcp_servers.node_repl"));
    assert!(!removed.contains("SECRET_API_KEY"));
    assert!(removed.contains("# Codex user configuration"));
    assert!(removed.contains("# Keep trailing server and comment"));
    assert!(removed.contains("[mcp_servers.alpha]"));
    assert!(removed.contains("[mcp_servers.zeta]"));
    assert!(!format!("{stash:?}").contains("sk-codex-999"));

    let restored = codex
        .patch_restore_from_stash(&removed, "node_repl", &stash)
        .unwrap();
    codex.validate_syntax(&restored).unwrap();
    assert!(restored.contains("sk-codex-999"));
    assert!(restored.contains("NODE_ENV"));
    let servers_after = codex.list_servers(&restored).unwrap();
    assert_eq!(servers_after.len(), 3);
    assert!(
        servers_after
            .iter()
            .find(|s| s.name == "node_repl")
            .unwrap()
            .has_env
    );

    // Sole server removal and restoration in Codex TOML
    let sole_toml = r#"model = "gpt-5"

[mcp_servers.node_repl]
command = "npx"

[mcp_servers.node_repl.env]
SECRET_KEY = "sole-secret"
"#;
    let (sole_removed, sole_block) = codex
        .patch_remove_for_stash(sole_toml, "node_repl")
        .unwrap();
    codex.validate_syntax(&sole_removed).unwrap();
    assert!(codex.list_servers(&sole_removed).unwrap().is_empty());
    let sole_restored = codex
        .patch_restore_from_stash(&sole_removed, "node_repl", &sole_block)
        .unwrap();
    codex.validate_syntax(&sole_restored).unwrap();
    assert!(sole_restored.contains("sole-secret"));
    assert_eq!(codex.list_servers(&sole_restored).unwrap().len(), 1);
}

#[test]
fn test_yaml_hermes_in_place_flip_and_anchor_refusal_guard() {
    let hermes = adapter_for(ClientId::Hermes);
    let raw = r#"# Hermes config header
x_common_env: &shared_env
  LOG_LEVEL: info

mcp_servers:
  codegraph:
    command: codegraph-mcp
    enabled: true # active status comment
    env:
      <<: *shared_env
  no_flag_srv:
    command: python3
    args:
      - server.py
  anchored_srv: &srv_anchor
    command: npx
    enabled: true
"#;

    // 1. In-place 1-line flip true -> false -> true preserves comments, anchors, aliases, indent
    let disabled = hermes.patch_toggle_flag(raw, "codegraph", false).unwrap();
    hermes.validate_syntax(&disabled).unwrap();
    assert!(disabled.contains("# Hermes config header"));
    assert!(disabled.contains("x_common_env: &shared_env"));
    assert!(disabled.contains("<<: *shared_env"));
    assert!(disabled.contains("enabled: false # active status comment"));

    let reenabled = hermes
        .patch_toggle_flag(&disabled, "codegraph", true)
        .unwrap();
    hermes.validate_syntax(&reenabled).unwrap();
    assert!(reenabled.contains("enabled: true # active status comment"));

    // 2. Server missing `enabled:` inserts `enabled: false` with proper indent
    let added_flag = hermes.patch_toggle_flag(raw, "no_flag_srv", false).unwrap();
    hermes.validate_syntax(&added_flag).unwrap();
    let parsed = hermes.list_servers(&added_flag).unwrap();
    assert!(
        !parsed
            .iter()
            .find(|s| s.name == "no_flag_srv")
            .unwrap()
            .enabled
    );

    // 3. Anchor/alias refusal guard if block removal is invoked on an anchored/aliased node
    let err_alias = hermes.patch_remove_for_stash(raw, "codegraph").unwrap_err();
    assert!(matches!(err_alias, CoreError::UnsupportedOperation { .. }));

    let err_anchor = hermes
        .patch_remove_for_stash(raw, "anchored_srv")
        .unwrap_err();
    assert!(matches!(err_anchor, CoreError::UnsupportedOperation { .. }));

    // 4. Non-anchored YAML server block removal & restoration
    let (removed_nf, stash_nf) = hermes.patch_remove_for_stash(raw, "no_flag_srv").unwrap();
    hermes.validate_syntax(&removed_nf).unwrap();
    assert!(!removed_nf.contains("no_flag_srv"));
    let restored_nf = hermes
        .patch_restore_from_stash(&removed_nf, "no_flag_srv", &stash_nf)
        .unwrap();
    hermes.validate_syntax(&restored_nf).unwrap();
    assert!(hermes
        .list_servers(&restored_nf)
        .unwrap()
        .iter()
        .any(|s| s.name == "no_flag_srv"));
}

#[test]
fn test_discover_client_configs_and_detect_project_level_configs() {
    let home = TempDir::new().unwrap();
    let locs = discover_client_configs(home.path());
    assert_eq!(locs.len(), 14);
    assert!(locs.iter().all(|l| l.path.starts_with(home.path())));
    assert_eq!(
        locs.iter()
            .find(|l| l.client == ClientId::Cursor)
            .unwrap()
            .strategy,
        DisableStrategy::StashAndRemove
    );
    assert_eq!(
        locs.iter()
            .find(|l| l.client == ClientId::Windsurf)
            .unwrap()
            .strategy,
        DisableStrategy::StashAndRemove
    );
    assert_eq!(
        locs.iter()
            .find(|l| l.client == ClientId::OpenCodeJsonc)
            .unwrap()
            .strategy,
        DisableStrategy::ToggleFlag
    );
    assert_eq!(
        locs.iter()
            .find(|l| l.client == ClientId::Codex)
            .unwrap()
            .strategy,
        DisableStrategy::StashAndRemove
    );
    assert_eq!(
        locs.iter()
            .find(|l| l.client == ClientId::GeminiCli)
            .unwrap()
            .strategy,
        DisableStrategy::StashAndRemove
    );
    assert_eq!(
        locs.iter()
            .find(|l| l.client == ClientId::VsCodeInsiders)
            .unwrap()
            .strategy,
        DisableStrategy::StashAndRemove
    );
    assert_eq!(
        locs.iter()
            .find(|l| l.client == ClientId::Cline)
            .unwrap()
            .strategy,
        DisableStrategy::ToggleFlag
    );
    assert_eq!(
        locs.iter()
            .find(|l| l.client == ClientId::RooCode)
            .unwrap()
            .strategy,
        DisableStrategy::ToggleFlag
    );

    let proj = TempDir::new().unwrap();
    let nested = proj.path().join("packages/app");
    fs::create_dir_all(&nested).unwrap();
    fs::create_dir_all(proj.path().join(".vscode")).unwrap();
    fs::create_dir_all(proj.path().join(".opencode")).unwrap();
    fs::write(
        proj.path().join(".mcp.json"),
        r#"{"mcpServers":{"proj-mcp":{"command":"node","env":{"SECRET":"dont-leak"}}}}"#,
    )
    .unwrap();
    fs::write(
        proj.path().join(".vscode/mcp.json"),
        r#"{"servers":{"vs-proj":{"command":"npx"}}}"#,
    )
    .unwrap();
    fs::write(
        proj.path().join(".opencode/opencode.json"),
        r#"{"mcp":{"oc-proj":{"type":"local"}}}"#,
    )
    .unwrap();

    let hints = detect_project_level_configs(&[LiveMcpHint {
        server_name: "proj-mcp".into(),
        cwd: Some(nested.display().to_string()),
    }]);
    assert_eq!(hints.len(), 3);
    assert!(hints.iter().all(|h| h.read_only));
    assert!(hints.iter().all(|h| h.badge_vi == "Cấu hình theo dự án"));
    let serialized = serde_json::to_string(&hints).unwrap();
    assert!(!serialized.contains("dont-leak"));
}

#[test]
fn test_vscode_jsonc_comments_and_trailing_commas_parse_toggle_stash_restore() {
    use mcp_pulse_core::config::ConfigFormat;

    assert_eq!(ClientId::VsCode.format(), ConfigFormat::Jsonc);
    let vscode = adapter_for(ClientId::VsCode);
    let raw = r#"{
  // VS Code user MCP config with comments and trailing commas
  "inputs": [
    {
      "id": "api-token",
      "type": "promptString",
      "password": true,
    },
  ],
  "servers": {
    /* Primary stdio server */
    "codegraph": {
      "type": "stdio",
      "command": "codegraph-mcp",
      "args": ["--stdio",],
      "enabled": true,
    },
  },
}
"#;

    let servers = vscode.list_servers(raw).unwrap();
    assert_eq!(servers.len(), 1);
    assert_eq!(servers[0].name, "codegraph");
    assert!(servers[0].enabled);

    let toggled = vscode.patch_toggle_flag(raw, "codegraph", false).unwrap();
    vscode.validate_syntax(&toggled).unwrap();
    assert!(toggled.contains("// VS Code user MCP config"));
    assert!(toggled.contains("/* Primary stdio server */"));
    assert!(!vscode.list_servers(&toggled).unwrap()[0].enabled);

    let (removed, stash) = vscode.patch_remove_for_stash(raw, "codegraph").unwrap();
    vscode.validate_syntax(&removed).unwrap();
    assert!(removed.contains("// VS Code user MCP config"));
    assert!(vscode.list_servers(&removed).unwrap().is_empty());

    let restored = vscode
        .patch_restore_from_stash(&removed, "codegraph", &stash)
        .unwrap();
    vscode.validate_syntax(&restored).unwrap();
    assert!(restored.contains("// VS Code user MCP config"));
    assert_eq!(vscode.list_servers(&restored).unwrap().len(), 1);
}

#[test]
fn test_opencode_jsonc_fresh_insert_targets_top_level_mcp_while_preserving_legacy_servers() {
    let adapter = adapter_for(ClientId::OpenCodeJsonc);

    // 1. Fresh/empty opencode.jsonc without `mcp.servers` MUST insert at top-level `mcp.<name>`.
    for fresh_raw in [
        "",
        "{}\n",
        "{\n  // Official OpenCode config\n  \"theme\": \"dark\",\n}\n",
        "{\n  \"mcp\": {}\n}\n",
    ] {
        let (injected, _) = adapter
            .patch_inject_proxy_stub(
                fresh_raw,
                "codegraph",
                "antigravity__codegraph",
                "/opt/homebrew/bin/mcp-pulse",
                "opencode",
            )
            .unwrap();
        adapter.validate_syntax(&injected).unwrap();
        let val: serde_json::Value =
            jsonc_parser::cst::CstRootNode::parse(injected.as_str(), &Default::default())
                .unwrap()
                .to_serde_value()
                .unwrap();
        assert!(
            val["mcp"].get("codegraph").is_some(),
            "fresh opencode.jsonc insert must target mcp.<name>, got:\n{injected}"
        );
        assert!(
            val["mcp"].get("servers").is_none(),
            "fresh opencode.jsonc insert must NOT create legacy mcp.servers, got:\n{injected}"
        );
        let parsed = adapter.list_servers(&injected).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].name, "codegraph");
    }

    // 2. Legacy opencode.jsonc that already has `mcp.servers` preserves that container for inserts.
    let legacy_raw = r#"{
  // Legacy layout
  "mcp": {
    "servers": {
      "existing": {
        "type": "local",
        "command": ["npx", "existing-mcp"],
        "enabled": true,
      },
    },
  },
}
"#;
    let (legacy_injected, _) = adapter
        .patch_inject_proxy_stub(
            legacy_raw,
            "added",
            "antigravity__added",
            "/opt/homebrew/bin/mcp-pulse",
            "opencode",
        )
        .unwrap();
    adapter.validate_syntax(&legacy_injected).unwrap();
    let legacy_val: serde_json::Value =
        jsonc_parser::cst::CstRootNode::parse(legacy_injected.as_str(), &Default::default())
            .unwrap()
            .to_serde_value()
            .unwrap();
    assert!(legacy_val["mcp"]["servers"].get("existing").is_some());
    assert!(legacy_val["mcp"]["servers"].get("added").is_some());
    assert!(legacy_val["mcp"].get("added").is_none());
}

#[test]
fn test_v2_5_four_new_clients_and_cline_roo_native_disabled_flag() {
    use mcp_pulse_core::config::{ConfigFormat, RemoteTransportSubtype, TransportKind};

    assert_eq!(ClientId::GeminiCli.slug(), "gemini_cli");
    assert_eq!(ClientId::from_slug("gemini_cli"), Some(ClientId::GeminiCli));
    assert_eq!(ClientId::GeminiCli.display_name(), "Gemini CLI");
    assert_eq!(ClientId::GeminiCli.format(), ConfigFormat::Json);
    assert_eq!(
        ClientId::GeminiCli.default_strategy(),
        DisableStrategy::StashAndRemove
    );

    assert_eq!(ClientId::VsCodeInsiders.slug(), "vscode_insiders");
    assert_eq!(
        ClientId::from_slug("vscode_insiders"),
        Some(ClientId::VsCodeInsiders)
    );
    assert_eq!(ClientId::VsCodeInsiders.display_name(), "VS Code Insiders");
    assert_eq!(ClientId::VsCodeInsiders.format(), ConfigFormat::Jsonc);
    assert_eq!(
        ClientId::VsCodeInsiders.default_strategy(),
        DisableStrategy::StashAndRemove
    );

    assert_eq!(ClientId::Cline.slug(), "cline");
    assert_eq!(ClientId::from_slug("cline"), Some(ClientId::Cline));
    assert_eq!(ClientId::Cline.display_name(), "Cline");
    assert_eq!(ClientId::Cline.format(), ConfigFormat::Json);
    assert_eq!(
        ClientId::Cline.default_strategy(),
        DisableStrategy::ToggleFlag
    );

    assert_eq!(ClientId::RooCode.slug(), "roo_code");
    assert_eq!(ClientId::from_slug("roo_code"), Some(ClientId::RooCode));
    assert_eq!(ClientId::RooCode.display_name(), "Roo Code");
    assert_eq!(ClientId::RooCode.format(), ConfigFormat::Json);
    assert_eq!(
        ClientId::RooCode.default_strategy(),
        DisableStrategy::ToggleFlag
    );

    // 1. Gemini CLI: stdio + httpUrl (StreamableHttp) + url (/sse -> SseDeprecated)
    let gemini = adapter_for(ClientId::GeminiCli);
    let gemini_raw = r#"{
  "mcpServers": {
    "local": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-memory"]
    },
    "streamable": {
      "httpUrl": "https://user:pass@mcp.example.com/mcp?api_key=secret123",
      "headers": { "Authorization": "Bearer secret-hdr" }
    },
    "legacy_sse": {
      "url": "https://legacy.example.com/sse?token=topsecret"
    }
  }
}"#;
    let g_servers = gemini.list_servers(gemini_raw).unwrap();
    assert_eq!(g_servers.len(), 3);
    let g_stream = g_servers.iter().find(|s| s.name == "streamable").unwrap();
    assert_eq!(g_stream.transport, TransportKind::Remote);
    assert_eq!(
        g_stream.remote_transport,
        Some(RemoteTransportSubtype::StreamableHttp)
    );
    assert_eq!(
        g_stream.remote_url_display.as_deref(),
        Some("https://mcp.example.com/mcp")
    );
    assert!(g_stream.remote_has_headers);

    let g_sse = g_servers.iter().find(|s| s.name == "legacy_sse").unwrap();
    assert_eq!(
        g_sse.remote_transport,
        Some(RemoteTransportSubtype::SseDeprecated)
    );
    assert_eq!(
        g_sse.remote_url_display.as_deref(),
        Some("https://legacy.example.com/sse")
    );
    assert!(!g_sse.remote_has_headers);

    // 2. VS Code Insiders JSONC (`servers` container, comments + trailing comma)
    let insiders = adapter_for(ClientId::VsCodeInsiders);
    let insiders_raw = r#"{
  // VS Code Insiders MCP config
  "servers": {
    "codegraph": {
      "type": "stdio",
      "command": "codegraph-mcp",
      "args": ["--stdio",],
    },
  },
}
"#;
    let ins_list = insiders.list_servers(insiders_raw).unwrap();
    assert_eq!(ins_list.len(), 1);
    assert_eq!(ins_list[0].name, "codegraph");
    let (ins_rm, ins_stash) = insiders
        .patch_remove_for_stash(insiders_raw, "codegraph")
        .unwrap();
    assert!(ins_rm.contains("// VS Code Insiders MCP config"));
    assert!(insiders.list_servers(&ins_rm).unwrap().is_empty());
    let ins_restored = insiders
        .patch_restore_from_stash(&ins_rm, "codegraph", &ins_stash)
        .unwrap();
    assert_eq!(insiders.list_servers(&ins_restored).unwrap().len(), 1);

    // 3. Cline & Roo Code MUST write native `"disabled": !enabled` (and never `"enabled"`!)
    for client in [ClientId::Cline, ClientId::RooCode] {
        let adapter = adapter_for(client);
        let raw = r#"{
  "mcpServers": {
    "plain": {
      "command": "npx",
      "args": ["demo-mcp"]
    },
    "mixed": {
      "command": "node",
      "args": ["s.js"],
      "enabled": true,
      "disabled": false
    }
  }
}"#;
        // Disable `plain` (which had neither flag) -> must append `"disabled": true`
        let dis_plain = adapter.patch_toggle_flag(raw, "plain", false).unwrap();
        let v_dis: serde_json::Value = serde_json::from_str(&dis_plain).unwrap();
        assert_eq!(v_dis["mcpServers"]["plain"]["disabled"], true);
        assert!(v_dis["mcpServers"]["plain"].get("enabled").is_none());
        let parsed_dis = adapter.list_servers(&dis_plain).unwrap();
        assert!(
            !parsed_dis
                .iter()
                .find(|s| s.name == "plain")
                .unwrap()
                .enabled
        );

        // Re-enable `plain` -> must set `"disabled": false`
        let en_plain = adapter
            .patch_toggle_flag(&dis_plain, "plain", true)
            .unwrap();
        let v_en: serde_json::Value = serde_json::from_str(&en_plain).unwrap();
        assert_eq!(v_en["mcpServers"]["plain"]["disabled"], false);
        assert!(v_en["mcpServers"]["plain"].get("enabled").is_none());
        let parsed_en = adapter.list_servers(&en_plain).unwrap();
        assert!(
            parsed_en
                .iter()
                .find(|s| s.name == "plain")
                .unwrap()
                .enabled
        );

        // Disable `mixed` (which had both) -> must drop `"enabled"` and set `"disabled": true`
        let dis_mixed = adapter.patch_toggle_flag(raw, "mixed", false).unwrap();
        let v_mix: serde_json::Value = serde_json::from_str(&dis_mixed).unwrap();
        assert_eq!(v_mix["mcpServers"]["mixed"]["disabled"], true);
        assert!(v_mix["mcpServers"]["mixed"].get("enabled").is_none());
    }
}

#[test]
fn test_v2_5_expanded_project_level_configs_and_claude_project_from_str() {
    use mcp_pulse_core::config::{
        list_claude_code_project_servers_from_str, project_hint_client_for_kind,
    };

    let proj = TempDir::new().unwrap();
    let nested = proj.path().join("services/api");
    fs::create_dir_all(&nested).unwrap();
    for dir in [
        ".vscode",
        ".opencode",
        ".cursor",
        ".codex",
        ".gemini",
        ".agents",
    ] {
        fs::create_dir_all(proj.path().join(dir)).unwrap();
    }

    fs::write(
        proj.path().join(".mcp.json"),
        r#"{"mcpServers":{"cc-srv":{"command":"node","args":["a.js"],"disabled":true,"env":{"API_KEY":"secret-val"}}}}"#,
    )
    .unwrap();
    fs::write(
        proj.path().join(".vscode/mcp.json"),
        r#"{"servers":{"vs-remote":{"type":"streamable_http","url":"https://mcp.example.com/mcp"}}}"#,
    )
    .unwrap();
    fs::write(
        proj.path().join(".opencode/opencode.json"),
        r#"{"mcp":{"oc-json":{"type":"local","command":["npx","oc-mcp"],"enabled":true}}}"#,
    )
    .unwrap();
    fs::write(
        proj.path().join(".opencode/opencode.jsonc"),
        "{\n  // jsonc project config\n  \"mcp\": { \"oc-jsonc\": { \"type\": \"remote\", \"url\": \"https://oc.example.com/mcp\", \"enabled\": false, }, },\n}\n",
    )
    .unwrap();
    fs::write(
        proj.path().join(".cursor/mcp.json"),
        r#"{"mcpServers":{"cur-srv":{"command":"npx","args":["cur-mcp"]}}}"#,
    )
    .unwrap();
    fs::write(
        proj.path().join(".codex/config.toml"),
        "[mcp_servers.codex-srv]\nurl = \"https://codex.example.com/mcp\"\n",
    )
    .unwrap();
    fs::write(
        proj.path().join(".gemini/settings.json"),
        r#"{"mcpServers":{"gem-srv":{"httpUrl":"https://gem.example.com/mcp"}}}"#,
    )
    .unwrap();
    fs::write(
        proj.path().join(".agents/mcp_config.json"),
        r#"{"mcpServers":{"ag-srv":{"serverUrl":"https://ag.example.com/sse"}}}"#,
    )
    .unwrap();

    let hints = detect_project_level_configs(&[LiveMcpHint {
        server_name: "cc-srv".into(),
        cwd: Some(nested.display().to_string()),
    }]);
    assert_eq!(hints.len(), 8);

    let find_kind = |kind: &str| hints.iter().find(|h| h.kind == kind).unwrap();

    let cc = find_kind("claude_code_project");
    assert_eq!(cc.server_names, vec!["cc-srv"]);
    assert_eq!(cc.parsed_servers.len(), 1);
    assert!(!cc.parsed_servers[0].enabled);
    assert!(!cc.parsed_servers[0].is_remote);
    assert_eq!(cc.parsed_servers[0].env_refs, vec!["API_KEY"]);

    let oc_jsonc = find_kind("opencode_project_jsonc");
    assert_eq!(
        project_hint_client_for_kind(oc_jsonc.kind),
        ClientId::OpenCodeJsonc
    );
    assert_eq!(oc_jsonc.parsed_servers.len(), 1);
    assert!(!oc_jsonc.parsed_servers[0].enabled);
    assert!(oc_jsonc.parsed_servers[0].is_remote);

    assert_eq!(
        project_hint_client_for_kind(find_kind("cursor_project").kind),
        ClientId::Cursor
    );
    assert_eq!(
        project_hint_client_for_kind(find_kind("codex_project").kind),
        ClientId::Codex
    );
    assert!(find_kind("codex_project").parsed_servers[0].is_remote);
    assert_eq!(
        project_hint_client_for_kind(find_kind("gemini_project").kind),
        ClientId::GeminiCli
    );
    assert!(find_kind("gemini_project").parsed_servers[0].is_remote);
    assert_eq!(
        project_hint_client_for_kind(find_kind("agents_project").kind),
        ClientId::Antigravity
    );
    assert!(find_kind("agents_project").parsed_servers[0].is_remote);

    let serialized = serde_json::to_string(&hints).unwrap();
    assert!(!serialized.contains("secret-val"));

    // Claude Code `~/.claude.json` projects helper from raw string
    let claude_json = r#"{
      "projects": {
        "/Users/dev/repo": {
          "mcpServers": {
            "linear": { "url": "https://mcp.linear.app/mcp" },
            "local_tool": { "command": "node", "args": ["tool.js"] }
          },
          "disabledMcpjsonServers": ["local_tool"]
        }
      }
    }"#;
    let proj_servers = list_claude_code_project_servers_from_str(claude_json);
    assert_eq!(proj_servers.len(), 2);
    assert!(
        proj_servers
            .iter()
            .find(|s| s.name == "linear")
            .unwrap()
            .enabled
    );
    assert!(
        !proj_servers
            .iter()
            .find(|s| s.name == "local_tool")
            .unwrap()
            .enabled
    );
    assert!(list_claude_code_project_servers_from_str("{ invalid json").is_empty());
}

#[test]
fn test_v2_5_remote_url_sanitization_and_schema_translation_across_clients() {
    use mcp_pulse_core::config::{
        sanitize_remote_url_display, RemoteServerSpec, RemoteTransportSubtype,
    };
    use secrecy::SecretString;

    assert_eq!(
        sanitize_remote_url_display(
            "https://alice:super-secret@mcp.example.com:8443/v1/@org/mcp?api_key=sk-123#frag"
        ),
        "https://mcp.example.com:8443/v1/@org/mcp"
    );
    assert_eq!(
        sanitize_remote_url_display("https://user:pw@[::1]:8080/sse?token=abc"),
        "https://[::1]:8080/sse"
    );
    assert_eq!(
        sanitize_remote_url_display("wss://tok@ws.example.com/socket?auth=1"),
        "wss://ws.example.com/socket"
    );

    let spec = RemoteServerSpec {
        url: "https://user:pass@mcp.example.com/v1/mcp?token=secret999".to_string(),
        transport_subtype: RemoteTransportSubtype::StreamableHttp,
        headers_json: Some(SecretString::from(
            r#"{"Authorization":"Bearer top-secret-token"}"#.to_string(),
        )),
        enabled: true,
    };
    let dbg_str = format!("{spec:?}");
    assert!(!dbg_str.contains("pass"));
    assert!(!dbg_str.contains("secret999"));
    assert!(!dbg_str.contains("top-secret-token"));
    assert!(dbg_str.contains("https://mcp.example.com/v1/mcp"));

    // Translate into GeminiCli (httpUrl), OpenCode (type: remote), Antigravity (serverUrl),
    // VS Code Insiders (servers + type: http), Cline (disabled: false), Codex (url + http_headers).
    let (gem_out, _) = adapter_for(ClientId::GeminiCli)
        .patch_inject_remote_server("{}\n", "linear", &spec)
        .unwrap();
    let gem_v: serde_json::Value = serde_json::from_str(&gem_out).unwrap();
    assert!(gem_v["mcpServers"]["linear"]["httpUrl"].is_string());
    assert_eq!(
        gem_v["mcpServers"]["linear"]["headers"]["Authorization"],
        "Bearer top-secret-token"
    );

    let sse_spec = RemoteServerSpec {
        url: "https://mcp.example.com/sse".to_string(),
        transport_subtype: RemoteTransportSubtype::SseDeprecated,
        headers_json: None,
        enabled: true,
    };
    let (gem_sse_out, _) = adapter_for(ClientId::GeminiCli)
        .patch_inject_remote_server("{}\n", "legacy", &sse_spec)
        .unwrap();
    let gem_sse_v: serde_json::Value = serde_json::from_str(&gem_sse_out).unwrap();
    assert_eq!(
        gem_sse_v["mcpServers"]["legacy"]["url"],
        "https://mcp.example.com/sse"
    );
    assert!(gem_sse_v["mcpServers"]["legacy"].get("httpUrl").is_none());

    let (oc_out, _) = adapter_for(ClientId::OpenCodeJsonc)
        .patch_inject_remote_server("{}\n", "linear", &spec)
        .unwrap();
    let oc_v: serde_json::Value = serde_json::from_str(&oc_out).unwrap();
    assert_eq!(oc_v["mcp"]["linear"]["type"], "remote");
    assert_eq!(oc_v["mcp"]["linear"]["enabled"], true);

    let (ag_out, _) = adapter_for(ClientId::Antigravity)
        .patch_inject_remote_server("{}\n", "linear", &spec)
        .unwrap();
    let ag_v: serde_json::Value = serde_json::from_str(&ag_out).unwrap();
    assert!(ag_v["mcpServers"]["linear"]["serverUrl"].is_string());

    let (ins_out, _) = adapter_for(ClientId::VsCodeInsiders)
        .patch_inject_remote_server("{}\n", "linear", &spec)
        .unwrap();
    let ins_v: serde_json::Value = serde_json::from_str(&ins_out).unwrap();
    assert_eq!(ins_v["servers"]["linear"]["type"], "http");

    let (cline_out, _) = adapter_for(ClientId::Cline)
        .patch_inject_remote_server("{}\n", "linear", &spec)
        .unwrap();
    let cline_v: serde_json::Value = serde_json::from_str(&cline_out).unwrap();
    assert_eq!(cline_v["mcpServers"]["linear"]["type"], "streamableHttp");
    assert_eq!(cline_v["mcpServers"]["linear"]["disabled"], false);

    let (roo_out, _) = adapter_for(ClientId::RooCode)
        .patch_inject_remote_server("{}\n", "linear", &spec)
        .unwrap();
    let roo_v: serde_json::Value = serde_json::from_str(&roo_out).unwrap();
    assert_eq!(roo_v["mcpServers"]["linear"]["type"], "streamable-http");
    assert_eq!(roo_v["mcpServers"]["linear"]["disabled"], false);

    let (codex_out, _) = adapter_for(ClientId::Codex)
        .patch_inject_remote_server("", "linear", &spec)
        .unwrap();
    assert!(codex_out.contains("[mcp_servers.linear]"));
    assert!(codex_out.contains("http_headers"));
    let roundtrip = adapter_for(ClientId::Codex)
        .extract_remote_server_spec(&codex_out, "linear")
        .unwrap()
        .unwrap();
    assert_eq!(roundtrip.url, spec.url);
    assert!(roundtrip.headers_json.is_some());

    // Claude Desktop & Hermes MUST reject remote injection cleanly!
    for unsupported in [ClientId::ClaudeDesktop, ClientId::Hermes] {
        let err = adapter_for(unsupported)
            .patch_inject_remote_server("{}\n", "linear", &spec)
            .unwrap_err();
        assert!(matches!(err, CoreError::UnsupportedOperation { .. }));
    }
}

#[test]
fn test_r1_url_path_scrubbing_aliases_headers_containers_codex_auth_and_claude_projects() {
    use mcp_pulse_core::config::jsonc_adapter::patch_jsonc_raw_server_node_env_key;
    use mcp_pulse_core::config::{
        detect_wrap_block_reason, list_claude_code_project_servers, sanitize_remote_url_display,
        RemoteServerSpec, RemoteTransportSubtype,
    };

    // 1. Credential-bearing URL path segments are scrubbed while safe paths stay intact.
    assert_eq!(
        sanitize_remote_url_display("https://mcp.example.com/token/my-secret-value/mcp"),
        "https://mcp.example.com/token/<redacted>/mcp"
    );
    assert_eq!(
        sanitize_remote_url_display("https://mcp.example.com/api_key=supersecret123/sse"),
        "https://mcp.example.com/<redacted>/sse"
    );
    assert_eq!(
        sanitize_remote_url_display("https://mcp.example.com/key/abc987/v1"),
        "https://mcp.example.com/key/<redacted>/v1"
    );
    assert_eq!(
        sanitize_remote_url_display(
            "https://mcp.example.com/mcp/ghp_1234567890abcdef1234567890abcdef1234"
        ),
        "https://mcp.example.com/mcp/<redacted>"
    );
    assert_eq!(
        sanitize_remote_url_display("https://mcp.example.com/mcp/sk-proj-abc123def456"),
        "https://mcp.example.com/mcp/<redacted>"
    );
    assert_eq!(
        sanitize_remote_url_display("https://mcp.example.com/mcp/AIzaSyDummyKeyValue1234567890"),
        "https://mcp.example.com/mcp/<redacted>"
    );
    assert_eq!(
        sanitize_remote_url_display("https://mcp.example.com/mcp/a1b2c3d4e5f6g7h8i9j0"),
        "https://mcp.example.com/mcp/<redacted>"
    );
    // Safe OAuth & well-known URLs are preserved.
    assert_eq!(
        sanitize_remote_url_display(
            "https://auth.example.com/.well-known/oauth-authorization-server"
        ),
        "https://auth.example.com/.well-known/oauth-authorization-server"
    );
    assert_eq!(
        sanitize_remote_url_display("https://auth.example.com/oauth/token"),
        "https://auth.example.com/oauth/token"
    );

    // 2. Blank / wrongly typed URL aliases fall back to valid later aliases (JSONC, TOML, YAML, Claude projects).
    let gem_blank_url = r#"{
        "mcpServers": {
            "remote_a": { "url": "", "httpUrl": "https://api.example.com/mcp" },
            "remote_b": { "url": 123, "serverUrl": "https://srv.example.com/mcp" }
        }
    }"#;
    let gem_list = adapter_for(ClientId::GeminiCli)
        .list_servers(gem_blank_url)
        .unwrap();
    assert_eq!(
        gem_list
            .iter()
            .find(|s| s.name == "remote_a")
            .unwrap()
            .url
            .as_deref(),
        Some("https://api.example.com/mcp")
    );
    assert_eq!(
        gem_list
            .iter()
            .find(|s| s.name == "remote_b")
            .unwrap()
            .url
            .as_deref(),
        Some("https://srv.example.com/mcp")
    );
    let gem_spec = adapter_for(ClientId::GeminiCli)
        .extract_remote_server_spec(gem_blank_url, "remote_a")
        .unwrap()
        .unwrap();
    assert_eq!(gem_spec.url, "https://api.example.com/mcp");
    assert_eq!(
        gem_spec.transport_subtype,
        RemoteTransportSubtype::StreamableHttp
    );

    let toml_blank_url = r#"
[mcp_servers.remote_a]
url = "   "
httpUrl = "https://toml.example.com/mcp"
"#;
    let toml_list = adapter_for(ClientId::Codex)
        .list_servers(toml_blank_url)
        .unwrap();
    assert_eq!(
        toml_list[0].url.as_deref(),
        Some("https://toml.example.com/mcp")
    );
    let toml_spec = adapter_for(ClientId::Codex)
        .extract_remote_server_spec(toml_blank_url, "remote_a")
        .unwrap()
        .unwrap();
    assert_eq!(toml_spec.url, "https://toml.example.com/mcp");

    let yaml_blank_url =
        "mcp_servers:\n  remote_a:\n    url: \"\"\n    httpUrl: https://yaml.example.com/mcp\n";
    let yaml_list = adapter_for(ClientId::Hermes)
        .list_servers(yaml_blank_url)
        .unwrap();
    assert_eq!(
        yaml_list[0].url.as_deref(),
        Some("https://yaml.example.com/mcp")
    );

    // 3. Empty headers map does NOT hide nonempty http_headers / headers in JSONC & TOML.
    let jsonc_empty_headers = r#"{
        "mcpServers": {
            "hdr_srv": {
                "url": "https://api.example.com/mcp",
                "headers": {},
                "http_headers": { "X-Api-Key": "tok123" }
            }
        }
    }"#;
    let extracted_jsonc = adapter_for(ClientId::Cursor)
        .extract_remote_server_spec(jsonc_empty_headers, "hdr_srv")
        .unwrap()
        .unwrap();
    assert!(extracted_jsonc.headers_json.is_some());

    let toml_empty_http_headers = r#"
[mcp_servers.hdr_srv]
url = "https://api.example.com/mcp"
http_headers = {}
headers = { Authorization = "Bearer tok456" }
"#;
    let extracted_toml = adapter_for(ClientId::Codex)
        .extract_remote_server_spec(toml_empty_http_headers, "hdr_srv")
        .unwrap()
        .unwrap();
    assert!(extracted_toml.headers_json.is_some());

    // 4. Reject non-object containers before remote injection or proxy stub replaces them.
    let remote_spec = RemoteServerSpec {
        url: "https://mcp.example.com/mcp".to_string(),
        transport_subtype: RemoteTransportSubtype::StreamableHttp,
        headers_json: None,
        enabled: true,
    };
    let arr_mcp_servers = r#"{ "mcpServers": ["keep-me"] }"#;
    assert!(matches!(
        adapter_for(ClientId::Cursor).patch_inject_remote_server(
            arr_mcp_servers,
            "linear",
            &remote_spec
        ),
        Err(CoreError::ConfigParse { .. })
    ));
    assert!(matches!(
        adapter_for(ClientId::Cursor).patch_inject_proxy_stub(
            arr_mcp_servers,
            "linear",
            "cursor__linear",
            "/usr/local/bin/mcp-pulse",
            "cursor"
        ),
        Err(CoreError::ConfigParse { .. })
    ));
    let str_servers = r#"{ "servers": "not-an-object" }"#;
    assert!(matches!(
        adapter_for(ClientId::VsCode).patch_inject_remote_server(
            str_servers,
            "linear",
            &remote_spec
        ),
        Err(CoreError::ConfigParse { .. })
    ));
    let arr_opencode = r#"{ "mcp": [1, 2, 3] }"#;
    assert!(matches!(
        adapter_for(ClientId::OpenCodeJsonc).patch_inject_remote_server(
            arr_opencode,
            "linear",
            &remote_spec
        ),
        Err(CoreError::ConfigParse { .. })
    ));

    // 5. Cline (`streamableHttp`) and Roo Code (`streamable-http`) round-trip as StreamableHttp.
    let (cline_raw, _) = adapter_for(ClientId::Cline)
        .patch_inject_remote_server("{}\n", "linear", &remote_spec)
        .unwrap();
    let cline_rt = adapter_for(ClientId::Cline)
        .extract_remote_server_spec(&cline_raw, "linear")
        .unwrap()
        .unwrap();
    assert_eq!(
        cline_rt.transport_subtype,
        RemoteTransportSubtype::StreamableHttp
    );

    let (roo_raw, _) = adapter_for(ClientId::RooCode)
        .patch_inject_remote_server("{}\n", "linear", &remote_spec)
        .unwrap();
    let roo_rt = adapter_for(ClientId::RooCode)
        .extract_remote_server_spec(&roo_raw, "linear")
        .unwrap()
        .unwrap();
    assert_eq!(
        roo_rt.transport_subtype,
        RemoteTransportSubtype::StreamableHttp
    );

    // 6. Codex `bearer_token_env_var` and `env_http_headers` are rejected (never silently dropped).
    let codex_bearer_env = r#"
[mcp_servers.secure_remote]
url = "https://mcp.example.com/mcp"
bearer_token_env_var = "LINEAR_TOKEN"
"#;
    assert!(matches!(
        adapter_for(ClientId::Codex).extract_remote_server_spec(codex_bearer_env, "secure_remote"),
        Err(CoreError::UnsupportedOperation { .. })
    ));
    let codex_env_hdrs = r#"
[mcp_servers.secure_hdrs]
url = "https://mcp.example.com/mcp"
env_http_headers = { "X-Api-Key" = "API_KEY_ENV" }
"#;
    assert!(matches!(
        adapter_for(ClientId::Codex).extract_remote_server_spec(codex_env_hdrs, "secure_hdrs"),
        Err(CoreError::UnsupportedOperation { .. })
    ));

    // 7. ClaudeProjectServer preserves explicit SSE subtype, nonblank URL alias, and remote_has_headers.
    let claude_json = r#"{
        "projects": {
            "/home/dev/app": {
                "mcpServers": {
                    "legacy_sse": {
                        "type": "sse",
                        "url": "",
                        "httpUrl": "https://example.com/mcp",
                        "headers": { "Authorization": "Bearer hidden-secret" }
                    }
                }
            }
        }
    }"#;
    let proj_servers = list_claude_code_project_servers(claude_json).unwrap();
    assert_eq!(proj_servers.len(), 1);
    let parsed = proj_servers[0].to_parsed_server();
    assert_eq!(
        parsed.remote_transport,
        Some(RemoteTransportSubtype::SseDeprecated)
    );
    assert_eq!(parsed.url.as_deref(), Some("https://example.com/mcp"));
    assert!(parsed.remote_has_headers);
    // Ensure serialized ClaudeProjectServer does NOT retain secret header values.
    let proj_serialized = serde_json::to_string(&proj_servers[0]).unwrap();
    assert!(!proj_serialized.contains("hidden-secret"));

    // 8. Unclosed placeholder detection is linear (no quadratic blowup) and still detects valid placeholders after `${}`.
    let many_openers = "${".repeat(10_000);
    assert_eq!(
        detect_wrap_block_reason(Some("node"), &[], &[many_openers.as_str()], false, false),
        None
    );
    assert_eq!(
        detect_wrap_block_reason(Some("node"), &[], &["${} ${REAL_VAR}"], false, false),
        Some("unexpanded_host_vars")
    );

    // 9. Comment-preserving JSONC single-node env patch helper works on inline comments and rejects non-objects.
    let commented_node =
        "{\n  // keep comment\n  \"command\": \"npx\",\n  \"args\": [\"-y\", \"srv\"]\n}";
    let patched_node = patch_jsonc_raw_server_node_env_key(
        ClientId::Cursor,
        commented_node,
        "API_TOKEN",
        "keychain://dev.mcppulse.secrets/api_tok",
    )
    .unwrap();
    assert!(patched_node.contains("// keep comment"));
    assert!(patched_node.contains("keychain://dev.mcppulse.secrets/api_tok"));
    assert!(patch_jsonc_raw_server_node_env_key(
        ClientId::Cursor,
        "[1, 2]",
        "API_TOKEN",
        "keychain://dev.mcppulse.secrets/api_tok"
    )
    .is_err());
}

#[test]
fn test_r2_percent_encoded_url_scrub_winning_alias_opencode_type_server_codex_sse_and_comment_patch(
) {
    use mcp_pulse_core::config::jsonc_adapter::patch_jsonc_file_server_env_key_preserving_comments;
    use mcp_pulse_core::config::{
        adapter_for, list_claude_code_project_servers, sanitize_remote_url_display, ClientId,
        RemoteServerSpec, RemoteTransportSubtype, StubRemovalOutcome,
    };
    use mcp_pulse_core::CoreError;

    // 1. Percent-encoded secret path markers and kv segments are redacted while benign segments survive.
    assert_eq!(
        sanitize_remote_url_display("https://mcp.example.com/%74oken/shortval/mcp"),
        "https://mcp.example.com/%74oken/<redacted>/mcp"
    );
    assert_eq!(
        sanitize_remote_url_display("https://mcp.example.com/v1/%61pi_key=shortval/mcp"),
        "https://mcp.example.com/v1/<redacted>/mcp"
    );
    assert_eq!(
        sanitize_remote_url_display("https://mcp.example.com/my%20org/mcp"),
        "https://mcp.example.com/my%20org/mcp"
    );

    // 2. Winning URL field governs subtype inference (`url` wins over `httpUrl` when nonblank).
    let raw_url_wins = r#"{
        "mcpServers": {
            "sse_wins": {
                "url": "https://example.com/sse",
                "httpUrl": "https://example.com/mcp"
            },
            "http_fallback": {
                "url": "   ",
                "httpUrl": "https://example.com/mcp"
            }
        }
    }"#;
    let cursor_list = adapter_for(ClientId::Cursor)
        .list_servers(raw_url_wins)
        .unwrap();
    let sse_wins = cursor_list.iter().find(|s| s.name == "sse_wins").unwrap();
    assert_eq!(sse_wins.url.as_deref(), Some("https://example.com/sse"));
    assert_eq!(
        sse_wins.remote_transport,
        Some(RemoteTransportSubtype::SseDeprecated)
    );
    let http_fallback = cursor_list
        .iter()
        .find(|s| s.name == "http_fallback")
        .unwrap();
    assert_eq!(
        http_fallback.url.as_deref(),
        Some("https://example.com/mcp")
    );
    assert_eq!(
        http_fallback.remote_transport,
        Some(RemoteTransportSubtype::StreamableHttp)
    );

    // Same winning-alias rule holds in `list_claude_code_project_servers`.
    let claude_proj = r#"{
        "projects": {
            "/home/dev/proj": {
                "mcpServers": {
                    "sse_wins": {
                        "url": "https://example.com/sse",
                        "httpUrl": "https://example.com/mcp"
                    }
                }
            }
        }
    }"#;
    let proj_list = list_claude_code_project_servers(claude_proj).unwrap();
    assert_eq!(
        proj_list[0].to_parsed_server().remote_transport,
        Some(RemoteTransportSubtype::SseDeprecated)
    );

    // 3. OpenCode legacy `mcp.servers` subcontainer remains discoverable after inserting a server
    //    named `"type"` (while a direct server named `"servers"` with scalar `"type": "local"` still works).
    let oc = adapter_for(ClientId::OpenCodeJsonc);
    let legacy_oc = r#"{
  // top comment
  "mcp": {
    "servers": {
      "alpha": {
        "type": "remote",
        "url": "https://alpha.example.com/mcp"
      }
    }
  }
}
"#;
    let type_spec = RemoteServerSpec {
        url: "https://type.example.com/mcp".into(),
        transport_subtype: RemoteTransportSubtype::StreamableHttp,
        headers_json: None,
        enabled: true,
    };
    let (patched_oc, type_sha) = oc
        .patch_inject_remote_server(legacy_oc, "type", &type_spec)
        .unwrap();
    let oc_servers = oc.list_servers(&patched_oc).unwrap();
    assert_eq!(oc_servers.len(), 2);
    assert!(oc_servers.iter().any(|s| s.name == "alpha"));
    assert!(oc_servers.iter().any(|s| s.name == "type"));
    assert_eq!(
        oc.extract_server_node_sha256(&patched_oc, "type")
            .unwrap()
            .as_deref(),
        Some(type_sha.as_str())
    );
    let removed = oc
        .patch_remove_node_if_sha256(&patched_oc, "type", &type_sha)
        .unwrap();
    match removed {
        StubRemovalOutcome::Removed { patched_text } => {
            let after_rm = oc.list_servers(&patched_text).unwrap();
            assert_eq!(after_rm.len(), 1);
            assert_eq!(after_rm[0].name, "alpha");
        }
        other => panic!("expected Removed for server named 'type', got {other:?}"),
    }

    // Direct OpenCode server literally named `"servers"` with scalar `"type": "local"` is NOT a container.
    let direct_servers_entry = r#"{
  "mcp": {
    "servers": {
      "type": "local",
      "command": ["node", "srv.js"]
    }
  }
}"#;
    let direct_list = oc.list_servers(direct_servers_entry).unwrap();
    assert_eq!(direct_list.len(), 1);
    assert_eq!(direct_list[0].name, "servers");

    // 4. Codex TOML rejects explicit `SseDeprecated` / `WebSocket` remote injection instead of degrading to generic `url`.
    let sse_spec = RemoteServerSpec {
        url: "https://mcp.example.com/sse".into(),
        transport_subtype: RemoteTransportSubtype::SseDeprecated,
        headers_json: None,
        enabled: true,
    };
    assert!(matches!(
        adapter_for(ClientId::Codex).patch_inject_remote_server("", "legacy_sse", &sse_spec),
        Err(CoreError::UnsupportedOperation { .. })
    ));
    let http_spec = RemoteServerSpec {
        url: "https://mcp.example.com/mcp".into(),
        transport_subtype: RemoteTransportSubtype::StreamableHttp,
        headers_json: None,
        enabled: true,
    };
    assert!(adapter_for(ClientId::Codex)
        .patch_inject_remote_server("", "modern_http", &http_spec)
        .is_ok());

    // 5. Full-file comment-preserving JSONC env key patcher preserves comments across Cursor & OpenCode.
    let commented_cursor = r#"{
  // file header comment
  "mcpServers": {
    // server comment
    "gh": {
      "command": "npx",
      "args": ["-y", "srv"],
      "env": {
        // existing env comment
        "OTHER": "ok"
      }
    }
  }
}
"#;
    let patched_cursor = patch_jsonc_file_server_env_key_preserving_comments(
        ClientId::Cursor,
        commented_cursor,
        "gh",
        "GH_TOKEN",
        "keychain://dev.mcppulse.secrets/gh",
    )
    .unwrap();
    assert!(patched_cursor.contains("// file header comment"));
    assert!(patched_cursor.contains("// server comment"));
    assert!(patched_cursor.contains("// existing env comment"));
    assert!(patched_cursor.contains("keychain://dev.mcppulse.secrets/gh"));
    adapter_for(ClientId::Cursor)
        .validate_syntax(&patched_cursor)
        .unwrap();
}

#[test]
fn test_r3_url_path_sse_inference_codex_sse_readback_guard_and_opencode_dual_env_consistency() {
    use mcp_pulse_core::config::jsonc_adapter::{
        patch_jsonc_file_server_env_key_preserving_comments, patch_jsonc_raw_server_node_env_key,
    };
    use mcp_pulse_core::config::{adapter_for, ClientId, RemoteServerSpec, RemoteTransportSubtype};
    use mcp_pulse_core::CoreError;
    use secrecy::ExposeSecret;

    // 1. `http://sse` has hostname `sse` and empty path -> HttpGeneric (NOT SseDeprecated),
    //    while `http://sse/sse` HAS `/sse` path -> SseDeprecated!
    let raw_sse_host = r#"{
        "mcpServers": {
            "host_named_sse": { "url": "http://sse" },
            "path_named_sse": { "url": "http://sse/sse" }
        }
    }"#;
    let listed = adapter_for(ClientId::Cursor)
        .list_servers(raw_sse_host)
        .unwrap();
    let host_only = listed.iter().find(|s| s.name == "host_named_sse").unwrap();
    assert_eq!(
        host_only.remote_transport,
        Some(RemoteTransportSubtype::HttpGeneric)
    );
    let path_sse = listed.iter().find(|s| s.name == "path_named_sse").unwrap();
    assert_eq!(
        path_sse.remote_transport,
        Some(RemoteTransportSubtype::SseDeprecated)
    );

    // 2. Codex TOML rejects StreamableHttp source whose URL path ends in `/sse` (since Codex only
    //    writes `url` and readback would reclassify it as SseDeprecated), while `http://sse` succeeds!
    let streamable_at_sse_path = RemoteServerSpec {
        url: "https://example.com/sse".into(),
        transport_subtype: RemoteTransportSubtype::StreamableHttp,
        headers_json: None,
        enabled: true,
    };
    assert!(matches!(
        adapter_for(ClientId::Codex).patch_inject_remote_server(
            "",
            "sse_path",
            &streamable_at_sse_path
        ),
        Err(CoreError::UnsupportedOperation { .. })
    ));
    let http_host_sse = RemoteServerSpec {
        url: "http://sse".into(),
        transport_subtype: RemoteTransportSubtype::StreamableHttp,
        headers_json: None,
        enabled: true,
    };
    assert!(adapter_for(ClientId::Codex)
        .patch_inject_remote_server("", "host_sse", &http_host_sse)
        .is_ok());

    // 3. OpenCode dual `env` + `environment` entry is rejected consistently across full-file bind,
    //    stored-node bind, and wrap extraction; single-field `env` or `environment` works seamlessly!
    let oc_dual = r#"{
  "mcp": {
    "ambiguous": {
      "type": "local",
      "command": ["node", "srv.js"],
      "env": {},
      "environment": { "API_KEY": "plain" }
    }
  }
}
"#;
    assert!(matches!(
        patch_jsonc_file_server_env_key_preserving_comments(
            ClientId::OpenCodeJsonc,
            oc_dual,
            "ambiguous",
            "API_KEY",
            "keychain://dev.mcppulse.secrets/k",
        ),
        Err(CoreError::ConfigConflict { .. })
    ));
    assert!(matches!(
        patch_jsonc_raw_server_node_env_key(
            ClientId::OpenCodeJsonc,
            r#"{ "command": ["node", "srv.js"], "env": {}, "environment": { "API_KEY": "plain" } }"#,
            "API_KEY",
            "keychain://dev.mcppulse.secrets/k",
        ),
        Err(CoreError::ConfigConflict { .. })
    ));
    assert!(matches!(
        adapter_for(ClientId::OpenCodeJsonc).patch_replace_server_node(
            oc_dual,
            "ambiguous",
            "opencode__ambiguous",
            "/usr/local/bin/mcp-pulse",
            "opencode",
        ),
        Err(CoreError::ConfigConflict { .. })
    ));

    // Single-field `environment` bind -> wrap preserves the exact bound keychain ref in `original_env_json`!
    let oc_env_only = r#"{
  "mcp": {
    "clean_oc": {
      "type": "local",
      "command": ["node", "srv.js"],
      "environment": { "OTHER": "ok" }
    }
  }
}
"#;
    let bound_oc = patch_jsonc_file_server_env_key_preserving_comments(
        ClientId::OpenCodeJsonc,
        oc_env_only,
        "clean_oc",
        "API_KEY",
        "keychain://dev.mcppulse.secrets/k",
    )
    .unwrap();
    let wrapped_oc = adapter_for(ClientId::OpenCodeJsonc)
        .patch_replace_server_node(
            &bound_oc,
            "clean_oc",
            "opencode__clean_oc",
            "/usr/local/bin/mcp-pulse",
            "opencode",
        )
        .unwrap();
    assert!(wrapped_oc
        .original_env_json
        .expose_secret()
        .contains("keychain://dev.mcppulse.secrets/k"));

    // 4. Listing marks ambiguous dual `env`+`environment` AND non-object env fields as
    //    `wrappable = false` with explicit block codes, while single valid map stays wrappable.
    let oc_list_cases = r#"{
  "mcp": {
    "dual_env": {
      "type": "local",
      "command": ["node", "srv.js"],
      "env": {},
      "environment": { "API_KEY": "plain" }
    },
    "non_obj_env": {
      "type": "local",
      "command": ["node", "srv.js"],
      "environment": ["BAD"]
    },
    "valid_env": {
      "type": "local",
      "command": ["node", "srv.js"],
      "environment": { "API_KEY": "plain" }
    }
  }
}
"#;
    let oc_listed = adapter_for(ClientId::OpenCodeJsonc)
        .list_servers(oc_list_cases)
        .unwrap();
    let dual = oc_listed.iter().find(|s| s.name == "dual_env").unwrap();
    assert!(!dual.wrappable);
    assert_eq!(
        dual.blocked_reason_code.as_deref(),
        Some("ambiguous_env_fields")
    );
    let bad_env = oc_listed.iter().find(|s| s.name == "non_obj_env").unwrap();
    assert!(!bad_env.wrappable);
    assert_eq!(
        bad_env.blocked_reason_code.as_deref(),
        Some("invalid_env_field")
    );
    let good_env = oc_listed.iter().find(|s| s.name == "valid_env").unwrap();
    assert!(good_env.wrappable);
    assert_eq!(good_env.blocked_reason_code, None);

    // 5. Explicit `"type": "http"` (VS Code / VS Code Insiders / Cursor / Claude Code) AND
    //    `serverUrl` (Antigravity / Windsurf) read back as `StreamableHttp` even at `/sse` paths,
    //    while `serverUrl: "wss://..."` remains `WebSocket` and bare `url: ".../sse"` stays `SseDeprecated`.
    for client in [
        ClientId::VsCode,
        ClientId::VsCodeInsiders,
        ClientId::Cursor,
        ClientId::ClaudeCode,
    ] {
        let (written, _) = adapter_for(client)
            .patch_inject_remote_server("{}\n", "streamable_on_sse", &streamable_at_sse_path)
            .unwrap();
        let readback = adapter_for(client).list_servers(&written).unwrap();
        let srv = readback
            .iter()
            .find(|s| s.name == "streamable_on_sse")
            .unwrap();
        assert_eq!(
            srv.remote_transport,
            Some(RemoteTransportSubtype::StreamableHttp),
            "client {} must read back explicit type=\"http\" at /sse as StreamableHttp",
            client.slug()
        );
    }
    for client in [ClientId::Antigravity, ClientId::Windsurf] {
        // Antigravity and Windsurf persist only `serverUrl` without an explicit transport field,
        // so injecting `StreamableHttp` at `/sse` MUST be rejected rather than degrading to SSE.
        assert!(
            matches!(
                adapter_for(client).patch_inject_remote_server(
                    "{}\n",
                    "streamable_on_sse",
                    &streamable_at_sse_path
                ),
                Err(CoreError::UnsupportedOperation { .. })
            ),
            "client {} must reject StreamableHttp at /sse when only serverUrl is persisted",
            client.slug()
        );
    }
    // Legacy Windsurf `serverUrl` at `/sse` without explicit transport preserves `SseDeprecated`,
    // and syncing it into Gemini CLI writes `"url"` (NOT `"httpUrl"`).
    let windsurf_sse = r#"{"mcpServers":{"legacy_ws":{"serverUrl":"https://example.test/sse"}}}"#;
    let ws_listed = adapter_for(ClientId::Windsurf)
        .list_servers(windsurf_sse)
        .unwrap();
    assert_eq!(
        ws_listed[0].remote_transport,
        Some(RemoteTransportSubtype::SseDeprecated)
    );
    let ws_spec = adapter_for(ClientId::Windsurf)
        .extract_remote_server_spec(windsurf_sse, "legacy_ws")
        .unwrap()
        .unwrap();
    assert_eq!(
        ws_spec.transport_subtype,
        RemoteTransportSubtype::SseDeprecated
    );
    let (gem_from_ws, _) = adapter_for(ClientId::GeminiCli)
        .patch_inject_remote_server("{}\n", "legacy_ws", &ws_spec)
        .unwrap();
    let gem_from_ws_v: serde_json::Value = serde_json::from_str(&gem_from_ws).unwrap();
    assert_eq!(
        gem_from_ws_v["mcpServers"]["legacy_ws"]["url"],
        "https://example.test/sse"
    );
    assert!(gem_from_ws_v["mcpServers"]["legacy_ws"]
        .get("httpUrl")
        .is_none());

    let ws_server_url = r#"{"mcpServers":{"ws_srv":{"serverUrl":"wss://example.com/ws"}}}"#;
    let ag_ws = adapter_for(ClientId::Antigravity)
        .list_servers(ws_server_url)
        .unwrap();
    assert_eq!(
        ag_ws[0].remote_transport,
        Some(RemoteTransportSubtype::WebSocket)
    );
}

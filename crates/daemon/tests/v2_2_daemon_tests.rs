use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use mcp_pulse_core::config::wrap::canonical_server_id;
use mcp_pulse_core::config::ClientId;
use mcp_pulse_core::macos::bundle::identify_bundled_ai_host;
use mcp_pulse_core::macos::proc_collect::collect_all_processes;
use mcp_pulse_core::model::classifier::match_host_signature;
use mcp_pulse_daemon::{spawn_daemon_for_test, DaemonConfig};
use mcp_pulse_ipc::broker_protocol::{
    BrokerControlCommand, BrokerControlReply, BrokerPoolStatsDto, BrokerReport, LockOwnerDto,
    ProxyInstanceStateDto, SharedPoolEntryDto,
};
use mcp_pulse_ipc::errors::{ApiError, ErrorCode};
use mcp_pulse_ipc::framing::{read_frame, write_frame};
use mcp_pulse_ipc::framing_v2::{
    read_chunked_message, write_chunked_message, GlobalByteBudget, DEFAULT_MAX_MESSAGE_SIZE,
    FLAG_CONTROL,
};
use mcp_pulse_ipc::protocol::{
    ApplyProfileResult, AuditRecordDto, Command, FullSnapshotDto, RequestEnvelope,
    ResponseEnvelope, ResponsePayload, SyncServerResult, WrapAllSafeResult,
};
use serde_json::Value;
use tempfile::TempDir;
use tokio::net::UnixStream;
use tokio::sync::Mutex;
use uuid::Uuid;

fn test_daemon_cfg(home: &Path) -> DaemonConfig {
    let mut cfg = DaemonConfig::for_home(home);
    cfg.strict_peer_auth = false;
    cfg
}

fn test_proxy_bin(home: &Path) -> PathBuf {
    let exe = std::env::current_exe().unwrap();
    for ancestor in exe.ancestors().skip(1).take(6) {
        let candidate = ancestor.join("mcp-pulse");
        if candidate.is_file() {
            return candidate;
        }
    }
    let fallback = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/debug/mcp-pulse");
    if fallback.is_file() {
        return fallback;
    }
    let dummy = home.join(".local/bin/mcp-pulse");
    if let Some(parent) = dummy.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(&dummy, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&dummy, fs::Permissions::from_mode(0o755)).unwrap();
    dummy
}

async fn send_rpc(
    sock_path: &Path,
    idempotency_key: Option<&str>,
    command: Command,
) -> ResponseEnvelope {
    let mut stream = UnixStream::connect(sock_path)
        .await
        .expect("connect to daemon socket");
    let req = RequestEnvelope {
        request_id: Uuid::new_v4(),
        idempotency_key: idempotency_key.map(String::from),
        command,
    };
    let bytes = serde_json::to_vec(&req).unwrap();
    write_frame(&mut stream, &bytes).await.unwrap();
    let resp_bytes = read_frame(&mut stream).await.unwrap();
    serde_json::from_slice(&resp_bytes).unwrap()
}

fn unwrap_ok(resp: ResponseEnvelope) -> Value {
    match resp.payload {
        ResponsePayload::Ok(v) => v,
        ResponsePayload::Error(e) => panic!("unexpected RPC error: {:?}: {}", e.code, e.message),
    }
}

fn unwrap_err(resp: ResponseEnvelope) -> ApiError {
    match resp.payload {
        ResponsePayload::Error(e) => e,
        ResponsePayload::Ok(v) => panic!("expected RPC error, got Ok({v})"),
    }
}

fn write_antigravity_config(home: &Path, json_body: &str) -> PathBuf {
    let path = ClientId::Antigravity.default_config_path(home);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, json_body).unwrap();
    path
}

fn write_cursor_config(home: &Path, json_body: &str) -> PathBuf {
    let path = ClientId::Cursor.default_config_path(home);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, json_body).unwrap();
    path
}

fn write_windsurf_config(home: &Path, json_body: &str) -> PathBuf {
    let path = ClientId::Windsurf.default_config_path(home);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, json_body).unwrap();
    path
}

fn write_codex_config(home: &Path, toml_body: &str) -> PathBuf {
    let path = ClientId::Codex.default_config_path(home);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, toml_body).unwrap();
    path
}

fn write_hermes_config(home: &Path, yaml_body: &str) -> PathBuf {
    let path = ClientId::Hermes.default_config_path(home);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, yaml_body).unwrap();
    path
}

fn write_opencode_jsonc_config(home: &Path, jsonc_body: &str) -> PathBuf {
    let path = ClientId::OpenCodeJsonc.default_config_path(home);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, jsonc_body).unwrap();
    path
}

fn write_opencode_json_config(home: &Path, json_body: &str) -> PathBuf {
    let path = ClientId::OpenCodeJson.default_config_path(home);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, json_body).unwrap();
    path
}

#[tokio::test]
async fn test_v2_2_user_profile_save_delete_apply_and_memory_saver_warnings() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();

    let ag_path = write_antigravity_config(
        home,
        r#"{
  "mcpServers": {
    "context7": {
      "command": "npx",
      "args": ["-y", "@upstash/context7-mcp"],
      "env": {
        "CONTEXT7_API_KEY": "super-secret-value-123"
      }
    }
  }
}
"#,
    );
    let cursor_path = write_cursor_config(
        home,
        r#"{
  "mcpServers": {
    "codegraph": {
      "command": "codegraph",
      "args": ["serve"]
    }
  }
}
"#,
    );
    let codex_path = write_codex_config(
        home,
        r#"[mcp_servers.sqlite]
command = "mcp-server-sqlite"
args = ["--db", "/tmp/test.db"]
"#,
    );

    let mut cfg = test_daemon_cfg(home);
    cfg.enable_watcher = false;
    cfg.enable_broker = false;
    cfg.proxy_bin = Some(test_proxy_bin(home));
    let daemon = spawn_daemon_for_test(cfg).await.unwrap();

    // 1. memory_saver with zero browser MCPs emits 0-change warning.
    let mem_dry: ApplyProfileResult = serde_json::from_value(unwrap_ok(
        send_rpc(
            &daemon.socket_path,
            None,
            Command::ApplyProfile {
                name: "memory_saver".into(),
                dry_run: true,
            },
        )
        .await,
    ))
    .unwrap();
    assert_eq!(mem_dry.applied_count, 0);
    assert!(mem_dry
        .warnings
        .iter()
        .any(|w| w.contains("No heavy browser MCPs detected (0 changes)")));

    let mem_apply: ApplyProfileResult = serde_json::from_value(unwrap_ok(
        send_rpc(
            &daemon.socket_path,
            Some("apply-memsaver-1"),
            Command::ApplyProfile {
                name: "memory_saver".into(),
                dry_run: false,
            },
        )
        .await,
    ))
    .unwrap();
    assert_eq!(mem_apply.applied_count, 0);
    assert!(mem_apply
        .warnings
        .iter()
        .any(|w| w.contains("No heavy browser MCPs detected (0 changes)")));

    // 2. Reject saving over builtin profile names.
    for builtin in ["memory_saver", "all_enabled"] {
        let err = unwrap_err(
            send_rpc(
                &daemon.socket_path,
                Some(&format!("save-builtin-{builtin}")),
                Command::SaveCurrentProfile {
                    name: builtin.into(),
                    description: "bad".into(),
                    overwrite: true,
                },
            )
            .await,
        );
        assert_eq!(err.code, ErrorCode::ErrForbiddenProtectedTarget);
    }

    // 3. Wrap cursor:codegraph first, then save snapshot "work_mode".
    unwrap_ok(
        send_rpc(
            &daemon.socket_path,
            Some("wrap-cg-1"),
            Command::WrapMcp {
                client: "cursor".into(),
                server: "codegraph".into(),
                share_mode: None,
                dry_run: false,
            },
        )
        .await,
    );

    let saved_dto = unwrap_ok(
        send_rpc(
            &daemon.socket_path,
            Some("save-work-1"),
            Command::SaveCurrentProfile {
                name: "work_mode".into(),
                description: "Daily stack".into(),
                overwrite: false,
            },
        )
        .await,
    );
    assert_eq!(saved_dto["name"], "work_mode");
    assert_eq!(saved_dto["builtin"], false);
    assert_eq!(saved_dto["is_user_snapshot"], true);
    assert_eq!(saved_dto["entry_count"], 3);

    // Check user_profiles.toml exists with mode 0600 and ZERO secret values.
    let mode = fs::metadata(&daemon.paths.user_profiles_path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
    let user_profiles_raw = fs::read_to_string(&daemon.paths.user_profiles_path).unwrap();
    assert!(
        !user_profiles_raw.contains("super-secret-value-123"),
        "user_profiles.toml must NEVER contain env secret values: {user_profiles_raw}"
    );

    // 4. Duplicate snapshot rejected without overwrite, succeeds with overwrite=true.
    let dup_err = unwrap_err(
        send_rpc(
            &daemon.socket_path,
            Some("save-work-dup"),
            Command::SaveCurrentProfile {
                name: "work_mode".into(),
                description: "Dup".into(),
                overwrite: false,
            },
        )
        .await,
    );
    assert_eq!(dup_err.code, ErrorCode::ErrConfigConflict);

    let overwritten = unwrap_ok(
        send_rpc(
            &daemon.socket_path,
            Some("save-work-ow"),
            Command::SaveCurrentProfile {
                name: "work_mode".into(),
                description: "Updated stack".into(),
                overwrite: true,
            },
        )
        .await,
    );
    assert_eq!(overwritten["description_en"], "Updated stack");

    // 5. GetSnapshot lists 2 universal builtins + user snapshot.
    let snap: FullSnapshotDto = serde_json::from_value(unwrap_ok(
        send_rpc(&daemon.socket_path, None, Command::GetSnapshot).await,
    ))
    .unwrap();
    assert_eq!(snap.profiles.len(), 3);
    assert!(!snap.profiles[0].is_user_snapshot);
    assert!(!snap.profiles[1].is_user_snapshot);
    assert_eq!(snap.profiles[2].name, "work_mode");
    assert!(snap.profiles[2].is_user_snapshot);
    assert!(snap.profiles[2].created_at_unix.is_some());
    assert_eq!(snap.profiles[2].entry_count, 3);

    // 6. Drift state: disable context7, unwrap codegraph, delete codex sqlite completely.
    unwrap_ok(
        send_rpc(
            &daemon.socket_path,
            Some("dis-ctx7"),
            Command::SetMcp {
                client: "antigravity".into(),
                server: "context7".into(),
                enabled: false,
                dry_run: false,
            },
        )
        .await,
    );
    unwrap_ok(
        send_rpc(
            &daemon.socket_path,
            Some("unwrap-cg"),
            Command::UnwrapMcp {
                client: "cursor".into(),
                server: "codegraph".into(),
                dry_run: false,
                cascade_links: false,
            },
        )
        .await,
    );
    fs::write(&codex_path, "").unwrap();

    // 7. Restore "work_mode": enables context7 (preserving env secret), re-wraps codegraph, skips missing sqlite.
    let apply_res: ApplyProfileResult = serde_json::from_value(unwrap_ok(
        send_rpc(
            &daemon.socket_path,
            Some("apply-work-1"),
            Command::ApplyProfile {
                name: "work_mode".into(),
                dry_run: false,
            },
        )
        .await,
    ))
    .unwrap();
    assert_eq!(apply_res.applied_count, 2);
    assert_eq!(
        apply_res.skipped_missing,
        vec![("codex".to_string(), "sqlite".to_string())]
    );
    assert!(apply_res
        .warnings
        .iter()
        .any(|w| w.contains("Skipped missing server codex:sqlite")));

    let ag_after = fs::read_to_string(&ag_path).unwrap();
    assert!(ag_after.contains("super-secret-value-123"));
    let cursor_after = fs::read_to_string(&cursor_path).unwrap();
    assert!(cursor_after.contains("cursor__codegraph"));

    // 8. DeleteProfile rejects builtin, deletes custom, and reports audit logs.
    let del_builtin = unwrap_err(
        send_rpc(
            &daemon.socket_path,
            Some("del-builtin"),
            Command::DeleteProfile {
                name: "all_enabled".into(),
            },
        )
        .await,
    );
    assert_eq!(del_builtin.code, ErrorCode::ErrForbiddenProtectedTarget);

    let del_ok = unwrap_ok(
        send_rpc(
            &daemon.socket_path,
            Some("del-work-1"),
            Command::DeleteProfile {
                name: "work_mode".into(),
            },
        )
        .await,
    );
    assert_eq!(del_ok["deleted"], "work_mode");

    let del_missing = unwrap_err(
        send_rpc(
            &daemon.socket_path,
            Some("del-work-2"),
            Command::DeleteProfile {
                name: "work_mode".into(),
            },
        )
        .await,
    );
    assert_eq!(del_missing.code, ErrorCode::ErrNotFound);

    let audit: Vec<AuditRecordDto> = serde_json::from_value(unwrap_ok(
        send_rpc(&daemon.socket_path, None, Command::GetAudit { limit: 30 }).await,
    ))
    .unwrap();
    assert!(audit.iter().any(|a| a.action == "profile_save"));
    assert!(audit.iter().any(|a| a.action == "profile_delete"));
    assert!(audit
        .iter()
        .any(|a| a.action == "profile_apply" && a.summary.contains("codex:sqlite")));

    daemon.shutdown().await;
}

#[tokio::test]
async fn test_v2_2_wrap_all_safe_preview_idempotency_and_partial_failure_recovery() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();

    write_antigravity_config(
        home,
        r#"{
  "mcpServers": {
    "playwright": {
      "command": "npx",
      "args": ["-y", "@playwright/mcp@latest"],
      "env": {
        "BROWSER_TOKEN": "secret-browser-val"
      }
    },
    "remote_docs": {
      "url": "https://docs.example.com/mcp"
    },
    "self_pulse": {
      "command": "mcp-pulse",
      "args": ["status"]
    }
  }
}
"#,
    );
    let cursor_path = write_cursor_config(
        home,
        r#"{
  "mcpServers": {
    "context7": {
      "command": "npx",
      "args": ["-y", "@upstash/context7-mcp"],
      "env": {
        "CONTEXT7_API_KEY": "secret-ctx7-val",
        "ALPHA_OPT": "opt"
      }
    }
  }
}
"#,
    );
    write_codex_config(
        home,
        r#"[mcp_servers.git]
command = "uvx"
args = ["mcp-server-git"]

[mcp_servers.sqlite]
command = "mcp-server-sqlite"
enabled = false
"#,
    );
    write_hermes_config(
        home,
        r#"mcp_servers:
  notes:
    command: python3
    args: ["notes.py"]
"#,
    );

    let mut cfg = test_daemon_cfg(home);
    cfg.enable_watcher = false;
    cfg.enable_broker = false;
    cfg.proxy_bin = Some(test_proxy_bin(home));
    let daemon = spawn_daemon_for_test(cfg).await.unwrap();

    // Verify env_refs (key names ONLY) & safety_class in ListMcps!
    let snap: FullSnapshotDto = serde_json::from_value(unwrap_ok(
        send_rpc(&daemon.socket_path, None, Command::GetSnapshot).await,
    ))
    .unwrap();
    let ctx7 = snap
        .mcps
        .iter()
        .find(|m| m.client == "cursor" && m.name == "context7")
        .unwrap();
    assert_eq!(ctx7.env_refs, vec!["ALPHA_OPT", "CONTEXT7_API_KEY"]);
    assert_eq!(ctx7.safety_class, "stateless");
    let pw = snap
        .mcps
        .iter()
        .find(|m| m.client == "antigravity" && m.name == "playwright")
        .unwrap();
    assert_eq!(pw.safety_class, "browser");
    assert_eq!(pw.env_refs, vec!["BROWSER_TOKEN"]);
    let snap_json = serde_json::to_string(&snap).unwrap();
    assert!(!snap_json.contains("secret-browser-val"));
    assert!(!snap_json.contains("secret-ctx7-val"));

    // 1. WrapAllSafe dry-run preview.
    let preview: WrapAllSafeResult = serde_json::from_value(unwrap_ok(
        send_rpc(
            &daemon.socket_path,
            None,
            Command::WrapAllSafe {
                dry_run: true,
                targets: None,
            },
        )
        .await,
    ))
    .unwrap();
    assert!(preview.dry_run);
    assert_eq!(preview.candidates.len(), 3);
    assert!(preview.candidates.iter().any(|c| {
        c.client == "antigravity"
            && c.server_name == "playwright"
            && c.safety_class == "browser"
            && c.has_env
    }));
    assert!(preview.candidates.iter().any(|c| {
        c.client == "cursor"
            && c.server_name == "context7"
            && c.safety_class == "stateless"
            && c.has_env
    }));
    assert!(preview.candidates.iter().any(|c| {
        c.client == "codex" && c.server_name == "git" && c.safety_class == "stateless"
    }));
    assert!(preview
        .excluded
        .iter()
        .any(|e| e.server_name == "remote_docs" && e.excluded_reason.is_some()));
    assert!(preview
        .excluded
        .iter()
        .any(|e| e.server_name == "self_pulse" && e.excluded_reason.is_some()));
    assert!(preview
        .excluded
        .iter()
        .any(|e| e.server_name == "sqlite" && e.excluded_reason.is_some()));
    assert!(preview
        .excluded
        .iter()
        .any(|e| e.client == "hermes" && e.server_name == "notes"));

    // 2. Corrupt Cursor JSON so WrapAllSafe experiences a partial failure while healthy clients wrap cleanly!
    let valid_cursor = fs::read_to_string(&cursor_path).unwrap();
    fs::write(&cursor_path, "{ broken cursor json !!!").unwrap();

    let partial: WrapAllSafeResult = serde_json::from_value(unwrap_ok(
        send_rpc(
            &daemon.socket_path,
            Some("wrap-all-partial-1"),
            Command::WrapAllSafe {
                dry_run: false,
                targets: None,
            },
        )
        .await,
    ))
    .unwrap();
    assert_eq!(partial.wrapped.len(), 2);
    assert!(partial
        .wrapped
        .contains(&("antigravity".to_string(), "playwright".to_string())));
    assert!(partial
        .wrapped
        .contains(&("codex".to_string(), "git".to_string())));
    assert_eq!(partial.failed.len(), 1);
    assert_eq!(partial.failed[0].client, "cursor");

    // 3. Repair Cursor JSON and retry ONLY failed targets.
    fs::write(&cursor_path, valid_cursor).unwrap();
    let retry_targets: Vec<(String, String)> = partial
        .failed
        .iter()
        .map(|f| (f.client.clone(), f.server_name.clone()))
        .collect();
    let retried: WrapAllSafeResult = serde_json::from_value(unwrap_ok(
        send_rpc(
            &daemon.socket_path,
            Some("wrap-all-retry-1"),
            Command::WrapAllSafe {
                dry_run: false,
                targets: Some(retry_targets),
            },
        )
        .await,
    ))
    .unwrap();
    assert_eq!(
        retried.wrapped,
        vec![("cursor".to_string(), "context7".to_string())]
    );
    assert!(retried.failed.is_empty());

    // 4. Subsequent WrapAllSafe is 100% idempotent.
    let second: WrapAllSafeResult = serde_json::from_value(unwrap_ok(
        send_rpc(
            &daemon.socket_path,
            Some("wrap-all-idemp-1"),
            Command::WrapAllSafe {
                dry_run: false,
                targets: None,
            },
        )
        .await,
    ))
    .unwrap();
    assert!(second.wrapped.is_empty());
    assert!(second.failed.is_empty());
    assert_eq!(second.skipped.len(), 3);

    daemon.shutdown().await;
}

#[tokio::test]
async fn test_v2_2_cross_app_sync_unsync_cascade_and_opencode_rules() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();

    write_antigravity_config(
        home,
        r#"{
  "mcpServers": {
    "playwright": {
      "command": "npx",
      "args": ["-y", "@playwright/mcp@latest"]
    },
    "sqlite": {
      "command": "mcp-server-sqlite",
      "args": ["--db", "/tmp/data.db"]
    },
    "context7": {
      "command": "npx",
      "args": ["-y", "@upstash/context7-mcp"]
    }
  }
}
"#,
    );
    write_cursor_config(
        home,
        r#"{
  "mcpServers": {
    "context7": {
      "command": "node",
      "args": ["custom-context7.js"]
    }
  }
}
"#,
    );
    let windsurf_path = write_windsurf_config(home, "{\n  \"mcpServers\": {}\n}\n");
    write_opencode_jsonc_config(home, "{\n  \"mcp\": {}\n}\n");
    write_opencode_json_config(
        home,
        r#"{
  "mcp": {
    "context7": {
      "type": "local",
      "command": ["npx", "-y", "@upstash/context7-mcp"],
      "enabled": true
    }
  }
}
"#,
    );

    let mut cfg = test_daemon_cfg(home);
    cfg.enable_watcher = false;
    cfg.enable_broker = false;
    cfg.proxy_bin = Some(test_proxy_bin(home));
    let daemon = spawn_daemon_for_test(cfg).await.unwrap();

    // 1. Browser & stateful servers require allow_stateful_sync=true.
    for sname in ["playwright", "sqlite"] {
        let err = unwrap_err(
            send_rpc(
                &daemon.socket_path,
                Some(&format!("sync-block-{sname}")),
                Command::SyncServerToClients {
                    source_client: "antigravity".into(),
                    source_server: sname.into(),
                    target_clients: vec!["windsurf".into()],
                    conflict_policy: "skip".into(),
                    allow_stateful_sync: false,
                    dry_run: false,
                },
            )
            .await,
        );
        assert_eq!(err.code, ErrorCode::ErrConfigConflict);
    }

    let pw_sync: SyncServerResult = serde_json::from_value(unwrap_ok(
        send_rpc(
            &daemon.socket_path,
            Some("sync-pw-ok"),
            Command::SyncServerToClients {
                source_client: "antigravity".into(),
                source_server: "playwright".into(),
                target_clients: vec!["windsurf".into()],
                conflict_policy: "skip".into(),
                allow_stateful_sync: true,
                dry_run: false,
            },
        )
        .await,
    ))
    .unwrap();
    assert_eq!(pw_sync.safety_class, "browser");
    assert_eq!(pw_sync.synced.len(), 1);

    // 2. OpenCode dual-file rule rejects generic "opencode" when both .jsonc and .json exist.
    let oc_conflict = unwrap_err(
        send_rpc(
            &daemon.socket_path,
            Some("sync-oc-conflict"),
            Command::SyncServerToClients {
                source_client: "antigravity".into(),
                source_server: "context7".into(),
                target_clients: vec!["opencode".into()],
                conflict_policy: "skip".into(),
                allow_stateful_sync: false,
                dry_run: false,
            },
        )
        .await,
    );
    assert_eq!(oc_conflict.code, ErrorCode::ErrConfigConflict);

    // Explicit "opencode_jsonc" succeeds with sibling warning.
    let oc_explicit: SyncServerResult = serde_json::from_value(unwrap_ok(
        send_rpc(
            &daemon.socket_path,
            Some("sync-oc-jsonc"),
            Command::SyncServerToClients {
                source_client: "antigravity".into(),
                source_server: "context7".into(),
                target_clients: vec!["opencode_jsonc".into()],
                conflict_policy: "skip".into(),
                allow_stateful_sync: false,
                dry_run: false,
            },
        )
        .await,
    ))
    .unwrap();
    assert_eq!(oc_explicit.synced.len(), 1);
    assert!(oc_explicit
        .warnings
        .iter()
        .any(|w| w.contains("sibling OpenCode config")));

    // 3. Single-target skip conflict returns ERR_CONFIG_CONFLICT with ConflictDetail.
    let skip_conflict = unwrap_err(
        send_rpc(
            &daemon.socket_path,
            Some("sync-cursor-skip"),
            Command::SyncServerToClients {
                source_client: "antigravity".into(),
                source_server: "context7".into(),
                target_clients: vec!["cursor".into()],
                conflict_policy: "skip".into(),
                allow_stateful_sync: false,
                dry_run: false,
            },
        )
        .await,
    );
    assert_eq!(skip_conflict.code, ErrorCode::ErrConfigConflict);
    let detail = skip_conflict.conflict.expect("must attach ConflictDetail");
    assert_eq!(detail.target_client, "cursor");
    assert_eq!(detail.target_server_name, "context7");
    assert_eq!(detail.existing_kind, "user_server");

    // 4. conflict_policy="alias" creates context7-shared cleanly.
    let alias_sync: SyncServerResult = serde_json::from_value(unwrap_ok(
        send_rpc(
            &daemon.socket_path,
            Some("sync-cursor-alias"),
            Command::SyncServerToClients {
                source_client: "antigravity".into(),
                source_server: "context7".into(),
                target_clients: vec!["cursor".into(), "windsurf".into()],
                conflict_policy: "alias".into(),
                allow_stateful_sync: false,
                dry_run: false,
            },
        )
        .await,
    ))
    .unwrap();
    assert_eq!(alias_sync.synced.len(), 2);
    assert!(alias_sync
        .synced
        .iter()
        .any(|l| l.target_client == "cursor" && l.target_server_name == "context7-shared"));

    // 5. UnwrapMcp blocked while synced links exist unless cascade_links=true.
    let blocked_unwrap = unwrap_err(
        send_rpc(
            &daemon.socket_path,
            Some("unwrap-ctx7-blocked"),
            Command::UnwrapMcp {
                client: "antigravity".into(),
                server: "context7".into(),
                dry_run: false,
                cascade_links: false,
            },
        )
        .await,
    );
    assert_eq!(blocked_unwrap.code, ErrorCode::ErrConfigConflict);
    assert!(blocked_unwrap.hint.is_some());

    let cascade_unwrap = unwrap_ok(
        send_rpc(
            &daemon.socket_path,
            Some("unwrap-ctx7-cascade"),
            Command::UnwrapMcp {
                client: "antigravity".into(),
                server: "context7".into(),
                dry_run: false,
                cascade_links: true,
            },
        )
        .await,
    );
    assert_eq!(cascade_unwrap["unwrapped"], true);

    // Verify synced link removed from Windsurf while Cursor's original context7 remained untouched.
    let windsurf_raw = fs::read_to_string(&windsurf_path).unwrap();
    assert!(!windsurf_raw.contains("antigravity__context7"));
    let cursor_raw = fs::read_to_string(ClientId::Cursor.default_config_path(home)).unwrap();
    assert!(cursor_raw.contains("custom-context7.js"));
    assert!(!cursor_raw.contains("context7-shared"));

    // 6. Test explicit UnsyncServer (on playwright->windsurf) and audit logs.
    let unsync_pw = unwrap_ok(
        send_rpc(
            &daemon.socket_path,
            Some("unsync-pw-ws"),
            Command::UnsyncServer {
                source_server_id: "antigravity__playwright".into(),
                target_client: "windsurf".into(),
                target_server_name: "playwright".into(),
                dry_run: false,
            },
        )
        .await,
    );
    assert_eq!(unsync_pw["removed"], true);
    assert_eq!(unsync_pw["user_modified_skipped"], false);

    let audit: Vec<AuditRecordDto> = serde_json::from_value(unwrap_ok(
        send_rpc(&daemon.socket_path, None, Command::GetAudit { limit: 30 }).await,
    ))
    .unwrap();
    assert!(audit.iter().any(|a| a.action == "cross_app_sync"));
    assert!(audit.iter().any(|a| a.action == "cross_app_unsync"));

    daemon.shutdown().await;
}

#[tokio::test]
async fn test_v2_2_active_tx_watchdog_timeout_releases_lock_and_audits() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();

    write_antigravity_config(
        home,
        r#"{
  "mcpServers": {
    "context7": {
      "command": "npx",
      "args": ["-y", "@upstash/context7-mcp"]
    }
  }
}
"#,
    );

    let mut cfg = test_daemon_cfg(home);
    cfg.enable_watcher = false;
    cfg.enable_broker = false;
    cfg.tx_watchdog_timeout = Duration::from_millis(450);
    cfg.test_tx_delay = Some(Duration::from_millis(2000));
    let daemon = spawn_daemon_for_test(cfg).await.unwrap();

    let started = Instant::now();
    let timeout_err = unwrap_err(
        send_rpc(
            &daemon.socket_path,
            Some("watchdog-tx-1"),
            Command::SetMcp {
                client: "antigravity".into(),
                server: "context7".into(),
                enabled: false,
                dry_run: false,
            },
        )
        .await,
    );
    assert_eq!(timeout_err.code, ErrorCode::ErrTxTimeout);
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_millis(1200),
        "watchdog must abort well before 2s test_tx_delay (elapsed={elapsed:?})"
    );

    // Subsequent write must succeed once the cancelled worker exits and active_tx clears.
    let mut next_ok = None;
    for _ in 0..25 {
        let resp = send_rpc(
            &daemon.socket_path,
            Some("watchdog-tx-2"),
            Command::SetMcp {
                client: "antigravity".into(),
                server: "context7".into(),
                enabled: false,
                dry_run: false,
            },
        )
        .await;
        match resp.payload {
            ResponsePayload::Ok(v) => {
                next_ok = Some(v);
                break;
            }
            ResponsePayload::Error(e) if e.code == ErrorCode::ErrTxInProgress => {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            ResponsePayload::Error(e) => {
                panic!(
                    "unexpected RPC error after watchdog timeout: {:?}: {}",
                    e.code, e.message
                );
            }
        }
    }
    let next_ok = next_ok.expect("subsequent write must succeed after cancelled worker exits");
    assert_eq!(next_ok["enabled"], false);

    // Same idempotency_key from timed-out call should NOT replay cached ErrTxTimeout.
    let retry_same_key = unwrap_ok(
        send_rpc(
            &daemon.socket_path,
            Some("watchdog-tx-1"),
            Command::SetMcp {
                client: "antigravity".into(),
                server: "context7".into(),
                enabled: true,
                dry_run: false,
            },
        )
        .await,
    );
    assert_eq!(retry_same_key["enabled"], true);

    let audit: Vec<AuditRecordDto> = serde_json::from_value(unwrap_ok(
        send_rpc(&daemon.socket_path, None, Command::GetAudit { limit: 20 }).await,
    ))
    .unwrap();
    assert!(audit.iter().any(|a| a.action == "tx_timeout"));

    daemon.shutdown().await;
}

fn write_generic_json_config(home: &Path, client: ClientId, json_body: &str) -> PathBuf {
    let path = client.default_config_path(home);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, json_body).unwrap();
    path
}

fn pick_stopped_json_client_pair() -> (ClientId, ClientId) {
    let procs = collect_all_processes().unwrap_or_default();
    let is_running = |host_label: &str| -> bool {
        procs.iter().any(|p| {
            identify_bundled_ai_host(&p.exe_path) == Some(host_label)
                || match_host_signature(p) == Some(host_label)
        })
    };
    let candidates = [
        (ClientId::Windsurf, "Windsurf"),
        (ClientId::ClaudeDesktop, "Claude"),
        (ClientId::VsCode, "VS Code"),
        (ClientId::Cursor, "Cursor"),
        (ClientId::Antigravity, "Antigravity"),
    ];
    let src = candidates
        .iter()
        .find(|(_, label)| !is_running(label))
        .map(|(cid, _)| *cid)
        .unwrap_or(ClientId::Windsurf);
    let dst = candidates
        .iter()
        .map(|(cid, _)| *cid)
        .find(|cid| *cid != src)
        .unwrap_or(ClientId::Cursor);
    (src, dst)
}

#[tokio::test]
async fn test_v2_2_stub_connected_break_lock_unwrap_all_and_kill_switch_drain_mode() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();
    let (source_client, target_client) = pick_stopped_json_client_pair();
    let source_slug = source_client.slug();
    let target_slug = target_client.slug();
    let source_sid = canonical_server_id(source_client, "playwright");

    let playwright_json = if source_client == ClientId::VsCode {
        r#"{
  "servers": {
    "playwright": {
      "command": "npx",
      "args": ["-y", "@playwright/mcp@latest"]
    }
  }
}
"#
    } else {
        r#"{
  "mcpServers": {
    "playwright": {
      "command": "npx",
      "args": ["-y", "@playwright/mcp@latest"]
    }
  }
}
"#
    };
    write_generic_json_config(home, source_client, playwright_json);
    let empty_target = if target_client == ClientId::VsCode {
        "{\n  \"servers\": {}\n}\n"
    } else {
        "{\n  \"mcpServers\": {}\n}\n"
    };
    write_generic_json_config(home, target_client, empty_target);

    let mut cfg = test_daemon_cfg(home);
    cfg.enable_watcher = false;
    cfg.enable_broker = false;
    cfg.proxy_bin = Some(test_proxy_bin(home));
    let daemon = spawn_daemon_for_test(cfg).await.unwrap();

    // Wait briefly for broker_ctl.sock to be bound by supervisor.
    for _ in 0..40 {
        if daemon.paths.broker_ctl_socket_path.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // Connect a mock broker on broker_ctl.sock to handle commands and push reports.
    let ctl_stream = UnixStream::connect(&daemon.paths.broker_ctl_socket_path)
        .await
        .expect("connect mock broker to broker-ctl.sock");
    let (mut ctl_reader, ctl_writer) = ctl_stream.into_split();
    let ctl_writer = Arc::new(Mutex::new(ctl_writer));
    let ctl_writer_cmds = Arc::clone(&ctl_writer);
    let recorded_ctl_cmds: Arc<Mutex<Vec<BrokerControlCommand>>> = Arc::new(Mutex::new(Vec::new()));
    let recorded_clone = Arc::clone(&recorded_ctl_cmds);

    let broker_task = tokio::spawn(async move {
        let budget = GlobalByteBudget::new(8 * 1024 * 1024);
        while let Ok(msg) = read_chunked_message(
            &mut ctl_reader,
            &budget,
            DEFAULT_MAX_MESSAGE_SIZE,
            Duration::from_secs(30),
        )
        .await
        {
            let Ok(cmd) = serde_json::from_slice::<BrokerControlCommand>(&msg.payload) else {
                continue;
            };
            let reply = match &cmd {
                BrokerControlCommand::GetPoolStats => {
                    BrokerControlReply::PoolStats(BrokerPoolStatsDto {
                        broker_pid: 4242,
                        broker_epoch: "mock-ep".into(),
                        ..Default::default()
                    })
                }
                _ => BrokerControlReply::Ack {
                    config_version: None,
                },
            };
            recorded_clone.lock().await.push(cmd);
            let bytes = serde_json::to_vec(&reply).unwrap();
            let mut w = ctl_writer_cmds.lock().await;
            let _ = write_chunked_message(&mut *w, msg.stream_id, FLAG_CONTROL, &bytes).await;
        }
    });

    // 1. Wrap & sync playwright while host is NOT running -> pending_first_launch must be true.
    unwrap_ok(
        send_rpc(
            &daemon.socket_path,
            Some("sync-pw-mock"),
            Command::SyncServerToClients {
                source_client: source_slug.into(),
                source_server: "playwright".into(),
                target_clients: vec![target_slug.into()],
                conflict_policy: "skip".into(),
                allow_stateful_sync: true,
                dry_run: false,
            },
        )
        .await,
    );

    let snap_before: FullSnapshotDto = serde_json::from_value(unwrap_ok(
        send_rpc(&daemon.socket_path, None, Command::GetSnapshot).await,
    ))
    .unwrap();
    let pw_before = snap_before
        .mcps
        .iter()
        .find(|m| m.client == source_slug && m.name == "playwright")
        .unwrap();
    assert!(
        pw_before.pending_first_launch,
        "wrapped while host stopped must mark pending_first_launch=true"
    );
    assert_eq!(pw_before.synced_links.len(), 1);

    // 2. Push StubConnected + PoolMetricsSnapshot with LockOwnerDto from mock broker.
    let report1 = BrokerReport::StubConnected {
        server_id: source_sid.clone(),
        client: source_slug.into(),
        config_version: 1,
        stub_started_after_wrap: true,
        stub_pid: 8888,
        stub_start_abstime: 999_111,
        config_hmac: None,
        broker_epoch: String::new(),
    };
    {
        let mut w = ctl_writer.lock().await;
        write_chunked_message(
            &mut *w,
            0x8000_0001,
            0,
            &serde_json::to_vec(&report1).unwrap(),
        )
        .await
        .unwrap();

        let stats_report = BrokerReport::PoolMetricsSnapshot(BrokerPoolStatsDto {
            broker_pid: 4242,
            broker_epoch: "mock-ep".into(),
            broker_self_mb: 12,
            active_sessions: 1,
            sleeping_servers: 0,
            warming_servers: 0,
            active_servers: 1,
            estimated_saved_mb: 0,
            instances: vec![SharedPoolEntryDto {
                server_id: source_sid.clone(),
                server_name: "playwright".into(),
                share_mode: "LAZY_ONLY_NO_SHARE".into(),
                state: ProxyInstanceStateDto::Active,
                attached_clients: vec![source_slug.into()],
                cwd: None,
                pid: Some(8889),
                phys_footprint_mb: 180,
                saved_mb: 0,
                in_flight_calls: 0,
                last_call_unix_ms: Some(1_700_000_000_000),
                idle_seconds_remaining: Some(300),
                manifest_cached: false,
                tools_count: None,
                unhealthy_reason: None,
                safety_class: "browser".into(),
                lock_owner: Some(LockOwnerDto {
                    owner_host_label: source_client.display_name().into(),
                    owner_stub_pid: 8888,
                    acquired_at_unix_ms: 1_700_000_000_000,
                    last_activity_unix_ms: 1_700_000_000_500,
                    in_flight_calls: 1,
                }),
            }],
            active_stub_config_versions: std::collections::BTreeMap::new(),
        });
        write_chunked_message(
            &mut *w,
            0x8000_0002,
            0,
            &serde_json::to_vec(&stats_report).unwrap(),
        )
        .await
        .unwrap();
    }

    // Wait for actor to process reports.
    let mut cleared_and_locked = false;
    for _ in 0..40 {
        let snap_now: FullSnapshotDto = serde_json::from_value(unwrap_ok(
            send_rpc(&daemon.socket_path, None, Command::GetSnapshot).await,
        ))
        .unwrap();
        if let Some(pw) = snap_now
            .mcps
            .iter()
            .find(|m| m.client == source_slug && m.name == "playwright")
        {
            if !pw.pending_first_launch
                && pw
                    .lock_owner
                    .as_ref()
                    .is_some_and(|l| l.owner_stub_pid == 8888)
            {
                cleared_and_locked = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        cleared_and_locked,
        "StubConnected must clear pending_first_launch and PoolMetricsSnapshot must populate lock_owner"
    );

    // 3. BreakServerLock sends BreakServerLock to broker & audits break_lock.
    let broken = unwrap_ok(
        send_rpc(
            &daemon.socket_path,
            Some("break-lock-1"),
            Command::BreakServerLock {
                server_id: source_sid.clone(),
            },
        )
        .await,
    );
    assert_eq!(broken["broken"], true);
    assert!(recorded_ctl_cmds.lock().await.iter().any(|c| matches!(
        c,
        BrokerControlCommand::BreakServerLock { server_id } if server_id == &source_sid
    )));

    let audit: Vec<AuditRecordDto> = serde_json::from_value(unwrap_ok(
        send_rpc(&daemon.socket_path, None, Command::GetAudit { limit: 20 }).await,
    ))
    .unwrap();
    assert!(audit.iter().any(|a| a.action == "break_lock"));

    // 4. UnwrapAll runs drain mode (EnterDrainMode { timeout_secs: 30 }), unsyncs links, unwraps servers, checks dangling=0.
    let unwrap_all = unwrap_ok(
        send_rpc(
            &daemon.socket_path,
            Some("unwrap-all-1"),
            Command::UnwrapAll { dry_run: false },
        )
        .await,
    );
    assert_eq!(unwrap_all["unwrapped"], 1);
    assert_eq!(unwrap_all["removed_links"], 1);
    assert_eq!(unwrap_all["remaining_wrapped"], 0);
    assert_eq!(unwrap_all["remaining_links"], 0);
    assert_eq!(unwrap_all["dangling_entries"].as_array().unwrap().len(), 0);
    assert_eq!(unwrap_all["errors"].as_array().unwrap().len(), 0);
    assert!(recorded_ctl_cmds
        .lock()
        .await
        .iter()
        .any(|c| matches!(c, BrokerControlCommand::EnterDrainMode { timeout_secs: 30 })));
    let mut saw_unwrap_all_shutdown = false;
    for _ in 0..40 {
        let cmds = recorded_ctl_cmds.lock().await;
        if cmds
            .iter()
            .any(|c| matches!(c, BrokerControlCommand::Shutdown))
        {
            saw_unwrap_all_shutdown = true;
            break;
        }
        drop(cmds);
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        saw_unwrap_all_shutdown,
        "UnwrapAll must send Shutdown to broker so supervisor respawns a clean broker with drain_mode=false"
    );

    // 5. Kill-switch (disable-v2) triggers drain-mode unwrap + Shutdown to broker when clean!
    recorded_ctl_cmds.lock().await.clear();
    unwrap_ok(
        send_rpc(
            &daemon.socket_path,
            Some("wrap-pw-before-ks"),
            Command::WrapMcp {
                client: source_slug.into(),
                server: "playwright".into(),
                share_mode: None,
                dry_run: false,
            },
        )
        .await,
    );
    fs::write(daemon.paths.disable_v2_path(), "1").unwrap();

    let mut saw_shutdown = false;
    for _ in 0..80 {
        let cmds = recorded_ctl_cmds.lock().await;
        if cmds
            .iter()
            .any(|c| matches!(c, BrokerControlCommand::Shutdown))
        {
            saw_shutdown = true;
            break;
        }
        drop(cmds);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        saw_shutdown,
        "disable-v2 kill-switch must drain, unwrap all, and send Shutdown to broker"
    );

    broker_task.abort();
    daemon.shutdown().await;
}

#[tokio::test]
async fn test_v2_2_active_tx_watchdog_blocks_writes_while_blocking_in_flight() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();

    write_antigravity_config(
        home,
        r#"{
  "mcpServers": {
    "context7": {
      "command": "npx",
      "args": ["-y", "@upstash/context7-mcp"]
    }
  }
}
"#,
    );

    let mut cfg = test_daemon_cfg(home);
    cfg.enable_watcher = false;
    cfg.enable_broker = false;
    cfg.tx_watchdog_timeout = Duration::from_millis(600);
    cfg.test_tx_delay = Some(Duration::from_millis(1600));
    cfg.test_tx_ignore_cancel = true;
    let daemon = spawn_daemon_for_test(cfg).await.unwrap();

    let started = Instant::now();
    let timeout_err = unwrap_err(
        send_rpc(
            &daemon.socket_path,
            Some("watchdog-blocking-1"),
            Command::SetMcp {
                client: "antigravity".into(),
                server: "context7".into(),
                enabled: false,
                dry_run: false,
            },
        )
        .await,
    );
    assert_eq!(timeout_err.code, ErrorCode::ErrTxTimeout);
    assert!(
        started.elapsed() < Duration::from_millis(1100),
        "watchdog must reply ErrTxTimeout immediately while blocking worker is still in flight"
    );

    // While the blocking worker has NOT yet exited, concurrent writes must be rejected with ErrTxInProgress.
    let blocked_err = unwrap_err(
        send_rpc(
            &daemon.socket_path,
            Some("watchdog-blocking-2"),
            Command::SetMcp {
                client: "antigravity".into(),
                server: "context7".into(),
                enabled: false,
                dry_run: false,
            },
        )
        .await,
    );
    assert_eq!(
        blocked_err.code,
        ErrorCode::ErrTxInProgress,
        "active_tx lock must remain held while blocking_in_flight is true"
    );

    // Wait for the blocking worker to exit (~1600ms total) and verify active_tx releases cleanly.
    tokio::time::sleep(Duration::from_millis(1200)).await;

    let released_ok = unwrap_ok(
        send_rpc(
            &daemon.socket_path,
            Some("watchdog-blocking-3"),
            Command::SetMcp {
                client: "antigravity".into(),
                server: "context7".into(),
                enabled: false,
                dry_run: false,
            },
        )
        .await,
    );
    assert_eq!(released_ok["enabled"], false);

    let audit: Vec<AuditRecordDto> = serde_json::from_value(unwrap_ok(
        send_rpc(&daemon.socket_path, None, Command::GetAudit { limit: 20 }).await,
    ))
    .unwrap();
    assert_eq!(
        audit.iter().filter(|a| a.action == "tx_timeout").count(),
        1,
        "TxTimeout must be audited exactly once even across multiple watchdog ticks while worker exits"
    );

    daemon.shutdown().await;
}

#[tokio::test]
async fn test_v2_2_kill_switch_proceeds_when_enter_drain_mode_errors() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();
    let (source_client, target_client) = pick_stopped_json_client_pair();
    let source_slug = source_client.slug();
    let target_slug = target_client.slug();

    let playwright_json = if source_client == ClientId::VsCode {
        "{\n  \"servers\": {\n    \"playwright\": {\n      \"command\": \"npx\",\n      \"args\": [\"-y\", \"@playwright/mcp@latest\"]\n    }\n  }\n}\n"
    } else {
        "{\n  \"mcpServers\": {\n    \"playwright\": {\n      \"command\": \"npx\",\n      \"args\": [\"-y\", \"@playwright/mcp@latest\"]\n    }\n  }\n}\n"
    };
    write_generic_json_config(home, source_client, playwright_json);
    let empty_target = if target_client == ClientId::VsCode {
        "{\n  \"servers\": {}\n}\n"
    } else {
        "{\n  \"mcpServers\": {}\n}\n"
    };
    write_generic_json_config(home, target_client, empty_target);

    let mut cfg = test_daemon_cfg(home);
    cfg.enable_watcher = false;
    cfg.enable_broker = false;
    cfg.proxy_bin = Some(test_proxy_bin(home));
    let daemon = spawn_daemon_for_test(cfg).await.unwrap();

    for _ in 0..40 {
        if daemon.paths.broker_ctl_socket_path.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let ctl_stream = UnixStream::connect(&daemon.paths.broker_ctl_socket_path)
        .await
        .expect("connect mock broker to broker-ctl.sock");
    let (mut ctl_reader, ctl_writer) = ctl_stream.into_split();
    let ctl_writer = Arc::new(Mutex::new(ctl_writer));
    let recorded_ctl_cmds: Arc<Mutex<Vec<BrokerControlCommand>>> = Arc::new(Mutex::new(Vec::new()));
    let recorded_clone = Arc::clone(&recorded_ctl_cmds);

    let broker_task = tokio::spawn(async move {
        let budget = GlobalByteBudget::new(8 * 1024 * 1024);
        while let Ok(msg) = read_chunked_message(
            &mut ctl_reader,
            &budget,
            DEFAULT_MAX_MESSAGE_SIZE,
            Duration::from_secs(30),
        )
        .await
        {
            let Ok(cmd) = serde_json::from_slice::<BrokerControlCommand>(&msg.payload) else {
                continue;
            };
            let reply = match &cmd {
                BrokerControlCommand::EnterDrainMode { .. } => BrokerControlReply::Error(
                    ApiError::new(ErrorCode::ErrInternal, "simulated drain error"),
                ),
                _ => BrokerControlReply::Ack {
                    config_version: None,
                },
            };
            recorded_clone.lock().await.push(cmd);
            let bytes = serde_json::to_vec(&reply).unwrap();
            let mut w = ctl_writer.lock().await;
            let _ = write_chunked_message(&mut *w, msg.stream_id, FLAG_CONTROL, &bytes).await;
        }
    });

    // Wait briefly so BrokerStatsUpdated marks broker_alive = true before kill-switch call.
    tokio::time::sleep(Duration::from_millis(60)).await;

    unwrap_ok(
        send_rpc(
            &daemon.socket_path,
            Some("sync-before-ks-err"),
            Command::SyncServerToClients {
                source_client: source_slug.into(),
                source_server: "playwright".into(),
                target_clients: vec![target_slug.into()],
                conflict_policy: "skip".into(),
                allow_stateful_sync: true,
                dry_run: false,
            },
        )
        .await,
    );

    let ks_res = unwrap_ok(
        send_rpc(
            &daemon.socket_path,
            Some("ks-drain-err"),
            Command::UpdateLazyProxyConfig {
                idle_minutes: 5,
                kill_switch: true,
            },
        )
        .await,
    );
    assert_eq!(ks_res["kill_switch"], true);
    assert_eq!(ks_res["unwrapped"], 1);
    assert_eq!(ks_res["removed_links"], 1);
    assert_eq!(ks_res["remaining_wrapped"], 0);
    assert_eq!(ks_res["remaining_links"], 0);

    let mut saw_drain = false;
    let mut saw_shutdown = false;
    for _ in 0..40 {
        let cmds = recorded_ctl_cmds.lock().await;
        saw_drain = cmds
            .iter()
            .any(|c| matches!(c, BrokerControlCommand::EnterDrainMode { timeout_secs: 30 }));
        saw_shutdown = cmds
            .iter()
            .any(|c| matches!(c, BrokerControlCommand::Shutdown));
        if saw_drain && saw_shutdown {
            break;
        }
        drop(cmds);
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(saw_drain, "kill-switch must attempt EnterDrainMode");
    assert!(
        saw_shutdown,
        "kill-switch must still send Shutdown after EnterDrainMode returns an error"
    );

    broker_task.abort();
    daemon.shutdown().await;
}

#[tokio::test]
async fn test_apply_user_snapshot_unsyncs_before_unwrap_and_handles_unwrapped_stashed() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();

    let ag_path = ClientId::Antigravity.default_config_path(home);
    let cursor_path = ClientId::Cursor.default_config_path(home);
    let windsurf_path = ClientId::Windsurf.default_config_path(home);
    fs::create_dir_all(ag_path.parent().unwrap()).unwrap();
    fs::create_dir_all(cursor_path.parent().unwrap()).unwrap();
    fs::create_dir_all(windsurf_path.parent().unwrap()).unwrap();

    fs::write(
        &ag_path,
        r#"{"mcpServers":{"context7":{"command":"/bin/echo","args":["ctx7"]}}}"#,
    )
    .unwrap();
    fs::write(
        &cursor_path,
        r#"{"mcpServers":{"alpha":{"command":"/bin/echo","args":["alpha"]}}}"#,
    )
    .unwrap();
    fs::write(&windsurf_path, r#"{"mcpServers":{}}"#).unwrap();

    let mut cfg = test_daemon_cfg(home);
    cfg.enable_watcher = false;
    cfg.enable_broker = false;
    cfg.proxy_bin = Some(test_proxy_bin(home));
    let daemon = spawn_daemon_for_test(cfg).await.unwrap();

    // Disable both servers while unwrapped, then save "bare_off" snapshot (enabled=false, wrapped=false).
    unwrap_ok(
        send_rpc(
            &daemon.socket_path,
            Some("dis-ag-init"),
            Command::SetMcp {
                client: "antigravity".into(),
                server: "context7".into(),
                enabled: false,
                dry_run: false,
            },
        )
        .await,
    );
    unwrap_ok(
        send_rpc(
            &daemon.socket_path,
            Some("dis-cur-init"),
            Command::SetMcp {
                client: "cursor".into(),
                server: "alpha".into(),
                enabled: false,
                dry_run: false,
            },
        )
        .await,
    );
    unwrap_ok(
        send_rpc(
            &daemon.socket_path,
            Some("save-bare-off"),
            Command::SaveCurrentProfile {
                name: "bare_off".into(),
                description: "Both disabled and unwrapped".into(),
                overwrite: true,
            },
        )
        .await,
    );

    // Re-enable both, wrap & sync antigravity:context7 -> windsurf, and wrap + stash-disable cursor:alpha.
    unwrap_ok(
        send_rpc(
            &daemon.socket_path,
            Some("en-ag"),
            Command::SetMcp {
                client: "antigravity".into(),
                server: "context7".into(),
                enabled: true,
                dry_run: false,
            },
        )
        .await,
    );
    unwrap_ok(
        send_rpc(
            &daemon.socket_path,
            Some("en-cur"),
            Command::SetMcp {
                client: "cursor".into(),
                server: "alpha".into(),
                enabled: true,
                dry_run: false,
            },
        )
        .await,
    );
    unwrap_ok(
        send_rpc(
            &daemon.socket_path,
            Some("sync-ag-ws"),
            Command::SyncServerToClients {
                source_client: "antigravity".into(),
                source_server: "context7".into(),
                target_clients: vec!["windsurf".into()],
                conflict_policy: "skip".into(),
                allow_stateful_sync: false,
                dry_run: false,
            },
        )
        .await,
    );
    assert!(
        fs::read_to_string(&windsurf_path)
            .unwrap()
            .contains("antigravity__context7"),
        "windsurf must contain synced proxy stub before profile apply"
    );

    unwrap_ok(
        send_rpc(
            &daemon.socket_path,
            Some("wrap-cur-alpha"),
            Command::WrapMcp {
                client: "cursor".into(),
                server: "alpha".into(),
                share_mode: None,
                dry_run: false,
            },
        )
        .await,
    );
    // Disable cursor:alpha (StashAndRemove) while wrapped -> entry is now stashed & wrapped.
    unwrap_ok(
        send_rpc(
            &daemon.socket_path,
            Some("stash-cur-alpha"),
            Command::SetMcp {
                client: "cursor".into(),
                server: "alpha".into(),
                enabled: false,
                dry_run: false,
            },
        )
        .await,
    );
    assert!(
        !fs::read_to_string(&cursor_path).unwrap().contains("alpha"),
        "cursor:alpha must be stashed (absent from live config)"
    );

    // Apply "bare_off":
    // 1. antigravity:context7 must unsync windsurf stub BEFORE unwrapping source (no orphaned proxy stub!).
    // 2. cursor:alpha (stashed + wrapped) unwraps in stash (`UNWRAPPED_STASHED`) and must NOT fail with ServerNotFound!
    let apply_res: ApplyProfileResult = serde_json::from_value(unwrap_ok(
        send_rpc(
            &daemon.socket_path,
            Some("apply-bare-off"),
            Command::ApplyProfile {
                name: "bare_off".into(),
                dry_run: false,
            },
        )
        .await,
    ))
    .unwrap();
    assert_eq!(apply_res.applied_count, 2);

    let ws_after = fs::read_to_string(&windsurf_path).unwrap();
    assert!(
        !ws_after.contains("antigravity__context7") && !ws_after.contains("context7"),
        "windsurf must have no orphaned proxy stub after ApplyUserSnapshot unwrap: {ws_after}"
    );
    let snap: FullSnapshotDto = serde_json::from_value(unwrap_ok(
        send_rpc(&daemon.socket_path, None, Command::GetSnapshot).await,
    ))
    .unwrap();
    for m in &snap.mcps {
        assert!(
            m.synced_links.is_empty(),
            "no stale synced_links may remain after ApplyUserSnapshot unwrap"
        );
        assert_eq!(
            m.proxy_state,
            ProxyInstanceStateDto::Direct,
            "all servers in bare_off must be unwrapped"
        );
    }

    // Re-enabling cursor:alpha from stash must restore the UNWRAPPED original command, not a proxy stub!
    unwrap_ok(
        send_rpc(
            &daemon.socket_path,
            Some("reen-cur-alpha"),
            Command::SetMcp {
                client: "cursor".into(),
                server: "alpha".into(),
                enabled: true,
                dry_run: false,
            },
        )
        .await,
    );
    let cur_after = fs::read_to_string(&cursor_path).unwrap();
    assert!(
        cur_after.contains("/bin/echo") && !cur_after.contains("cursor__alpha"),
        "restored stashed entry must contain original unwrapped command: {cur_after}"
    );

    daemon.shutdown().await;
}

#[tokio::test]
async fn test_sync_server_preflight_avoids_mutating_source_on_target_conflict_or_parse_error() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();

    let ag_path = ClientId::Antigravity.default_config_path(home);
    let cursor_path = ClientId::Cursor.default_config_path(home);
    let windsurf_path = ClientId::Windsurf.default_config_path(home);
    fs::create_dir_all(ag_path.parent().unwrap()).unwrap();
    fs::create_dir_all(cursor_path.parent().unwrap()).unwrap();
    fs::create_dir_all(windsurf_path.parent().unwrap()).unwrap();

    let ag_original = r#"{"mcpServers":{"context7":{"command":"/bin/echo","args":["ctx7"]},"alpha":{"command":"/bin/echo","args":["alpha"]}}}"#;
    fs::write(&ag_path, ag_original).unwrap();
    fs::write(
        &cursor_path,
        r#"{"mcpServers":{"context7":{"command":"/bin/echo","args":["existing-cursor"]}}}"#,
    )
    .unwrap();
    fs::write(&windsurf_path, "{broken json").unwrap();

    let mut cfg = test_daemon_cfg(home);
    cfg.enable_watcher = false;
    cfg.enable_broker = false;
    cfg.proxy_bin = Some(test_proxy_bin(home));
    let daemon = spawn_daemon_for_test(cfg).await.unwrap();

    // 1. Target conflict under conflict_policy="skip" must fail BEFORE auto-wrapping source.
    let conflict_err = unwrap_err(
        send_rpc(
            &daemon.socket_path,
            Some("sync-preflight-conflict"),
            Command::SyncServerToClients {
                source_client: "antigravity".into(),
                source_server: "context7".into(),
                target_clients: vec!["cursor".into()],
                conflict_policy: "skip".into(),
                allow_stateful_sync: false,
                dry_run: false,
            },
        )
        .await,
    );
    assert_eq!(conflict_err.code, ErrorCode::ErrConfigConflict);
    assert_eq!(
        fs::read_to_string(&ag_path).unwrap(),
        ag_original,
        "source config must remain untouched when target fails preflight with conflict"
    );

    // 2. Target parse error must fail BEFORE auto-wrapping source.
    let parse_err = unwrap_err(
        send_rpc(
            &daemon.socket_path,
            Some("sync-preflight-parse"),
            Command::SyncServerToClients {
                source_client: "antigravity".into(),
                source_server: "alpha".into(),
                target_clients: vec!["windsurf".into()],
                conflict_policy: "skip".into(),
                allow_stateful_sync: false,
                dry_run: false,
            },
        )
        .await,
    );
    assert_eq!(parse_err.code, ErrorCode::ErrConfigParse);
    assert_eq!(
        fs::read_to_string(&ag_path).unwrap(),
        ag_original,
        "source config must remain untouched when target fails preflight with parse error"
    );

    let snap: FullSnapshotDto = serde_json::from_value(unwrap_ok(
        send_rpc(&daemon.socket_path, None, Command::GetSnapshot).await,
    ))
    .unwrap();
    for m in &snap.mcps {
        assert_eq!(
            m.proxy_state,
            ProxyInstanceStateDto::Direct,
            "failed sync preflight must leave 0 wrapped servers"
        );
    }

    daemon.shutdown().await;
}

#[tokio::test]
async fn test_sync_server_preflight_rejects_dangling_symlink_target_before_wrapping_source() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().unwrap();
    let home = tmp.path();

    let ag_path = ClientId::Antigravity.default_config_path(home);
    let windsurf_path = ClientId::Windsurf.default_config_path(home);
    fs::create_dir_all(ag_path.parent().unwrap()).unwrap();
    fs::create_dir_all(windsurf_path.parent().unwrap()).unwrap();

    let ag_original = r#"{"mcpServers":{"alpha":{"command":"/bin/echo","args":["alpha"]}}}"#;
    fs::write(&ag_path, ag_original).unwrap();

    // Target config path is a dangling symlink (`exists() == false`, `symlink_metadata().is_ok()`).
    let missing_target = home.join("dotfiles/nonexistent_windsurf_mcp.json");
    symlink(&missing_target, &windsurf_path).unwrap();
    assert!(!windsurf_path.exists());
    assert!(fs::symlink_metadata(&windsurf_path)
        .unwrap()
        .file_type()
        .is_symlink());

    let mut cfg = test_daemon_cfg(home);
    cfg.enable_watcher = false;
    cfg.enable_broker = false;
    cfg.proxy_bin = Some(test_proxy_bin(home));
    let daemon = spawn_daemon_for_test(cfg).await.unwrap();

    // 1. Dry-run must reject dangling symlink target cleanly.
    let dry_err = unwrap_err(
        send_rpc(
            &daemon.socket_path,
            Some("sync-dangling-dry"),
            Command::SyncServerToClients {
                source_client: "antigravity".into(),
                source_server: "alpha".into(),
                target_clients: vec!["windsurf".into()],
                conflict_policy: "skip".into(),
                allow_stateful_sync: false,
                dry_run: true,
            },
        )
        .await,
    );
    assert!(
        dry_err.message.contains("symlink"),
        "dry-run error should report dangling symlink target: {:?}",
        dry_err
    );

    // 2. Live sync must fail in preflight BEFORE auto-wrapping source and leave zero WAL lock.
    let live_err = unwrap_err(
        send_rpc(
            &daemon.socket_path,
            Some("sync-dangling-live"),
            Command::SyncServerToClients {
                source_client: "antigravity".into(),
                source_server: "alpha".into(),
                target_clients: vec!["windsurf".into()],
                conflict_policy: "skip".into(),
                allow_stateful_sync: false,
                dry_run: false,
            },
        )
        .await,
    );
    assert!(
        live_err.message.contains("symlink"),
        "live preflight error should report dangling symlink target: {:?}",
        live_err
    );
    assert_eq!(
        fs::read_to_string(&ag_path).unwrap(),
        ag_original,
        "source config must remain untouched when target is a dangling symlink"
    );
    assert!(
        fs::symlink_metadata(&windsurf_path)
            .unwrap()
            .file_type()
            .is_symlink(),
        "dangling symlink target must remain untouched"
    );
    assert!(!missing_target.exists());

    // 3. Subsequent mutation succeeds (proving zero leftover WAL journal / no ErrTxInProgress).
    let dis_ok = unwrap_ok(
        send_rpc(
            &daemon.socket_path,
            Some("post-dangling-disable"),
            Command::SetMcp {
                client: "antigravity".into(),
                server: "alpha".into(),
                enabled: false,
                dry_run: false,
            },
        )
        .await,
    );
    assert_eq!(dis_ok["enabled"], false);

    daemon.shutdown().await;
}

use std::fs;
use std::sync::atomic::{AtomicBool, Ordering};

use mcp_pulse_core::config::stash::Plaintext0600Stash;
use mcp_pulse_core::config::wal::{
    RecoveryOutcome, WalCrashPoint, WalEngine, WalJournal, WalState,
};
use mcp_pulse_core::config::wrap::{
    canonical_server_id, resolve_server_id_collision_free, scan_dangling_proxy_entries, WrapEngine,
    WrapMutationHookPoint,
};
use mcp_pulse_core::config::{
    adapter_for, discover_claude_code_project_servers, matches_canonical_proxy_stub_exact,
    ClientId, StubRemovalOutcome,
};
use mcp_pulse_core::paths::AppPaths;
use mcp_pulse_core::storage::audit_log::{AuditAction, AuditEntry, AuditLog};
use mcp_pulse_core::storage::state_db::StateDb;
use mcp_pulse_core::CoreError;
use sha2::{Digest, Sha256};
use tempfile::TempDir;

struct Harness {
    tmp: TempDir,
    paths: AppPaths,
    stash: Plaintext0600Stash,
    db: StateDb,
    audit: AuditLog,
}

impl Harness {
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

    fn proxy_bin(&self) -> std::path::PathBuf {
        self.tmp.path().join(".local").join("bin").join("mcp-pulse")
    }

    fn engine(&self) -> WrapEngine<'_> {
        WrapEngine::new(
            &self.paths.journal_path,
            &self.stash,
            &self.db,
            &self.audit,
            self.proxy_bin(),
        )
    }

    fn wal(&self) -> WalEngine<'_> {
        WalEngine::new(&self.paths.journal_path, &self.stash, &self.db, &self.audit)
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[test]
fn test_server_id_sanitize_no_collision() {
    let h = Harness::new();

    // Two distinct server names whose sanitized slugs collide ("a/b" vs "a_2fb" or "foo-bar" vs "foo/bar")
    assert_eq!(
        canonical_server_id(ClientId::Cursor, "a/b"),
        canonical_server_id(ClientId::Cursor, "a_2fb")
    );

    let id_a = resolve_server_id_collision_free(&h.db, ClientId::Cursor, "a/b", &["a/b", "a_2fb"])
        .unwrap();
    let id_b =
        resolve_server_id_collision_free(&h.db, ClientId::Cursor, "a_2fb", &["a/b", "a_2fb"])
            .unwrap();
    assert_ne!(
        id_a, id_b,
        "colliding sibling names MUST receive distinct IDs"
    );
    assert!(id_a.starts_with("cursor__a_2fb_"));
    assert!(id_b.starts_with("cursor__a_2fb_"));

    // Wrapping the first server preserves its existing ID when re-resolving later,
    // and forcing a second server whose slug matches base_id gets a collision-free suffix.
    let cur_path = ClientId::Cursor.default_config_path(h.tmp.path());
    fs::create_dir_all(cur_path.parent().unwrap()).unwrap();
    fs::write(
        &cur_path,
        r#"{"mcpServers":{"foo/bar":{"command":"node","args":["a.js"]}}}"#,
    )
    .unwrap();
    let wrapped = h
        .engine()
        .wrap_server_at(
            "tx-id-1",
            ClientId::Cursor,
            "foo/bar",
            &cur_path,
            None,
            None,
            false,
            "test",
            1_700_000_000,
        )
        .unwrap();

    let preserved =
        resolve_server_id_collision_free(&h.db, ClientId::Cursor, "foo/bar", &["foo/bar"]).unwrap();
    assert_eq!(
        preserved, wrapped.server_id,
        "existing wrapped server_id must remain stable across re-resolution"
    );

    let colliding_other =
        resolve_server_id_collision_free(&h.db, ClientId::Cursor, "foo_2fbar", &["foo_2fbar"])
            .unwrap();
    assert_ne!(
        colliding_other, wrapped.server_id,
        "DB collision against wrapped_servers must disambiguate new server_id"
    );
}

#[test]
fn test_canonical_stub_exact_match_rejects_tampered_args() {
    let expected_bin = "/Users/example/.local/bin/mcp-pulse";
    let expected_sid = "cursor__pw";
    let expected_client = "cursor";

    // 1. Canonical stub matches exact command + exact 5 args.
    assert!(matches_canonical_proxy_stub_exact(
        Some(expected_bin),
        &[
            "proxy".into(),
            "--server-id".into(),
            expected_sid.into(),
            "--client".into(),
            expected_client.into(),
        ],
        expected_bin,
        expected_sid,
        expected_client,
    ));

    // 2. Rejects tampered binary, extra flag, missing --client, wrong --client, wrong --server-id.
    let tampered_cases: &[(&str, Vec<&str>)] = &[
        (
            "/tmp/evil/mcp-pulse",
            vec![
                "proxy",
                "--server-id",
                expected_sid,
                "--client",
                expected_client,
            ],
        ),
        (
            "mcp-pulse",
            vec![
                "proxy",
                "--server-id",
                expected_sid,
                "--client",
                expected_client,
            ],
        ),
        (
            expected_bin,
            vec![
                "proxy",
                "--server-id",
                expected_sid,
                "--client",
                expected_client,
                "--evil",
            ],
        ),
        (expected_bin, vec!["proxy", "--server-id", expected_sid]),
        (
            expected_bin,
            vec!["proxy", "--server-id", expected_sid, "--client", "codex"],
        ),
        (
            expected_bin,
            vec![
                "proxy",
                "--server-id",
                "other__pw",
                "--client",
                expected_client,
            ],
        ),
    ];

    for (cmd, raw_args) in tampered_cases {
        let args: Vec<String> = raw_args.iter().map(|s| (*s).to_string()).collect();
        assert!(
            !matches_canonical_proxy_stub_exact(
                Some(cmd),
                &args,
                expected_bin,
                expected_sid,
                expected_client,
            ),
            "tampered stub ({cmd}, {args:?}) must be rejected"
        );
    }

    // 3. Adapter removal with canonical_for refuses tampered args on live JSON & TOML configs.
    let json_adapter = adapter_for(ClientId::Cursor);
    let tampered_json = serde_json::json!({
        "mcpServers": {
            "pw": {
                "command": expected_bin,
                "args": ["proxy", "--server-id", expected_sid, "--client", "cursor", "--extra"]
            }
        }
    })
    .to_string();
    let res = json_adapter
        .patch_remove_proxy_stub_if_canonical_for(
            &tampered_json,
            "pw",
            expected_sid,
            expected_bin,
            "cursor",
        )
        .unwrap();
    assert!(matches!(
        res,
        StubRemovalOutcome::UserModifiedSkipped { .. }
    ));

    let toml_adapter = adapter_for(ClientId::Codex);
    let tampered_toml = format!(
        "[mcp_servers.pw]\ncommand = \"{expected_bin}\"\nargs = [\"proxy\", \"--server-id\", \"{expected_sid}\", \"--client\", \"cursor\"]\n"
    );
    let res_toml = toml_adapter
        .patch_remove_proxy_stub_if_canonical_for(
            &tampered_toml,
            "pw",
            expected_sid,
            expected_bin,
            "codex",
        )
        .unwrap();
    assert!(matches!(
        res_toml,
        StubRemovalOutcome::UserModifiedSkipped { .. }
    ));
}

#[test]
fn test_unsync_crash_recovery_never_resurrects_stub() {
    let h = Harness::new();
    let ag_path = ClientId::Antigravity.default_config_path(h.tmp.path());
    let cur_path = ClientId::Cursor.default_config_path(h.tmp.path());
    fs::create_dir_all(ag_path.parent().unwrap()).unwrap();
    fs::create_dir_all(cur_path.parent().unwrap()).unwrap();

    fs::write(
        &ag_path,
        r#"{"mcpServers":{"pw":{"command":"npx","args":["@pw/mcp"]}}}"#,
    )
    .unwrap();
    fs::write(&cur_path, r#"{"mcpServers":{}}"#).unwrap();

    let wrapped = h
        .engine()
        .wrap_server_at(
            "tx-wrap-unsync",
            ClientId::Antigravity,
            "pw",
            &ag_path,
            None,
            None,
            false,
            "test",
            1_700_000_000,
        )
        .unwrap();
    let synced = h
        .engine()
        .sync_server_to_client(
            "tx-sync-unsync",
            &wrapped.server_id,
            "pw",
            ClientId::Cursor,
            &cur_path,
            "skip",
            false,
            "test",
            1_700_000_005,
        )
        .unwrap()
        .unwrap();

    // Case A: Simulated crash during unsync right at `AfterRenameBeforeCommit`.
    // Stub was removed in config while `synced_links` was tombstoned with tx_id.
    let err_pre_commit = h
        .engine()
        .unsync_server_with_hooks(
            "tx-unsync-crash-pre",
            &wrapped.server_id,
            ClientId::Cursor,
            &synced.link.target_server_name,
            &cur_path,
            false,
            "test",
            1_700_000_010,
            None,
            |pt| {
                if pt == WrapMutationHookPoint::AfterRenameBeforeCommit {
                    Err(CoreError::InvalidState(
                        "simulated-crash-before-commit".into(),
                    ))
                } else {
                    Ok(())
                }
            },
        )
        .unwrap_err();
    assert!(matches!(err_pre_commit, CoreError::InvalidState(_)));
    assert!(h.paths.journal_path.exists());
    // Active query excludes tombstoned row, while raw DB row still retains tombstoned_tx_id prior to COMMIT.
    assert!(h
        .db
        .find_synced_link_at_target(ClientId::Cursor, &synced.link.target_server_name)
        .unwrap()
        .is_none());
    let tomb_tx: Option<String> =
        h.db.conn()
            .query_row(
                "SELECT tombstoned_tx_id FROM synced_links WHERE link_id = ?1",
                [&synced.link.link_id],
                |r| r.get(0),
            )
            .unwrap();
    assert_eq!(tomb_tx.as_deref(), Some("tx-unsync-crash-pre"));

    // Recovery rolls back target stub AND untombstones synced_links consistently.
    let rec_a = h.wal().recover_on_startup().unwrap();
    assert_eq!(rec_a.outcome, RecoveryOutcome::RolledBack);
    let restored_link =
        h.db.find_synced_link_at_target(ClientId::Cursor, &synced.link.target_server_name)
            .unwrap()
            .expect("rollback must untombstone and preserve synced_links row");
    assert_eq!(restored_link.tombstoned_tx_id, None);
    let cur_servers = adapter_for(ClientId::Cursor)
        .list_servers(&fs::read_to_string(&cur_path).unwrap())
        .unwrap();
    assert!(cur_servers.iter().any(|s| s.name == "pw"));

    // Case B: Simulated crash during unsync at `AfterCommitted` (`WalState::Committed` on disk,
    // before tombstoned row delete runs). Recovery MUST finish delete & NEVER resurrect stub!
    let err_post_commit = h
        .engine()
        .unsync_server_with_hooks(
            "tx-unsync-crash-post",
            &wrapped.server_id,
            ClientId::Cursor,
            &synced.link.target_server_name,
            &cur_path,
            false,
            "test",
            1_700_000_020,
            None,
            |pt| {
                if pt == WrapMutationHookPoint::AfterCommitted {
                    Err(CoreError::InvalidState(
                        "simulated-crash-after-commit".into(),
                    ))
                } else {
                    Ok(())
                }
            },
        )
        .unwrap_err();
    assert!(matches!(err_post_commit, CoreError::InvalidState(_)));
    let journal: WalJournal =
        serde_json::from_slice(&fs::read(&h.paths.journal_path).unwrap()).unwrap();
    assert_eq!(journal.state, WalState::Committed);

    let rec_b = h.wal().recover_on_startup().unwrap();
    assert_eq!(rec_b.outcome, RecoveryOutcome::CompletedCommit);
    assert!(!h.paths.journal_path.exists());
    assert!(
        h.db.list_synced_links().unwrap().is_empty(),
        "post-Committed WAL recovery must purge tombstoned synced_link"
    );
    let cur_after = adapter_for(ClientId::Cursor)
        .list_servers(&fs::read_to_string(&cur_path).unwrap())
        .unwrap();
    assert!(
        cur_after.is_empty(),
        "post-Committed unsync recovery MUST NEVER resurrect stub in config"
    );
}

#[test]
fn test_sync_crash_before_commit_writes_no_false_audit() {
    let h = Harness::new();
    let ag_path = ClientId::Antigravity.default_config_path(h.tmp.path());
    let cur_path = ClientId::Cursor.default_config_path(h.tmp.path());
    fs::create_dir_all(ag_path.parent().unwrap()).unwrap();
    fs::create_dir_all(cur_path.parent().unwrap()).unwrap();
    fs::write(
        &ag_path,
        r#"{"mcpServers":{"cg":{"command":"node","args":["cg.js"]}}}"#,
    )
    .unwrap();
    fs::write(&cur_path, r#"{"mcpServers":{}}"#).unwrap();

    let now_secs = 1_700_000_100;
    let date_str = AuditEntry::format_utc(now_secs)[..10].to_string();
    let wrapped = h
        .engine()
        .wrap_server_at(
            "tx-wrap-audit",
            ClientId::Antigravity,
            "cg",
            &ag_path,
            None,
            None,
            false,
            "test",
            now_secs,
        )
        .unwrap();

    // Crash during sync right after target rename BEFORE `WalState::Committed`:
    // zero SYNCED audit entries may exist on disk!
    let crash_err = h
        .engine()
        .sync_server_to_client_with_hooks(
            "tx-sync-no-audit",
            &wrapped.server_id,
            "cg",
            ClientId::Cursor,
            &cur_path,
            "skip",
            false,
            "test",
            now_secs,
            None,
            |pt| {
                if pt == WrapMutationHookPoint::AfterRenameBeforeCommit {
                    Err(CoreError::InvalidState("crash-before-committed".into()))
                } else {
                    Ok(())
                }
            },
        )
        .unwrap_err();
    assert!(matches!(crash_err, CoreError::InvalidState(_)));

    let entries_before_recover = h.audit.read_entries_for_date(&date_str).unwrap();
    assert!(
        !entries_before_recover
            .iter()
            .any(|e| e.action == AuditAction::CrossAppSync && e.outcome == "SYNCED"),
        "sync crash before WalState::Committed must NEVER emit false SYNCED audit"
    );

    let rec = h.wal().recover_on_startup().unwrap();
    assert_eq!(rec.outcome, RecoveryOutcome::RolledBack);
    assert!(h.db.list_synced_links().unwrap().is_empty());

    // Normal sync asserts audit is written strictly AFTER Committed hook!
    let mut saw_committed_without_synced_audit = false;
    let _ok = h
        .engine()
        .sync_server_to_client_with_hooks(
            "tx-sync-ok-after",
            &wrapped.server_id,
            "cg",
            ClientId::Cursor,
            &cur_path,
            "skip",
            false,
            "test",
            now_secs,
            None,
            |pt| {
                if pt == WrapMutationHookPoint::AfterCommitted {
                    let entries = h.audit.read_entries_for_date(&date_str).unwrap();
                    saw_committed_without_synced_audit = !entries
                        .iter()
                        .any(|e| e.tx_id == "tx-sync-ok-after" && e.outcome == "SYNCED");
                }
                Ok(())
            },
        )
        .unwrap()
        .unwrap();
    assert!(saw_committed_without_synced_audit);
    let entries_after = h.audit.read_entries_for_date(&date_str).unwrap();
    assert!(entries_after
        .iter()
        .any(|e| e.tx_id == "tx-sync-ok-after" && e.outcome == "SYNCED"));
}

#[test]
fn test_wrap_post_rename_kill_switch_race_rolls_back() {
    let h = Harness::new();
    let cur_path = ClientId::Cursor.default_config_path(h.tmp.path());
    fs::create_dir_all(cur_path.parent().unwrap()).unwrap();
    let orig = r#"{"mcpServers":{"demo":{"command":"npx","args":["demo-mcp"]}}}"#;
    fs::write(&cur_path, orig).unwrap();

    // Part A: kill-switch created mid-transaction right after atomic rename -> CAS rollback!
    let ks_path = h.paths.disable_v2_path();
    let ks_path_a = ks_path.clone();
    let err_a = h
        .engine()
        .wrap_server_at_with_hooks(
            "tx-ks-race-a",
            ClientId::Cursor,
            "demo",
            &cur_path,
            None,
            None,
            false,
            "test",
            1_700_000_200,
            None,
            |pt| {
                if pt == WrapMutationHookPoint::AfterRenameBeforeCommit {
                    fs::write(&ks_path_a, b"1").unwrap();
                }
                Ok(())
            },
        )
        .unwrap_err();
    assert!(
        matches!(err_a, CoreError::UnsupportedOperation { .. }),
        "expected kill-switch rollback error, got {err_a:?}"
    );
    assert!(!h.paths.journal_path.exists());
    assert!(h.db.list_wrapped_servers().unwrap().is_empty());
    let live_after_a = fs::read_to_string(&cur_path).unwrap();
    let servers_a = adapter_for(ClientId::Cursor)
        .list_servers(&live_after_a)
        .unwrap();
    assert_eq!(servers_a.len(), 1);
    assert_eq!(servers_a[0].command.as_deref(), Some("npx"));
    assert_eq!(servers_a[0].args, vec!["demo-mcp"]);

    // Part B: external edit + kill-switch race post-rename -> refuses overwrite (`NeedsManualReview`)!
    let _ = fs::remove_file(&ks_path);
    fs::write(&cur_path, orig).unwrap();
    let ks_path_b = ks_path.clone();
    let cur_path_b = cur_path.clone();
    let err_b = h
        .engine()
        .wrap_server_at_with_hooks(
            "tx-ks-race-b",
            ClientId::Cursor,
            "demo",
            &cur_path,
            None,
            None,
            false,
            "test",
            1_700_000_210,
            None,
            |pt| {
                if pt == WrapMutationHookPoint::AfterRenameBeforeCommit {
                    fs::write(&ks_path_b, b"1").unwrap();
                    fs::write(
                        &cur_path_b,
                        r#"{"mcpServers":{"demo":{"command":"user-edited"}}}"#,
                    )
                    .unwrap();
                }
                Ok(())
            },
        )
        .unwrap_err();
    assert!(
        matches!(err_b, CoreError::NeedsManualReview { .. }),
        "external edit during post-rename rollback must trigger NeedsManualReview, got {err_b:?}"
    );
    let journal: WalJournal =
        serde_json::from_slice(&fs::read(&h.paths.journal_path).unwrap()).unwrap();
    assert_eq!(journal.state, WalState::NeedsManualReview);
    assert!(fs::read_to_string(&cur_path)
        .unwrap()
        .contains("user-edited"));
}

#[test]
fn test_unwrap_all_cleans_synced_links() {
    let h = Harness::new();
    let ag_path = ClientId::Antigravity.default_config_path(h.tmp.path());
    let cur_path = ClientId::Cursor.default_config_path(h.tmp.path());
    let codex_path = ClientId::Codex.default_config_path(h.tmp.path());
    fs::create_dir_all(ag_path.parent().unwrap()).unwrap();
    fs::create_dir_all(cur_path.parent().unwrap()).unwrap();
    fs::create_dir_all(codex_path.parent().unwrap()).unwrap();

    let ag_orig = r#"{"mcpServers":{"ctx":{"command":"npx","args":["@up/ctx"]}}}"#;
    fs::write(&ag_path, ag_orig).unwrap();
    fs::write(&cur_path, r#"{"mcpServers":{}}"#).unwrap();
    fs::write(&codex_path, "").unwrap();

    let wrapped = h
        .engine()
        .wrap_server_at(
            "tx-wrap-uall",
            ClientId::Antigravity,
            "ctx",
            &ag_path,
            None,
            None,
            false,
            "test",
            1_700_000_300,
        )
        .unwrap();
    h.engine()
        .sync_server_to_client(
            "tx-sync-cur-uall",
            &wrapped.server_id,
            "ctx",
            ClientId::Cursor,
            &cur_path,
            "skip",
            false,
            "test",
            1_700_000_301,
        )
        .unwrap()
        .unwrap();
    h.engine()
        .sync_server_to_client(
            "tx-sync-codex-uall",
            &wrapped.server_id,
            "ctx",
            ClientId::Codex,
            &codex_path,
            "skip",
            false,
            "test",
            1_700_000_302,
        )
        .unwrap()
        .unwrap();
    assert_eq!(h.db.list_synced_links().unwrap().len(), 2);

    // Trigger unwrap_all directly WITHOUT manually calling unsync_server first (`NEW-14`)!
    let outcomes = h.engine().unwrap_all(false).unwrap();
    assert_eq!(outcomes.len(), 1);
    assert!(h.db.list_synced_links().unwrap().is_empty());
    assert!(h.db.list_wrapped_servers().unwrap().is_empty());
    assert!(scan_dangling_proxy_entries(h.tmp.path()).is_empty());
    assert_eq!(fs::read_to_string(&ag_path).unwrap(), ag_orig);
}

#[test]
fn test_wrap_disable_unwrap_preserves_disabled_state() {
    let h = Harness::new();

    // Part A: StashAndRemove host (Cursor): Wrap -> Disable -> Unwrap MUST keep server disabled
    // and restore original upstream inside stash file!
    let cur_path = ClientId::Cursor.default_config_path(h.tmp.path());
    fs::create_dir_all(cur_path.parent().unwrap()).unwrap();
    fs::write(
        &cur_path,
        r#"{
  "mcpServers": {
    "pw": {
      "command": "npx",
      "args": ["@playwright/mcp"],
      "env": { "TOKEN": "secret-123" }
    }
  }
}"#,
    )
    .unwrap();

    h.engine()
        .wrap_server_at(
            "tx-f10-wrap-cur",
            ClientId::Cursor,
            "pw",
            &cur_path,
            None,
            None,
            false,
            "test",
            1_700_000_400,
        )
        .unwrap();

    // Disable removes `pw` stub from mcp.json and puts proxy stub in stash file.
    h.wal()
        .execute_disable(
            "tx-f10-disable-cur",
            ClientId::Cursor,
            "pw",
            &cur_path,
            "test",
            1_700_000_401,
        )
        .unwrap();
    assert!(adapter_for(ClientId::Cursor)
        .list_servers(&fs::read_to_string(&cur_path).unwrap())
        .unwrap()
        .is_empty());
    let stash_path = h.stash.stash_path(ClientId::Cursor, "pw");
    assert!(stash_path.exists());

    // Now UNWRAP while stashed/disabled! Must NOT re-enable in mcp.json; stash must now hold original upstream!
    h.engine()
        .unwrap_server_at(
            "tx-f10-unwrap-cur",
            ClientId::Cursor,
            "pw",
            &cur_path,
            false,
            "test",
            1_700_000_402,
        )
        .unwrap();
    assert!(
        adapter_for(ClientId::Cursor)
            .list_servers(&fs::read_to_string(&cur_path).unwrap())
            .unwrap()
            .is_empty(),
        "unwrapping a stashed/disabled server must NOT accidentally re-enable it in live config"
    );
    assert!(h.db.get_wrapped_server("cursor__pw").unwrap().is_none());

    // Re-enabling later via WalEngine restores the ORIGINAL upstream node (npx, NOT mcp-pulse)!
    h.wal()
        .execute_enable(
            "tx-f10-enable-cur",
            ClientId::Cursor,
            "pw",
            &cur_path,
            "test",
            1_700_000_403,
        )
        .unwrap();
    let cur_restored = adapter_for(ClientId::Cursor)
        .list_servers(&fs::read_to_string(&cur_path).unwrap())
        .unwrap();
    assert_eq!(cur_restored.len(), 1);
    assert_eq!(cur_restored[0].command.as_deref(), Some("npx"));
    assert_eq!(cur_restored[0].args, vec!["@playwright/mcp"]);

    // Part B: ToggleFlag host (OpenCodeJsonc): Wrap -> Disable -> Unwrap restores original upstream with enabled: false!
    let oc_path = ClientId::OpenCodeJsonc.default_config_path(h.tmp.path());
    fs::create_dir_all(oc_path.parent().unwrap()).unwrap();
    fs::write(
        &oc_path,
        r#"{
  // OpenCode config
  "mcp": {
    "pw": {
      "type": "local",
      "command": ["npx", "@playwright/mcp"],
      "enabled": true
    }
  }
}"#,
    )
    .unwrap();

    h.engine()
        .wrap_server_at(
            "tx-f10-wrap-oc",
            ClientId::OpenCodeJsonc,
            "pw",
            &oc_path,
            None,
            None,
            false,
            "test",
            1_700_000_410,
        )
        .unwrap();
    h.wal()
        .execute_disable(
            "tx-f10-disable-oc",
            ClientId::OpenCodeJsonc,
            "pw",
            &oc_path,
            "test",
            1_700_000_411,
        )
        .unwrap();
    h.engine()
        .unwrap_server_at(
            "tx-f10-unwrap-oc",
            ClientId::OpenCodeJsonc,
            "pw",
            &oc_path,
            false,
            "test",
            1_700_000_412,
        )
        .unwrap();
    let oc_after = fs::read_to_string(&oc_path).unwrap();
    let oc_parsed = adapter_for(ClientId::OpenCodeJsonc)
        .list_servers(&oc_after)
        .unwrap();
    assert_eq!(oc_parsed.len(), 1);
    assert!(
        !oc_parsed[0].enabled,
        "disabled state must be preserved on ToggleFlag unwrap"
    );
    assert_eq!(oc_parsed[0].command.as_deref(), Some("npx"));
    assert_eq!(oc_parsed[0].args, vec!["@playwright/mcp"]);
}

#[test]
fn test_opencode_dual_schema_and_dry_run_parity() {
    let h = Harness::new();

    for (client, ext_raw) in [
        (
            ClientId::OpenCodeJson,
            r#"{
  "mcp": {
    "direct_srv": { "type": "local", "command": ["npx", "dir-srv"], "enabled": true },
    "servers": {
      "nested_srv": { "type": "local", "command": ["uvx", "nest-srv"], "enabled": true }
    }
  }
}"#,
        ),
        (
            ClientId::OpenCodeJsonc,
            r#"{
  // top comment
  "mcp": {
    "direct_srv": { "type": "local", "command": ["npx", "dir-srv"], "enabled": true },
    "servers": {
      "nested_srv": { "type": "local", "command": ["uvx", "nest-srv"], "enabled": true }
    }
  }
}"#,
        ),
    ] {
        let cfg_path = client.default_config_path(h.tmp.path());
        fs::create_dir_all(cfg_path.parent().unwrap()).unwrap();
        fs::write(&cfg_path, ext_raw).unwrap();

        let adapter = adapter_for(client);
        let list = adapter.list_servers(ext_raw).unwrap();
        assert_eq!(list.len(), 2);
        assert!(list.iter().any(|s| s.name == "direct_srv" && s.wrappable));
        assert!(list.iter().any(|s| s.name == "nested_srv" && s.wrappable));

        for srv in ["direct_srv", "nested_srv"] {
            let dry = h
                .engine()
                .wrap_server_at(
                    &format!("tx-dry-{}-{}", client.slug(), srv),
                    client,
                    srv,
                    &cfg_path,
                    None,
                    None,
                    true,
                    "test",
                    1_700_000_500,
                )
                .unwrap();
            assert!(dry.dry_run);
            let live = h
                .engine()
                .wrap_server_at(
                    &format!("tx-live-{}-{}", client.slug(), srv),
                    client,
                    srv,
                    &cfg_path,
                    None,
                    None,
                    false,
                    "test",
                    1_700_000_501,
                )
                .unwrap();
            assert_eq!(
                dry.sha256_after,
                live.sha256_after,
                "dry-run SHA must match actual write parity for {srv} in {}",
                client.slug()
            );
        }

        h.engine().unwrap_all(false).unwrap();
        assert_eq!(fs::read_to_string(&cfg_path).unwrap(), ext_raw);
    }

    // Duplicate server in BOTH `mcp.<name>` AND `mcp.servers.<name>` MUST mark ambiguous + reject patch!
    let conflict_raw = r#"{
  "mcp": {
    "dup": { "type": "local", "command": ["npx", "a"] },
    "servers": {
      "dup": { "type": "local", "command": ["npx", "b"] }
    }
  }
}"#;
    let oc_adapter = adapter_for(ClientId::OpenCodeJsonc);
    let parsed_conflict = oc_adapter.list_servers(conflict_raw).unwrap();
    assert_eq!(parsed_conflict.len(), 1);
    assert!(parsed_conflict[0].ambiguous);
    assert!(!parsed_conflict[0].wrappable);
    assert_eq!(
        parsed_conflict[0].blocked_reason_code.as_deref(),
        Some("ambiguous_opencode_schema")
    );
    let patch_err = oc_adapter
        .patch_replace_server_node(conflict_raw, "dup", "x", "mcp-pulse", "opencode")
        .unwrap_err();
    assert!(matches!(patch_err, CoreError::ConfigConflict { .. }));
}

#[test]
fn test_claude_code_project_scoped_discovery_read_only() {
    let h = Harness::new();
    let claude_path = ClientId::ClaudeCode.default_config_path(h.tmp.path());
    fs::write(
        &claude_path,
        r#"{
  "mcpServers": {
    "user_global": { "command": "npx", "args": ["global-mcp"] }
  },
  "projects": {
    "/Users/dev/work/proj-a": {
      "mcpServers": {
        "proj_tool": { "command": "uvx", "args": ["proj-mcp"] },
        "proj_disabled": { "command": "node", "args": ["off.js"], "disabled": true }
      }
    }
  }
}"#,
    )
    .unwrap();

    let project_servers = discover_claude_code_project_servers(h.tmp.path()).unwrap();
    assert_eq!(project_servers.len(), 2);
    for ps in &project_servers {
        assert!(ps.project_scoped);
        assert!(!ps.wrappable);
        assert_eq!(ps.blocked_reason_code, "project_scoped_read_only");
        let parsed = ps.to_parsed_server();
        assert!(parsed.project_scoped);
        assert!(!parsed.wrappable);
        assert_eq!(
            parsed.blocked_reason_code.as_deref(),
            Some("project_scoped_read_only")
        );
    }
    let disabled_one = project_servers
        .iter()
        .find(|p| p.name == "proj_disabled")
        .unwrap();
    assert!(!disabled_one.enabled);
}

#[test]
fn test_wal_cancel_flag_aborts_before_rename_and_post_rename_rolls_back() {
    let h = Harness::new();
    let cur_path = ClientId::Cursor.default_config_path(h.tmp.path());
    fs::create_dir_all(cur_path.parent().unwrap()).unwrap();
    let orig = r#"{"mcpServers":{"demo":{"command":"npx","args":["a"]}}}"#;
    fs::write(&cur_path, orig).unwrap();

    // 1. Cancel before target rename aborts cleanly and preserves untouched config.
    let cancel_before = AtomicBool::new(false);
    let err_before = h
        .engine()
        .wrap_server_at_with_hooks(
            "tx-cancel-before",
            ClientId::Cursor,
            "demo",
            &cur_path,
            None,
            None,
            false,
            "test",
            1_700_000_600,
            Some(&cancel_before),
            |pt| {
                if pt == WrapMutationHookPoint::BeforeRename {
                    cancel_before.store(true, Ordering::SeqCst);
                }
                Ok(())
            },
        )
        .unwrap_err();
    assert!(matches!(err_before, CoreError::InvalidState(_)));
    assert_eq!(fs::read_to_string(&cur_path).unwrap(), orig);
    assert!(!h.paths.journal_path.exists());
    assert!(h.db.list_wrapped_servers().unwrap().is_empty());

    // 2. Cancel on WAL execute_disable post-stash aborts before target write.
    let cancel_wal = AtomicBool::new(false);
    let err_wal = h
        .wal()
        .execute_disable_with_hook_and_cancel(
            "tx-cancel-wal",
            ClientId::Cursor,
            "demo",
            &cur_path,
            "test",
            1_700_000_601,
            Some(&cancel_wal),
            |pt, _| {
                if pt == WalCrashPoint::AfterStashWritten {
                    cancel_wal.store(true, Ordering::SeqCst);
                }
                Ok(())
            },
        )
        .unwrap_err();
    assert!(matches!(err_wal, CoreError::InvalidState(_)));
    assert_eq!(fs::read_to_string(&cur_path).unwrap(), orig);
    assert!(!h.paths.journal_path.exists());
    assert_eq!(
        sha256_hex(fs::read_to_string(&cur_path).unwrap().as_bytes()),
        sha256_hex(orig.as_bytes())
    );
}

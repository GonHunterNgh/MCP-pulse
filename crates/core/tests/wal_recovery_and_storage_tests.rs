use std::fs;
use std::os::unix::fs::PermissionsExt;

use mcp_pulse_core::config::flag_verifier::{FlagVerifier, FlagVerifierConfig, LiveMcpObservation};
use mcp_pulse_core::config::stash::{Plaintext0600Stash, StashCodec};
use mcp_pulse_core::config::wal::{
    RecoveryOutcome, WalCrashPoint, WalEngine, WalJournal, WalOpKind, WalState,
};
use mcp_pulse_core::config::{adapter_for, ClientId, DisableStrategy};
use mcp_pulse_core::storage::audit_log::{AuditAction, AuditEntry, AuditLog};
use mcp_pulse_core::storage::state_db::StateDb;
use mcp_pulse_core::CoreError;
use sha2::{Digest, Sha256};
use tempfile::TempDir;

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

struct TestEnv {
    _dir: TempDir,
    target_path: std::path::PathBuf,
    journal_path: std::path::PathBuf,
    stash: Plaintext0600Stash,
    db: StateDb,
    audit: AuditLog,
}

impl TestEnv {
    fn new(filename: &str, initial_content: &str) -> Self {
        let dir = TempDir::new().unwrap();
        let target_path = dir.path().join(filename);
        let journal_path = dir.path().join("journal.json");
        let stash_dir = dir.path().join("stash");
        let backups_dir = dir.path().join("backups");
        let audit_dir = dir.path().join("audit");
        let db_path = dir.path().join("state.db");
        fs::create_dir_all(&stash_dir).unwrap();
        fs::create_dir_all(&backups_dir).unwrap();
        fs::create_dir_all(&audit_dir).unwrap();
        fs::write(&target_path, initial_content).unwrap();

        let stash = Plaintext0600Stash::new(stash_dir, backups_dir);
        let db = StateDb::open(&db_path).unwrap();
        let audit = AuditLog::new(audit_dir);
        Self {
            _dir: dir,
            target_path,
            journal_path,
            stash,
            db,
            audit,
        }
    }

    fn wal(&self) -> WalEngine<'_> {
        WalEngine::new(&self.journal_path, &self.stash, &self.db, &self.audit)
    }
}

const ANTIGRAVITY_SAMPLE: &str = r#"{
  "mcpServers": {
    "claude-mem": {
      "command": "bun",
      "args": ["mem.js"],
      "env": {
        "API_TOKEN": "secret-wal-token"
      }
    },
    "context7": {
      "command": "npx",
      "args": ["-y", "context7"]
    }
  }
}
"#;

#[test]
fn test_wal_crash_at_preparing_and_stash_written_target_unchanged_rolls_back() {
    let env = TestEnv::new("mcp_config.json", ANTIGRAVITY_SAMPLE);
    let wal = env.wal();

    // Crash at PREPARING
    let res_prep = wal.execute_disable_with_hook(
        "tx-prep-1",
        ClientId::Antigravity,
        "claude-mem",
        &env.target_path,
        "test-caller",
        1_700_000_000,
        |point, _| {
            if point == WalCrashPoint::AfterPreparing {
                Err(CoreError::InvalidState("simulated crash".into()))
            } else {
                Ok(())
            }
        },
    );
    assert!(res_prep.is_err());
    assert!(env.journal_path.exists());

    let rec_prep = wal.recover_on_startup().unwrap();
    assert_eq!(rec_prep.outcome, RecoveryOutcome::RolledBack);
    assert!(!env.journal_path.exists());
    assert_eq!(
        fs::read_to_string(&env.target_path).unwrap(),
        ANTIGRAVITY_SAMPLE
    );

    // Crash at STASH_WRITTEN with target still unchanged
    let res_stash = wal.execute_disable_with_hook(
        "tx-stash-rb-1",
        ClientId::Antigravity,
        "claude-mem",
        &env.target_path,
        "test-caller",
        1_700_000_010,
        |point, _| {
            if point == WalCrashPoint::AfterStashWritten {
                Err(CoreError::InvalidState("simulated crash".into()))
            } else {
                Ok(())
            }
        },
    );
    assert!(res_stash.is_err());
    assert!(env
        .stash
        .read_stash(ClientId::Antigravity, "claude-mem")
        .unwrap()
        .is_some());

    let rec_stash = wal.recover_on_startup().unwrap();
    assert_eq!(rec_stash.outcome, RecoveryOutcome::RolledBack);
    assert!(!env.journal_path.exists());
    assert!(
        env.stash
            .read_stash(ClientId::Antigravity, "claude-mem")
            .unwrap()
            .is_none(),
        "rollback MUST zero-unlink orphan stash"
    );
    assert_eq!(
        fs::read_to_string(&env.target_path).unwrap(),
        ANTIGRAVITY_SAMPLE
    );
}

#[test]
fn test_wal_crash_at_stash_written_with_target_after_commits_and_dedupes_audit() {
    let env = TestEnv::new("mcp_config.json", ANTIGRAVITY_SAMPLE);
    let wal = env.wal();

    let adapter = adapter_for(ClientId::Antigravity);
    let (patched, _) = adapter
        .patch_remove_for_stash(ANTIGRAVITY_SAMPLE, "claude-mem")
        .unwrap();
    let sha_after = sha256_hex(patched.as_bytes());

    // Simulate crash right after STASH_WRITTEN, AND simulate target file already has `after` bytes
    let res = wal.execute_disable_with_hook(
        "tx-dedupe-1",
        ClientId::Antigravity,
        "claude-mem",
        &env.target_path,
        "test-caller",
        1_700_000_100,
        |point, _| {
            if point == WalCrashPoint::AfterStashWritten {
                fs::write(&env.target_path, patched.as_bytes()).unwrap();
                Err(CoreError::InvalidState("simulated crash".into()))
            } else {
                Ok(())
            }
        },
    );
    assert!(res.is_err());

    let saved_journal_bytes = fs::read(&env.journal_path).unwrap();
    let rec = wal.recover_on_startup().unwrap();
    assert_eq!(rec.outcome, RecoveryOutcome::CompletedCommit);
    assert!(!env.journal_path.exists());
    assert_eq!(sha256_hex(&fs::read(&env.target_path).unwrap()), sha_after);

    let entries = env.audit.read_entries_for_date("2023-11-14").unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].tx_id, "tx-dedupe-1");

    // Re-run recovery with the exact same journal re-planted: MUST NOT duplicate audit!
    fs::write(&env.journal_path, saved_journal_bytes).unwrap();
    let rec2 = wal.recover_on_startup().unwrap();
    assert_eq!(rec2.outcome, RecoveryOutcome::CompletedCommit);
    let entries_after = env.audit.read_entries_for_date("2023-11-14").unwrap();
    assert_eq!(entries_after.len(), 1);
}

#[test]
fn test_wal_crash_external_edit_enters_needs_manual_review_and_preserves_artifacts() {
    let env = TestEnv::new("mcp_config.json", ANTIGRAVITY_SAMPLE);
    let wal = env.wal();

    let res = wal.execute_disable_with_hook(
        "tx-manual-1",
        ClientId::Antigravity,
        "claude-mem",
        &env.target_path,
        "test-caller",
        1_700_000_200,
        |point, _| {
            if point == WalCrashPoint::AfterStashWritten {
                // External user edit neither `before` nor `after`
                fs::write(
                    &env.target_path,
                    r#"{"mcpServers":{"user-custom":{"command":"echo"}}}"#,
                )
                .unwrap();
                Err(CoreError::InvalidState("simulated crash".into()))
            } else {
                Ok(())
            }
        },
    );
    assert!(res.is_err());

    let rec = wal.recover_on_startup().unwrap();
    assert!(matches!(
        rec.outcome,
        RecoveryOutcome::NeedsManualReview { .. }
    ));

    // BOTH backup AND stash MUST remain untouched, and external edit is NEVER overwritten
    assert!(env
        .stash
        .read_stash(ClientId::Antigravity, "claude-mem")
        .unwrap()
        .is_some());
    assert_eq!(
        env.stash.list_backups(ClientId::Antigravity).unwrap().len(),
        1
    );
    assert!(fs::read_to_string(&env.target_path)
        .unwrap()
        .contains("user-custom"));

    // Journal remains in NeedsManualReview and blocks further writes until resolved
    let j: WalJournal =
        serde_json::from_str(&fs::read_to_string(&env.journal_path).unwrap()).unwrap();
    assert_eq!(j.state, WalState::NeedsManualReview);
    let blocked = wal.execute_disable(
        "tx-blocked",
        ClientId::Antigravity,
        "context7",
        &env.target_path,
        "test-caller",
        1_700_000_205,
    );
    assert!(matches!(blocked, Err(CoreError::NeedsManualReview { .. })));
}

#[test]
fn test_wal_enable_crash_at_target_written_and_stash_removed_and_committed() {
    let env = TestEnv::new("mcp_config.json", ANTIGRAVITY_SAMPLE);
    let wal = env.wal();

    // Disable normally first
    wal.execute_disable(
        "tx-dis-1",
        ClientId::Antigravity,
        "claude-mem",
        &env.target_path,
        "cli",
        1_700_000_300,
    )
    .unwrap();
    assert!(env
        .stash
        .read_stash(ClientId::Antigravity, "claude-mem")
        .unwrap()
        .is_some());

    // 1. Crash during Enable at TARGET_WRITTEN -> completes commit & removes stash
    let res_tw = wal.execute_enable_with_hook(
        "tx-en-tw",
        ClientId::Antigravity,
        "claude-mem",
        &env.target_path,
        "cli",
        1_700_000_310,
        |point, _| {
            if point == WalCrashPoint::AfterTargetWritten {
                Err(CoreError::InvalidState("crash at target written".into()))
            } else {
                Ok(())
            }
        },
    );
    assert!(res_tw.is_err());
    let rec_tw = wal.recover_on_startup().unwrap();
    assert_eq!(rec_tw.outcome, RecoveryOutcome::CompletedCommit);
    assert!(env
        .stash
        .read_stash(ClientId::Antigravity, "claude-mem")
        .unwrap()
        .is_none());

    // Disable again, then crash during Enable at STASH_REMOVED
    wal.execute_disable(
        "tx-dis-2",
        ClientId::Antigravity,
        "claude-mem",
        &env.target_path,
        "cli",
        1_700_000_320,
    )
    .unwrap();

    let res_sr = wal.execute_enable_with_hook(
        "tx-en-sr",
        ClientId::Antigravity,
        "claude-mem",
        &env.target_path,
        "cli",
        1_700_000_330,
        |point, _| {
            if point == WalCrashPoint::AfterStashRemoved {
                Err(CoreError::InvalidState("crash at stash removed".into()))
            } else {
                Ok(())
            }
        },
    );
    assert!(res_sr.is_err());
    let j: WalJournal =
        serde_json::from_str(&fs::read_to_string(&env.journal_path).unwrap()).unwrap();
    assert_eq!(j.op, WalOpKind::EnableRestore);
    assert_eq!(j.state, WalState::StashRemoved);

    let rec_sr = wal.recover_on_startup().unwrap();
    assert_eq!(rec_sr.outcome, RecoveryOutcome::CompletedCommit);
    assert!(!env.journal_path.exists());
    let parsed = adapter_for(ClientId::Antigravity)
        .list_servers(&fs::read_to_string(&env.target_path).unwrap())
        .unwrap();
    assert!(parsed.iter().any(|s| s.name == "claude-mem"));

    // Disable again, then crash at COMMITTED -> clean journal unlink without duplicate audit
    wal.execute_disable(
        "tx-dis-3",
        ClientId::Antigravity,
        "claude-mem",
        &env.target_path,
        "cli",
        1_700_000_340,
    )
    .unwrap();
    let res_cm = wal.execute_enable_with_hook(
        "tx-en-cm",
        ClientId::Antigravity,
        "claude-mem",
        &env.target_path,
        "cli",
        1_700_000_350,
        |point, _| {
            if point == WalCrashPoint::AfterCommitted {
                Err(CoreError::InvalidState("crash after committed".into()))
            } else {
                Ok(())
            }
        },
    );
    assert!(res_cm.is_err());
    let rec_cm = wal.recover_on_startup().unwrap();
    assert_eq!(rec_cm.outcome, RecoveryOutcome::CompletedCommit);
    assert!(!env.journal_path.exists());

    // Disable again, crash at TARGET_WRITTEN -> completes Disable commit cleanly
    let res_dis_tw = wal.execute_disable_with_hook(
        "tx-dis-tw",
        ClientId::Antigravity,
        "claude-mem",
        &env.target_path,
        "cli",
        1_700_000_360,
        |point, _| {
            if point == WalCrashPoint::AfterTargetWritten {
                Err(CoreError::InvalidState("crash dis target written".into()))
            } else {
                Ok(())
            }
        },
    );
    assert!(res_dis_tw.is_err());
    let rec_dis_tw = wal.recover_on_startup().unwrap();
    assert_eq!(rec_dis_tw.outcome, RecoveryOutcome::CompletedCommit);
    assert!(env
        .stash
        .read_stash(ClientId::Antigravity, "claude-mem")
        .unwrap()
        .is_some());

    // Crash during Enable at PREPARING -> rolls back cleanly while KEEPING stash intact!
    let res_en_prep = wal.execute_enable_with_hook(
        "tx-en-prep",
        ClientId::Antigravity,
        "claude-mem",
        &env.target_path,
        "cli",
        1_700_000_370,
        |point, _| {
            if point == WalCrashPoint::AfterPreparing {
                Err(CoreError::InvalidState("crash en preparing".into()))
            } else {
                Ok(())
            }
        },
    );
    assert!(res_en_prep.is_err());
    let rec_en_prep = wal.recover_on_startup().unwrap();
    assert_eq!(rec_en_prep.outcome, RecoveryOutcome::RolledBack);
    assert!(
        env.stash
            .read_stash(ClientId::Antigravity, "claude-mem")
            .unwrap()
            .is_some(),
        "Enable PREPARING rollback MUST keep stash intact"
    );
}

#[test]
fn test_wal_cas_mismatch_aborts_cleanly_without_overwriting_external_edit() {
    let env = TestEnv::new("mcp_config.json", ANTIGRAVITY_SAMPLE);
    let wal = env.wal();

    let external = r#"{"mcpServers":{"claude-mem":{"command":"bun","args":["mem.js"]},"edited-externally":{"command":"ls"}}}"#;

    let res = wal.execute_disable_with_hook(
        "tx-cas-1",
        ClientId::Antigravity,
        "claude-mem",
        &env.target_path,
        "cli",
        1_700_000_400,
        |point, _| {
            if point == WalCrashPoint::BeforeTargetCas {
                fs::write(&env.target_path, external).unwrap();
            }
            Ok(())
        },
    );

    assert!(matches!(res, Err(CoreError::CasMismatch { .. })));
    assert!(!env.journal_path.exists());
    assert!(env
        .stash
        .read_stash(ClientId::Antigravity, "claude-mem")
        .unwrap()
        .is_none());
    assert_eq!(fs::read_to_string(&env.target_path).unwrap(), external);
}

#[test]
fn test_rolling_backups_0600_idempotency_cache_and_audit_log() {
    let env = TestEnv::new("mcp_config.json", ANTIGRAVITY_SAMPLE);

    // 25 backups -> rotates down to 20 newest, each 0600
    for i in 0..25 {
        let p = env
            .stash
            .create_backup(
                ClientId::Antigravity,
                &env.target_path,
                format!("backup-{i}").as_bytes(),
            )
            .unwrap();
        let mode = fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    let list = env.stash.list_backups(ClientId::Antigravity).unwrap();
    assert_eq!(list.len(), 20);
    assert_eq!(fs::read_to_string(&list[0]).unwrap(), "backup-5");
    assert_eq!(fs::read_to_string(&list[19]).unwrap(), "backup-24");

    // StateDb idempotency persistence across reopen & 24h prune
    let db_dir = TempDir::new().unwrap();
    let db_path = db_dir.path().join("state.db");
    {
        let db = StateDb::open(&db_path).unwrap();
        let mode = fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        db.put_idempotency(
            "req-key-1",
            r#"{"status":"OK","freed_mb":42}"#,
            1_700_000_000,
        )
        .unwrap();
    }
    {
        let db = StateDb::open(&db_path).unwrap();
        let hit = db
            .get_idempotency("req-key-1", 1_700_000_000 + 3600)
            .unwrap();
        assert_eq!(hit.as_deref(), Some(r#"{"status":"OK","freed_mb":42}"#));

        // Expired after >24h
        let expired = db
            .get_idempotency("req-key-1", 1_700_000_000 + 86_401)
            .unwrap();
        assert!(expired.is_none());
        let pruned = db
            .prune_expired_idempotency(1_700_000_000 + 86_401)
            .unwrap();
        assert_eq!(pruned, 1);
    }

    // Audit log daily file + 30-day prune
    let old_epoch = 1_700_000_000 - (35 * 86_400);
    let now_epoch = 1_700_000_000;
    env.audit
        .append_idempotent(
            &env.db,
            &AuditEntry {
                tx_id: "tx-old".into(),
                timestamp_utc: "2023-10-10T00:00:00Z".into(),
                epoch_secs: old_epoch,
                action: AuditAction::McpDisable,
                client: Some(ClientId::Antigravity),
                server_name: Some("aki".into()),
                caller_exe: "mcp-pulse".into(),
                pid: None,
                freed_bytes: None,
                outcome: "OK".into(),
                detail: None,
            },
        )
        .unwrap();
    env.audit
        .append_idempotent(
            &env.db,
            &AuditEntry {
                tx_id: "tx-now".into(),
                timestamp_utc: "2023-11-14T22:13:20Z".into(),
                epoch_secs: now_epoch,
                action: AuditAction::McpDisable,
                client: Some(ClientId::Antigravity),
                server_name: Some("claude-mem".into()),
                caller_exe: "mcp-pulse".into(),
                pid: None,
                freed_bytes: None,
                outcome: "OK".into(),
                detail: None,
            },
        )
        .unwrap();

    let pruned_files = env.audit.prune_older_than_days(30, now_epoch).unwrap();
    assert_eq!(pruned_files, 1);
    assert_eq!(
        env.audit.read_entries_for_date("2023-11-14").unwrap().len(),
        1
    );
}

#[test]
fn test_flag_verifier_lazy_respawn_rearm_and_external_clear() {
    let opencode_raw = r#"{
  "mcp": {
    "servers": {
      "context7": {
        "type": "remote",
        "url": "https://context7.example.com/mcp",
        "enabled": true
      }
    }
  }
}
"#;
    let env = TestEnv::new("opencode.jsonc", opencode_raw);
    let wal = env.wal();

    let t0 = 1_700_000_000i64;
    let edited_abstime = 1_000_000_000u64;

    // Disable OpenCodeJsonc via WAL ToggleFlag
    let outcome = wal
        .execute_disable(
            "tx-oc-1",
            ClientId::OpenCodeJsonc,
            "context7",
            &env.target_path,
            "mcp-pulse",
            t0,
        )
        .unwrap();
    assert_eq!(outcome.strategy_used, DisableStrategy::ToggleFlag);

    let verifier = FlagVerifier::with_config(FlagVerifierConfig {
        floor_ttl_secs: 86_400,
        max_rearm_secs: 7 * 86_400,
        spawn_grace_ticks: 5_000,
    });
    verifier
        .record_flag_disable(
            &env.db,
            ClientId::OpenCodeJsonc,
            "context7",
            &outcome.sha256_after,
            t0,
            edited_abstime,
        )
        .unwrap();

    // 1. Within 5s grace window -> NOT flagged ignored
    let early = verifier
        .on_live_snapshot(
            &env.db,
            Some(&env.audit),
            &[LiveMcpObservation {
                client: Some(ClientId::OpenCodeJsonc),
                server_name: "context7".into(),
                pid: 901,
                start_abstime: edited_abstime + 4_000,
            }],
            t0 + 1,
        )
        .unwrap();
    assert!(early.is_empty());

    // 2. Past 24h floor, config still disabled -> auto-rearms up to 7d
    let parsed_disabled = adapter_for(ClientId::OpenCodeJsonc)
        .list_servers(&fs::read_to_string(&env.target_path).unwrap())
        .unwrap();
    let tick = verifier
        .tick_rearm_or_expire(
            &env.db,
            &[(ClientId::OpenCodeJsonc, parsed_disabled.clone())],
            t0 + 86_405,
        )
        .unwrap();
    assert_eq!(tick.rearmed, 1);
    assert_eq!(tick.expired, 0);

    // 3. Lazy-loaded respawn 26 hours later with start_abstime > edited_at + grace -> FLAG_IGNORED + StashAndRemove override!
    let ignored = verifier
        .on_live_snapshot(
            &env.db,
            Some(&env.audit),
            &[LiveMcpObservation {
                client: Some(ClientId::OpenCodeJsonc),
                server_name: "context7".into(),
                pid: 902,
                start_abstime: edited_abstime + 999_999,
            }],
            t0 + 93_600,
        )
        .unwrap();
    assert_eq!(ignored.len(), 1);
    assert_eq!(ignored[0].new_strategy, DisableStrategy::StashAndRemove);
    assert_eq!(
        env.db
            .get_strategy_override(ClientId::OpenCodeJsonc, "context7")
            .unwrap(),
        Some(DisableStrategy::StashAndRemove)
    );

    // Subsequent WAL disable now uses StashAndRemove automatically!
    let outcome_override = wal
        .execute_disable(
            "tx-oc-override",
            ClientId::OpenCodeJsonc,
            "context7",
            &env.target_path,
            "mcp-pulse",
            t0 + 93_610,
        )
        .unwrap();
    assert_eq!(
        outcome_override.strategy_used,
        DisableStrategy::StashAndRemove
    );
    assert!(env
        .stash
        .read_stash(ClientId::OpenCodeJsonc, "context7")
        .unwrap()
        .is_some());

    // 4. Test immediate clear on external reload when user manually re-enables
    verifier
        .record_flag_disable(
            &env.db,
            ClientId::OpenCodeJsonc,
            "manual-srv",
            "abc",
            t0,
            edited_abstime,
        )
        .unwrap();
    assert!(env
        .db
        .get_flag_pending(ClientId::OpenCodeJsonc, "manual-srv")
        .unwrap()
        .is_some());

    let manual_enabled = vec![mcp_pulse_core::config::ParsedServer {
        name: "manual-srv".into(),
        enabled: true,
        command: Some("npx".into()),
        args: vec![],
        url: None,
        has_env: false,
        env_refs: vec![],
        transport: mcp_pulse_core::config::TransportKind::Stdio,
        wrappable: true,
        warning: None,
        ambiguous: false,
        project_scoped: false,
        blocked_reason_code: None,
        wrap_blocked_reason: None,
        remote_transport: None,
        remote_url_display: None,
        remote_has_headers: false,
    }];
    let cleared = verifier
        .on_external_config_reload(&env.db, ClientId::OpenCodeJsonc, &manual_enabled)
        .unwrap();
    assert_eq!(cleared, vec!["manual-srv".to_string()]);
    assert!(env
        .db
        .get_flag_pending(ClientId::OpenCodeJsonc, "manual-srv")
        .unwrap()
        .is_none());

    // 5. Expiry after 7 days (max_rearm_secs) + default real Mach timebase check
    verifier
        .record_flag_disable(
            &env.db,
            ClientId::Hermes,
            "expire-srv",
            "hash1",
            t0,
            edited_abstime,
        )
        .unwrap();
    let tick_expired = verifier
        .tick_rearm_or_expire(&env.db, &[], t0 + (7 * 86_400) + 1)
        .unwrap();
    assert_eq!(tick_expired.expired, 1);
    assert!(env
        .db
        .get_flag_pending(ClientId::Hermes, "expire-srv")
        .unwrap()
        .is_none());

    assert!(FlagVerifierConfig::default().spawn_grace_ticks > 0);
    assert!(mcp_pulse_core::config::flag_verifier::current_mach_abstime() > 0);
}

#[test]
fn test_wal_preserves_dotfile_symlink_on_disable_and_enable() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().unwrap();
    let dotfiles_dir = tmp.path().join("dotfiles");
    let client_dir = tmp.path().join("client");
    let stash_dir = tmp.path().join("stash");
    let backups_dir = tmp.path().join("backups");
    let audit_dir = tmp.path().join("audit");
    for d in [
        &dotfiles_dir,
        &client_dir,
        &stash_dir,
        &backups_dir,
        &audit_dir,
    ] {
        fs::create_dir_all(d).unwrap();
    }

    let real_cfg = dotfiles_dir.join("mcp_config.json");
    fs::write(&real_cfg, ANTIGRAVITY_SAMPLE).unwrap();
    fs::set_permissions(&real_cfg, fs::Permissions::from_mode(0o640)).unwrap();

    let symlink_cfg = client_dir.join("mcp_config.json");
    symlink(&real_cfg, &symlink_cfg).unwrap();

    let journal_path = tmp.path().join("journal.json");
    let db = StateDb::open(&tmp.path().join("state.db")).unwrap();
    let stash = Plaintext0600Stash::new(stash_dir, backups_dir);
    let audit = AuditLog::new(audit_dir);
    let wal = WalEngine::new(&journal_path, &stash, &db, &audit);

    wal.execute_disable(
        "tx-symlink-dis",
        ClientId::Antigravity,
        "claude-mem",
        &symlink_cfg,
        "test",
        1_700_000_500,
    )
    .unwrap();

    assert!(
        fs::symlink_metadata(&symlink_cfg)
            .unwrap()
            .file_type()
            .is_symlink(),
        "disable WAL write MUST preserve symlink"
    );
    assert_eq!(fs::read_link(&symlink_cfg).unwrap(), real_cfg);
    assert!(!fs::read_to_string(&real_cfg)
        .unwrap()
        .contains("claude-mem"));
    assert_eq!(
        fs::metadata(&real_cfg).unwrap().permissions().mode() & 0o777,
        0o640
    );

    wal.execute_enable(
        "tx-symlink-en",
        ClientId::Antigravity,
        "claude-mem",
        &symlink_cfg,
        "test",
        1_700_000_510,
    )
    .unwrap();

    assert!(
        fs::symlink_metadata(&symlink_cfg)
            .unwrap()
            .file_type()
            .is_symlink(),
        "enable WAL write MUST preserve symlink"
    );
    assert_eq!(fs::read_link(&symlink_cfg).unwrap(), real_cfg);
    assert!(fs::read_to_string(&real_cfg)
        .unwrap()
        .contains("secret-wal-token"));
}

#[test]
fn test_wal_rejects_mid_tx_symlink_retarget_and_recovers_canonical_target_only() {
    use std::os::unix::fs::symlink;
    use std::sync::atomic::{AtomicBool, Ordering};

    let tmp = TempDir::new().unwrap();
    let dotfiles_dir = tmp.path().join("dotfiles");
    let client_dir = tmp.path().join("client");
    let stash_dir = tmp.path().join("stash");
    let backups_dir = tmp.path().join("backups");
    let audit_dir = tmp.path().join("audit");
    for d in [
        &dotfiles_dir,
        &client_dir,
        &stash_dir,
        &backups_dir,
        &audit_dir,
    ] {
        fs::create_dir_all(d).unwrap();
    }

    let file_a = dotfiles_dir.join("a.json");
    let file_b = dotfiles_dir.join("b.json");
    let b_content = r#"{"mcpServers":{"b-only":{"command":"echo","args":["untouched"]}}}"#;
    fs::write(&file_a, ANTIGRAVITY_SAMPLE).unwrap();
    fs::write(&file_b, b_content).unwrap();

    let link_cfg = client_dir.join("mcp_config.json");
    symlink(&file_a, &link_cfg).unwrap();

    let journal_path = tmp.path().join("journal.json");
    let db = StateDb::open(&tmp.path().join("state.db")).unwrap();
    let stash = Plaintext0600Stash::new(stash_dir, backups_dir);
    let audit = AuditLog::new(audit_dir);
    let wal = WalEngine::new(&journal_path, &stash, &db, &audit);

    // 1. Mid-tx external symlink retarget (A -> B) before CAS/rename aborts with CasMismatch,
    // leaves BOTH A and B untouched, removes orphan stash & journal, and does not block later txs.
    let link_for_hook = link_cfg.clone();
    let file_b_for_hook = file_b.clone();
    let res = wal.execute_disable_with_hook(
        "tx-symlink-retarget-pre",
        ClientId::Antigravity,
        "claude-mem",
        &link_cfg,
        "test",
        1_700_000_600,
        |point, _| {
            if point == WalCrashPoint::BeforeTargetCas {
                fs::remove_file(&link_for_hook).unwrap();
                symlink(&file_b_for_hook, &link_for_hook).unwrap();
            }
            Ok(())
        },
    );
    assert!(matches!(res, Err(CoreError::CasMismatch { .. })));
    assert_eq!(fs::read_to_string(&file_a).unwrap(), ANTIGRAVITY_SAMPLE);
    assert_eq!(fs::read_to_string(&file_b).unwrap(), b_content);
    assert!(!journal_path.exists());
    assert!(stash
        .read_stash(ClientId::Antigravity, "claude-mem")
        .unwrap()
        .is_none());

    // 2. Crash after TargetWritten + external symlink retarget A -> B before recovery:
    // journal recorded canonical target A, so recovery commits cleanly and NEVER touches B.
    fs::remove_file(&link_cfg).unwrap();
    symlink(&file_a, &link_cfg).unwrap();
    let crash_res = wal.execute_disable_with_hook(
        "tx-symlink-crash-after-tw",
        ClientId::Antigravity,
        "claude-mem",
        &link_cfg,
        "test",
        1_700_000_610,
        |point, _| {
            if point == WalCrashPoint::AfterTargetWritten {
                Err(CoreError::InvalidState("simulated crash".into()))
            } else {
                Ok(())
            }
        },
    );
    assert!(crash_res.is_err());
    fs::remove_file(&link_cfg).unwrap();
    symlink(&file_b, &link_cfg).unwrap();

    let rec = wal.recover_on_startup().unwrap();
    assert_eq!(rec.outcome, RecoveryOutcome::CompletedCommit);
    assert!(!journal_path.exists());
    assert_eq!(fs::read_to_string(&file_b).unwrap(), b_content);
    assert!(!fs::read_to_string(&file_a).unwrap().contains("claude-mem"));

    // 3. Post-rename cancel rollback when symlink is retargeted A -> B enters NeedsManualReview
    // and NEVER overwrites B.
    fs::remove_file(&link_cfg).unwrap();
    symlink(&file_a, &link_cfg).unwrap();
    let cancel = AtomicBool::new(false);
    let link_for_post = link_cfg.clone();
    let file_b_for_post = file_b.clone();
    let cancel_res = wal.execute_enable_with_hook_and_cancel(
        "tx-symlink-retarget-post",
        ClientId::Antigravity,
        "claude-mem",
        &link_cfg,
        "test",
        1_700_000_620,
        Some(&cancel),
        |point, _| {
            if point == WalCrashPoint::AfterTargetWritten {
                fs::remove_file(&link_for_post).unwrap();
                symlink(&file_b_for_post, &link_for_post).unwrap();
                cancel.store(true, Ordering::Release);
            }
            Ok(())
        },
    );
    assert!(matches!(
        cancel_res,
        Err(CoreError::NeedsManualReview { .. })
    ));
    assert_eq!(fs::read_to_string(&file_b).unwrap(), b_content);
}

#[test]
fn test_flag_verifier_hermes_exempt_from_stash_and_remove_escalation() {
    let hermes_raw = r#"# Hermes YAML config
mcp_servers:
  codegraph:
    command: codegraph-mcp
    enabled: true
"#;
    let env = TestEnv::new("config.yaml", hermes_raw);
    let wal = env.wal();
    let t0 = 1_700_000_000i64;
    let edited_abstime = 1_000_000_000u64;

    let dis = wal
        .execute_disable(
            "tx-hermes-dis-1",
            ClientId::Hermes,
            "codegraph",
            &env.target_path,
            "mcp-pulse",
            t0,
        )
        .unwrap();
    assert_eq!(dis.strategy_used, DisableStrategy::ToggleFlag);

    let verifier = FlagVerifier::with_config(FlagVerifierConfig {
        floor_ttl_secs: 86_400,
        max_rearm_secs: 7 * 86_400,
        spawn_grace_ticks: 5_000,
    });
    verifier
        .record_flag_disable(
            &env.db,
            ClientId::Hermes,
            "codegraph",
            &dis.sha256_after,
            t0,
            edited_abstime,
        )
        .unwrap();

    // Even when Hermes respawns past spawn_grace_ticks, FlagVerifier MUST NOT escalate to StashAndRemove.
    let events = verifier
        .on_live_snapshot(
            &env.db,
            Some(&env.audit),
            &[LiveMcpObservation {
                client: Some(ClientId::Hermes),
                server_name: "codegraph".into(),
                pid: 4242,
                start_abstime: edited_abstime + 50_000,
            }],
            t0 + 60,
        )
        .unwrap();
    assert!(events.is_empty());
    assert_eq!(
        env.db
            .get_strategy_override(ClientId::Hermes, "codegraph")
            .unwrap(),
        None
    );
    assert!(env
        .db
        .get_flag_pending(ClientId::Hermes, "codegraph")
        .unwrap()
        .is_none());

    // Defense-in-depth: even if a legacy StashAndRemove override exists in state.db, WAL keeps Hermes ToggleFlag!
    env.db
        .set_strategy_override(
            ClientId::Hermes,
            "codegraph",
            DisableStrategy::StashAndRemove,
            "LEGACY",
            t0 + 61,
        )
        .unwrap();
    let dis2 = wal
        .execute_disable(
            "tx-hermes-dis-2",
            ClientId::Hermes,
            "codegraph",
            &env.target_path,
            "mcp-pulse",
            t0 + 62,
        )
        .unwrap();
    assert_eq!(dis2.strategy_used, DisableStrategy::ToggleFlag);
    assert!(fs::read_to_string(&env.target_path)
        .unwrap()
        .contains("codegraph:"));
    assert!(env
        .stash
        .read_stash(ClientId::Hermes, "codegraph")
        .unwrap()
        .is_none());
}

#[test]
fn test_state_db_hardens_wal_and_shm_permissions_to_0600() {
    let db_dir = TempDir::new().unwrap();
    let db_path = db_dir.path().join("state.db");
    let wal_path = db_dir.path().join("state.db-wal");
    let shm_path = db_dir.path().join("state.db-shm");

    // 1. Fresh DB open + write forces WAL/SHM creation; keep connection alive while checking modes.
    {
        let db = StateDb::open(&db_path).unwrap();
        assert_eq!(
            fs::metadata(&db_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        db.put_idempotency("perm-key", r#"{"ok":true}"#, 1_700_000_000)
            .unwrap();
        assert!(wal_path.exists());
        assert!(shm_path.exists());

        // Simulate overly permissive sidecar files created by another opener / default umask
        fs::set_permissions(&wal_path, fs::Permissions::from_mode(0o644)).unwrap();
        fs::set_permissions(&shm_path, fs::Permissions::from_mode(0o644)).unwrap();

        // Opening StateDb MUST harden both -wal and -shm back to 0600
        let _db2 = StateDb::open(&db_path).unwrap();
        assert_eq!(
            fs::metadata(&wal_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(&shm_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    // 2. When -wal / -shm do not exist, StateDb::open ignores NotFound cleanly
    let _ = fs::remove_file(&wal_path);
    let _ = fs::remove_file(&shm_path);
    let db3 = StateDb::open(&db_path).unwrap();
    assert_eq!(
        fs::metadata(&db_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    if wal_path.exists() {
        assert_eq!(
            fs::metadata(&wal_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    if shm_path.exists() {
        assert_eq!(
            fs::metadata(&shm_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    drop(db3);
}

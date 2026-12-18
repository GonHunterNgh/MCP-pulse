use mcp_pulse_ipc::broker_protocol::{BrokerControlCommand, BrokerReport};
use mcp_pulse_ipc::errors::{ApiError, ErrorCode};
use mcp_pulse_ipc::protocol::{
    AppGroupDto, AuditRecordDto, AutoWrapClientPolicyDto, AutoWrapDecisionDto, AutoWrapSummaryDto,
    CleanPlanDto, Command, FullSnapshotDto, HandshakeReply, McpEntryDto, PathSnapshotDto,
    PendingUnwrapRestartDto, ProfileDto, ReviewQueueItemDto, IPC_PROTOCOL_MAJOR,
    IPC_PROTOCOL_MINOR,
};
use serde_json::json;

#[test]
fn v2_3_protocol_version_constants() {
    assert_eq!(IPC_PROTOCOL_MAJOR, 2);
    const { assert!(IPC_PROTOCOL_MINOR >= 3) };
}

#[test]
fn v2_3_error_codes_and_reconcile_summary_round_trip() {
    let pairs = [
        (ErrorCode::ErrKillSwitchActive, "\"ERR_KILL_SWITCH_ACTIVE\""),
        (ErrorCode::ErrPlanMismatch, "\"ERR_PLAN_MISMATCH\""),
        (ErrorCode::ErrBinaryChanged, "\"ERR_BINARY_CHANGED\""),
        (ErrorCode::ErrConfigDrift, "\"ERR_CONFIG_DRIFT\""),
        (
            ErrorCode::ErrStubClientMismatch,
            "\"ERR_STUB_CLIENT_MISMATCH\"",
        ),
        (
            ErrorCode::ErrIdempotencyReconcileRequired,
            "\"ERR_IDEMPOTENCY_RECONCILE_REQUIRED\"",
        ),
        (
            ErrorCode::ErrTxReconcileRequired,
            "\"ERR_TX_RECONCILE_REQUIRED\"",
        ),
        (
            ErrorCode::ErrUnsupportedCommand,
            "\"ERR_UNSUPPORTED_COMMAND\"",
        ),
    ];

    for (code, expected) in pairs {
        let json = serde_json::to_string(&code).expect("serialize v2.3 ErrorCode");
        assert_eq!(json, expected);
        let decoded: ErrorCode = serde_json::from_str(&json).expect("deserialize v2.3 ErrorCode");
        assert_eq!(decoded, code);
    }

    let plain = ApiError::new(ErrorCode::ErrPlanMismatch, "plan drifted");
    let plain_json = serde_json::to_string(&plain).unwrap();
    assert!(!plain_json.contains("reconcile_summary"));

    let summary = json!({
        "op_hint": "wrap_mcp",
        "target_hint": "cursor/context7",
        "created_at": 1700000000
    });
    let err = ApiError::new(
        ErrorCode::ErrIdempotencyReconcileRequired,
        "legacy idempotency entry requires reconcile",
    )
    .with_reconcile_summary(summary.clone());
    let encoded = serde_json::to_string(&err).unwrap();
    let decoded: ApiError = serde_json::from_str(&encoded).unwrap();
    assert_eq!(decoded, err);
    assert_eq!(decoded.reconcile_summary, Some(summary));

    let legacy_err: ApiError =
        serde_json::from_str(r#"{"code":"ERR_TX_RECONCILE_REQUIRED","message":"stale"}"#).unwrap();
    assert_eq!(legacy_err.reconcile_summary, None);
}

#[test]
fn v2_3_commands_round_trip_defaults_and_is_mutation() {
    let cases = [
        (
            Command::Handshake {
                client_major: 2,
                client_minor: 3,
                client_version: "2.3.0".to_string(),
            },
            false,
        ),
        (
            Command::UpdateAutoWrapPolicy {
                client: "cursor".to_string(),
                enabled: true,
                reset_circuit_breaker: true,
                clear_opt_out_instance_key: Some("cursor:old".to_string()),
                idempotency_key: Some("k-aw-1".to_string()),
            },
            true,
        ),
        (
            Command::PauseAutoWrap24h {
                client: None,
                resume: false,
                idempotency_key: Some("k-pause-1".to_string()),
            },
            true,
        ),
        (
            Command::ResolveReviewItem {
                instance_key: "cursor:context7".to_string(),
                approve: true,
                expected_config_hmac: "hmac-abc".to_string(),
                idempotency_key: Some("k-rev-1".to_string()),
            },
            true,
        ),
        (
            Command::ReResolveWrappedBinary {
                client: "cursor".to_string(),
                server_name: "context7".to_string(),
                idempotency_key: Some("k-reres-1".to_string()),
            },
            true,
        ),
        (
            Command::SetServerAutoSleepEligible {
                client: "cursor".to_string(),
                server_name: "context7".to_string(),
                eligible: false,
                idempotency_key: Some("k-sleep-1".to_string()),
            },
            true,
        ),
        (
            Command::RefreshPathSnapshot {
                probe_shell: true,
                confirm_entries: Some(vec!["/opt/homebrew/bin".to_string()]),
                idempotency_key: Some("k-path-1".to_string()),
            },
            true,
        ),
        (
            Command::ReconcileLegacyIdempotency {
                key: "legacy-k-1".to_string(),
                expected_state_hash: Some("sha-1".to_string()),
            },
            true,
        ),
        (
            Command::Clean {
                orphans: true,
                idle: true,
                dry_run: true,
                apply: false,
                plan_hash: None,
            },
            false,
        ),
        (
            Command::Clean {
                orphans: true,
                idle: false,
                dry_run: false,
                apply: true,
                plan_hash: Some("plan-sha256-v2".to_string()),
            },
            true,
        ),
        (
            Command::UndoAuditEntry {
                tx_id: "tx-123".to_string(),
                expected_sha256: Some("abc123".to_string()),
                dry_run: true,
            },
            false,
        ),
        (
            Command::UndoAuditEntry {
                tx_id: "tx-123".to_string(),
                expected_sha256: Some("abc123".to_string()),
                dry_run: false,
            },
            true,
        ),
    ];

    for (cmd, expected_mut) in cases {
        assert_eq!(cmd.is_mutation(), expected_mut, "cmd={cmd:?}");
        let encoded = serde_json::to_string(&cmd).unwrap();
        let decoded: Command = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, cmd);
    }

    // Minimal legacy/default deserialization checks
    assert_eq!(
        serde_json::from_str::<Command>(r#"{"type":"clean","orphans":true}"#).unwrap(),
        Command::Clean {
            orphans: true,
            idle: false,
            dry_run: false,
            apply: false,
            plan_hash: None,
        }
    );
    assert_eq!(
        serde_json::from_str::<Command>(r#"{"type":"pause_auto_wrap24h"}"#).unwrap(),
        Command::PauseAutoWrap24h {
            client: None,
            resume: false,
            idempotency_key: None,
        }
    );
    assert_eq!(
        serde_json::from_str::<Command>(r#"{"type":"refresh_path_snapshot"}"#).unwrap(),
        Command::RefreshPathSnapshot {
            probe_shell: false,
            confirm_entries: None,
            idempotency_key: None,
        }
    );
    assert_eq!(
        serde_json::from_str::<Command>(
            r#"{"type":"reconcile_legacy_idempotency","key":"legacy-k"}"#
        )
        .unwrap(),
        Command::ReconcileLegacyIdempotency {
            key: "legacy-k".to_string(),
            expected_state_hash: None,
        }
    );
}

#[test]
fn v2_3_new_dtos_round_trip_and_default_from_empty_json() {
    let handshake = HandshakeReply {
        daemon_major: 2,
        daemon_minor: 3,
        daemon_version: "2.3.0".to_string(),
        capabilities: vec!["auto_wrap_safe".to_string(), "review_queue".to_string()],
    };
    let review_item = ReviewQueueItemDto {
        instance_key: "cursor:playwright".to_string(),
        client: "cursor".to_string(),
        server_name: "playwright".to_string(),
        config_path: "/Users/demo/.cursor/mcp.json".to_string(),
        config_hmac: "hmac-xyz".to_string(),
        reason_codes: vec!["INTERPRETER_BINARY".to_string(), "HAS_ENV".to_string()],
        redacted_env_keys: vec!["API_TOKEN".to_string()],
        redacted_args_preview: vec!["-y".to_string(), "@playwright/mcp".to_string()],
        redacted_command_preview: "npx".to_string(),
        created_at: 1_700_000_000,
        updated_at: 1_700_000_100,
        kind: "auto_wrap".to_string(),
        drift_detail: None,
    };
    let policy = AutoWrapClientPolicyDto {
        client: "cursor".to_string(),
        enabled: true,
        paused_until_wall_unix: Some(1_700_086_400),
        circuit_broken_reason: None,
        consecutive_failures: 0,
    };
    let decision = AutoWrapDecisionDto {
        instance_key: "cursor:playwright".to_string(),
        client: "cursor".to_string(),
        server_name: "playwright".to_string(),
        decision: "rejected".to_string(),
        updated_at: 1_700_000_200,
    };
    let auto_wrap = AutoWrapSummaryDto {
        global_paused_until_wall_unix: None,
        clients: vec![policy],
        rejected_decisions: vec![decision],
    };
    let path_snap = PathSnapshotDto {
        entries: vec!["/opt/homebrew/bin".to_string(), "/usr/bin".to_string()],
        source: "base_scan".to_string(),
        captured_at: 1_700_000_300,
        path_sha256: "deadbeef".to_string(),
    };
    let clean_plan = CleanPlanDto {
        dry_run: true,
        pids: vec![1234, 5678],
        freed_mb: 256,
        count: 2,
        accepted_jobs: vec![],
        plan_hash: Some("plan-v2-hash".to_string()),
    };
    let pending_unwrap = PendingUnwrapRestartDto {
        client: "cursor".to_string(),
        server_name: "context7".to_string(),
        unwrapped_wall_unix: 1_700_000_400,
        dismissed: false,
    };

    assert_eq!(
        serde_json::from_str::<HandshakeReply>(&serde_json::to_string(&handshake).unwrap())
            .unwrap(),
        handshake
    );
    assert_eq!(
        serde_json::from_str::<ReviewQueueItemDto>(&serde_json::to_string(&review_item).unwrap())
            .unwrap(),
        review_item
    );
    assert_eq!(
        serde_json::from_str::<AutoWrapSummaryDto>(&serde_json::to_string(&auto_wrap).unwrap())
            .unwrap(),
        auto_wrap
    );
    assert_eq!(
        serde_json::from_str::<PathSnapshotDto>(&serde_json::to_string(&path_snap).unwrap())
            .unwrap(),
        path_snap
    );
    assert_eq!(
        serde_json::from_str::<CleanPlanDto>(&serde_json::to_string(&clean_plan).unwrap()).unwrap(),
        clean_plan
    );
    assert_eq!(
        serde_json::from_str::<PendingUnwrapRestartDto>(
            &serde_json::to_string(&pending_unwrap).unwrap()
        )
        .unwrap(),
        pending_unwrap
    );

    // Every new DTO supports `{}` deserialization via #[serde(default)]
    assert_eq!(
        serde_json::from_str::<HandshakeReply>("{}").unwrap(),
        HandshakeReply::default()
    );
    assert_eq!(
        serde_json::from_str::<ReviewQueueItemDto>("{}").unwrap(),
        ReviewQueueItemDto::default()
    );
    assert_eq!(
        serde_json::from_str::<AutoWrapClientPolicyDto>("{}").unwrap(),
        AutoWrapClientPolicyDto::default()
    );
    assert_eq!(
        serde_json::from_str::<AutoWrapDecisionDto>("{}").unwrap(),
        AutoWrapDecisionDto::default()
    );
    assert_eq!(
        serde_json::from_str::<AutoWrapSummaryDto>("{}").unwrap(),
        AutoWrapSummaryDto::default()
    );
    assert_eq!(
        serde_json::from_str::<PathSnapshotDto>("{}").unwrap(),
        PathSnapshotDto::default()
    );
    assert_eq!(
        serde_json::from_str::<CleanPlanDto>("{}").unwrap(),
        CleanPlanDto::default()
    );
    assert_eq!(
        serde_json::from_str::<PendingUnwrapRestartDto>("{}").unwrap(),
        PendingUnwrapRestartDto::default()
    );
}

#[test]
fn v2_3_extended_dtos_round_trip_and_v2_2_backwards_compat() {
    let mcp = McpEntryDto {
        name: "context7".to_string(),
        client: "cursor".to_string(),
        logical_id: "lid-1".to_string(),
        instance_id: Some("inst-1".to_string()),
        cross_client_group: Some("grp-context7".to_string()),
        correlation_status: "exact".to_string(),
        can_lock: false,
        can_quit: true,
        restart_action_kind: "gui_quit".to_string(),
        restart_target_bundle_id: Some("com.todesktop.230313mzl4w4u92".to_string()),
        blocked_reason_code: None,
        binary_health: "healthy".to_string(),
        restart_state: "stub_active".to_string(),
        active_stub_count: 2,
        idle_sleep_deadline_unix_ms: Some(1_700_000_600_000),
        legacy_direct_pid: None,
        auto_sleep_eligible: Some(true),
        ..Default::default()
    };
    assert_eq!(
        serde_json::from_str::<McpEntryDto>(&serde_json::to_string(&mcp).unwrap()).unwrap(),
        mcp
    );

    let app = AppGroupDto {
        name: "Cursor".to_string(),
        can_lock: false,
        can_quit: true,
        system_group_kind: Some("ai_host".to_string()),
        ..Default::default()
    };
    assert_eq!(
        serde_json::from_str::<AppGroupDto>(&serde_json::to_string(&app).unwrap()).unwrap(),
        app
    );

    let profile = ProfileDto {
        name: "dev".to_string(),
        match_state: "modified".to_string(),
        ..Default::default()
    };
    assert_eq!(
        serde_json::from_str::<ProfileDto>(&serde_json::to_string(&profile).unwrap()).unwrap(),
        profile
    );

    let audit = AuditRecordDto {
        tx_id: "tx-v23".to_string(),
        caller_kind: "ui".to_string(),
        can_undo: true,
        undo_target_sha256: Some("abc123".to_string()),
        ..Default::default()
    };
    assert_eq!(
        serde_json::from_str::<AuditRecordDto>(&serde_json::to_string(&audit).unwrap()).unwrap(),
        audit
    );

    // v2.2 snapshot JSON without any v2.3 fields must decode cleanly with v2.3 defaults
    let v2_2_snapshot_json = r#"{
        "seq": 12,
        "timestamp_unix_ms": 1700000000000,
        "system_memory": {
            "total_bytes": 100, "used_bytes": 50, "wired_bytes": 10, "compressed_bytes": 5,
            "active_bytes": 20, "inactive_bytes": 15, "free_bytes": 50,
            "swap_total_bytes": 0, "swap_used_bytes": 0, "pressure": "normal"
        },
        "mcps": [{
            "name": "context7",
            "client": "cursor",
            "description_vi": "Tài liệu",
            "status": "STOPPED",
            "configured_enabled": true,
            "project_scoped": false,
            "self_phys_footprint_mb": 0,
            "tree_upper_bound_mb": 0,
            "protected": false,
            "can_toggle": true,
            "can_kill": false
        }],
        "apps": [{
            "name": "Cursor",
            "root_pid": 500,
            "root_start_abstime": 1000,
            "process_count": 3,
            "self_phys_footprint_mb": 200,
            "tree_upper_bound_mb": 400,
            "is_system": false,
            "is_ai_host": true,
            "protected": true
        }],
        "profiles": [{
            "name": "memory_saver",
            "display_name_vi": "Tiết kiệm RAM",
            "description_vi": "Tắt trình duyệt nặng",
            "builtin": true,
            "active": false
        }],
        "auto_reap_settings": {
            "auto_clean_orphans": false, "auto_idle_enabled": false,
            "idle_minutes": 15, "protected_apps": []
        },
        "daemon_pid": 10,
        "daemon_self_mb": 4,
        "foreground_state_unknown": false,
        "daemon_version": "2.2.0"
    }"#;
    let decoded: FullSnapshotDto = serde_json::from_str(v2_2_snapshot_json).unwrap();
    assert!(decoded.review_queue.is_empty());
    assert_eq!(decoded.auto_wrap, None);
    assert_eq!(decoded.path_snapshot, None);
    assert_eq!(decoded.post_wake_grace_until_unix_ms, None);
    assert!(decoded.pending_unwrap_restarts.is_empty());
    assert!(decoded.mcps[0].logical_id.is_empty());
    assert_eq!(decoded.mcps[0].instance_id, None);
    assert!(!decoded.mcps[0].can_lock);
    assert!(!decoded.mcps[0].can_quit);
    assert_eq!(decoded.mcps[0].active_stub_count, 0);
    assert_eq!(decoded.mcps[0].auto_sleep_eligible, None);
    assert!(!decoded.apps[0].can_lock);
    assert!(!decoded.apps[0].can_quit);
    assert_eq!(decoded.apps[0].system_group_kind, None);
    assert!(decoded.profiles[0].match_state.is_empty());

    let v2_2_audit_json = r#"{
        "tx_id": "tx-old",
        "timestamp_unix_ms": 1700000000000,
        "caller": "cli",
        "action": "wrap_mcp",
        "target": "cursor/context7",
        "freed_mb": 0,
        "dry_run": false,
        "undoable": true,
        "summary": "Wrapped"
    }"#;
    let decoded_audit: AuditRecordDto = serde_json::from_str(v2_2_audit_json).unwrap();
    assert!(decoded_audit.caller_kind.is_empty());
    assert!(!decoded_audit.can_undo);
    assert_eq!(decoded_audit.undo_target_sha256, None);
}

#[test]
fn v2_3_broker_protocol_round_trips_and_backwards_compat() {
    let cmds = [
        BrokerControlCommand::UpdatePathSnapshot {
            path_env: "/opt/homebrew/bin:/usr/bin".to_string(),
        },
        BrokerControlCommand::SetPostWakeGrace {
            grace_until_uptime_secs: 4200,
        },
        BrokerControlCommand::DrainServer {
            server_id: "cursor__playwright".to_string(),
            timeout_secs: 45,
        },
    ];
    for cmd in cmds {
        let encoded = serde_json::to_string(&cmd).unwrap();
        let decoded: BrokerControlCommand = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, cmd);
    }

    let drain_default: BrokerControlCommand =
        serde_json::from_str(r#"{"type":"drain_server","server_id":"s1"}"#).unwrap();
    assert_eq!(
        drain_default,
        BrokerControlCommand::DrainServer {
            server_id: "s1".to_string(),
            timeout_secs: 30,
        }
    );

    let reports = [
        BrokerReport::SharedIneligibleDetected {
            server_id: "cursor__ctx".to_string(),
            reason: "upstream invoked roots/list".to_string(),
        },
        BrokerReport::AutoSleepEligibilityProbed {
            server_id: "cursor__ctx".to_string(),
            eligible: true,
        },
        BrokerReport::StubConnected {
            server_id: "cursor__ctx".to_string(),
            client: "cursor".to_string(),
            config_version: 4,
            stub_started_after_wrap: true,
            stub_pid: 7777,
            stub_start_abstime: 123_456,
            config_hmac: Some("cfg-hmac-1".to_string()),
            broker_epoch: "epoch-v23".to_string(),
        },
    ];
    for rep in reports {
        let encoded = serde_json::to_string(&rep).unwrap();
        let decoded: BrokerReport = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, rep);
    }

    // Backwards compatibility with v2.2 StubConnected omitting config_hmac & broker_epoch
    let v2_2_stub = r#"{"stub_connected":{"server_id":"s1","client":"cursor","config_version":2,"stub_started_after_wrap":true,"stub_pid":123,"stub_start_abstime":456}}"#;
    let decoded_stub: BrokerReport = serde_json::from_str(v2_2_stub).unwrap();
    assert_eq!(
        decoded_stub,
        BrokerReport::StubConnected {
            server_id: "s1".to_string(),
            client: "cursor".to_string(),
            config_version: 2,
            stub_started_after_wrap: true,
            stub_pid: 123,
            stub_start_abstime: 456,
            config_hmac: None,
            broker_epoch: String::new(),
        }
    );
}

use std::collections::BTreeSet;

use mcp_pulse_ipc::errors::{ApiError, ErrorCode};
use mcp_pulse_ipc::protocol::{
    validate_port_idempotency_key, BindExposureDto, Command, DevPortGroupDto, DevPortOwnerDto,
    DevPortSocketDto, IdempotentKillPortResult, IpFamilyDto, KillPortOutcomeDto, KillPortPlanDto,
    KillPortResponse, ListDevPortsResponse, OwnerKillOutcomeDto, OwnerSignalResultDto,
    PartialScanReasonDto, PortEndpointDto, PortOwnerRef, PrepareKillPortResponse,
    ProtectionCompletenessDto, ProtectionTierDto, RequestEnvelope, ResponseEnvelope,
    ResponsePayload, RuntimeHintDto, SupervisorTierDto, VerificationCompletenessDto,
    VerifiedPortOwnerDto, IPC_PROTOCOL_MAJOR, IPC_PROTOCOL_MINOR, VERIFICATION_SCOPE_SAME_UID,
};
use serde_json::Value;
use uuid::Uuid;

fn collect_object_keys(val: &Value, keys: &mut BTreeSet<String>) {
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                keys.insert(k.clone());
                collect_object_keys(v, keys);
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_object_keys(item, keys);
            }
        }
        _ => {}
    }
}

fn assert_zero_secret_json_keys(val: &Value) {
    let mut keys = BTreeSet::new();
    collect_object_keys(val, &mut keys);
    for forbidden in [
        "argv",
        "args",
        "env",
        "env_refs",
        "cwd",
        "launch_agent_path",
        "script_path",
        "token",
        "secret",
    ] {
        assert!(
            !keys.contains(forbidden),
            "forbidden secret/path key '{forbidden}' found in serialized DTO keys: {keys:?}"
        );
    }
}

#[test]
fn v2_4_protocol_version_constants() {
    assert_eq!(IPC_PROTOCOL_MAJOR, 2);
    const { assert!(IPC_PROTOCOL_MINOR >= 4) };
    assert_eq!(VERIFICATION_SCOPE_SAME_UID, "same_uid_processes");
}

#[test]
fn v2_4_error_codes_round_trip() {
    let pairs = [
        (ErrorCode::ErrInvalidArgument, "\"ERR_INVALID_ARGUMENT\""),
        (
            ErrorCode::ErrIdempotencyConflict,
            "\"ERR_IDEMPOTENCY_CONFLICT\"",
        ),
        (
            ErrorCode::ErrPortSnapshotStale,
            "\"ERR_PORT_SNAPSHOT_STALE\"",
        ),
        (ErrorCode::ErrPortOwnerChanged, "\"ERR_PORT_OWNER_CHANGED\""),
        (ErrorCode::ErrPortMultiOwner, "\"ERR_PORT_MULTI_OWNER\""),
        (ErrorCode::ErrPortProtected, "\"ERR_PORT_PROTECTED\""),
        (ErrorCode::ErrPortNotFound, "\"ERR_PORT_NOT_FOUND\""),
        (ErrorCode::ErrPortPartialScan, "\"ERR_PORT_PARTIAL_SCAN\""),
        (ErrorCode::ErrPortRateLimited, "\"ERR_PORT_RATE_LIMITED\""),
        (
            ErrorCode::ErrPortBusyRetryable,
            "\"ERR_PORT_BUSY_RETRYABLE\"",
        ),
    ];
    for (code, expected) in pairs {
        let json = serde_json::to_string(&code).unwrap();
        assert_eq!(json, expected);
        let decoded: ErrorCode = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, code);
    }
}

#[test]
fn v2_4_commands_round_trip_defaults_and_is_mutation() {
    let list_cmd = Command::ListDevPorts {
        refresh: true,
        include_all: false,
    };
    let prep_dry = Command::PrepareKillPort {
        snapshot_id: Some("snap-1".into()),
        port: 3000,
        target_owners: vec![PortOwnerRef {
            pid: 4242,
            start_abstime: 999_001,
        }],
        immediate_kill: false,
        dry_run: true,
        replay_probe_only: false,
        expect_risk_digest: None,
    };
    let prep_exec = Command::PrepareKillPort {
        snapshot_id: Some("snap-1".into()),
        port: 3000,
        target_owners: vec![PortOwnerRef {
            pid: 4242,
            start_abstime: 999_001,
        }],
        immediate_kill: true,
        dry_run: false,
        replay_probe_only: false,
        expect_risk_digest: Some("0123456789abcdef".into()),
    };
    let kill_cmd = Command::KillPort {
        plan_id: "plan-abc".into(),
        confirm_nonce: Some("nonce-xyz".into()),
    };

    assert!(!list_cmd.is_mutation());
    assert!(!prep_dry.is_mutation());
    assert!(!prep_exec.is_mutation());
    assert!(kill_cmd.is_mutation());

    for cmd in [list_cmd, prep_dry, prep_exec, kill_cmd] {
        let encoded = serde_json::to_string(&cmd).unwrap();
        let decoded: Command = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, cmd);

        let env = RequestEnvelope {
            request_id: Uuid::new_v4(),
            idempotency_key: Some("idem-1:key_a.b".into()),
            command: cmd,
        };
        let env_json = serde_json::to_string(&env).unwrap();
        let env_dec: RequestEnvelope = serde_json::from_str(&env_json).unwrap();
        assert_eq!(env_dec, env);
    }

    let min_list: Command = serde_json::from_str(r#"{"type":"list_dev_ports"}"#).unwrap();
    assert_eq!(
        min_list,
        Command::ListDevPorts {
            refresh: false,
            include_all: false
        }
    );

    let min_prep: Command =
        serde_json::from_str(r#"{"type":"prepare_kill_port","port":8080}"#).unwrap();
    assert_eq!(
        min_prep,
        Command::PrepareKillPort {
            snapshot_id: None,
            port: 8080,
            target_owners: vec![],
            immediate_kill: false,
            dry_run: false,
            replay_probe_only: false,
            expect_risk_digest: None,
        }
    );
}

#[test]
fn v2_4_enums_severity_and_zero_secret_dto_round_trips() {
    assert!(ProtectionTierDto::Unprotected < ProtectionTierDto::ProtectedOverrideableByUi);
    assert!(ProtectionTierDto::ProtectedOverrideableByUi < ProtectionTierDto::AbsoluteHardDeny);

    assert!(ProtectionCompletenessDto::Complete < ProtectionCompletenessDto::CollateralUnknown);
    assert!(
        ProtectionCompletenessDto::CollateralUnknown
            < ProtectionCompletenessDto::IdentityOrRegistryUnknown
    );

    assert!(SupervisorTierDto::Normal < SupervisorTierDto::OrphanDevCandidate);
    assert!(SupervisorTierDto::OrphanDevCandidate < SupervisorTierDto::SuspectedSupervisor);
    assert!(SupervisorTierDto::SuspectedSupervisor < SupervisorTierDto::ConfirmedSupervisor);

    // Every RuntimeHintDto variant round-trips cleanly.
    let hints = [
        (RuntimeHintDto::Node, "\"node\""),
        (RuntimeHintDto::Bun, "\"bun\""),
        (RuntimeHintDto::Deno, "\"deno\""),
        (RuntimeHintDto::Python, "\"python\""),
        (RuntimeHintDto::Ruby, "\"ruby\""),
        (RuntimeHintDto::Java, "\"java\""),
        (RuntimeHintDto::Go, "\"go\""),
        (RuntimeHintDto::Php, "\"php\""),
        (RuntimeHintDto::Vite, "\"vite\""),
        (RuntimeHintDto::Next, "\"next\""),
        (RuntimeHintDto::Nuxt, "\"nuxt\""),
        (RuntimeHintDto::Webpack, "\"webpack\""),
        (RuntimeHintDto::Esbuild, "\"esbuild\""),
        (RuntimeHintDto::Tsx, "\"tsx\""),
        (RuntimeHintDto::Uvicorn, "\"uvicorn\""),
        (RuntimeHintDto::Gunicorn, "\"gunicorn\""),
        (RuntimeHintDto::Django, "\"django\""),
        (RuntimeHintDto::Flask, "\"flask\""),
        (RuntimeHintDto::Fastapi, "\"fastapi\""),
        (RuntimeHintDto::Rails, "\"rails\""),
        (RuntimeHintDto::Cargo, "\"cargo\""),
        (RuntimeHintDto::Spring, "\"spring\""),
        (RuntimeHintDto::Postgres, "\"postgres\""),
        (RuntimeHintDto::Mysql, "\"mysql\""),
        (RuntimeHintDto::Redis, "\"redis\""),
        (RuntimeHintDto::Mongo, "\"mongo\""),
        (RuntimeHintDto::Docker, "\"docker\""),
        (RuntimeHintDto::Chrome, "\"chrome\""),
        (RuntimeHintDto::Unknown, "\"unknown\""),
    ];
    for (hint, expected) in hints {
        let s = serde_json::to_string(&hint).unwrap();
        assert_eq!(s, expected);
        let dec: RuntimeHintDto = serde_json::from_str(&s).unwrap();
        assert_eq!(dec, hint);
    }

    let owner_dto = DevPortOwnerDto {
        pid: 1001,
        start_abstime: 55_555,
        ppid: 1,
        parent_in_same_port_group: None,
        exe_basename: "node".into(),
        bundle_id: None,
        host_app_name: None,
        rss_mb: 120,
        uptime_secs: 45,
        runtime_hint: RuntimeHintDto::Vite,
        protection: ProtectionTierDto::Unprotected,
        protection_reason_code: None,
        protection_completeness: ProtectionCompletenessDto::Complete,
        supervisor_tier: SupervisorTierDto::OrphanDevCandidate,
        supervisor_hint_code: Some("orphan_or_background_process".into()),
        collateral_ports_count: 17,
        other_listening_ports: (4001..=4016).collect(),
        other_listening_ports_truncated: true,
        cwd_snippet: None,
    };

    let socket_dto = DevPortSocketDto {
        bind_addr: "127.0.0.1".into(),
        family: IpFamilyDto::Ipv4,
        exposure: BindExposureDto::Loopback,
        owners: vec![owner_dto],
    };

    let list_resp = ListDevPortsResponse {
        snapshot_id: "0123456789abcdef0123456789abcdef".into(),
        scanned_at_unix_ms: 1_700_000_000_000,
        expires_at_unix_ms: 1_700_000_060_000,
        verification_scope: VERIFICATION_SCOPE_SAME_UID.into(),
        verification_completeness: VerificationCompletenessDto::SameUidPartial,
        partial_reasons: vec![
            PartialScanReasonDto::SameUidEperm,
            PartialScanReasonDto::FdCapExceeded,
            PartialScanReasonDto::ListenerCapExceeded,
            PartialScanReasonDto::ScanTimeout,
            PartialScanReasonDto::ProcessExitedDuringScan,
        ],
        other_uid_pids_skipped: 280,
        groups: vec![DevPortGroupDto {
            port: 3000,
            sockets: vec![socket_dto.clone()],
            total_rss_mb: 120,
            any_lan_exposed: false,
            is_known_dev_port_hint: true,
        }],
    };

    let list_val = serde_json::to_value(&list_resp).unwrap();
    assert_zero_secret_json_keys(&list_val);
    let list_dec: ListDevPortsResponse = serde_json::from_value(list_val).unwrap();
    assert_eq!(list_dec, list_resp);

    let verified_owner = VerifiedPortOwnerDto {
        pid: 1001,
        start_abstime: 55_555,
        exe_basename: "node".into(),
        bundle_id: None,
        host_app_name: None,
        runtime_hint: RuntimeHintDto::Next,
        rss_mb: 120,
        target_endpoints: vec![
            PortEndpointDto {
                bind_addr: "127.0.0.1".into(),
                family: IpFamilyDto::Ipv4,
                exposure: BindExposureDto::Loopback,
            },
            PortEndpointDto {
                bind_addr: "::1".into(),
                family: IpFamilyDto::Ipv6,
                exposure: BindExposureDto::Loopback,
            },
        ],
        protection: ProtectionTierDto::ProtectedOverrideableByUi,
        protection_reason_code: Some("browser_or_debug_port".into()),
        protection_completeness: ProtectionCompletenessDto::Complete,
        supervisor_tier: SupervisorTierDto::Normal,
        supervisor_hint_code: None,
        collateral_ports_count: 17,
        other_listening_ports: (4001..=4016).collect(),
        other_listening_ports_truncated: true,
        protected_collateral_ports: vec![9222],
    };

    let plan = KillPortPlanDto {
        plan_id: Some("plan-123".into()),
        confirm_nonce: Some("nonce-456".into()),
        port: 3000,
        immediate_kill: true,
        verified_owners: vec![verified_owner],
        aggregate_protection: ProtectionTierDto::ProtectedOverrideableByUi,
        protection_completeness: ProtectionCompletenessDto::Complete,
        subset_leaves_remaining_owners: true,
        risk_digest: "deadbeefcafebabe".into(),
        warning_code: Some("subset_leaves_remaining_owners".into()),
        supervisor_hint_code: None,
        target_rss_mb: 120,
        expires_at_unix_ms: Some(1_700_000_030_000),
    };

    let kill_resp = KillPortResponse {
        port: 3000,
        outcome: KillPortOutcomeDto::PartiallyFreed,
        verification_scope: VERIFICATION_SCOPE_SAME_UID.into(),
        verification_completeness: VerificationCompletenessDto::SameUidComplete,
        partial_reasons: vec![],
        other_uid_pids_skipped: 200,
        respawn_suspected: false,
        per_owner_results: vec![
            OwnerKillOutcomeDto {
                pid: 1001,
                start_abstime: 55_555,
                exe_basename: "node".into(),
                result: OwnerSignalResultDto::SignaledKill,
            },
            OwnerKillOutcomeDto {
                pid: 1002,
                start_abstime: 55_556,
                exe_basename: "node".into(),
                result: OwnerSignalResultDto::SocketClosedBeforeKill,
            },
        ],
        target_rss_mb: 120,
        remaining_sockets: vec![socket_dto],
        persistence_warning: Some("idempotency_commit_failed_reconcile_required".into()),
        audit_warning: Some("audit_append_failed".into()),
    };

    let prep_variants = [
        PrepareKillPortResponse::NotFoundProceed,
        PrepareKillPortResponse::Preview { plan: plan.clone() },
        PrepareKillPortResponse::Prepared { plan },
        PrepareKillPortResponse::Replayed {
            response: kill_resp.clone(),
        },
        PrepareKillPortResponse::ReplayedError {
            error: ApiError::new(ErrorCode::ErrPortOwnerChanged, "owner drifted"),
        },
    ];
    for variant in prep_variants {
        let v = serde_json::to_value(&variant).unwrap();
        assert_zero_secret_json_keys(&v);
        let dec: PrepareKillPortResponse = serde_json::from_value(v).unwrap();
        assert_eq!(dec, variant);
    }

    let idem_variants = [
        IdempotentKillPortResult::Ok {
            response: kill_resp.clone(),
        },
        IdempotentKillPortResult::Err {
            error: ApiError::new(ErrorCode::ErrPortProtected, "protected"),
        },
    ];
    for item in idem_variants {
        let v = serde_json::to_value(&item).unwrap();
        assert_zero_secret_json_keys(&v);
        let dec: IdempotentKillPortResult = serde_json::from_value(v).unwrap();
        assert_eq!(dec, item);
    }

    let env = ResponseEnvelope::ok(Uuid::new_v4(), false, &kill_resp).unwrap();
    if let ResponsePayload::Ok(val) = env.payload {
        assert_zero_secret_json_keys(&val);
    } else {
        panic!("expected ok payload");
    }

    for outcome in [
        KillPortOutcomeDto::FreedObserved,
        KillPortOutcomeDto::StillListeningSameOwner,
        KillPortOutcomeDto::InheritedSocketOwner,
        KillPortOutcomeDto::PartiallyFreed,
        KillPortOutcomeDto::NewOwnerListening,
        KillPortOutcomeDto::UnverifiedPartial,
    ] {
        let s = serde_json::to_string(&outcome).unwrap();
        assert_eq!(
            serde_json::from_str::<KillPortOutcomeDto>(&s).unwrap(),
            outcome
        );
    }

    for sig in [
        OwnerSignalResultDto::SignaledTerm,
        OwnerSignalResultDto::SignaledKill,
        OwnerSignalResultDto::AlreadyExited,
        OwnerSignalResultDto::PermissionDenied,
        OwnerSignalResultDto::SkippedAfterAbort,
        OwnerSignalResultDto::SocketClosedBeforeKill,
        OwnerSignalResultDto::UnknownBeforeKill,
        OwnerSignalResultDto::IdentityChangedBeforeKill,
    ] {
        let s = serde_json::to_string(&sig).unwrap();
        assert_eq!(
            serde_json::from_str::<OwnerSignalResultDto>(&s).unwrap(),
            sig
        );
    }
}

#[test]
fn v2_4_idempotency_key_validation() {
    assert!(validate_port_idempotency_key("a"));
    assert!(validate_port_idempotency_key("ui:kill-port_3000.v1"));
    let max_128 = "A".repeat(128);
    assert!(validate_port_idempotency_key(&max_128));

    assert!(!validate_port_idempotency_key(""));
    let too_long = "A".repeat(129);
    assert!(!validate_port_idempotency_key(&too_long));
    for bad in [
        "has space",
        "path/slash",
        "back\\slash",
        "newline\nkey",
        "tab\tkey",
        "semi;colon",
        "quest?mark",
        "eq=ual",
        "nonascii-é",
    ] {
        assert!(
            !validate_port_idempotency_key(bad),
            "expected invalid key: {bad:?}"
        );
    }
}

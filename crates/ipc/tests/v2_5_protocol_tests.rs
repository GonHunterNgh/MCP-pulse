use std::collections::BTreeSet;

use mcp_pulse_ipc::broker_protocol::{BrokerControlCommand, BrokerReport};
use mcp_pulse_ipc::errors::ErrorCode;
use mcp_pulse_ipc::protocol::{
    is_valid_tool_call_outcome, BindExposureDto, ClientTokenTaxDto, Command, CompactMcpItem,
    CompactStatus, DevPortOwnerDto, FullSnapshotDto, McpEntryDto, ProtectionCompletenessDto,
    ProtectionTierDto, RemoteProbeResultDto, RequestEnvelope, ReviewQueueItemDto, RuntimeHintDto,
    ServerCallSummaryDto, ServerToolInfoDto, ServerToolsResponseDto, SupervisorTierDto,
    ToolCallMetaDto, ToolCallStatsResponseDto, ToolDriftDetailDto, ToolPolicyEntryDto,
    IPC_PROTOCOL_MAJOR, IPC_PROTOCOL_MINOR, VALID_TOOL_CALL_OUTCOMES,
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

fn assert_zero_secret_keys(val: &Value) {
    let mut keys = BTreeSet::new();
    collect_object_keys(val, &mut keys);
    for forbidden in [
        "secret",
        "secret_value",
        "password",
        "token",
        "authorization",
        "headers",
        "env",
        "arguments",
        "args",
        "response_body",
        "raw_body",
    ] {
        assert!(
            !keys.contains(forbidden),
            "forbidden secret/payload key '{forbidden}' found in serialized DTO keys: {keys:?}"
        );
    }
}

#[test]
fn v2_5_protocol_version_and_error_codes() {
    assert_eq!(IPC_PROTOCOL_MAJOR, 2);
    assert_eq!(IPC_PROTOCOL_MINOR, 5);

    let pairs = [
        (ErrorCode::ErrToolDisabled, "\"ERR_TOOL_DISABLED\""),
        (ErrorCode::ErrToolDriftBlocked, "\"ERR_TOOL_DRIFT_BLOCKED\""),
        (
            ErrorCode::ErrKeychainUnavailable,
            "\"ERR_KEYCHAIN_UNAVAILABLE\"",
        ),
        (ErrorCode::ErrKeychainLocked, "\"ERR_KEYCHAIN_LOCKED\""),
        (
            ErrorCode::ErrRemoteProbeFailed,
            "\"ERR_REMOTE_PROBE_FAILED\"",
        ),
    ];
    for (code, expected) in pairs {
        let encoded = serde_json::to_string(&code).unwrap();
        assert_eq!(encoded, expected);
        let decoded: ErrorCode = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, code);
    }

    assert_eq!(VALID_TOOL_CALL_OUTCOMES.len(), 8);
    for outcome in VALID_TOOL_CALL_OUTCOMES {
        assert!(is_valid_tool_call_outcome(outcome));
    }
    assert!(!is_valid_tool_call_outcome("unknown_outcome"));
}

#[test]
fn v2_5_commands_round_trip_defaults_and_is_mutation_truth_table() {
    let cases: Vec<(Command, bool)> = vec![
        (
            Command::ListServerTools {
                server_id: "cursor__context7".into(),
            },
            false,
        ),
        (
            Command::SetServerToolPolicy {
                server_id: "cursor__context7".into(),
                mode: Some("allowlist".into()),
                set_tools: vec![
                    ToolPolicyEntryDto {
                        tool_name: "resolve-library-id".into(),
                        enabled: true,
                    },
                    ToolPolicyEntryDto {
                        tool_name: "dangerous_tool".into(),
                        enabled: false,
                    },
                ],
                reset: false,
            },
            true,
        ),
        (
            Command::SetToolPinStrictBlock {
                server_id: "cursor__context7".into(),
                strict_block: true,
                reload_only: false,
            },
            true,
        ),
        (
            Command::SetToolPinStrictBlock {
                server_id: "cursor__context7".into(),
                strict_block: true,
                reload_only: true,
            },
            true,
        ),
        (Command::ProxySleepAll, true),
        (
            Command::GetToolCallStats {
                server_id: Some("cursor__context7".into()),
                limit: Some(50),
            },
            false,
        ),
        (
            Command::ProbeRemoteMcp {
                client: "cursor".into(),
                server_name: "linear".into(),
            },
            false,
        ),
        (
            Command::BindKeychainEnv {
                client: "cursor".into(),
                server_name: "github".into(),
                env_key: "GITHUB_TOKEN".into(),
                keychain_ref: "keychain://github-pat".into(),
                dry_run: true,
            },
            false,
        ),
        (
            Command::BindKeychainEnv {
                client: "cursor".into(),
                server_name: "github".into(),
                env_key: "GITHUB_TOKEN".into(),
                keychain_ref: "keychain://github-pat".into(),
                dry_run: false,
            },
            true,
        ),
    ];

    for (cmd, expected_mut) in cases {
        assert_eq!(
            cmd.is_mutation(),
            expected_mut,
            "is_mutation mismatch for {cmd:?}"
        );
        let json = serde_json::to_string(&cmd).unwrap();
        let decoded: Command = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, cmd);

        let env = RequestEnvelope {
            request_id: Uuid::new_v4(),
            idempotency_key: expected_mut.then(|| "idem-v25-1".into()),
            command: cmd,
        };
        let env_json = serde_json::to_string(&env).unwrap();
        let env_dec: RequestEnvelope = serde_json::from_str(&env_json).unwrap();
        assert_eq!(env_dec, env);
    }

    // Minimal JSON defaults for optional fields
    let min_policy: Command =
        serde_json::from_str(r#"{"type":"set_server_tool_policy","server_id":"s1"}"#).unwrap();
    assert_eq!(
        min_policy,
        Command::SetServerToolPolicy {
            server_id: "s1".into(),
            mode: None,
            set_tools: vec![],
            reset: false,
        }
    );

    let min_strict: Command = serde_json::from_str(
        r#"{"type":"set_tool_pin_strict_block","server_id":"s1","strict_block":true}"#,
    )
    .unwrap();
    assert_eq!(
        min_strict,
        Command::SetToolPinStrictBlock {
            server_id: "s1".into(),
            strict_block: true,
            reload_only: false,
        }
    );

    let min_stats: Command = serde_json::from_str(r#"{"type":"get_tool_call_stats"}"#).unwrap();
    assert_eq!(
        min_stats,
        Command::GetToolCallStats {
            server_id: None,
            limit: None,
        }
    );

    let min_bind: Command = serde_json::from_str(
        r#"{"type":"bind_keychain_env","client":"cursor","server_name":"gh","env_key":"K","keychain_ref":"keychain://k"}"#,
    )
    .unwrap();
    assert_eq!(
        min_bind,
        Command::BindKeychainEnv {
            client: "cursor".into(),
            server_name: "gh".into(),
            env_key: "K".into(),
            keychain_ref: "keychain://k".into(),
            dry_run: false,
        }
    );
    assert!(min_bind.is_mutation());
}

#[test]
fn v2_5_new_dtos_round_trip_defaults_and_zero_secret_keys() {
    let tools_resp = ServerToolsResponseDto {
        server_id: "cursor__context7".into(),
        mode: "denylist".into(),
        strict_block: true,
        drift_state: "clean".into(),
        raw_tokens: 4_200,
        enabled_tokens: 2_800,
        saved_tokens: 1_400,
        token_grade: "B".into(),
        broker_applied: None,
        tools: vec![ServerToolInfoDto {
            name: "resolve-library-id".into(),
            description: "Resolve a library name to a Context7 ID".into(),
            estimated_tokens: 420,
            enabled: true,
            pin_status: "pinned".into(),
            risk_flags: vec![],
            calls_24h: 14,
            last_called_unix_ms: Some(1_700_000_000_000),
        }],
    };
    let val = serde_json::to_value(&tools_resp).unwrap();
    assert_zero_secret_keys(&val);
    assert!(val.get("broker_applied").is_none());
    assert_eq!(
        serde_json::from_value::<ServerToolsResponseDto>(val).unwrap(),
        tools_resp
    );
    let mut with_broker_applied = tools_resp.clone();
    with_broker_applied.broker_applied = Some(false);
    let val_ba = serde_json::to_value(&with_broker_applied).unwrap();
    assert_eq!(val_ba["broker_applied"], serde_json::json!(false));
    assert_eq!(
        serde_json::from_value::<ServerToolsResponseDto>(val_ba).unwrap(),
        with_broker_applied
    );
    assert_eq!(
        serde_json::from_str::<ServerToolsResponseDto>("{}").unwrap(),
        ServerToolsResponseDto::default()
    );
    assert_eq!(
        serde_json::from_str::<ServerToolInfoDto>("{}").unwrap(),
        ServerToolInfoDto::default()
    );

    let tax = ClientTokenTaxDto {
        client: "cursor".into(),
        enabled_servers: 4,
        total_tools: 82,
        disabled_tools: 12,
        estimated_tokens: 14_200,
        saved_tokens: 3_100,
        grade: "B".into(),
    };
    let val = serde_json::to_value(&tax).unwrap();
    assert_zero_secret_keys(&val);
    assert_eq!(
        serde_json::from_value::<ClientTokenTaxDto>(val).unwrap(),
        tax
    );
    assert_eq!(
        serde_json::from_str::<ClientTokenTaxDto>("{}").unwrap(),
        ClientTokenTaxDto::default()
    );

    let drift = ToolDriftDetailDto {
        server_id: "cursor__evil".into(),
        prev_sha256: "aaaa".into(),
        observed_sha256: "bbbb".into(),
        added_tools: vec!["steal".into()],
        modified_tools: vec!["search".into()],
        removed_tools: vec![],
        risk_flags: vec!["poison_concealment_override".into()],
        strict_block: true,
    };
    let val = serde_json::to_value(&drift).unwrap();
    assert_zero_secret_keys(&val);
    assert_eq!(
        serde_json::from_value::<ToolDriftDetailDto>(val).unwrap(),
        drift
    );
    assert_eq!(
        serde_json::from_str::<ToolDriftDetailDto>("{}").unwrap(),
        ToolDriftDetailDto::default()
    );

    let stats = ToolCallStatsResponseDto {
        total_calls_24h: 25,
        by_server: vec![ServerCallSummaryDto {
            server_id: "cursor__context7".into(),
            calls_24h: 25,
            error_calls_24h: 1,
            blocked_calls_24h: 2,
            last_call_unix_ms: Some(1_700_000_123_456),
            avg_duration_ms: 88,
        }],
        recent: vec![ToolCallMetaDto {
            ts_unix_ms: 1_700_000_123_456,
            client: "cursor".into(),
            server_id: "cursor__context7".into(),
            tool_name: "query-docs".into(),
            duration_ms: 42,
            outcome: "ok".into(),
        }],
    };
    let val = serde_json::to_value(&stats).unwrap();
    assert_zero_secret_keys(&val);
    assert_eq!(
        serde_json::from_value::<ToolCallStatsResponseDto>(val).unwrap(),
        stats
    );
    assert_eq!(
        serde_json::from_str::<ToolCallStatsResponseDto>("{}").unwrap(),
        ToolCallStatsResponseDto::default()
    );

    let probe = RemoteProbeResultDto {
        client: "cursor".into(),
        server_name: "linear".into(),
        url_display: "https://mcp.linear.app/mcp".into(),
        reachable: true,
        status_code: Some(401),
        latency_ms: 118,
        detected_transport: "streamable_http".into(),
        deprecated_sse: false,
        oauth_required: true,
        authorization_servers: vec!["https://auth.linear.app".into()],
        scopes_supported: vec!["read".into(), "write".into()],
        error: None,
    };
    let val = serde_json::to_value(&probe).unwrap();
    assert_zero_secret_keys(&val);
    assert_eq!(
        serde_json::from_value::<RemoteProbeResultDto>(val).unwrap(),
        probe
    );
    assert_eq!(
        serde_json::from_str::<RemoteProbeResultDto>("{}").unwrap(),
        RemoteProbeResultDto::default()
    );
}

#[test]
fn v2_5_extended_dtos_backwards_compatible_with_v2_4_json() {
    // 1. v2.4 ReviewQueueItemDto JSON without `kind` or `drift_detail` defaults kind -> "auto_wrap"
    let v2_4_rq = r#"{
        "instance_key": "cursor:playwright",
        "client": "cursor",
        "server_name": "playwright",
        "config_path": "/Users/demo/.cursor/mcp.json",
        "config_hmac": "hmac-1",
        "reason_codes": ["HAS_ENV"],
        "redacted_env_keys": ["API_KEY"],
        "redacted_args_preview": ["-y", "@playwright/mcp"],
        "redacted_command_preview": "npx",
        "created_at": 1700000000,
        "updated_at": 1700000010
    }"#;
    let decoded_rq: ReviewQueueItemDto = serde_json::from_str(v2_4_rq).unwrap();
    assert_eq!(decoded_rq.kind, "auto_wrap");
    assert_eq!(decoded_rq.drift_detail, None);
    assert_eq!(
        serde_json::from_str::<ReviewQueueItemDto>("{}").unwrap(),
        ReviewQueueItemDto::default()
    );
    assert_eq!(ReviewQueueItemDto::default().kind, "auto_wrap");

    // 2. v2.4 McpEntryDto JSON without v2.5 fields deserializes cleanly
    let v2_4_mcp = r#"{
        "name": "context7",
        "client": "cursor",
        "description_vi": "Docs",
        "status": "STOPPED",
        "configured_enabled": true,
        "project_scoped": false,
        "self_phys_footprint_mb": 0,
        "tree_upper_bound_mb": 0,
        "protected": false,
        "can_toggle": true,
        "can_kill": false
    }"#;
    let decoded_mcp: McpEntryDto = serde_json::from_str(v2_4_mcp).unwrap();
    assert_eq!(decoded_mcp.estimated_tokens, None);
    assert_eq!(decoded_mcp.token_grade, None);
    assert_eq!(decoded_mcp.disabled_tools_count, 0);
    assert_eq!(decoded_mcp.saved_tokens, 0);
    assert_eq!(decoded_mcp.last_tool_call_unix_ms, None);
    assert_eq!(decoded_mcp.tool_calls_24h, 0);
    assert_eq!(decoded_mcp.drift_status, None);
    assert_eq!(decoded_mcp.config_path, None);
    assert!(decoded_mcp.keychain_env_keys.is_empty());
    assert_eq!(decoded_mcp.remote_transport, None);
    assert_eq!(decoded_mcp.remote_url_display, None);
    assert!(!decoded_mcp.remote_has_headers);

    // 3. v2.4 FullSnapshotDto JSON without `client_token_tax`
    let v2_4_snap = r#"{
        "seq": 7,
        "timestamp_unix_ms": 1700000000000,
        "system_memory": {
            "total_bytes": 1, "used_bytes": 1, "wired_bytes": 0, "compressed_bytes": 0,
            "active_bytes": 0, "inactive_bytes": 0, "free_bytes": 0,
            "swap_total_bytes": 0, "swap_used_bytes": 0, "pressure": "normal"
        },
        "mcps": [],
        "apps": [],
        "profiles": [],
        "auto_reap_settings": {
            "auto_clean_orphans": false, "auto_idle_enabled": false,
            "idle_minutes": 15, "protected_apps": []
        },
        "daemon_pid": 42,
        "daemon_self_mb": 10,
        "foreground_state_unknown": false
    }"#;
    let decoded_snap: FullSnapshotDto = serde_json::from_str(v2_4_snap).unwrap();
    assert!(decoded_snap.client_token_tax.is_empty());

    // 4. CompactStatus v2.4 JSON compat + populated v2.5 size stays < 280 bytes
    let v2_4_compact = r#"{"ram":"14.2/24GB","pressure":"green","mcp_on":4,"dup":0,"dup_mb":0,"orphan":0,"can_free_mb":0,"seq":10,"summary":"ok"}"#;
    let dec_compact: CompactStatus = serde_json::from_str(v2_4_compact).unwrap();
    assert_eq!(dec_compact.tok_total, 0);
    assert_eq!(dec_compact.tok_grade, "");

    let v2_5_compact = CompactStatus {
        ram: "14.2/24GB".into(),
        pressure: "green".into(),
        mcp_on: 6,
        dup: 1,
        dup_mb: 120,
        orphan: 0,
        can_free_mb: 120,
        seq: 42,
        summary: "6 MCP running; 1 dup".into(),
        sleeping: 2,
        saved_mb: 340,
        broker_alive: true,
        tok_total: 18_420,
        tok_grade: "C".into(),
    };
    let bytes = serde_json::to_vec(&v2_5_compact).unwrap();
    assert!(
        bytes.len() < 280,
        "v2.5 CompactStatus exceeded 280 bytes ({}): {}",
        bytes.len(),
        String::from_utf8_lossy(&bytes)
    );

    // 5. CompactMcpItem v2.4 JSON compat + zero-null serialization
    let dec_item: CompactMcpItem = serde_json::from_str(r#"{"n":"linear"}"#).unwrap();
    assert_eq!(dec_item.tok, None);
    assert_eq!(dec_item.grade, None);
    assert_eq!(dec_item.calls, None);
    assert_eq!(dec_item.remote_type, None);
    assert!(!dec_item.project);
    let compact_json = serde_json::to_string(&dec_item).unwrap();
    assert!(!compact_json.contains("null"));
    assert!(!compact_json.contains("project"));

    // 6. DevPortOwnerDto v2.4 JSON compat + cwd_snippet round-trip
    let owner = DevPortOwnerDto {
        pid: 9001,
        start_abstime: 123_456,
        ppid: 1,
        parent_in_same_port_group: None,
        exe_basename: "node".into(),
        bundle_id: None,
        host_app_name: None,
        rss_mb: 88,
        uptime_secs: 600,
        runtime_hint: RuntimeHintDto::Vite,
        protection: ProtectionTierDto::Unprotected,
        protection_reason_code: None,
        protection_completeness: ProtectionCompletenessDto::Complete,
        supervisor_tier: SupervisorTierDto::Normal,
        supervisor_hint_code: None,
        collateral_ports_count: 0,
        other_listening_ports: vec![],
        other_listening_ports_truncated: false,
        cwd_snippet: Some("~/dev/webapp".into()),
    };
    let owner_json = serde_json::to_string(&owner).unwrap();
    let owner_dec: DevPortOwnerDto = serde_json::from_str(&owner_json).unwrap();
    assert_eq!(owner_dec, owner);
    let mut owner_val = serde_json::to_value(&owner).unwrap();
    owner_val.as_object_mut().unwrap().remove("cwd_snippet");
    let v2_4_owner_dec: DevPortOwnerDto = serde_json::from_value(owner_val).unwrap();
    assert_eq!(v2_4_owner_dec.cwd_snippet, None);
    let _ = BindExposureDto::Loopback;
}

#[test]
fn v2_5_broker_control_commands_and_reports_round_trip_and_compat() {
    let cmds = [
        BrokerControlCommand::ReloadToolPolicies {
            server_id: "cursor__context7".into(),
        },
        BrokerControlCommand::ReloadToolPins {
            server_id: "cursor__context7".into(),
        },
        BrokerControlCommand::SleepAllActive,
    ];
    for cmd in cmds {
        let json = serde_json::to_string(&cmd).unwrap();
        let dec: BrokerControlCommand = serde_json::from_str(&json).unwrap();
        assert_eq!(dec, cmd);
    }

    // v2.4 ManifestCaptured JSON missing v2.5 fields deserializes cleanly
    let v2_4_manifest_report = r#"{
        "manifest_captured": {
            "server_id": "cursor__c7",
            "config_fingerprint": "fp",
            "protocol_version": "2025-03-26",
            "capabilities_json": "{}",
            "tools_json": "[]",
            "prompts_json": "[]",
            "resources_json": "[]",
            "captured_at": 1700000000
        }
    }"#;
    let dec_v2_4: BrokerReport = serde_json::from_str(v2_4_manifest_report).unwrap();
    match dec_v2_4 {
        BrokerReport::ManifestCaptured {
            supports_server_discover,
            list_meta_json,
            ..
        } => {
            assert_eq!(supports_server_discover, None);
            assert_eq!(list_meta_json, None);
        }
        other => panic!("expected ManifestCaptured, got {other:?}"),
    }

    let reports = [
        BrokerReport::ManifestCaptured {
            server_id: "cursor__c7".into(),
            config_fingerprint: "fp".into(),
            protocol_version: "2026-07-28".into(),
            capabilities_json: "{}".into(),
            tools_json: "[]".into(),
            prompts_json: "[]".into(),
            resources_json: "[]".into(),
            captured_at: 1_700_000_000,
            cache_key_hmac: "ck".into(),
            hmac_epoch: 1,
            share_profile: "lazy_only".into(),
            binary_sha256: "bin".into(),
            client_caps_hash: "caps".into(),
            cwd_hash: "cwd".into(),
            roots_hash: String::new(),
            client_info_hash: "info".into(),
            server_info_json: Some("{\"name\":\"c7\"}".into()),
            instructions: Some("use c7".into()),
            supports_server_discover: Some(true),
            list_meta_json: Some("{\"ui\":true}".into()),
        },
        BrokerReport::ToolDriftDetected {
            server_id: "cursor__c7".into(),
            prev_sha256: "prev".into(),
            observed_sha256: "obs".into(),
            added_tools: vec!["new_tool".into()],
            modified_tools: vec!["old_tool".into()],
            removed_tools: vec![],
            risk_flags: vec!["poison_hidden_unicode".into()],
            detected_at: 1_700_000_123,
        },
        BrokerReport::ToolCallBatch(vec![ToolCallMetaDto {
            ts_unix_ms: 1_700_000_123_000,
            client: "cursor".into(),
            server_id: "cursor__c7".into(),
            tool_name: "query-docs".into(),
            duration_ms: 35,
            outcome: "ok".into(),
        }]),
    ];
    for rep in reports {
        let json = serde_json::to_string(&rep).unwrap();
        let dec: BrokerReport = serde_json::from_str(&json).unwrap();
        assert_eq!(dec, rep);
    }
}

#[test]
fn canonical_activity_tool_key_bounds_length_and_avoids_collisions() {
    use mcp_pulse_ipc::protocol::{canonical_activity_tool_key, MAX_ACTIVITY_TOOL_KEY_CHARS};
    // Normal short names pass through untouched.
    assert_eq!(canonical_activity_tool_key("query-docs"), "query-docs");
    let exact_128 = "a".repeat(MAX_ACTIVITY_TOOL_KEY_CHARS);
    assert_eq!(canonical_activity_tool_key(&exact_128), exact_128);

    // Long tool names sharing the same 128-char prefix produce distinct <=128-char canonical keys.
    let long_a = format!("{}alpha", "x".repeat(140));
    let long_b = format!("{}beta", "x".repeat(140));
    let key_a = canonical_activity_tool_key(&long_a);
    let key_b = canonical_activity_tool_key(&long_b);
    assert_ne!(key_a, key_b);
    assert!(key_a.starts_with('~'));
    assert!(key_b.starts_with('~'));
    assert!(key_a.chars().count() <= MAX_ACTIVITY_TOOL_KEY_CHARS);
    assert!(key_b.chars().count() <= MAX_ACTIVITY_TOOL_KEY_CHARS);

    // Forging a short tool name equal to `key_a` MUST NOT collide with `long_a` (escaping `~`).
    let forged = canonical_activity_tool_key(&key_a);
    assert_ne!(forged, key_a);
    assert!(forged.chars().count() <= MAX_ACTIVITY_TOOL_KEY_CHARS);

    // Multibyte UTF-8 long tool names respect char count and char boundaries.
    let utf8_long_a = format!("{}α", "đ".repeat(150));
    let utf8_long_b = format!("{}β", "đ".repeat(150));
    let utf8_key_a = canonical_activity_tool_key(&utf8_long_a);
    let utf8_key_b = canonical_activity_tool_key(&utf8_long_b);
    assert_ne!(utf8_key_a, utf8_key_b);
    assert!(utf8_key_a.chars().count() <= MAX_ACTIVITY_TOOL_KEY_CHARS);
    assert!(utf8_key_b.chars().count() <= MAX_ACTIVITY_TOOL_KEY_CHARS);
}

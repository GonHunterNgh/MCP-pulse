use std::pin::Pin;
use std::task::{Context, Poll};

use mcp_pulse_ipc::broker_protocol::ProxyInstanceStateDto;
use mcp_pulse_ipc::errors::{ApiError, ErrorCode};
use mcp_pulse_ipc::framing::{
    read_frame, write_frame, FrameError, MAX_FRAME_SIZE, PROTOCOL_VERSION,
};
use mcp_pulse_ipc::protocol::{
    AppChildProcDto, AppGroupDto, AuditRecordDto, AutoReapConfigDto, Command, CompactAppItem,
    CompactMcpItem, CompactStatus, DaemonEvent, FullSnapshotDto, KillJobAccepted, KillJobResult,
    KillJobState, McpEntryDto, McpStatusDto, MemoryPressureDto, OpenCodeAutoSleepConfigDto,
    PendingClientRestartDto, ProfileDto, RequestEnvelope, ResponseEnvelope, ResponsePayload,
    SystemMemoryDto, UiConfirmNonceDto,
};
use tokio::io::{AsyncRead, ReadBuf};
use uuid::Uuid;

/// Simulates worst-case fragmented transport: yields 1 byte per ready poll,
/// returning `Poll::Pending` between reads.
struct OneByteChunkReader {
    data: Vec<u8>,
    pos: usize,
    yield_pending_next: bool,
}

impl OneByteChunkReader {
    fn new(data: Vec<u8>) -> Self {
        Self {
            data,
            pos: 0,
            yield_pending_next: true,
        }
    }
}

impl AsyncRead for OneByteChunkReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.pos >= self.data.len() {
            return Poll::Ready(Ok(()));
        }
        if self.yield_pending_next {
            self.yield_pending_next = false;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        self.yield_pending_next = true;
        if buf.remaining() > 0 {
            let b = self.data[self.pos];
            self.pos += 1;
            buf.put_slice(&[b]);
        }
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn frame_round_trip_and_wire_header_layout() {
    let payload = br#"{"hello":"mcp-pulse"}"#;
    let mut wire = Vec::new();
    write_frame(&mut wire, payload)
        .await
        .expect("write_frame succeeds");

    assert_eq!(wire[0], PROTOCOL_VERSION);
    assert_eq!(
        u32::from_be_bytes([wire[1], wire[2], wire[3], wire[4]]) as usize,
        payload.len()
    );
    assert_eq!(&wire[5..], payload);

    let mut cursor = std::io::Cursor::new(wire);
    let decoded = read_frame(&mut cursor).await.expect("read_frame succeeds");
    assert_eq!(decoded, payload);
}

#[tokio::test]
async fn read_frame_handles_single_byte_split_chunks_with_pending() {
    let req = RequestEnvelope {
        request_id: Uuid::new_v4(),
        idempotency_key: Some("k-1".to_string()),
        command: Command::Status { compact: true },
    };
    let bytes = serde_json::to_vec(&req).expect("serialize request");

    let mut wire = Vec::new();
    write_frame(&mut wire, &bytes).await.expect("write_frame");

    let mut reader = OneByteChunkReader::new(wire);
    let decoded = read_frame(&mut reader)
        .await
        .expect("read_frame across 1-byte chunks");
    let decoded_req: RequestEnvelope =
        serde_json::from_slice(&decoded).expect("deserialize request");
    assert_eq!(decoded_req, req);
}

#[tokio::test]
async fn read_frame_handles_coalesced_back_to_back_frames() {
    let mut wire = Vec::new();
    let payloads = [
        br#"{"seq":1}"#.as_slice(),
        b"",
        br#"{"seq":2,"msg":"ok"}"#.as_slice(),
    ];
    for p in payloads {
        write_frame(&mut wire, p).await.expect("write_frame");
    }

    let mut cursor = std::io::Cursor::new(wire);
    for expected in payloads {
        let got = read_frame(&mut cursor).await.expect("read_frame");
        assert_eq!(got, expected);
    }
}

#[tokio::test]
async fn read_frame_rejects_unsupported_version() {
    let wire = vec![0x02, 0x00, 0x00, 0x00, 0x02, b'{', b'}'];
    let mut cursor = std::io::Cursor::new(wire);
    let err = read_frame(&mut cursor)
        .await
        .expect_err("version 0x02 must fail");
    assert!(matches!(err, FrameError::UnsupportedVersion(2)));

    let api_err = err.to_api_error();
    assert_eq!(api_err.code, ErrorCode::ErrUnsupportedVersion);
    assert_eq!(api_err.supported_versions, Some(vec![PROTOCOL_VERSION]));
}

#[tokio::test]
async fn read_frame_rejects_4gb_length_before_allocation() {
    // Only the 5-byte header is present; if read_frame attempted to allocate
    // or read 0xFFFF_FFFF bytes, this would OOM panic or fail with UnexpectedEof.
    let header_only = vec![PROTOCOL_VERSION, 0xFF, 0xFF, 0xFF, 0xFF];
    let mut cursor = std::io::Cursor::new(header_only);
    let err = read_frame(&mut cursor)
        .await
        .expect_err("0xFFFF_FFFF frame length must be rejected");
    assert!(matches!(err, FrameError::FrameTooLarge(0xFFFF_FFFF)));
    assert_eq!(err.to_api_error().code, ErrorCode::ErrFrameTooLarge);
}

#[tokio::test]
async fn frame_size_boundary_max_allowed_and_plus_one_rejected() {
    let max_payload = vec![b'a'; MAX_FRAME_SIZE];
    let mut wire = Vec::new();
    write_frame(&mut wire, &max_payload)
        .await
        .expect("exact MAX_FRAME_SIZE must succeed");
    let mut cursor = std::io::Cursor::new(wire);
    let got = read_frame(&mut cursor)
        .await
        .expect("read exact MAX_FRAME_SIZE");
    assert_eq!(got.len(), MAX_FRAME_SIZE);

    let too_big = vec![b'a'; MAX_FRAME_SIZE + 1];
    let mut out = Vec::new();
    let write_err = write_frame(&mut out, &too_big)
        .await
        .expect_err("MAX_FRAME_SIZE + 1 write must fail");
    assert!(matches!(
        write_err,
        FrameError::FrameTooLarge(n) if n == MAX_FRAME_SIZE + 1
    ));

    let too_big_len = ((MAX_FRAME_SIZE + 1) as u32).to_be_bytes();
    let header = [
        PROTOCOL_VERSION,
        too_big_len[0],
        too_big_len[1],
        too_big_len[2],
        too_big_len[3],
    ];
    let mut r = std::io::Cursor::new(header);
    let read_err = read_frame(&mut r)
        .await
        .expect_err("MAX_FRAME_SIZE + 1 read must fail");
    assert!(matches!(
        read_err,
        FrameError::FrameTooLarge(n) if n == MAX_FRAME_SIZE + 1
    ));
}

#[test]
fn compact_status_json_stays_under_280_bytes() {
    let status = CompactStatus {
        ram: "14.2/24GB".to_string(),
        pressure: "green".to_string(),
        mcp_on: 6,
        dup: 2,
        dup_mb: 210,
        orphan: 1,
        can_free_mb: 420,
        seq: 42,
        summary: "2 MCP trùng (~210MB), 1 nghi mồ côi (~90MB)".to_string(),
        sleeping: 0,
        saved_mb: 0,
        broker_alive: false,
        tok_total: 0,
        tok_grade: String::new(),
    };
    let json = serde_json::to_vec(&status).expect("serialize CompactStatus");
    assert!(
        json.len() < 280,
        "CompactStatus JSON was {} bytes (>= 280): {}",
        json.len(),
        String::from_utf8_lossy(&json)
    );
}

#[test]
fn command_is_mutation_truth_table() {
    let cases = [
        (Command::Status { compact: true }, false),
        (
            Command::ListMcps {
                compact: true,
                fields: None,
                since_seq: None,
                limit: Some(10),
            },
            false,
        ),
        (
            Command::ListApps {
                compact: true,
                include_system: false,
                limit: Some(10),
            },
            false,
        ),
        (Command::GetSnapshot, false),
        (Command::SubscribeEvents, false),
        (
            Command::ForegroundHeartbeat {
                bundle_id: "com.apple.Terminal".to_string(),
                pid: 123,
                ts_unix_ms: 1_700_000_000_000,
            },
            false,
        ),
        (
            Command::RequestUiConfirmNonce {
                pid: 123,
                start_abstime: 456,
                action: "kill_protected".to_string(),
            },
            false,
        ),
        (
            Command::KillProcess {
                pid: 123,
                start_abstime: 456,
                force: false,
                dry_run: true,
                confirm_nonce: None,
            },
            false,
        ),
        (
            Command::KillProcess {
                pid: 123,
                start_abstime: 456,
                force: false,
                dry_run: false,
                confirm_nonce: Some("nonce-1".to_string()),
            },
            true,
        ),
        (
            Command::JobStatus {
                job_id: Uuid::new_v4(),
            },
            false,
        ),
        (
            Command::Clean {
                orphans: true,
                idle: false,
                dry_run: true,
                apply: false,
                plan_hash: None,
            },
            false,
        ),
        (
            Command::Clean {
                orphans: true,
                idle: true,
                dry_run: false,
                apply: false,
                plan_hash: None,
            },
            true,
        ),
        (
            Command::SetMcp {
                client: "antigravity".to_string(),
                server: "claude-mem".to_string(),
                enabled: false,
                dry_run: true,
            },
            false,
        ),
        (
            Command::SetMcp {
                client: "antigravity".to_string(),
                server: "claude-mem".to_string(),
                enabled: false,
                dry_run: false,
            },
            true,
        ),
        (Command::ListProfiles, false),
        (
            Command::ApplyProfile {
                name: "minimal".to_string(),
                dry_run: true,
            },
            false,
        ),
        (
            Command::ApplyProfile {
                name: "minimal".to_string(),
                dry_run: false,
            },
            true,
        ),
        (Command::GetAudit { limit: 20 }, false),
        (
            Command::UpdateAutoReap {
                auto_clean_orphans: true,
                auto_idle_enabled: false,
                idle_minutes: 15,
                protected_apps: vec!["com.google.Chrome".to_string()],
            },
            true,
        ),
    ];

    for (cmd, expected) in cases {
        assert_eq!(cmd.is_mutation(), expected, "failed for {cmd:?}");
    }
}

#[test]
fn error_codes_serialize_as_screaming_snake_case() {
    let pairs = [
        (
            ErrorCode::ErrUnsupportedVersion,
            "\"ERR_UNSUPPORTED_VERSION\"",
        ),
        (ErrorCode::ErrFrameTooLarge, "\"ERR_FRAME_TOO_LARGE\""),
        (ErrorCode::ErrInvalidJson, "\"ERR_INVALID_JSON\""),
        (ErrorCode::ErrBusy, "\"ERR_BUSY\""),
        (
            ErrorCode::ErrMissingIdempotencyKey,
            "\"ERR_MISSING_IDEMPOTENCY_KEY\"",
        ),
        (ErrorCode::ErrTxInProgress, "\"ERR_TX_IN_PROGRESS\""),
        (ErrorCode::ErrCasMismatch, "\"ERR_CAS_MISMATCH\""),
        (ErrorCode::ErrConfigConflict, "\"ERR_CONFIG_CONFLICT\""),
        (
            ErrorCode::ErrNeedsManualReview,
            "\"ERR_NEEDS_MANUAL_REVIEW\"",
        ),
        (
            ErrorCode::ErrForbiddenProtectedTarget,
            "\"ERR_FORBIDDEN_PROTECTED_TARGET\"",
        ),
        (ErrorCode::ErrNonceExpired, "\"ERR_NONCE_EXPIRED\""),
        (ErrorCode::ErrKillInProgress, "\"ERR_KILL_IN_PROGRESS\""),
        (ErrorCode::ErrPidReused, "\"ERR_PID_REUSED\""),
        (ErrorCode::ErrNotFound, "\"ERR_NOT_FOUND\""),
        (ErrorCode::ErrDaemonDown, "\"ERR_DAEMON_DOWN\""),
        (ErrorCode::ErrNotInstalled, "\"ERR_NOT_INSTALLED\""),
        (ErrorCode::ErrInternal, "\"ERR_INTERNAL\""),
    ];

    for (code, expected) in pairs {
        let json = serde_json::to_string(&code).expect("serialize ErrorCode");
        assert_eq!(json, expected);
        let round: ErrorCode = serde_json::from_str(&json).expect("deserialize ErrorCode");
        assert_eq!(round, code);
    }
}

#[test]
fn protocol_dtos_round_trip_and_omit_nulls_in_compact_items() {
    let compact_item = CompactMcpItem {
        n: "claude-mem".to_string(),
        client: None,
        pid: Some(4242),
        start: Some(999_111),
        mb: Some(128),
        tree_mb: None,
        st: Some("ACTIVE".to_string()),
        vi: Some("Ghi nhớ dài hạn AI".to_string()),
        en: Some("Persistent AI memory".to_string()),
        remote: None,
        host: None,
        dup_group: None,
        stale_cwd: None,
        proxy: None,
        tok: None,
        grade: None,
        calls: None,
        remote_type: None,
        project: false,
    };
    let item_json = serde_json::to_string(&compact_item).expect("serialize CompactMcpItem");
    assert!(
        !item_json.contains("null"),
        "unexpected null in {item_json}"
    );

    let app_item = CompactAppItem {
        name: "Google Chrome".to_string(),
        bundle_id: Some("com.google.Chrome".to_string()),
        pid: 1001,
        procs: 14,
        self_mb: 1900,
        tree_mb: 2100,
        protected: false,
    };
    let accepted = KillJobAccepted {
        job_id: Uuid::new_v4(),
        status: "ACCEPTED".to_string(),
        pid: 4242,
        start_abstime: 999_111,
        dry_run: false,
        target_pids: vec![4242, 4243],
        estimated_free_mb: Some(128),
    };
    let job_result = KillJobResult {
        job_id: accepted.job_id,
        state: KillJobState::Completed,
        pid: 4242,
        start_abstime: 999_111,
        killed_pids: vec![4243, 4242],
        freed_mb: 128,
        error: None,
    };
    let nonce = UiConfirmNonceDto {
        nonce: "0123456789abcdef0123456789abcdef".to_string(),
        pid: 4242,
        start_abstime: 999_111,
        action: "kill_protected".to_string(),
        expires_at_unix_ms: 1_700_000_060_000,
    };
    let event = DaemonEvent::KillCompleted {
        result: job_result.clone(),
    };
    let snapshot = FullSnapshotDto {
        seq: 42,
        timestamp_unix_ms: 1_700_000_000_000,
        system_memory: SystemMemoryDto {
            total_bytes: 24 * 1024 * 1024 * 1024,
            used_bytes: 14 * 1024 * 1024 * 1024,
            wired_bytes: 2 * 1024 * 1024 * 1024,
            compressed_bytes: 1024 * 1024 * 1024,
            active_bytes: 8 * 1024 * 1024 * 1024,
            inactive_bytes: 3 * 1024 * 1024 * 1024,
            free_bytes: 6 * 1024 * 1024 * 1024,
            swap_total_bytes: 2 * 1024 * 1024 * 1024,
            swap_used_bytes: 400 * 1024 * 1024,
            pressure: MemoryPressureDto::Normal,
            pressure_raw: None,
        },
        mcps: vec![McpEntryDto {
            name: "claude-mem".to_string(),
            client: "antigravity".to_string(),
            description_vi: "Ghi nhớ dài hạn AI".to_string(),
            status: McpStatusDto::Active,
            configured_enabled: true,
            project_scoped: false,
            project_config_path: None,
            pid: Some(4242),
            start_abstime: Some(999_111),
            self_phys_footprint_mb: 128,
            tree_upper_bound_mb: 140,
            fingerprint_prefix: Some("a1b2c3d4".to_string()),
            child_pids: vec![4243],
            protected: false,
            can_toggle: true,
            can_kill: true,
            real_host: "Antigravity".to_string(),
            logical_fingerprint: "fp-claude-mem".to_string(),
            logical_duplicate_count: 1,
            stale_cwd: false,
            proxy_state: ProxyInstanceStateDto::Direct,
            share_mode: "ISOLATE_PER_CWD".to_string(),
            can_wrap: true,
            wrap_blocked_reason: None,
            server_id: Some("antigravity-claude-mem".to_string()),
            description_en: "Persistent AI memory".to_string(),
            is_remote: false,
            tools_count: Some(12),
            tools_cached: true,
            restart_required: false,
            env_refs: vec!["OPENAI_API_KEY".to_string()],
            safety_class: "stateless".to_string(),
            synced_links: Vec::new(),
            lock_owner: None,
            pending_first_launch: false,
            ..Default::default()
        }],
        apps: vec![AppGroupDto {
            name: "Google Chrome".to_string(),
            bundle_id: Some("com.google.Chrome".to_string()),
            bundle_path: Some("/Applications/Google Chrome.app".to_string()),
            root_pid: 1001,
            root_start_abstime: 888_000,
            process_count: 14,
            self_phys_footprint_mb: 1900,
            tree_upper_bound_mb: 2100,
            is_system: false,
            is_ai_host: false,
            protected: false,
            children: vec![AppChildProcDto {
                pid: 1002,
                start_abstime: 888_010,
                name: "Google Chrome Helper (Renderer)".to_string(),
                self_phys_footprint_mb: 350,
            }],
            ..Default::default()
        }],
        profiles: vec![ProfileDto {
            name: "minimal".to_string(),
            display_name_vi: "Tiết kiệm".to_string(),
            description_vi: "Chỉ giữ MCP thiết yếu".to_string(),
            display_name_en: "Minimal".to_string(),
            description_en: "Keep essential MCPs only".to_string(),
            builtin: true,
            active: false,
            enabled_servers: vec!["codegraph".to_string()],
            disabled_servers: vec!["chrome-devtools".to_string()],
            created_at_unix: None,
            entry_count: 2,
            is_user_snapshot: false,
            ..Default::default()
        }],
        auto_reap_settings: AutoReapConfigDto {
            auto_clean_orphans: false,
            auto_idle_enabled: false,
            idle_minutes: 15,
            protected_apps: vec!["com.google.Chrome".to_string()],
        },
        daemon_pid: 99,
        daemon_self_mb: 12,
        foreground_state_unknown: false,
        shared_pool: Vec::new(),
        opencode_auto_sleep: OpenCodeAutoSleepConfigDto::default(),
        v2_kill_switch_active: false,
        broker_alive: false,
        lazy_idle_minutes: 10,
        pending_restarts: vec![PendingClientRestartDto {
            client: "cursor".to_string(),
            client_display_name: "Cursor".to_string(),
            server_count: 1,
            host_was_running: true,
            host_still_running: true,
            banner_dismissed: false,
        }],
        opencode_detected: true,
        daemon_version: "2.1.0".to_string(),
        review_queue: Vec::new(),
        auto_wrap: None,
        path_snapshot: None,
        post_wake_grace_until_unix_ms: None,
        pending_unwrap_restarts: Vec::new(),
        client_token_tax: Vec::new(),
    };
    let audit = AuditRecordDto {
        tx_id: "tx-001".to_string(),
        timestamp_unix_ms: 1_700_000_000_000,
        caller: "cli".to_string(),
        caller_exe: Some("/Users/demo/.local/bin/mcp-pulse".to_string()),
        action: "disable_mcp".to_string(),
        target: "antigravity/claude-mem".to_string(),
        client: Some("antigravity".to_string()),
        server: Some("claude-mem".to_string()),
        freed_mb: 128,
        dry_run: false,
        undoable: true,
        summary: "Đã tắt claude-mem trên Antigravity".to_string(),
        ..Default::default()
    };

    let envelope = ResponseEnvelope {
        request_id: Uuid::new_v4(),
        replayed: false,
        payload: ResponsePayload::Ok(serde_json::to_value(&snapshot).expect("to_value")),
    };
    let err_envelope = ResponseEnvelope {
        request_id: Uuid::new_v4(),
        replayed: true,
        payload: ResponsePayload::Error(ApiError::new(ErrorCode::ErrBusy, "daemon busy")),
    };

    // Round-trip checks
    assert_eq!(
        serde_json::from_str::<CompactAppItem>(&serde_json::to_string(&app_item).unwrap()).unwrap(),
        app_item
    );
    assert_eq!(
        serde_json::from_str::<KillJobAccepted>(&serde_json::to_string(&accepted).unwrap())
            .unwrap(),
        accepted
    );
    assert_eq!(
        serde_json::from_str::<UiConfirmNonceDto>(&serde_json::to_string(&nonce).unwrap()).unwrap(),
        nonce
    );
    assert_eq!(
        serde_json::from_str::<DaemonEvent>(&serde_json::to_string(&event).unwrap()).unwrap(),
        event
    );
    assert_eq!(
        serde_json::from_str::<AuditRecordDto>(&serde_json::to_string(&audit).unwrap()).unwrap(),
        audit
    );
    assert_eq!(
        serde_json::from_str::<ResponseEnvelope>(&serde_json::to_string(&envelope).unwrap())
            .unwrap(),
        envelope
    );
    assert_eq!(
        serde_json::from_str::<ResponseEnvelope>(&serde_json::to_string(&err_envelope).unwrap())
            .unwrap(),
        err_envelope
    );
}

#[tokio::test]
async fn duplex_stream_framed_request_response_round_trip() {
    let (mut client, mut server) = tokio::io::duplex(64);
    let req = RequestEnvelope {
        request_id: Uuid::new_v4(),
        idempotency_key: None,
        command: Command::KillProcess {
            pid: 777,
            start_abstime: 123456,
            force: false,
            dry_run: true,
            confirm_nonce: None,
        },
    };
    let req_bytes = serde_json::to_vec(&req).expect("serialize req");

    let writer_task = tokio::spawn(async move {
        write_frame(&mut client, &req_bytes)
            .await
            .expect("client write");
        let resp_bytes = read_frame(&mut client).await.expect("client read");
        serde_json::from_slice::<ResponseEnvelope>(&resp_bytes).expect("parse resp")
    });

    let server_bytes = read_frame(&mut server).await.expect("server read");
    let got_req: RequestEnvelope = serde_json::from_slice(&server_bytes).expect("parse req");
    assert_eq!(got_req, req);

    let resp = ResponseEnvelope::ok(
        got_req.request_id,
        false,
        KillJobAccepted {
            job_id: Uuid::new_v4(),
            status: "DRY_RUN".to_string(),
            pid: 777,
            start_abstime: 123456,
            dry_run: true,
            target_pids: vec![777],
            estimated_free_mb: Some(42),
        },
    )
    .expect("build ok response");
    let resp_bytes = serde_json::to_vec(&resp).expect("serialize resp");
    write_frame(&mut server, &resp_bytes)
        .await
        .expect("server write");

    let client_resp = writer_task.await.expect("writer task");
    assert_eq!(client_resp, resp);
}

#[tokio::test]
async fn read_frame_returns_unexpected_eof_on_truncated_header_or_payload() {
    let mut short_header = std::io::Cursor::new(vec![PROTOCOL_VERSION, 0x00, 0x00]);
    let err = read_frame(&mut short_header)
        .await
        .expect_err("truncated header must fail");
    assert!(matches!(
        err,
        FrameError::Io(ref e) if e.kind() == std::io::ErrorKind::UnexpectedEof
    ));

    let mut short_payload =
        std::io::Cursor::new(vec![PROTOCOL_VERSION, 0x00, 0x00, 0x00, 0x05, b'a', b'b']);
    let err = read_frame(&mut short_payload)
        .await
        .expect_err("truncated payload must fail");
    assert!(matches!(
        err,
        FrameError::Io(ref e) if e.kind() == std::io::ErrorKind::UnexpectedEof
    ));
}

#[test]
fn command_uses_snake_case_type_tag_and_defaults() {
    let req_json =
        r#"{"request_id":"550e8400-e29b-41d4-a716-446655440000","command":{"type":"status"}}"#;
    let parsed: RequestEnvelope = serde_json::from_str(req_json).expect("deserialize minimal json");
    assert_eq!(parsed.idempotency_key, None);
    assert_eq!(parsed.command, Command::Status { compact: false });

    let serialized = serde_json::to_string(&Command::UpdateAutoReap {
        auto_clean_orphans: true,
        auto_idle_enabled: false,
        idle_minutes: 15,
        protected_apps: vec![],
    })
    .expect("serialize UpdateAutoReap");
    assert!(serialized.contains(r#""type":"update_auto_reap""#));
}

#[test]
fn v2_0_snapshot_json_deserializes_cleanly_with_v2_1_defaults() {
    let legacy_json = r#"{
        "seq": 1,
        "timestamp_unix_ms": 1700000000000,
        "system_memory": {
            "total_bytes": 100,
            "used_bytes": 50,
            "wired_bytes": 10,
            "compressed_bytes": 5,
            "active_bytes": 20,
            "inactive_bytes": 15,
            "free_bytes": 50,
            "swap_total_bytes": 0,
            "swap_used_bytes": 0,
            "pressure": "normal"
        },
        "mcps": [{
            "name": "context7",
            "client": "cursor",
            "description_vi": "Tài liệu thư viện",
            "status": "STOPPED",
            "configured_enabled": true,
            "project_scoped": false,
            "self_phys_footprint_mb": 0,
            "tree_upper_bound_mb": 0,
            "protected": false,
            "can_toggle": true,
            "can_kill": false
        }],
        "apps": [],
        "profiles": [{
            "name": "minimal",
            "display_name_vi": "Tiết kiệm",
            "description_vi": "Ít RAM",
            "builtin": true,
            "active": false
        }],
        "auto_reap_settings": {
            "auto_clean_orphans": false,
            "auto_idle_enabled": false,
            "idle_minutes": 15,
            "protected_apps": []
        },
        "daemon_pid": 10,
        "daemon_self_mb": 4,
        "foreground_state_unknown": false
    }"#;
    let decoded: FullSnapshotDto =
        serde_json::from_str(legacy_json).expect("v2.0 JSON must deserialize into v2.1 DTO");
    assert!(decoded.pending_restarts.is_empty());
    assert!(!decoded.opencode_detected);
    assert!(decoded.daemon_version.is_empty());
    assert_eq!(decoded.mcps[0].description_en, "");
    assert!(!decoded.mcps[0].is_remote);
    assert_eq!(decoded.mcps[0].tools_count, None);
    assert!(!decoded.mcps[0].tools_cached);
    assert!(!decoded.mcps[0].restart_required);
    assert_eq!(decoded.profiles[0].display_name_en, "");
    assert_eq!(decoded.profiles[0].description_en, "");

    let compact: CompactMcpItem =
        serde_json::from_str(r#"{"n":"context7","vi":"Tài liệu"}"#).unwrap();
    assert_eq!(compact.en, None);
    assert_eq!(compact.remote, None);
}

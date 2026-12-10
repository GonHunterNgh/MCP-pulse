use std::io::Cursor;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use mcp_pulse_ipc::broker_protocol::{
    BrokerChallenge, BrokerControlCommand, BrokerControlReply, BrokerHello, BrokerHelloAck,
    BrokerPoolStatsDto, BrokerReport, ProxyInstanceStateDto, SharedPoolEntryDto,
    BROKER_CHALLENGE_TTL_MS,
};
use mcp_pulse_ipc::errors::{ApiError, ErrorCode};
use mcp_pulse_ipc::framing_v2::{
    read_chunked_message, sync_framing_v2, write_chunked_message, FrameV2Error, GlobalByteBudget,
    DEFAULT_MAX_MESSAGE_SIZE, FLAG_CONTROL, FLAG_FIN, FLAG_JSONRPC, GLOBAL_BROKER_BUDGET_BYTES,
    HARD_MAX_MESSAGE_SIZE, MAX_CHUNK_SIZE, PROTOCOL_V2_VERSION, STREAM_FIN_TIMEOUT_SECS,
};
use mcp_pulse_ipc::protocol::{
    Command, CompactMcpItem, CompactStatus, FullSnapshotDto, McpEntryDto,
    OpenCodeAutoSleepConfigDto,
};
use tokio::io::{AsyncRead, AsyncWriteExt, ReadBuf};
use uuid::Uuid;

struct OneByteReader {
    data: Vec<u8>,
    pos: usize,
    yield_pending: bool,
}

impl OneByteReader {
    fn new(data: Vec<u8>) -> Self {
        Self {
            data,
            pos: 0,
            yield_pending: true,
        }
    }
}

impl AsyncRead for OneByteReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.pos >= self.data.len() {
            return Poll::Ready(Ok(()));
        }
        if self.yield_pending {
            self.yield_pending = false;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        self.yield_pending = true;
        if buf.remaining() > 0 {
            let b = self.data[self.pos];
            self.pos += 1;
            buf.put_slice(&[b]);
        }
        Poll::Ready(Ok(()))
    }
}

fn make_chunk_header(ver: u8, flags: u8, stream_id: u32, len: u32) -> [u8; 10] {
    let mut h = [0u8; 10];
    h[0] = ver;
    h[1] = flags;
    h[2..6].copy_from_slice(&stream_id.to_be_bytes());
    h[6..10].copy_from_slice(&len.to_be_bytes());
    h
}

#[test]
fn framing_v2_constants_match_spec() {
    assert_eq!(PROTOCOL_V2_VERSION, 0x02);
    assert_eq!(MAX_CHUNK_SIZE, 1_048_576);
    assert_eq!(DEFAULT_MAX_MESSAGE_SIZE, 33_554_432);
    assert_eq!(HARD_MAX_MESSAGE_SIZE, 134_217_728);
    assert_eq!(GLOBAL_BROKER_BUDGET_BYTES, 268_435_456);
    assert_eq!(STREAM_FIN_TIMEOUT_SECS, 15);
    assert_eq!(FLAG_FIN, 0x01);
    assert_eq!(FLAG_CONTROL, 0x02);
    assert_eq!(FLAG_JSONRPC, 0x04);
    assert_eq!(BROKER_CHALLENGE_TTL_MS, 30_000);
}

#[tokio::test]
async fn multi_chunk_5mib_round_trip_async_and_sync_interop() {
    let payload: Vec<u8> = (0..(5 * 1024 * 1024 + 123))
        .map(|i| (i % 251) as u8)
        .collect();
    let budget = GlobalByteBudget::new(GLOBAL_BROKER_BUDGET_BYTES);

    // Async -> Async
    let mut wire_async = Vec::new();
    write_chunked_message(&mut wire_async, 42, FLAG_JSONRPC, &payload)
        .await
        .expect("async write 5 MiB");
    let mut cursor = Cursor::new(wire_async.clone());
    let msg = read_chunked_message(
        &mut cursor,
        &budget,
        DEFAULT_MAX_MESSAGE_SIZE,
        Duration::from_secs(STREAM_FIN_TIMEOUT_SECS),
    )
    .await
    .expect("async read 5 MiB");
    assert_eq!(msg.stream_id, 42);
    assert_eq!(msg.flags, FLAG_JSONRPC | FLAG_FIN);
    assert_eq!(msg.payload, payload);
    assert_eq!(
        budget.available_bytes(),
        GLOBAL_BROKER_BUDGET_BYTES - payload.len()
    );
    drop(msg);
    assert_eq!(budget.available_bytes(), GLOBAL_BROKER_BUDGET_BYTES);

    // Sync -> Async interop
    let mut wire_sync = Vec::new();
    sync_framing_v2::write_chunked_message(&mut wire_sync, 77, FLAG_CONTROL, &payload)
        .expect("sync write 5 MiB");
    assert_eq!(wire_async.len(), wire_sync.len());
    let mut cursor_sync = Cursor::new(wire_sync);
    let msg_from_sync = read_chunked_message(
        &mut cursor_sync,
        &budget,
        DEFAULT_MAX_MESSAGE_SIZE,
        Duration::from_secs(STREAM_FIN_TIMEOUT_SECS),
    )
    .await
    .expect("async read from sync wire");
    assert_eq!(msg_from_sync.stream_id, 77);
    assert_eq!(msg_from_sync.flags, FLAG_CONTROL | FLAG_FIN);
    assert_eq!(msg_from_sync.payload, payload);
    drop(msg_from_sync);
    assert_eq!(budget.available_bytes(), GLOBAL_BROKER_BUDGET_BYTES);

    // Async -> Sync interop
    let mut sync_reader = Cursor::new(wire_async);
    let sync_msg =
        sync_framing_v2::read_chunked_message(&mut sync_reader, DEFAULT_MAX_MESSAGE_SIZE)
            .expect("sync read from async wire");
    assert_eq!(sync_msg.stream_id, 42);
    assert_eq!(sync_msg.flags, FLAG_JSONRPC | FLAG_FIN);
    assert_eq!(sync_msg.payload, payload);
}

#[tokio::test]
async fn zero_byte_payload_sets_fin_flag_async_and_sync() {
    let budget = GlobalByteBudget::new(1024 * 1024);
    let mut wire = Vec::new();
    write_chunked_message(&mut wire, 9, FLAG_CONTROL, b"")
        .await
        .expect("write empty payload");
    assert_eq!(wire.len(), 10);
    assert_eq!(wire[1], FLAG_CONTROL | FLAG_FIN);

    let mut reader = OneByteReader::new(wire.clone());
    let msg = read_chunked_message(
        &mut reader,
        &budget,
        DEFAULT_MAX_MESSAGE_SIZE,
        Duration::from_secs(1),
    )
    .await
    .expect("read empty payload");
    assert_eq!(msg.stream_id, 9);
    assert_eq!(msg.flags, FLAG_CONTROL | FLAG_FIN);
    assert!(msg.payload.is_empty());

    let sync_msg =
        sync_framing_v2::read_chunked_message(&mut Cursor::new(wire), DEFAULT_MAX_MESSAGE_SIZE)
            .expect("sync read empty payload");
    assert_eq!(sync_msg.stream_id, 9);
    assert_eq!(sync_msg.flags, FLAG_CONTROL | FLAG_FIN);
    assert!(sync_msg.payload.is_empty());
}

#[tokio::test]
async fn chunk_over_1mib_rejected_before_allocation_async_and_sync() {
    let budget = GlobalByteBudget::new(GLOBAL_BROKER_BUDGET_BYTES);

    // Header only claiming 1 MiB + 1 bytes (no payload bytes follow!)
    let header = make_chunk_header(
        PROTOCOL_V2_VERSION,
        FLAG_JSONRPC | FLAG_FIN,
        1,
        (MAX_CHUNK_SIZE + 1) as u32,
    );
    let err = read_chunked_message(
        &mut Cursor::new(header),
        &budget,
        DEFAULT_MAX_MESSAGE_SIZE,
        Duration::from_secs(1),
    )
    .await
    .expect_err("chunk > 1 MiB must fail");
    assert!(matches!(err, FrameV2Error::FrameTooLarge(n) if n == MAX_CHUNK_SIZE + 1));
    assert_eq!(err.to_api_error().code, ErrorCode::ErrFrameTooLarge);
    assert_eq!(budget.available_bytes(), GLOBAL_BROKER_BUDGET_BYTES);

    // 0xFFFF_FFFF header-only must also fail before allocation
    let giant = make_chunk_header(PROTOCOL_V2_VERSION, FLAG_FIN, 1, u32::MAX);
    let err_giant = read_chunked_message(
        &mut Cursor::new(giant),
        &budget,
        DEFAULT_MAX_MESSAGE_SIZE,
        Duration::from_secs(1),
    )
    .await
    .expect_err("4GiB chunk must fail");
    assert!(matches!(err_giant, FrameV2Error::FrameTooLarge(n) if n == u32::MAX as usize));

    // Sync path too
    let sync_err =
        sync_framing_v2::read_chunked_message(&mut Cursor::new(header), DEFAULT_MAX_MESSAGE_SIZE)
            .expect_err("sync chunk > 1 MiB must fail");
    assert!(matches!(sync_err, FrameV2Error::FrameTooLarge(n) if n == MAX_CHUNK_SIZE + 1));
}

#[tokio::test]
async fn message_over_max_msg_bytes_rejected_and_releases_permits() {
    let budget = GlobalByteBudget::new(16 * 1024 * 1024);
    let payload = vec![b'x'; 2 * 1024 * 1024 + 512]; // 3 chunks
    let mut wire = Vec::new();
    write_chunked_message(&mut wire, 12, FLAG_JSONRPC, &payload)
        .await
        .expect("write 2.5 MiB");

    let err = read_chunked_message(
        &mut Cursor::new(wire.clone()),
        &budget,
        2 * 1024 * 1024,
        Duration::from_secs(1),
    )
    .await
    .expect_err("message > max_msg_bytes must fail");
    assert!(matches!(err, FrameV2Error::MessageTooLarge { .. }));
    assert_eq!(err.to_api_error().code, ErrorCode::ErrFrameTooLarge);
    // Permits acquired for chunk 1 and chunk 2 must have been released cleanly!
    assert_eq!(budget.available_bytes(), 16 * 1024 * 1024);

    // Sync check too
    let sync_err = sync_framing_v2::read_chunked_message(&mut Cursor::new(wire), 2 * 1024 * 1024)
        .expect_err("sync message > max_msg_bytes must fail");
    assert!(matches!(sync_err, FrameV2Error::MessageTooLarge { .. }));
}

#[tokio::test]
async fn global_byte_budget_enforces_backpressure_and_releases_on_drop() {
    let total = 2 * 1024 * 1024;
    let budget = GlobalByteBudget::new(total);

    let first_payload = vec![b'a'; 1_500_000];
    let mut wire1 = Vec::new();
    write_chunked_message(&mut wire1, 1, FLAG_JSONRPC, &first_payload)
        .await
        .unwrap();

    let held_msg = read_chunked_message(
        &mut Cursor::new(wire1),
        &budget,
        DEFAULT_MAX_MESSAGE_SIZE,
        Duration::from_secs(1),
    )
    .await
    .expect("first message fits in 2 MiB budget");
    assert_eq!(budget.available_bytes(), total - 1_500_000);

    // Second message wants 1_000_000 bytes -> only 597_152 left -> times out with BudgetExceeded
    let second_payload = vec![b'b'; 1_000_000];
    let mut wire2 = Vec::new();
    write_chunked_message(&mut wire2, 2, FLAG_JSONRPC, &second_payload)
        .await
        .unwrap();

    let err = read_chunked_message(
        &mut Cursor::new(wire2.clone()),
        &budget,
        DEFAULT_MAX_MESSAGE_SIZE,
        Duration::from_millis(40),
    )
    .await
    .expect_err("exhausted budget must reject after backpressure timeout");
    assert!(matches!(err, FrameV2Error::BudgetExceeded { .. }));
    assert_eq!(err.to_api_error().code, ErrorCode::ErrBrokerBudgetExceeded);

    // Now test waiting under backpressure succeeds as soon as held_msg is dropped
    let budget_clone = budget.clone();
    let reader_task = tokio::spawn(async move {
        read_chunked_message(
            &mut Cursor::new(wire2),
            &budget_clone,
            DEFAULT_MAX_MESSAGE_SIZE,
            Duration::from_secs(2),
        )
        .await
    });

    tokio::time::sleep(Duration::from_millis(30)).await;
    drop(held_msg);

    let second_msg = reader_task
        .await
        .expect("task join")
        .expect("second message unblocks after drop");
    assert_eq!(second_msg.payload.len(), 1_000_000);
    assert_eq!(budget.available_bytes(), total - 1_000_000);
    drop(second_msg);
    assert_eq!(budget.available_bytes(), total);
}

#[tokio::test]
async fn missing_fin_triggers_stream_timeout_and_releases_permits() {
    let total = 4 * 1024 * 1024;
    let budget = GlobalByteBudget::new(total);
    let (mut writer, mut reader) = tokio::io::duplex(2 * 1024 * 1024);

    // Send chunk 1 (512 KiB) WITHOUT FLAG_FIN, then hold stream open without closing
    let chunk1_len = 512 * 1024usize;
    let header1 = make_chunk_header(PROTOCOL_V2_VERSION, FLAG_JSONRPC, 5, chunk1_len as u32);
    let body1 = vec![0x5Au8; chunk1_len];
    writer.write_all(&header1).await.unwrap();
    writer.write_all(&body1).await.unwrap();
    writer.flush().await.unwrap();

    let err = read_chunked_message(
        &mut reader,
        &budget,
        DEFAULT_MAX_MESSAGE_SIZE,
        Duration::from_millis(60),
    )
    .await
    .expect_err("missing FIN must time out");
    assert!(matches!(err, FrameV2Error::StreamTimeout));
    assert_eq!(err.to_api_error().code, ErrorCode::ErrStreamTimeout);
    // Chunk 1 permit MUST be released cleanly!
    assert_eq!(budget.available_bytes(), total);
}

#[tokio::test]
async fn idle_connection_before_first_byte_does_not_spuriously_timeout() {
    let budget = GlobalByteBudget::new(1024 * 1024);
    let (mut writer, mut reader) = tokio::io::duplex(4096);

    let read_task = tokio::spawn(async move {
        read_chunked_message(
            &mut reader,
            &budget,
            DEFAULT_MAX_MESSAGE_SIZE,
            Duration::from_millis(40),
        )
        .await
    });

    // Wait longer than fin_timeout while idle before sending message
    tokio::time::sleep(Duration::from_millis(80)).await;
    write_chunked_message(&mut writer, 1, FLAG_CONTROL, b"ping")
        .await
        .unwrap();

    let msg = read_task.await.unwrap().expect("idle connection succeeds");
    assert_eq!(msg.payload, b"ping");
}

#[tokio::test]
async fn wrong_version_rejected_with_unsupported_version() {
    let budget = GlobalByteBudget::new(1024 * 1024);

    // Short 7-byte v1 frame must fail immediately without hanging for 10 bytes
    let v1_short = vec![0x01, 0x00, 0x00, 0x00, 0x02, b'{', b'}'];
    let err_v1 = read_chunked_message(
        &mut Cursor::new(v1_short.clone()),
        &budget,
        DEFAULT_MAX_MESSAGE_SIZE,
        Duration::from_secs(1),
    )
    .await
    .expect_err("v1 frame must be rejected");
    assert!(matches!(err_v1, FrameV2Error::UnsupportedVersion(0x01)));
    assert_eq!(err_v1.to_api_error().code, ErrorCode::ErrUnsupportedVersion);
    assert_eq!(
        err_v1.to_api_error().supported_versions,
        Some(vec![PROTOCOL_V2_VERSION])
    );

    let v3_header = make_chunk_header(0x03, FLAG_FIN, 1, 0);
    let err_v3 = read_chunked_message(
        &mut Cursor::new(v3_header),
        &budget,
        DEFAULT_MAX_MESSAGE_SIZE,
        Duration::from_secs(1),
    )
    .await
    .expect_err("v3 frame must be rejected");
    assert!(matches!(err_v3, FrameV2Error::UnsupportedVersion(0x03)));

    let sync_err =
        sync_framing_v2::read_chunked_message(&mut Cursor::new(v1_short), DEFAULT_MAX_MESSAGE_SIZE)
            .expect_err("sync v1 must be rejected");
    assert!(matches!(sync_err, FrameV2Error::UnsupportedVersion(0x01)));
}

#[tokio::test]
async fn stream_id_mismatch_rejected_and_permits_released() {
    let total = 2 * 1024 * 1024;
    let budget = GlobalByteBudget::new(total);

    let mut wire = Vec::new();
    wire.extend_from_slice(&make_chunk_header(
        PROTOCOL_V2_VERSION,
        FLAG_JSONRPC,
        10,
        1024,
    ));
    wire.extend_from_slice(&vec![1u8; 1024]);
    wire.extend_from_slice(&make_chunk_header(
        PROTOCOL_V2_VERSION,
        FLAG_JSONRPC | FLAG_FIN,
        11,
        1024,
    ));
    wire.extend_from_slice(&vec![2u8; 1024]);

    let err = read_chunked_message(
        &mut Cursor::new(wire),
        &budget,
        DEFAULT_MAX_MESSAGE_SIZE,
        Duration::from_secs(1),
    )
    .await
    .expect_err("mismatched stream_id must fail");
    assert!(matches!(
        err,
        FrameV2Error::StreamIdMismatch {
            expected: 10,
            got: 11
        }
    ));
    assert_eq!(err.to_api_error().code, ErrorCode::ErrProtocolOrder);
    assert_eq!(budget.available_bytes(), total);
}

#[tokio::test]
async fn cancelling_in_flight_read_releases_acquired_permits() {
    let total = 2 * 1024 * 1024;
    let budget = GlobalByteBudget::new(total);
    let (mut writer, mut reader) = tokio::io::duplex(2 * 1024 * 1024);

    // Write chunk 1 (512 KiB) without FIN so read_chunked_message acquires 512 KiB and awaits chunk 2.
    let chunk1_len = 512 * 1024usize;
    writer
        .write_all(&make_chunk_header(
            PROTOCOL_V2_VERSION,
            FLAG_JSONRPC,
            99,
            chunk1_len as u32,
        ))
        .await
        .unwrap();
    writer.write_all(&vec![0x33u8; chunk1_len]).await.unwrap();
    writer.flush().await.unwrap();

    {
        let read_fut = read_chunked_message(
            &mut reader,
            &budget,
            DEFAULT_MAX_MESSAGE_SIZE,
            Duration::from_secs(10),
        );
        tokio::pin!(read_fut);
        tokio::select! {
            _ = &mut read_fut => panic!("expected read_fut to remain pending without FIN"),
            _ = tokio::time::sleep(Duration::from_millis(30)) => {}
        }
        // While read_fut is alive and suspended after chunk 1, budget reflects the held 512 KiB.
        assert_eq!(budget.available_bytes(), total - chunk1_len);
    }

    // Dropping read_fut on cancel immediately restores full budget!
    assert_eq!(budget.available_bytes(), total);
}

#[test]
fn v2_error_codes_serialize_as_screaming_snake_case() {
    let pairs = [
        (ErrorCode::ErrProtocolOrder, "\"ERR_PROTOCOL_ORDER\""),
        (ErrorCode::ErrChallengeExpired, "\"ERR_CHALLENGE_EXPIRED\""),
        (
            ErrorCode::ErrBrokerUnavailable,
            "\"ERR_BROKER_UNAVAILABLE\"",
        ),
        (
            ErrorCode::ErrBrokerBudgetExceeded,
            "\"ERR_BROKER_BUDGET_EXCEEDED\"",
        ),
        (ErrorCode::ErrStreamTimeout, "\"ERR_STREAM_TIMEOUT\""),
        (ErrorCode::ErrUnsupportedWrap, "\"ERR_UNSUPPORTED_WRAP\""),
        (ErrorCode::ErrAlreadyWrapped, "\"ERR_ALREADY_WRAPPED\""),
        (ErrorCode::ErrNotWrapped, "\"ERR_NOT_WRAPPED\""),
    ];

    for (code, expected) in pairs {
        let json = serde_json::to_string(&code).expect("serialize v2 ErrorCode");
        assert_eq!(json, expected);
        let round: ErrorCode = serde_json::from_str(&json).expect("deserialize v2 ErrorCode");
        assert_eq!(round, code);
    }
}

#[test]
fn broker_protocol_round_trips_and_hello_has_no_cwd_field() {
    let challenge = BrokerChallenge {
        nonce: "0123456789abcdef0123456789abcdef".to_string(),
        ttl_ms: BROKER_CHALLENGE_TTL_MS,
    };
    let hello = BrokerHello {
        server_id: "codegraph-abc".to_string(),
        client: "opencode".to_string(),
        session_id: Some(Uuid::new_v4()),
        challenge_echo: challenge.nonce.clone(),
    };
    let hello_json = serde_json::to_string(&hello).unwrap();
    assert!(
        !hello_json.contains("cwd"),
        "BrokerHello must never carry self-claimed cwd: {hello_json}"
    );

    let ack = BrokerHelloAck {
        session_id: hello.session_id.unwrap(),
        manifest_path: "/tmp/manifest_cache/codegraph-abc.json".to_string(),
        broker_epoch: "epoch-uuid-1".to_string(),
    };
    let stats = BrokerPoolStatsDto {
        broker_pid: 4242,
        broker_epoch: "epoch-uuid-1".to_string(),
        broker_self_mb: 10,
        active_sessions: 2,
        sleeping_servers: 3,
        warming_servers: 1,
        active_servers: 1,
        estimated_saved_mb: 480,
        instances: vec![SharedPoolEntryDto {
            server_id: "context7-shared".to_string(),
            server_name: "context7".to_string(),
            share_mode: "SHARED_GLOBAL".to_string(),
            state: ProxyInstanceStateDto::Active,
            attached_clients: vec!["antigravity".to_string(), "opencode".to_string()],
            cwd: None,
            pid: Some(5555),
            phys_footprint_mb: 42,
            saved_mb: 84,
            in_flight_calls: 1,
            last_call_unix_ms: Some(1_700_000_000_000),
            idle_seconds_remaining: Some(580),
            manifest_cached: true,
            tools_count: Some(7),
            unhealthy_reason: None,
        }],
        active_stub_config_versions: std::collections::BTreeMap::from([(
            "context7-shared".to_string(),
            2,
        )]),
    };
    let cmds = [
        BrokerControlCommand::InvalidateConfig {
            server_id: "codegraph-abc".to_string(),
            config_version: 3,
        },
        BrokerControlCommand::WakeServer {
            server_id: "codegraph-abc".to_string(),
            cwd: Some("/Users/demo/proj".to_string()),
        },
        BrokerControlCommand::SleepServer {
            server_id: "codegraph-abc".to_string(),
        },
        BrokerControlCommand::RefreshManifest {
            server_id: "codegraph-abc".to_string(),
        },
        BrokerControlCommand::GetPoolStats,
        BrokerControlCommand::Shutdown,
    ];
    let replies = [
        BrokerControlReply::Ack {
            config_version: Some(3),
        },
        BrokerControlReply::PoolStats(stats.clone()),
        BrokerControlReply::Error(ApiError::new(ErrorCode::ErrBrokerUnavailable, "restarting")),
    ];
    let reports = [
        BrokerReport::ManifestCaptured {
            server_id: "codegraph-abc".to_string(),
            config_fingerprint: "fp-1".to_string(),
            protocol_version: "2025-03-26".to_string(),
            capabilities_json: "{}".to_string(),
            tools_json: "[]".to_string(),
            prompts_json: "[]".to_string(),
            resources_json: "[]".to_string(),
            captured_at: 1_700_000_000,
        },
        BrokerReport::PoolMetricsSnapshot(stats),
        BrokerReport::DeShareNotice {
            server_id: "codegraph-abc".to_string(),
            reason: "roots/list diverged across clients".to_string(),
        },
        BrokerReport::ServerUnhealthy {
            server_id: "browser-a".to_string(),
            crash_count: 3,
            retry_after_secs: 60,
        },
    ];

    assert_eq!(
        serde_json::from_str::<BrokerChallenge>(&serde_json::to_string(&challenge).unwrap())
            .unwrap(),
        challenge
    );
    assert_eq!(
        serde_json::from_str::<BrokerHello>(&hello_json).unwrap(),
        hello
    );
    assert_eq!(
        serde_json::from_str::<BrokerHelloAck>(&serde_json::to_string(&ack).unwrap()).unwrap(),
        ack
    );
    for c in cmds {
        assert_eq!(
            serde_json::from_str::<BrokerControlCommand>(&serde_json::to_string(&c).unwrap())
                .unwrap(),
            c
        );
    }
    for r in replies {
        assert_eq!(
            serde_json::from_str::<BrokerControlReply>(&serde_json::to_string(&r).unwrap())
                .unwrap(),
            r
        );
    }
    for rep in reports {
        assert_eq!(
            serde_json::from_str::<BrokerReport>(&serde_json::to_string(&rep).unwrap()).unwrap(),
            rep
        );
    }
}

#[test]
fn v2_protocol_dtos_backwards_compatible_with_v1_json_and_commands() {
    // V1 CompactStatus JSON without v2 fields
    let v1_compact_status = r#"{"ram":"14.2/24GB","pressure":"green","mcp_on":6,"dup":2,"dup_mb":210,"orphan":1,"can_free_mb":420,"seq":42,"summary":"ok"}"#;
    let parsed_status: CompactStatus = serde_json::from_str(v1_compact_status).unwrap();
    assert_eq!(parsed_status.sleeping, 0);
    assert_eq!(parsed_status.saved_mb, 0);
    assert!(!parsed_status.broker_alive);

    // CompactStatus with non-zero v2 fields still stays < 280 bytes
    let v2_status = CompactStatus {
        ram: "14.2/24GB".to_string(),
        pressure: "green".to_string(),
        mcp_on: 6,
        dup: 2,
        dup_mb: 210,
        orphan: 1,
        can_free_mb: 420,
        seq: 42,
        summary: "2 ngủ (~420MB), 2 trùng".to_string(),
        sleeping: 2,
        saved_mb: 420,
        broker_alive: true,
    };
    let v2_status_json = serde_json::to_vec(&v2_status).unwrap();
    assert!(
        v2_status_json.len() < 280,
        "v2 CompactStatus exceeded 280 bytes: {}",
        v2_status_json.len()
    );

    // V1 CompactMcpItem JSON without v2 fields
    let v1_compact_item = r#"{"n":"codegraph"}"#;
    let parsed_item: CompactMcpItem = serde_json::from_str(v1_compact_item).unwrap();
    assert_eq!(parsed_item.host, None);
    assert_eq!(parsed_item.dup_group, None);
    assert_eq!(parsed_item.stale_cwd, None);
    assert_eq!(parsed_item.proxy, None);

    // V1 McpEntryDto JSON without v2 fields
    let v1_mcp = r#"{
        "name":"claude-mem",
        "client":"opencode",
        "description_vi":"Ghi nhớ",
        "status":"ACTIVE",
        "configured_enabled":true,
        "project_scoped":false,
        "self_phys_footprint_mb":128,
        "tree_upper_bound_mb":140,
        "protected":false,
        "can_toggle":true,
        "can_kill":true
    }"#;
    let parsed_mcp: McpEntryDto = serde_json::from_str(v1_mcp).unwrap();
    assert_eq!(parsed_mcp.proxy_state, ProxyInstanceStateDto::Direct);
    assert!(!parsed_mcp.stale_cwd);
    assert!(!parsed_mcp.can_wrap);
    assert_eq!(parsed_mcp.server_id, None);

    // V1 FullSnapshotDto JSON without v2 fields
    let v1_snapshot = r#"{
        "seq": 1,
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
        "daemon_pid": 99,
        "daemon_self_mb": 12,
        "foreground_state_unknown": false
    }"#;
    let parsed_snap: FullSnapshotDto = serde_json::from_str(v1_snapshot).unwrap();
    assert!(parsed_snap.shared_pool.is_empty());
    assert_eq!(
        parsed_snap.opencode_auto_sleep,
        OpenCodeAutoSleepConfigDto::default()
    );
    assert!(!parsed_snap.v2_kill_switch_active);
    assert!(!parsed_snap.broker_alive);
    assert_eq!(parsed_snap.lazy_idle_minutes, 10);

    // V2 Command variants & is_mutation truth table
    let cmd_cases = [
        (
            Command::WrapMcp {
                client: "opencode".to_string(),
                server: "codegraph".to_string(),
                share_mode: None,
                dry_run: true,
            },
            false,
        ),
        (
            Command::WrapMcp {
                client: "opencode".to_string(),
                server: "codegraph".to_string(),
                share_mode: Some("ISOLATE_PER_CWD".to_string()),
                dry_run: false,
            },
            true,
        ),
        (
            Command::UnwrapMcp {
                client: "opencode".to_string(),
                server: "codegraph".to_string(),
                dry_run: true,
            },
            false,
        ),
        (
            Command::UnwrapMcp {
                client: "opencode".to_string(),
                server: "codegraph".to_string(),
                dry_run: false,
            },
            true,
        ),
        (Command::UnwrapAll { dry_run: true }, false),
        (Command::UnwrapAll { dry_run: false }, true),
        (Command::ProxyList, false),
        (
            Command::ProxyWake {
                server_id: "codegraph-1".to_string(),
            },
            true,
        ),
        (
            Command::ProxySleep {
                server_id: "codegraph-1".to_string(),
            },
            true,
        ),
        (
            Command::ProxyRefresh {
                server_id: "codegraph-1".to_string(),
            },
            true,
        ),
        (
            Command::UpdateOpenCodeAutoSleep {
                enabled: true,
                dry_run: true,
                idle_minutes: 15,
            },
            true,
        ),
        (
            Command::UpdateLazyProxyConfig {
                idle_minutes: 10,
                kill_switch: false,
            },
            true,
        ),
        (
            Command::DismissRestartBanner {
                client: "cursor".to_string(),
            },
            true,
        ),
    ];

    for (cmd, expected_mut) in cmd_cases {
        assert_eq!(cmd.is_mutation(), expected_mut, "cmd={cmd:?}");
        let encoded = serde_json::to_string(&cmd).unwrap();
        let decoded: Command = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, cmd);
    }

    assert_eq!(
        serde_json::to_string(&ErrorCode::ErrConfigParse).unwrap(),
        "\"ERR_CONFIG_PARSE\""
    );
    let stub_report = BrokerReport::StubConnected {
        server_id: "context7-shared".to_string(),
        client: "cursor".to_string(),
        config_version: 3,
        stub_started_after_wrap: true,
    };
    let report_json = serde_json::to_string(&stub_report).unwrap();
    let decoded_report: BrokerReport = serde_json::from_str(&report_json).unwrap();
    assert_eq!(decoded_report, stub_report);
}

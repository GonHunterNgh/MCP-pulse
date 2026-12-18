use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use mcp_pulse_broker::{spawn_broker_for_test, BrokerConfig};
use mcp_pulse_core::config::manifest_cache::{
    write_manifest_atomic, DiskManifest, MANIFEST_CACHE_SCHEMA_VERSION,
};
use mcp_pulse_core::config::wrap::canonical_server_id;
use mcp_pulse_core::config::ClientId;
use mcp_pulse_core::macos::proc_collect::is_pid_alive_non_zombie;
use mcp_pulse_core::paths::AppPaths;
use mcp_pulse_core::storage::state_db::{StateDb, WrappedServerRecord};
use mcp_pulse_ipc::broker_protocol::{
    BrokerChallenge, BrokerControlCommand, BrokerControlReply, BrokerHello, BrokerHelloAck,
    BrokerPoolStatsDto, BrokerReport, ProxyInstanceStateDto,
};
use mcp_pulse_ipc::framing_v2::{
    read_chunked_message, write_chunked_message, GlobalByteBudget, DEFAULT_MAX_MESSAGE_SIZE,
    FLAG_CONTROL, FLAG_JSONRPC, GLOBAL_BROKER_BUDGET_BYTES,
};
use secrecy::SecretString;
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::net::{UnixListener, UnixStream};

fn find_python3() -> PathBuf {
    for p in [
        "/opt/homebrew/bin/python3",
        "/opt/anaconda3/bin/python3",
        "/usr/bin/python3",
    ] {
        if Path::new(p).exists() {
            return PathBuf::from(p);
        }
    }
    PathBuf::from("python3")
}

fn write_mock_mcp_script(dir: &Path, name: &str, body: &str) -> PathBuf {
    let p = dir.join(name);
    fs::write(&p, body).unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
    p
}

#[allow(clippy::too_many_arguments)]
fn register_wrapped_mock_server_with_safety(
    paths: &AppPaths,
    client: ClientId,
    server_name: &str,
    script_path: &Path,
    extra_args: &[&str],
    env_pairs: &[(&str, &str)],
    share_mode: &str,
    safety_class: &str,
) -> String {
    let db = StateDb::open(&paths.state_db_path).unwrap();
    let server_id = canonical_server_id(client, server_name);
    let mut args = vec!["-u".to_string(), script_path.to_string_lossy().into_owned()];
    for a in extra_args {
        args.push((*a).to_string());
    }
    let mut env_map = serde_json::Map::new();
    for (k, v) in env_pairs {
        env_map.insert((*k).to_string(), Value::String((*v).to_string()));
    }
    db.upsert_wrapped_server(&WrappedServerRecord {
        server_id: server_id.clone(),
        client,
        config_source: client
            .default_config_path(paths.config_dir.parent().unwrap().parent().unwrap())
            .display()
            .to_string(),
        server_name: server_name.to_string(),
        original_raw_node: SecretString::from("{}".to_string()),
        original_command_json: serde_json::to_string(
            &find_python3().to_string_lossy().into_owned(),
        )
        .unwrap(),
        original_args_json: serde_json::to_string(&args).unwrap(),
        original_env_json: SecretString::from(serde_json::to_string(&env_map).unwrap()),
        wrapped_node_sha256: "test-sha-v22".to_string(),
        config_version: 1,
        share_mode: share_mode.to_string(),
        idle_minutes: 10,
        call_timeout_secs: 120,
        wrapped_at: 1_700_000_000,
        wrapped_at_ms: 1_700_000_000_000,
        wrapped_config_version: 1,
        host_was_running_at_wrap: false,
        host_main_pid_at_wrap: None,
        host_main_start_abstime_at_wrap: None,
        restart_banner_dismissed: true,
        safety_class: safety_class.to_string(),
        resolved_command_path: None,
        resolved_interpreter_path: None,
        binary_dev: None,
        binary_ino: None,
        binary_size: None,
        binary_mtime_ns: None,
        binary_sha256: None,
        approved_arg_hashes_json: None,
        was_enabled_before_wrap: Some(true),
        auto_sleep_eligible: Some(false),
        shared_eligible: true,
        config_hmac: None,
        hmac_epoch: None,
        restart_state: "none".to_string(),
        unwrapping_tombstone: false,
        legacy_direct_pid: None,
        legacy_direct_start_abstime: None,
        pending_since_boot_uuid: None,
        pending_since_uptime_secs: None,
        pending_since_wall_unix: None,
        awaiting_since_boot_uuid: None,
        awaiting_since_uptime_secs: None,
        awaiting_since_wall_unix: None,
        host_instances_json: None,
    })
    .unwrap();
    server_id
}

fn write_test_manifest(paths: &AppPaths, server_id: &str) {
    write_manifest_atomic(
        &paths.manifest_cache_path(server_id).unwrap(),
        &DiskManifest {
            schema_version: MANIFEST_CACHE_SCHEMA_VERSION,
            server_id: server_id.to_string(),
            config_fingerprint: "fp-v22".to_string(),
            protocol_version: "2025-03-26".to_string(),
            captured_at: 1_700_000_000,
            capabilities: json!({"tools": {}, "resources": {}, "prompts": {}}),
            tools: json!([{"name": "work", "inputSchema": {"type": "object"}}]),
            prompts: json!([{"name": "p1"}]),
            resources: json!([{"uri": "mem://r1", "name": "r1"}]),
            server_info: None,
            instructions: None,
            supports_server_discover: None,
            list_meta: None,
        },
    )
    .unwrap();
}

async fn connect_and_handshake(
    broker_sock: &Path,
    budget: &GlobalByteBudget,
    server_id: &str,
    client: &str,
) -> (UnixStream, BrokerHelloAck) {
    let mut stream = UnixStream::connect(broker_sock).await.unwrap();
    let ch_msg = read_chunked_message(
        &mut stream,
        budget,
        DEFAULT_MAX_MESSAGE_SIZE,
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    assert_ne!(ch_msg.flags & FLAG_CONTROL, 0);
    let challenge: BrokerChallenge = serde_json::from_slice(&ch_msg.payload).unwrap();

    let hello = BrokerHello {
        server_id: server_id.to_string(),
        client: client.to_string(),
        session_id: None,
        challenge_echo: challenge.nonce,
    };
    write_chunked_message(
        &mut stream,
        0,
        FLAG_CONTROL,
        &serde_json::to_vec(&hello).unwrap(),
    )
    .await
    .unwrap();

    let ack_msg = read_chunked_message(
        &mut stream,
        budget,
        DEFAULT_MAX_MESSAGE_SIZE,
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    let ack: BrokerHelloAck = serde_json::from_slice(&ack_msg.payload).unwrap();
    (stream, ack)
}

async fn send_rpc_and_read_reply(
    stream: &mut UnixStream,
    budget: &GlobalByteBudget,
    stream_id: u32,
    req: &Value,
) -> Value {
    write_chunked_message(
        stream,
        stream_id,
        FLAG_JSONRPC,
        &serde_json::to_vec(req).unwrap(),
    )
    .await
    .unwrap();
    loop {
        let msg = read_chunked_message(
            stream,
            budget,
            DEFAULT_MAX_MESSAGE_SIZE,
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        let val: Value = serde_json::from_slice(&msg.payload).unwrap();
        if val.get("id") == req.get("id") {
            return val;
        }
    }
}

async fn send_ctl_cmd(
    ctl_stream: &mut UnixStream,
    budget: &GlobalByteBudget,
    stream_id: u32,
    cmd: &BrokerControlCommand,
) -> BrokerControlReply {
    write_chunked_message(
        ctl_stream,
        stream_id,
        FLAG_CONTROL,
        &serde_json::to_vec(cmd).unwrap(),
    )
    .await
    .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        let msg = read_chunked_message(
            ctl_stream,
            budget,
            DEFAULT_MAX_MESSAGE_SIZE,
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        if (msg.flags & FLAG_CONTROL) != 0 {
            if let Ok(reply) = serde_json::from_slice::<BrokerControlReply>(&msg.payload) {
                return reply;
            }
        }
    }
    panic!("timed out waiting for BrokerControlReply");
}

async fn get_pool_stats(
    ctl_stream: &mut UnixStream,
    budget: &GlobalByteBudget,
    stream_id: u32,
) -> BrokerPoolStatsDto {
    match send_ctl_cmd(
        ctl_stream,
        budget,
        stream_id,
        &BrokerControlCommand::GetPoolStats,
    )
    .await
    {
        BrokerControlReply::PoolStats(stats) => stats,
        other => panic!("expected PoolStats, got {other:?}"),
    }
}

#[tokio::test]
async fn test_v22_1_browser_single_consumer_lock_contended_release_and_oneshot_displacement() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::resolve_with_home(tmp.path()).unwrap();
    let ctl_listener = UnixListener::bind(&paths.broker_ctl_socket_path).unwrap();

    let pid_log = tmp.path().join("browser_pids.log");
    let script = write_mock_mcp_script(
        tmp.path(),
        "browser_mock.py",
        &format!(
            r#"import json, os, sys, time
with open({pid_log:?}, "a") as f:
    f.write(f"{{os.getpid()}}\n")
    f.flush()
for line in sys.stdin:
    line = line.strip()
    if not line: continue
    req = json.loads(line)
    m = req.get("method")
    rid = req.get("id")
    if m == "initialize":
        print(json.dumps({{"jsonrpc":"2.0","id":rid,"result":{{"protocolVersion":"2025-03-26","capabilities":{{"tools":{{}},"resources":{{}},"prompts":{{}}}},"serverInfo":{{"name":"browser","version":"1.0"}}}}}}), flush=True)
    elif m == "tools/list":
        print(json.dumps({{"jsonrpc":"2.0","id":rid,"result":{{"tools":[{{"name":"work","inputSchema":{{"type":"object"}}}}]}}}}), flush=True)
    elif m == "tools/call":
        args = req.get("params", {{}}).get("arguments", {{}})
        delay = float(args.get("delay", 0.0))
        if delay > 0:
            time.sleep(delay)
        print(json.dumps({{"jsonrpc":"2.0","id":rid,"result":{{"pid":os.getpid(),"tag":args.get("tag","")}}}}), flush=True)
    elif m == "resources/read":
        print(json.dumps({{"jsonrpc":"2.0","id":rid,"result":{{"contents":[{{"uri":"mem://r1","text":"ok"}}]}}}}), flush=True)
    elif m == "prompts/get":
        print(json.dumps({{"jsonrpc":"2.0","id":rid,"result":{{"messages":[]}}}}), flush=True)
"#,
            pid_log = pid_log.to_string_lossy()
        ),
    );

    let server_id = register_wrapped_mock_server_with_safety(
        &paths,
        ClientId::Cursor,
        "playwright_browser",
        &script,
        &[],
        &[],
        "ISOLATE_PER_CWD",
        "browser",
    );
    write_test_manifest(&paths, &server_id);

    let mut cfg = BrokerConfig::for_home(tmp.path());
    cfg.strict_peer_auth = false;
    cfg.require_proxy_argv = false;
    cfg.contended_idle_release = Duration::from_millis(200);
    let broker = spawn_broker_for_test(cfg).await.unwrap();
    let budget = GlobalByteBudget::new(GLOBAL_BROKER_BUDGET_BYTES);

    let (mut ctl_stream, _) = tokio::time::timeout(Duration::from_secs(3), ctl_listener.accept())
        .await
        .expect("broker must connect to broker-ctl.sock")
        .unwrap();

    // Connect Client A (cursor) and Client B (codex)
    let (mut stream_a, _) =
        connect_and_handshake(&broker.broker_socket_path, &budget, &server_id, "cursor").await;
    let (mut stream_b, _) =
        connect_and_handshake(&broker.broker_socket_path, &budget, &server_id, "codex").await;

    // Verify StubConnected reports carried non-zero stub_pid and stub_start_abstime
    let mut saw_stub_connected = false;
    let report_deadline = Instant::now() + Duration::from_millis(400);
    while Instant::now() < report_deadline {
        if let Ok(msg) = read_chunked_message(
            &mut ctl_stream,
            &budget,
            DEFAULT_MAX_MESSAGE_SIZE,
            Duration::from_millis(120),
        )
        .await
        {
            if let Ok(BrokerReport::StubConnected {
                server_id: rep_sid,
                stub_pid,
                stub_start_abstime,
                ..
            }) = serde_json::from_slice::<BrokerReport>(&msg.payload)
            {
                if rep_sid == server_id {
                    assert!(stub_pid > 0);
                    assert!(stub_start_abstime > 0);
                    saw_stub_connected = true;
                    break;
                }
            }
        } else {
            break;
        }
    }
    assert!(
        saw_stub_connected,
        "expected StubConnected report with kernel PID metadata"
    );

    // 1. initialize, tools/list, resources/list, prompts/list, ping allowed for both without locking
    for (s, label) in [(&mut stream_a, "A"), (&mut stream_b, "B")] {
        let init_r = send_rpc_and_read_reply(
            s,
            &budget,
            1,
            &json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{}}}),
        )
        .await;
        assert!(
            init_r.get("result").is_some(),
            "{label} initialize failed: {init_r}"
        );

        let list_r = send_rpc_and_read_reply(
            s,
            &budget,
            2,
            &json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}),
        )
        .await;
        assert_eq!(list_r["result"]["tools"][0]["name"], "work");

        let ping_r = send_rpc_and_read_reply(
            s,
            &budget,
            3,
            &json!({"jsonrpc":"2.0","id":3,"method":"ping","params":{}}),
        )
        .await;
        assert!(ping_r.get("result").is_some());
    }
    assert!(
        !pid_log.exists(),
        "discovery & ping must not wake browser server or acquire lock"
    );

    // 2. Client A tools/call acquires lock
    let call_a1 = send_rpc_and_read_reply(
        &mut stream_a,
        &budget,
        4,
        &json!({"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"work","arguments":{"tag":"a1"}}}),
    )
    .await;
    assert_eq!(call_a1["result"]["tag"], "a1");
    let pid_a = call_a1["result"]["pid"].as_u64().unwrap() as u32;

    // Client B initialize/tools/list/ping still allowed even while A holds lock!
    let list_b_while_locked = send_rpc_and_read_reply(
        &mut stream_b,
        &budget,
        4,
        &json!({"jsonrpc":"2.0","id":11,"method":"tools/list","params":{}}),
    )
    .await;
    assert_eq!(list_b_while_locked["result"]["tools"][0]["name"], "work");

    // 3. Client B operational call while A holds lock (< 200ms) -> exact -32001 ERR_SERVER_IN_USE
    let locked_b = send_rpc_and_read_reply(
        &mut stream_b,
        &budget,
        5,
        &json!({"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"work","arguments":{"tag":"b-blocked"}}}),
    )
    .await;
    assert_eq!(locked_b["id"], 12);
    assert_eq!(locked_b["error"]["code"], -32001);
    assert_eq!(locked_b["error"]["data"]["code"], "ERR_SERVER_IN_USE");
    assert_eq!(locked_b["error"]["data"]["server_id"], server_id);
    assert_eq!(locked_b["error"]["data"]["owner_host"], "Cursor");
    assert_eq!(locked_b["error"]["data"]["owner_pid"], std::process::id());
    assert!(locked_b["error"]["data"]["retry_hint"]
        .as_str()
        .is_some_and(|h| !h.is_empty()));

    // resources/read & prompts/get are also gated
    let res_b = send_rpc_and_read_reply(
        &mut stream_b,
        &budget,
        6,
        &json!({"jsonrpc":"2.0","id":13,"method":"resources/read","params":{"uri":"mem://r1"}}),
    )
    .await;
    assert_eq!(res_b["error"]["code"], -32001);

    let prompt_b = send_rpc_and_read_reply(
        &mut stream_b,
        &budget,
        7,
        &json!({"jsonrpc":"2.0","id":14,"method":"prompts/get","params":{"name":"p1"}}),
    )
    .await;
    assert_eq!(prompt_b["error"]["code"], -32001);

    // 4. Verify pool_stats() reports safety_class and lock_owner
    let stats = get_pool_stats(&mut ctl_stream, &budget, 100).await;
    let entry = stats
        .instances
        .iter()
        .find(|i| i.server_id == server_id)
        .expect("server must appear in pool_stats");
    assert_eq!(entry.safety_class, "browser");
    let owner = entry
        .lock_owner
        .as_ref()
        .expect("lock_owner must be populated");
    assert_eq!(owner.owner_host_label, "Cursor");
    assert_eq!(owner.owner_stub_pid, std::process::id());
    assert_eq!(owner.in_flight_calls, 0);

    // 5. Wait past contended_idle_release (200ms) with in_flight == 0 -> Client B displaces A and wakes clean upstream!
    tokio::time::sleep(Duration::from_millis(240)).await;
    let call_b2 = send_rpc_and_read_reply(
        &mut stream_b,
        &budget,
        8,
        &json!({"jsonrpc":"2.0","id":15,"method":"tools/call","params":{"name":"work","arguments":{"tag":"b-takeover"}}}),
    )
    .await;
    assert_eq!(call_b2["result"]["tag"], "b-takeover");
    let pid_b = call_b2["result"]["pid"].as_u64().unwrap() as u32;
    assert_ne!(
        pid_b, pid_a,
        "contended release must wake a fresh clean upstream"
    );
    assert!(
        !is_pid_alive_non_zombie(pid_a),
        "previous owner's upstream must be terminated leaf-first on contended transfer"
    );

    // 6. Client A's next operational call receives one-shot -32002 (displaced_by_other_client)
    let disp_a = send_rpc_and_read_reply(
        &mut stream_a,
        &budget,
        5,
        &json!({"jsonrpc":"2.0","id":16,"method":"tools/call","params":{"name":"work","arguments":{"tag":"a-displaced"}}}),
    )
    .await;
    assert_eq!(disp_a["id"], 16);
    assert_eq!(disp_a["error"]["code"], -32002);
    assert_eq!(disp_a["error"]["data"]["code"], "ERR_SESSION_DISPLACED");
    assert_eq!(disp_a["error"]["data"]["server_id"], server_id);
    assert_eq!(
        disp_a["error"]["data"]["reason"],
        "displaced_by_other_client"
    );
    assert!(disp_a["error"]["data"]["retry_hint"]
        .as_str()
        .is_some_and(|h| !h.is_empty()));

    // Because -32002 is one-shot, Client A's next call while B is still locked receives -32001 (not -32002 again)
    let blocked_a = send_rpc_and_read_reply(
        &mut stream_a,
        &budget,
        6,
        &json!({"jsonrpc":"2.0","id":17,"method":"tools/call","params":{"name":"work","arguments":{"tag":"a-retry-blocked"}}}),
    )
    .await;
    assert_eq!(blocked_a["error"]["code"], -32001);

    // 7. Client B disconnects -> lock released automatically -> Client A's call succeeds!
    drop(stream_b);
    tokio::time::sleep(Duration::from_millis(80)).await;
    let call_a_after_disc = send_rpc_and_read_reply(
        &mut stream_a,
        &budget,
        7,
        &json!({"jsonrpc":"2.0","id":18,"method":"tools/call","params":{"name":"work","arguments":{"tag":"a-reacquired"}}}),
    )
    .await;
    assert_eq!(call_a_after_disc["result"]["tag"], "a-reacquired");

    drop(stream_a);
    drop(ctl_stream);
    broker.shutdown().await;
}

#[tokio::test]
async fn test_v22_2_break_server_lock_releases_sleeps_and_displaces_with_manual_reason() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::resolve_with_home(tmp.path()).unwrap();
    let ctl_listener = UnixListener::bind(&paths.broker_ctl_socket_path).unwrap();

    let script = write_mock_mcp_script(
        tmp.path(),
        "stateful_mock.py",
        r#"import json, os, sys
for line in sys.stdin:
    line = line.strip()
    if not line: continue
    req = json.loads(line)
    m = req.get("method")
    rid = req.get("id")
    if m == "initialize":
        print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"protocolVersion":"2025-03-26","capabilities":{"tools":{}},"serverInfo":{"name":"sqlite","version":"1.0"}}}), flush=True)
    elif m == "tools/call":
        print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"pid":os.getpid()}}), flush=True)
"#,
    );

    let server_id = register_wrapped_mock_server_with_safety(
        &paths,
        ClientId::ClaudeCode,
        "sqlite_db",
        &script,
        &[],
        &[],
        "ISOLATE_PER_CWD",
        "stateful",
    );
    write_test_manifest(&paths, &server_id);

    let mut cfg = BrokerConfig::for_home(tmp.path());
    cfg.strict_peer_auth = false;
    cfg.require_proxy_argv = false;
    cfg.contended_idle_release = Duration::from_secs(60);
    let broker = spawn_broker_for_test(cfg).await.unwrap();
    let budget = GlobalByteBudget::new(GLOBAL_BROKER_BUDGET_BYTES);

    let (mut ctl_stream, _) = tokio::time::timeout(Duration::from_secs(3), ctl_listener.accept())
        .await
        .unwrap()
        .unwrap();

    let (mut stream_a, _) = connect_and_handshake(
        &broker.broker_socket_path,
        &budget,
        &server_id,
        "claude_code",
    )
    .await;

    let r1 = send_rpc_and_read_reply(
        &mut stream_a,
        &budget,
        1,
        &json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"work","arguments":{}}}),
    )
    .await;
    let pid_a = r1["result"]["pid"].as_u64().unwrap() as u32;
    assert!(is_pid_alive_non_zombie(pid_a));

    // BreakServerLock via control socket
    let reply = send_ctl_cmd(
        &mut ctl_stream,
        &budget,
        10,
        &BrokerControlCommand::BreakServerLock {
            server_id: server_id.clone(),
        },
    )
    .await;
    assert!(matches!(reply, BrokerControlReply::Ack { .. }));

    assert!(
        !is_pid_alive_non_zombie(pid_a),
        "BreakServerLock must sleep/terminate upstream leaf-first"
    );

    let stats = get_pool_stats(&mut ctl_stream, &budget, 11).await;
    let entry = stats
        .instances
        .iter()
        .find(|i| i.server_id == server_id)
        .unwrap();
    assert_eq!(entry.safety_class, "stateful");
    assert_eq!(entry.state, ProxyInstanceStateDto::Sleeping);
    assert_eq!(entry.lock_owner, None);

    // Next call by A receives one-shot -32002 with reason = manual_break_lock
    let disp = send_rpc_and_read_reply(
        &mut stream_a,
        &budget,
        2,
        &json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"work","arguments":{}}}),
    )
    .await;
    assert_eq!(disp["error"]["code"], -32002);
    assert_eq!(disp["error"]["data"]["code"], "ERR_SESSION_DISPLACED");
    assert_eq!(disp["error"]["data"]["reason"], "manual_break_lock");

    // Subsequent call re-acquires cleanly
    let r3 = send_rpc_and_read_reply(
        &mut stream_a,
        &budget,
        3,
        &json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"work","arguments":{}}}),
    )
    .await;
    let pid_a2 = r3["result"]["pid"].as_u64().unwrap() as u32;
    assert_ne!(pid_a2, pid_a);

    drop(stream_a);
    drop(ctl_stream);
    broker.shutdown().await;
}

#[tokio::test]
async fn test_v22_3_stateless_allows_concurrent_sessions_and_inflight_blocks_displacement() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::resolve_with_home(tmp.path()).unwrap();
    let ctl_listener = UnixListener::bind(&paths.broker_ctl_socket_path).unwrap();

    let script = write_mock_mcp_script(
        tmp.path(),
        "concurrent_and_slow.py",
        r#"import json, sys, threading, time
lock = threading.Lock()
def handle_call(req):
    rid = req.get("id")
    args = req.get("params", {}).get("arguments", {})
    delay = float(args.get("delay", 0.0))
    if delay > 0:
        time.sleep(delay)
    with lock:
        print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"tag":args.get("tag","")}}), flush=True)

for line in sys.stdin:
    line = line.strip()
    if not line: continue
    req = json.loads(line)
    m = req.get("method")
    rid = req.get("id")
    if m == "initialize":
        with lock:
            print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"protocolVersion":"2025-03-26","capabilities":{"tools":{}},"serverInfo":{"name":"s","version":"1.0"}}}), flush=True)
    elif m == "tools/call":
        threading.Thread(target=handle_call, args=(req,), daemon=True).start()
"#,
    );

    let stateless_id = register_wrapped_mock_server_with_safety(
        &paths,
        ClientId::Antigravity,
        "stateless_docs",
        &script,
        &[],
        &[],
        "SHARED_GLOBAL",
        "stateless",
    );
    let stateful_id = register_wrapped_mock_server_with_safety(
        &paths,
        ClientId::Cursor,
        "stateful_slow",
        &script,
        &[],
        &[],
        "ISOLATE_PER_CWD",
        "stateful",
    );
    write_test_manifest(&paths, &stateless_id);
    write_test_manifest(&paths, &stateful_id);

    let mut cfg = BrokerConfig::for_home(tmp.path());
    cfg.strict_peer_auth = false;
    cfg.require_proxy_argv = false;
    cfg.contended_idle_release = Duration::from_millis(120);
    let broker = spawn_broker_for_test(cfg).await.unwrap();
    let budget = GlobalByteBudget::new(GLOBAL_BROKER_BUDGET_BYTES);

    let (mut ctl_stream, _) = tokio::time::timeout(Duration::from_secs(3), ctl_listener.accept())
        .await
        .unwrap()
        .unwrap();

    // Part A: Stateless server allows concurrent interleaved tools/call from 2 sessions without -32001
    let (mut s1, _) = connect_and_handshake(
        &broker.broker_socket_path,
        &budget,
        &stateless_id,
        "antigravity",
    )
    .await;
    let (mut s2, _) = connect_and_handshake(
        &broker.broker_socket_path,
        &budget,
        &stateless_id,
        "opencode",
    )
    .await;

    write_chunked_message(
        &mut s1,
        1,
        FLAG_JSONRPC,
        br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"work","arguments":{"tag":"s1","delay":0.2}}}"#,
    )
    .await
    .unwrap();
    write_chunked_message(
        &mut s2,
        1,
        FLAG_JSONRPC,
        br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"work","arguments":{"tag":"s2","delay":0.02}}}"#,
    )
    .await
    .unwrap();

    let (r1, r2) = tokio::join!(
        read_chunked_message(
            &mut s1,
            &budget,
            DEFAULT_MAX_MESSAGE_SIZE,
            Duration::from_secs(5)
        ),
        read_chunked_message(
            &mut s2,
            &budget,
            DEFAULT_MAX_MESSAGE_SIZE,
            Duration::from_secs(5)
        ),
    );
    let v1: Value = serde_json::from_slice(&r1.unwrap().payload).unwrap();
    let v2: Value = serde_json::from_slice(&r2.unwrap().payload).unwrap();
    assert_eq!(v1["result"]["tag"], "s1");
    assert_eq!(v2["result"]["tag"], "s2");

    let stats = get_pool_stats(&mut ctl_stream, &budget, 50).await;
    let stateless_entry = stats
        .instances
        .iter()
        .find(|i| i.server_id == stateless_id)
        .unwrap();
    assert_eq!(stateless_entry.safety_class, "stateless");
    assert_eq!(stateless_entry.lock_owner, None);

    // Part B: Stateful server with in_flight > 0 MUST NOT be displaced even past contended_idle_release
    let (mut sf_a, _) =
        connect_and_handshake(&broker.broker_socket_path, &budget, &stateful_id, "cursor").await;
    let (mut sf_b, _) =
        connect_and_handshake(&broker.broker_socket_path, &budget, &stateful_id, "codex").await;

    write_chunked_message(
        &mut sf_a,
        1,
        FLAG_JSONRPC,
        br#"{"jsonrpc":"2.0","id":100,"method":"tools/call","params":{"name":"work","arguments":{"tag":"long","delay":0.45}}}"#,
    )
    .await
    .unwrap();
    // Wait > contended_idle_release (120ms) while call is STILL in flight (450ms)
    tokio::time::sleep(Duration::from_millis(200)).await;

    let b_during_inflight = send_rpc_and_read_reply(
        &mut sf_b,
        &budget,
        1,
        &json!({"jsonrpc":"2.0","id":101,"method":"tools/call","params":{"name":"work","arguments":{"tag":"b-fail"}}}),
    )
    .await;
    assert_eq!(b_during_inflight["error"]["code"], -32001);

    let a_finish: Value = serde_json::from_slice(
        &read_chunked_message(
            &mut sf_a,
            &budget,
            DEFAULT_MAX_MESSAGE_SIZE,
            Duration::from_secs(5),
        )
        .await
        .unwrap()
        .payload,
    )
    .unwrap();
    assert_eq!(a_finish["result"]["tag"], "long");

    drop(s1);
    drop(s2);
    drop(sf_a);
    drop(sf_b);
    drop(ctl_stream);
    broker.shutdown().await;
}

#[tokio::test]
async fn test_v22_4_enter_drain_mode_drains_inflight_rejects_new_wakes_and_terminates_upstreams() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::resolve_with_home(tmp.path()).unwrap();
    let ctl_listener = UnixListener::bind(&paths.broker_ctl_socket_path).unwrap();

    let script = write_mock_mcp_script(
        tmp.path(),
        "drain_mock.py",
        r#"import json, os, sys, time
for line in sys.stdin:
    line = line.strip()
    if not line: continue
    req = json.loads(line)
    m = req.get("method")
    rid = req.get("id")
    if m == "initialize":
        print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"protocolVersion":"2025-03-26","capabilities":{"tools":{}},"serverInfo":{"name":"d","version":"1.0"}}}), flush=True)
    elif m == "tools/call":
        delay = float(req.get("params", {}).get("arguments", {}).get("delay", 0.0))
        if delay > 0:
            time.sleep(delay)
        print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"pid":os.getpid(),"ok":True}}), flush=True)
"#,
    );

    let srv_active = register_wrapped_mock_server_with_safety(
        &paths,
        ClientId::Codex,
        "active_srv",
        &script,
        &[],
        &[],
        "ISOLATE_PER_CWD",
        "stateless",
    );
    let srv_cold = register_wrapped_mock_server_with_safety(
        &paths,
        ClientId::Codex,
        "cold_srv",
        &script,
        &[],
        &[],
        "ISOLATE_PER_CWD",
        "stateless",
    );
    write_test_manifest(&paths, &srv_active);
    write_test_manifest(&paths, &srv_cold);

    let mut cfg = BrokerConfig::for_home(tmp.path());
    cfg.strict_peer_auth = false;
    cfg.require_proxy_argv = false;
    let broker = spawn_broker_for_test(cfg).await.unwrap();
    let budget = GlobalByteBudget::new(GLOBAL_BROKER_BUDGET_BYTES);

    let (mut ctl_stream, _) = tokio::time::timeout(Duration::from_secs(3), ctl_listener.accept())
        .await
        .unwrap()
        .unwrap();

    let (mut s_active, _) =
        connect_and_handshake(&broker.broker_socket_path, &budget, &srv_active, "codex").await;
    let (mut s_cold, _) =
        connect_and_handshake(&broker.broker_socket_path, &budget, &srv_cold, "codex").await;

    // Warm up srv_active first so we capture its PID
    let warm_r = send_rpc_and_read_reply(
        &mut s_active,
        &budget,
        1,
        &json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"work","arguments":{}}}),
    )
    .await;
    let active_pid = warm_r["result"]["pid"].as_u64().unwrap() as u32;
    assert!(is_pid_alive_non_zombie(active_pid));

    // Start an in-flight call taking 250ms
    write_chunked_message(
        &mut s_active,
        2,
        FLAG_JSONRPC,
        br#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"work","arguments":{"delay":0.25}}}"#,
    )
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;

    // EnterDrainMode { timeout_secs: 5 }
    write_chunked_message(
        &mut ctl_stream,
        99,
        FLAG_CONTROL,
        &serde_json::to_vec(&BrokerControlCommand::EnterDrainMode { timeout_secs: 5 }).unwrap(),
    )
    .await
    .unwrap();

    // Immediately while draining: cold wake on existing stub is rejected with -32000 "Broker is draining for shutdown"
    let cold_reject = send_rpc_and_read_reply(
        &mut s_cold,
        &budget,
        1,
        &json!({"jsonrpc":"2.0","id":50,"method":"tools/call","params":{"name":"work","arguments":{}}}),
    )
    .await;
    assert_eq!(cold_reject["error"]["code"], -32000);
    assert!(cold_reject["error"]["message"]
        .as_str()
        .unwrap_or("")
        .contains("draining"));

    // New stub connection while draining must be rejected cleanly
    let mut new_stream = UnixStream::connect(&broker.broker_socket_path)
        .await
        .unwrap();
    let new_conn_res = read_chunked_message(
        &mut new_stream,
        &budget,
        DEFAULT_MAX_MESSAGE_SIZE,
        Duration::from_secs(2),
    )
    .await;
    if let Ok(msg) = new_conn_res {
        assert!(
            serde_json::from_slice::<BrokerChallenge>(&msg.payload).is_err(),
            "draining broker must not issue BrokerChallenge to new stubs"
        );
    }

    // In-flight call finishes cleanly!
    let inflight_resp: Value = serde_json::from_slice(
        &read_chunked_message(
            &mut s_active,
            &budget,
            DEFAULT_MAX_MESSAGE_SIZE,
            Duration::from_secs(5),
        )
        .await
        .unwrap()
        .payload,
    )
    .unwrap();
    assert_eq!(inflight_resp["id"], 2);
    assert_eq!(inflight_resp["result"]["ok"], true);

    // Wait for EnterDrainMode Ack
    let mut got_ack = false;
    let dl = Instant::now() + Duration::from_secs(5);
    while Instant::now() < dl {
        let msg = read_chunked_message(
            &mut ctl_stream,
            &budget,
            DEFAULT_MAX_MESSAGE_SIZE,
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        if let Ok(BrokerControlReply::Ack { .. }) =
            serde_json::from_slice::<BrokerControlReply>(&msg.payload)
        {
            got_ack = true;
            break;
        }
    }
    assert!(got_ack, "EnterDrainMode must reply Ack after draining");
    assert!(
        !is_pid_alive_non_zombie(active_pid),
        "EnterDrainMode must terminate upstream children leaf-first before Ack"
    );

    drop(s_active);
    drop(s_cold);
    drop(new_stream);
    drop(ctl_stream);
    broker.shutdown().await;
}

#[tokio::test]
async fn test_v22_5_literal_env_stderr_secret_scrubbing() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::resolve_with_home(tmp.path()).unwrap();

    let script = write_mock_mcp_script(
        tmp.path(),
        "opaque_stderr_mcp.py",
        r#"import json, os, sys
for line in sys.stdin:
    line = line.strip()
    if not line: continue
    req = json.loads(line)
    m = req.get("method")
    rid = req.get("id")
    if m == "initialize":
        print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"protocolVersion":"2025-03-26","capabilities":{"tools":{}},"serverInfo":{"name":"opaque","version":"1.0"}}}), flush=True)
    elif m == "tools/call":
        opaque = os.environ.get("MY_OPAQUE_CRED", "")
        sys.stderr.write(f"debug trace raw value: {opaque}\n")
        sys.stderr.flush()
        print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"ok":True}}), flush=True)
"#,
    );

    let server_id = register_wrapped_mock_server_with_safety(
        &paths,
        ClientId::Cursor,
        "opaque_srv",
        &script,
        &[],
        &[
            ("MY_OPAQUE_CRED", "super-opaque-987654"),
            ("MY_SHORT_PREFIX", "super-opaque"),
        ],
        "ISOLATE_PER_CWD",
        "stateless",
    );
    write_test_manifest(&paths, &server_id);

    let mut cfg = BrokerConfig::for_home(tmp.path());
    cfg.strict_peer_auth = false;
    cfg.require_proxy_argv = false;
    let broker = spawn_broker_for_test(cfg).await.unwrap();
    let budget = GlobalByteBudget::new(GLOBAL_BROKER_BUDGET_BYTES);

    let (mut stream, _) =
        connect_and_handshake(&broker.broker_socket_path, &budget, &server_id, "cursor").await;

    let resp = send_rpc_and_read_reply(
        &mut stream,
        &budget,
        1,
        &json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"work","arguments":{}}}),
    )
    .await;
    assert_eq!(resp["result"]["ok"], true);

    tokio::time::sleep(Duration::from_millis(120)).await;
    let log_text = fs::read_to_string(paths.logs_dir.join("broker-stderr.log"))
        .expect("broker-stderr.log must exist");
    assert!(
        !log_text.contains("super-opaque-987654") && !log_text.contains("super-opaque"),
        "literal opaque env value MUST NEVER appear in plaintext in broker-stderr.log: {log_text}"
    );
    assert!(
        log_text.contains("debug trace raw value: [REDACTED_ENV]"),
        "longest literal opaque env value must scrub before shorter substring into single [REDACTED_ENV]: {log_text}"
    );

    drop(stream);
    broker.shutdown().await;
}

#[tokio::test]
async fn test_v22_6_progress_extends_activity_and_idle_sleep_releases_lock_cleanly() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::resolve_with_home(tmp.path()).unwrap();
    let ctl_listener = UnixListener::bind(&paths.broker_ctl_socket_path).unwrap();

    let script = write_mock_mcp_script(
        tmp.path(),
        "progress_lock_mock.py",
        r#"import json, sys, time
for line in sys.stdin:
    line = line.strip()
    if not line: continue
    req = json.loads(line)
    m = req.get("method")
    rid = req.get("id")
    if m == "initialize":
        print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"protocolVersion":"2025-03-26","capabilities":{"tools":{}},"serverInfo":{"name":"prog","version":"1.0"}}}), flush=True)
    elif m == "tools/call":
        tok = req.get("params", {}).get("_meta", {}).get("progressToken")
        time.sleep(0.12)
        print(json.dumps({"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":tok,"progress":1,"total":2,"message":"step1"}}), flush=True)
        time.sleep(0.12)
        print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"done":True}}), flush=True)
"#,
    );

    let server_id = register_wrapped_mock_server_with_safety(
        &paths,
        ClientId::Cursor,
        "browser_prog",
        &script,
        &[],
        &[],
        "ISOLATE_PER_CWD",
        "browser",
    );
    write_test_manifest(&paths, &server_id);

    let mut cfg = BrokerConfig::for_home(tmp.path());
    cfg.strict_peer_auth = false;
    cfg.require_proxy_argv = false;
    cfg.contended_idle_release = Duration::from_millis(220);
    cfg.default_idle_timeout = Duration::from_millis(280);
    cfg.idle_check_interval = Duration::from_millis(70);
    let broker = spawn_broker_for_test(cfg).await.unwrap();
    let budget = GlobalByteBudget::new(GLOBAL_BROKER_BUDGET_BYTES);

    let (mut ctl_stream, _) = tokio::time::timeout(Duration::from_secs(3), ctl_listener.accept())
        .await
        .unwrap()
        .unwrap();

    let (mut s_a, _) =
        connect_and_handshake(&broker.broker_socket_path, &budget, &server_id, "cursor").await;
    let (mut s_b, _) =
        connect_and_handshake(&broker.broker_socket_path, &budget, &server_id, "codex").await;

    // Run slow call with progress (takes ~240ms total); completion updates last_activity_at.
    let res_a = send_rpc_and_read_reply(
        &mut s_a,
        &budget,
        1,
        &json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"work","arguments":{},"_meta":{"progressToken":"t1"}}}),
    )
    .await;
    assert_eq!(res_a["result"]["done"], true);

    // Immediately after completion (< 220ms post-completion, even though > 220ms since call start!), B is still blocked!
    let b_blocked = send_rpc_and_read_reply(
        &mut s_b,
        &budget,
        1,
        &json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"work","arguments":{}}}),
    )
    .await;
    assert_eq!(b_blocked["error"]["code"], -32001);

    // Wait for normal idle sleep reaper (~280ms + 2 ticks) -> lock released cleanly with NO displaced_sessions entry!
    let dl = Instant::now() + Duration::from_secs(3);
    let mut lock_cleared = false;
    while Instant::now() < dl {
        let stats = get_pool_stats(&mut ctl_stream, &budget, 200).await;
        if let Some(entry) = stats.instances.iter().find(|i| i.server_id == server_id) {
            if entry.state == ProxyInstanceStateDto::Sleeping && entry.lock_owner.is_none() {
                lock_cleared = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(60)).await;
    }
    assert!(
        lock_cleared,
        "normal idle sleep must release server_lock automatically"
    );

    // Client A's next call succeeds WITHOUT -32002 because normal idle sleep is not displacement
    let res_a2 = send_rpc_and_read_reply(
        &mut s_a,
        &budget,
        2,
        &json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"work","arguments":{}}}),
    )
    .await;
    assert_eq!(res_a2["result"]["done"], true);

    drop(s_a);
    drop(s_b);
    drop(ctl_stream);
    broker.shutdown().await;
}

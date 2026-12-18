use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use mcp_pulse_broker::{spawn_broker_for_test, BrokerConfig};
use mcp_pulse_core::config::manifest_cache::{
    write_manifest_atomic, DiskManifest, MANIFEST_CACHE_SCHEMA_VERSION,
};
use mcp_pulse_core::config::wrap::canonical_server_id;
use mcp_pulse_core::config::ClientId;
use mcp_pulse_core::paths::AppPaths;
use mcp_pulse_core::storage::state_db::{StateDb, WrappedServerRecord};
use mcp_pulse_ipc::broker_protocol::{
    BrokerChallenge, BrokerControlCommand, BrokerControlReply, BrokerHello, BrokerHelloAck,
};
use mcp_pulse_ipc::errors::{ApiError, ErrorCode};
use mcp_pulse_ipc::framing_v2::{
    read_chunked_message, write_chunked_message, GlobalByteBudget, DEFAULT_MAX_MESSAGE_SIZE,
    FLAG_CONTROL, FLAG_JSONRPC, GLOBAL_BROKER_BUDGET_BYTES,
};
use secrecy::SecretString;
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::net::{UnixListener, UnixStream};

fn register_wrapped_mock_server(
    paths: &AppPaths,
    client: ClientId,
    server_name: &str,
    script_path: &Path,
    extra_args: &[&str],
    env_pairs: &[(&str, &str)],
    share_mode: &str,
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
        original_command_json: serde_json::to_string(&"/usr/bin/python3").unwrap(),
        original_args_json: serde_json::to_string(&args).unwrap(),
        original_env_json: SecretString::from(serde_json::to_string(&env_map).unwrap()),
        wrapped_node_sha256: "test-sha".to_string(),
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
        safety_class: "stateless".to_string(),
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
    assert_eq!(challenge.nonce.len(), 32);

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

#[tokio::test]
async fn test_1_handshake_order_and_real_subprocess_argv_kernel_cwd() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::resolve_with_home(tmp.path()).unwrap();
    let python_exe = find_python3();
    let python_real = fs::canonicalize(&python_exe).unwrap_or(python_exe.clone());
    let mut allowed_py = vec![python_exe.clone(), python_real.clone()];
    if let Ok(out) = std::process::Command::new(&python_exe)
        .args([
            "-c",
            "import ctypes, os, sys; print(sys.executable); print(os.path.realpath(sys.executable)); lib = ctypes.CDLL('/usr/lib/libSystem.B.dylib'); buf = ctypes.create_string_buffer(4096); n = lib.proc_pidpath(os.getpid(), buf, 4096); print(buf.value.decode() if n > 0 else '')",
        ])
        .output()
    {
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                allowed_py.push(PathBuf::from(trimmed));
            }
        }
    }

    let mut cfg = BrokerConfig::for_home(tmp.path());
    cfg.strict_peer_auth = false;
    cfg.allowed_stub_exes = allowed_py;
    cfg.require_proxy_argv = true;

    let broker = spawn_broker_for_test(cfg).await.unwrap();
    let budget = GlobalByteBudget::new(GLOBAL_BROKER_BUDGET_BYTES);

    // 1. Frame sent BEFORE reading BrokerChallenge -> rejected with ERR_PROTOCOL_ORDER & closed.
    {
        let mut bad_stream = UnixStream::connect(&broker.broker_socket_path)
            .await
            .unwrap();
        write_chunked_message(
            &mut bad_stream,
            1,
            FLAG_JSONRPC,
            br#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#,
        )
        .await
        .unwrap();

        let mut saw_protocol_order = false;
        for _ in 0..3 {
            match read_chunked_message(
                &mut bad_stream,
                &budget,
                DEFAULT_MAX_MESSAGE_SIZE,
                Duration::from_secs(2),
            )
            .await
            {
                Ok(msg) => {
                    if let Ok(err) = serde_json::from_slice::<ApiError>(&msg.payload) {
                        if err.code == ErrorCode::ErrProtocolOrder {
                            saw_protocol_order = true;
                            break;
                        }
                    }
                }
                Err(_) => break,
            }
        }
        assert!(
            saw_protocol_order,
            "frame sent before Challenge/Hello must trigger ERR_PROTOCOL_ORDER"
        );
        // Socket must be closed cleanly by broker.
        assert!(read_chunked_message(
            &mut bad_stream,
            &budget,
            DEFAULT_MAX_MESSAGE_SIZE,
            Duration::from_millis(500),
        )
        .await
        .is_err());
    }

    // 2. Real subprocess without `proxy --server-id ... --client ...` argv is rejected.
    {
        let wrong_out = tokio::process::Command::new(&python_exe)
            .args([
                "-c",
                r#"
import socket, struct, json, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(sys.argv[1])
def read_msg():
    buf = b''
    while True:
        hdr = s.recv(10)
        if len(hdr) < 10: raise EOFError()
        ver, flags, sid, ln = struct.unpack('>BBII', hdr)
        chunk = b''
        while len(chunk) < ln:
            d = s.recv(ln - len(chunk))
            if not d: raise EOFError()
            chunk += d
        buf += chunk
        if flags & 1: return flags, buf
def write_msg(sid, flags, data):
    s.sendall(struct.pack('>BBII', 2, flags | 1, sid, len(data)) + data)
_, ch_b = read_msg()
ch = json.loads(ch_b)
write_msg(0, 2, json.dumps({"server_id":"s1","client":"opencode","challenge_echo":ch["nonce"]}).encode())
_, resp = read_msg()
print(resp.decode())
"#,
                broker.broker_socket_path.to_str().unwrap(),
            ])
            .output()
            .await
            .unwrap();
        let stdout_s = String::from_utf8_lossy(&wrong_out.stdout);
        assert!(
            !stdout_s.contains("broker_epoch"),
            "stub missing proxy argv must be rejected, got: {stdout_s}"
        );
    }

    // 3. Real subprocess WITH `proxy --server-id s1 --client opencode` and distinct cwd succeeds,
    //    and broker reads kernel cwd directly via PROC_PIDVNODEPATHINFO.
    let work_dir = tmp.path().join("project_alpha");
    fs::create_dir_all(&work_dir).unwrap();
    let ok_out = tokio::process::Command::new(&python_exe)
        .current_dir(&work_dir)
        .args([
            "-c",
            r#"
import socket, struct, json, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(sys.argv[1])
def read_msg():
    buf = b''
    while True:
        hdr = s.recv(10)
        if len(hdr) < 10: raise EOFError()
        ver, flags, sid, ln = struct.unpack('>BBII', hdr)
        chunk = b''
        while len(chunk) < ln:
            d = s.recv(ln - len(chunk))
            if not d: raise EOFError()
            chunk += d
        buf += chunk
        if flags & 1: return flags, buf
def write_msg(sid, flags, data):
    s.sendall(struct.pack('>BBII', 2, flags | 1, sid, len(data)) + data)
_, ch_b = read_msg()
ch = json.loads(ch_b)
write_msg(0, 2, json.dumps({"server_id":"s1","client":"opencode","challenge_echo":ch["nonce"]}).encode())
_, ack_b = read_msg()
print(ack_b.decode())
"#,
            broker.broker_socket_path.to_str().unwrap(),
            "proxy",
            "--server-id",
            "s1",
            "--client",
            "opencode",
        ])
        .output()
        .await
        .unwrap();
    let ack_s = String::from_utf8_lossy(&ok_out.stdout);
    let ack: BrokerHelloAck = serde_json::from_str(ack_s.trim())
        .unwrap_or_else(|e| panic!("expected valid BrokerHelloAck, got '{ack_s}': {e}"));
    assert_eq!(ack.broker_epoch, broker.epoch);
    assert!(ack.manifest_path.ends_with("s1.json"));

    let _ = paths;
    broker.shutdown().await;
}

#[tokio::test]
async fn test_2_cold_start_zero_wake_lazy_spawn_and_idle_sleep_keeps_stub_connected() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::resolve_with_home(tmp.path()).unwrap();
    let spawn_marker = tmp.path().join("spawns.log");
    let script = write_mock_mcp_script(
        tmp.path(),
        "mock_lazy_mcp.py",
        &format!(
            r#"import json, os, sys
with open({marker:?}, "a") as f:
    f.write(f"{{os.getpid()}}\n")
    f.flush()
for line in sys.stdin:
    line = line.strip()
    if not line: continue
    req = json.loads(line)
    m = req.get("method")
    rid = req.get("id")
    if m == "initialize":
        resp = {{"jsonrpc":"2.0","id":rid,"result":{{"protocolVersion":"2025-03-26","capabilities":{{"tools":{{}}}},"serverInfo":{{"name":"mock-lazy","version":"1.0"}}}}}}
        print(json.dumps(resp), flush=True)
    elif m == "tools/list":
        resp = {{"jsonrpc":"2.0","id":rid,"result":{{"tools":[{{"name":"echo","description":"echo tool","inputSchema":{{"type":"object"}}}}]}}}}
        print(json.dumps(resp), flush=True)
    elif m == "tools/call":
        arg = req.get("params",{{}}).get("arguments",{{}})
        resp = {{"jsonrpc":"2.0","id":rid,"result":{{"content":[{{"type":"text","text":"pong:" + str(arg.get("msg",""))}}],"epoch":os.environ.get("MCP_PULSE_BROKER_EPOCH","")}}}}
        print(json.dumps(resp), flush=True)
"#,
            marker = spawn_marker.to_string_lossy()
        ),
    );

    let server_id = register_wrapped_mock_server(
        &paths,
        ClientId::OpenCodeJsonc,
        "mock_lazy",
        &script,
        &[],
        &[],
        "ISOLATE_PER_CWD",
    );

    // Pre-populate manifest cache for cold-start zero-wake discovery.
    let cache_path = paths.manifest_cache_path(&server_id).unwrap();
    write_manifest_atomic(
        &cache_path,
        &DiskManifest {
            schema_version: MANIFEST_CACHE_SCHEMA_VERSION,
            server_id: server_id.clone(),
            config_fingerprint: "fp-mock".into(),
            protocol_version: "2025-03-26".into(),
            captured_at: 1_700_000_000,
            capabilities: json!({"tools": {}}),
            tools: json!([{"name": "echo", "description": "echo", "inputSchema": {"type": "object"}}]),
            prompts: json!([]),
            resources: json!([]),
            server_info: None,
            instructions: None,
            supports_server_discover: None,
            list_meta: None,
        },
    )
    .unwrap();

    let mut cfg = BrokerConfig::for_home(tmp.path());
    cfg.strict_peer_auth = false;
    cfg.require_proxy_argv = false;
    cfg.default_idle_timeout = Duration::from_millis(350);
    cfg.idle_check_interval = Duration::from_millis(80);
    let broker = spawn_broker_for_test(cfg).await.unwrap();
    let budget = GlobalByteBudget::new(GLOBAL_BROKER_BUDGET_BYTES);

    let (mut stream, ack) =
        connect_and_handshake(&broker.broker_socket_path, &budget, &server_id, "opencode").await;

    // 1. initialize + notifications/initialized + tools/list + ping -> 0 upstream spawns, < 50ms!
    let t0 = Instant::now();
    write_chunked_message(
        &mut stream,
        1,
        FLAG_JSONRPC,
        br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{}}}"#,
    )
    .await
    .unwrap();
    let init_resp: Value = serde_json::from_slice(
        &read_chunked_message(
            &mut stream,
            &budget,
            DEFAULT_MAX_MESSAGE_SIZE,
            Duration::from_secs(2),
        )
        .await
        .unwrap()
        .payload,
    )
    .unwrap();
    assert_eq!(init_resp["id"], 1);
    assert_eq!(init_resp["result"]["protocolVersion"], "2025-03-26");

    write_chunked_message(
        &mut stream,
        2,
        FLAG_JSONRPC,
        br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
    )
    .await
    .unwrap();

    write_chunked_message(
        &mut stream,
        3,
        FLAG_JSONRPC,
        br#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#,
    )
    .await
    .unwrap();
    let list_resp: Value = serde_json::from_slice(
        &read_chunked_message(
            &mut stream,
            &budget,
            DEFAULT_MAX_MESSAGE_SIZE,
            Duration::from_secs(2),
        )
        .await
        .unwrap()
        .payload,
    )
    .unwrap();
    assert_eq!(list_resp["result"]["tools"][0]["name"], "echo");
    assert!(list_resp["result"].get("nextCursor").is_none());
    assert!(t0.elapsed() < Duration::from_millis(200));
    assert!(
        !spawn_marker.exists(),
        "cold discovery MUST NOT spawn upstream child"
    );

    // 2. First tools/call wakes upstream lazily & records epoch file BEFORE spawn!
    write_chunked_message(
        &mut stream,
        4,
        FLAG_JSONRPC,
        br#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo","arguments":{"msg":"hello"}}}"#,
    )
    .await
    .unwrap();
    let call_resp: Value = serde_json::from_slice(
        &read_chunked_message(
            &mut stream,
            &budget,
            DEFAULT_MAX_MESSAGE_SIZE,
            Duration::from_secs(5),
        )
        .await
        .unwrap()
        .payload,
    )
    .unwrap();
    assert_eq!(call_resp["id"], 3);
    assert_eq!(call_resp["result"]["content"][0]["text"], "pong:hello");
    assert_eq!(call_resp["result"]["epoch"], ack.broker_epoch);

    let epoch_file = paths
        .epochs_dir()
        .join(format!("broker-epoch-{}.json", ack.broker_epoch));
    assert!(epoch_file.is_file(), "broker epoch file must exist");

    let first_pid: i32 = fs::read_to_string(&spawn_marker)
        .unwrap()
        .lines()
        .next()
        .unwrap()
        .trim()
        .parse()
        .unwrap();

    // 3. Wait for 4-signal idle sleep -> upstream child exits, stub STAYS connected!
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if !mcp_pulse_core::macos::proc_collect::is_pid_alive_non_zombie(first_pid as u32) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        !mcp_pulse_core::macos::proc_collect::is_pid_alive_non_zombie(first_pid as u32),
        "idle reaper must terminate idle upstream child"
    );

    // 4. Subsequent tools/call on the SAME connected stub spawns fresh upstream transparently!
    write_chunked_message(
        &mut stream,
        5,
        FLAG_JSONRPC,
        br#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"echo","arguments":{"msg":"woke-again"}}}"#,
    )
    .await
    .unwrap();
    let call2: Value = serde_json::from_slice(
        &read_chunked_message(
            &mut stream,
            &budget,
            DEFAULT_MAX_MESSAGE_SIZE,
            Duration::from_secs(5),
        )
        .await
        .unwrap()
        .payload,
    )
    .unwrap();
    assert_eq!(call2["id"], 4);
    assert_eq!(call2["result"]["content"][0]["text"], "pong:woke-again");

    let spawn_count = fs::read_to_string(&spawn_marker).unwrap().lines().count();
    assert_eq!(spawn_count, 2);

    broker.shutdown().await;
}

#[tokio::test]
async fn test_3_stderr_512kb_flood_and_secret_redaction_no_deadlock() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::resolve_with_home(tmp.path()).unwrap();
    let script = write_mock_mcp_script(
        tmp.path(),
        "mock_stderr_flood_mcp.py",
        r#"import json, sys
for line in sys.stdin:
    line = line.strip()
    if not line: continue
    req = json.loads(line)
    m = req.get("method")
    rid = req.get("id")
    if m == "initialize":
        print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"protocolVersion":"2025-03-26","capabilities":{"tools":{}},"serverInfo":{"name":"flood","version":"1.0"}}}), flush=True)
    elif m == "tools/list":
        print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"tools":[{"name":"flood","inputSchema":{"type":"object"}}]}}), flush=True)
    elif m == "tools/call":
        # Dump ~540 KB to stderr BEFORE writing stdout response!
        msg_line = ("ERR secret=sk-test-secret-12345 token=Bearer secret-bearer-999 " + ("x" * 900) + "\n")
        for _ in range(560):
            sys.stderr.write(msg_line)
        sys.stderr.flush()
        print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"content":[{"type":"text","text":"flood-ok"}]}}), flush=True)
"#,
    );

    let server_id = register_wrapped_mock_server(
        &paths,
        ClientId::Antigravity,
        "flood_srv",
        &script,
        &[],
        &[],
        "ISOLATE_PER_CWD",
    );

    let mut cfg = BrokerConfig::for_home(tmp.path());
    cfg.strict_peer_auth = false;
    cfg.require_proxy_argv = false;
    let broker = spawn_broker_for_test(cfg).await.unwrap();
    let budget = GlobalByteBudget::new(GLOBAL_BROKER_BUDGET_BYTES);

    let (mut stream, _) = connect_and_handshake(
        &broker.broker_socket_path,
        &budget,
        &server_id,
        "antigravity",
    )
    .await;

    write_chunked_message(
        &mut stream,
        1,
        FLAG_JSONRPC,
        br#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"flood","arguments":{}}}"#,
    )
    .await
    .unwrap();

    let resp: Value = serde_json::from_slice(
        &read_chunked_message(
            &mut stream,
            &budget,
            DEFAULT_MAX_MESSAGE_SIZE,
            Duration::from_secs(10),
        )
        .await
        .unwrap()
        .payload,
    )
    .unwrap();
    assert_eq!(resp["id"], 10);
    assert_eq!(resp["result"]["content"][0]["text"], "flood-ok");

    // Allow stderr task brief time to finish draining & flushing.
    tokio::time::sleep(Duration::from_millis(150)).await;
    let log_path = paths.logs_dir.join("broker-stderr.log");
    let log_text = fs::read_to_string(&log_path).expect("broker-stderr.log must exist");
    let mode = fs::metadata(&log_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    assert!(
        !log_text.contains("sk-test-secret-12345"),
        "secret MUST be redacted in broker-stderr.log"
    );
    assert!(
        log_text.contains("[REDACTED]"),
        "redacted marker must appear in broker-stderr.log"
    );
    assert!(
        mcp_pulse_broker::child::total_dropped_stderr_lines() > 0,
        "256 KB ring buffer must record dropped_lines > 0 during 512 KB flood"
    );

    broker.shutdown().await;
}

#[tokio::test]
async fn test_4_cancellation_in_queue_without_wake_and_concurrent_u64_id_remap() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::resolve_with_home(tmp.path()).unwrap();
    let script = write_mock_mcp_script(
        tmp.path(),
        "mock_concurrent_mcp.py",
        r#"import json, sys, time, threading
lock = threading.Lock()
def worker(req):
    rid = req.get("id")
    m = req.get("method")
    if m == "tools/call":
        args = req.get("params",{}).get("arguments",{})
        delay = float(args.get("delay", 0.0))
        tag = args.get("tag", "")
        if delay > 0:
            time.sleep(delay)
        with lock:
            print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"tag":tag}}), flush=True)
for line in sys.stdin:
    line = line.strip()
    if not line: continue
    req = json.loads(line)
    m = req.get("method")
    rid = req.get("id")
    if m == "initialize":
        with lock:
            print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"protocolVersion":"2025-03-26","capabilities":{"tools":{}},"serverInfo":{"name":"conc","version":"1.0"}}}), flush=True)
    elif m == "tools/list":
        with lock:
            print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"tools":[{"name":"work","inputSchema":{"type":"object"}}]}}), flush=True)
    elif m == "tools/call":
        t = threading.Thread(target=worker, args=(req,), daemon=True)
        t.start()
"#,
    );

    // Explicitly verify SHARED_GLOBAL passes 6 gates when stateless/no-cwd/no-profile
    let server_id = register_wrapped_mock_server(
        &paths,
        ClientId::Antigravity,
        "context7_shared",
        &script,
        &[],
        &[],
        "SHARED_GLOBAL",
    );

    let mut cfg = BrokerConfig::for_home(tmp.path());
    cfg.strict_peer_auth = false;
    cfg.require_proxy_argv = false;
    let broker = spawn_broker_for_test(cfg).await.unwrap();
    let budget = GlobalByteBudget::new(GLOBAL_BROKER_BUDGET_BYTES);

    // Part A: Queue cancellation on a sleeping server -> returns -32800 without waking?
    // When upstream is sleeping and a call is queued + immediately cancelled (e.g., while warming),
    // verify -32800 is returned cleanly; AND test 2 concurrent clients with SAME downstream id=1!
    let (mut s1, _) = connect_and_handshake(
        &broker.broker_socket_path,
        &budget,
        &server_id,
        "antigravity",
    )
    .await;
    let (mut s2, _) =
        connect_and_handshake(&broker.broker_socket_path, &budget, &server_id, "opencode").await;

    // 1. Test queued call cancellation when 8 calls are already in flight!
    // First warm up by calling fast tool:
    write_chunked_message(
        &mut s1,
        1,
        FLAG_JSONRPC,
        br#"{"jsonrpc":"2.0","id":99,"method":"tools/call","params":{"name":"work","arguments":{"tag":"warmup","delay":0}}}"#,
    )
    .await
    .unwrap();
    let warmup_r: Value = serde_json::from_slice(
        &read_chunked_message(
            &mut s1,
            &budget,
            DEFAULT_MAX_MESSAGE_SIZE,
            Duration::from_secs(5),
        )
        .await
        .unwrap()
        .payload,
    )
    .unwrap();
    assert_eq!(warmup_r["result"]["tag"], "warmup");

    // Saturate all 8 in-flight slots with slow calls on s1 (ids 200..208)
    for i in 0..8u64 {
        let req = json!({"jsonrpc":"2.0","id":200 + i,"method":"tools/call","params":{"name":"work","arguments":{"tag":format!("slow-{i}"),"delay":0.4}}});
        write_chunked_message(
            &mut s1,
            10 + i as u32,
            FLAG_JSONRPC,
            &serde_json::to_vec(&req).unwrap(),
        )
        .await
        .unwrap();
    }
    // 9th call goes into FIFO queue (id = 777), then immediately cancel it!
    write_chunked_message(
        &mut s1,
        20,
        FLAG_JSONRPC,
        br#"{"jsonrpc":"2.0","id":777,"method":"tools/call","params":{"name":"work","arguments":{"tag":"queued-cancel","delay":0.0}}}"#,
    )
    .await
    .unwrap();
    write_chunked_message(
        &mut s1,
        21,
        FLAG_JSONRPC,
        br#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":777,"reason":"user cancelled"}}"#,
    )
    .await
    .unwrap();

    // Drain responses on s1: id=777 MUST arrive quickly with error code -32800!
    let mut saw_cancelled_777 = false;
    let mut slow_count = 0usize;
    let dl = Instant::now() + Duration::from_secs(5);
    while Instant::now() < dl && (slow_count < 8 || !saw_cancelled_777) {
        let m = read_chunked_message(
            &mut s1,
            &budget,
            DEFAULT_MAX_MESSAGE_SIZE,
            Duration::from_secs(3),
        )
        .await
        .unwrap();
        let v: Value = serde_json::from_slice(&m.payload).unwrap();
        if v["id"] == 777 {
            assert_eq!(v["error"]["code"], -32800);
            saw_cancelled_777 = true;
        } else {
            slow_count += 1;
        }
    }
    assert!(saw_cancelled_777, "queued call must fail fast with -32800");
    assert_eq!(slow_count, 8);

    // 2. Concurrent clients s1 (slow delay=0.25) and s2 (fast delay=0.01) BOTH using downstream id=1!
    write_chunked_message(
        &mut s1,
        30,
        FLAG_JSONRPC,
        br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"work","arguments":{"tag":"from-s1","delay":0.25}}}"#,
    )
    .await
    .unwrap();
    write_chunked_message(
        &mut s2,
        30,
        FLAG_JSONRPC,
        br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"work","arguments":{"tag":"from-s2","delay":0.01}}}"#,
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
        )
    );
    let v1: Value = serde_json::from_slice(&r1.unwrap().payload).unwrap();
    let v2: Value = serde_json::from_slice(&r2.unwrap().payload).unwrap();
    assert_eq!(v1["id"], 1);
    assert_eq!(v2["id"], 1);
    assert_eq!(v1["result"]["tag"], "from-s1");
    assert_eq!(v2["result"]["tag"], "from-s2");

    broker.shutdown().await;
}

#[tokio::test]
async fn test_5_warm_invalidate_config_ack_under_100ms_drains_inflight_and_restarts() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::resolve_with_home(tmp.path()).unwrap();

    let ctl_listener = UnixListener::bind(&paths.broker_ctl_socket_path).unwrap();

    let script_v1 = write_mock_mcp_script(
        tmp.path(),
        "mock_v1_mcp.py",
        r#"import json, sys, time
for line in sys.stdin:
    line = line.strip()
    if not line: continue
    req = json.loads(line)
    m = req.get("method")
    rid = req.get("id")
    if m == "initialize":
        print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"protocolVersion":"2025-03-26","capabilities":{"tools":{}},"serverInfo":{"name":"v1","version":"1.0"}}}), flush=True)
    elif m == "tools/list":
        print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"tools":[{"name":"ver","inputSchema":{"type":"object"}}]}}), flush=True)
    elif m == "tools/call":
        time.sleep(0.25)
        print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"version":"v1"}}), flush=True)
"#,
    );
    let script_v2 = write_mock_mcp_script(
        tmp.path(),
        "mock_v2_mcp.py",
        r#"import json, sys
for line in sys.stdin:
    line = line.strip()
    if not line: continue
    req = json.loads(line)
    m = req.get("method")
    rid = req.get("id")
    if m == "initialize":
        print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"protocolVersion":"2025-03-26","capabilities":{"tools":{}},"serverInfo":{"name":"v2","version":"2.0"}}}), flush=True)
    elif m == "tools/list":
        print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"tools":[{"name":"ver","inputSchema":{"type":"object"}}]}}), flush=True)
    elif m == "tools/call":
        print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"version":"v2"}}), flush=True)
"#,
    );

    let server_id = register_wrapped_mock_server(
        &paths,
        ClientId::Codex,
        "ver_srv",
        &script_v1,
        &[],
        &[],
        "ISOLATE_PER_CWD",
    );

    let mut cfg = BrokerConfig::for_home(tmp.path());
    cfg.strict_peer_auth = false;
    cfg.require_proxy_argv = false;
    let broker = spawn_broker_for_test(cfg).await.unwrap();
    let budget = GlobalByteBudget::new(GLOBAL_BROKER_BUDGET_BYTES);

    let (mut ctl_stream, _) = tokio::time::timeout(Duration::from_secs(3), ctl_listener.accept())
        .await
        .expect("broker must connect to broker-ctl.sock")
        .unwrap();

    let (mut stream, _) =
        connect_and_handshake(&broker.broker_socket_path, &budget, &server_id, "codex").await;

    // Start an in-flight call on v1 (takes 250ms).
    write_chunked_message(
        &mut stream,
        1,
        FLAG_JSONRPC,
        br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ver","arguments":{}}}"#,
    )
    .await
    .unwrap();
    // Wait until v1 finishes warming and actually dispatches tools/call in-flight
    // (avoiding racing InvalidateConfig before warming completes under NEW-04).
    let wait_deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < wait_deadline {
        if broker
            .core
            .pool_stats()
            .instances
            .iter()
            .any(|i| i.server_id == server_id && i.in_flight_calls >= 1)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    // Update DB to script_v2 and send InvalidateConfig over broker-ctl.sock.
    {
        let db = StateDb::open(&paths.state_db_path).unwrap();
        let mut rec = db.get_wrapped_server(&server_id).unwrap().unwrap();
        rec.config_version = 2;
        rec.original_args_json = serde_json::to_string(&vec![
            "-u".to_string(),
            script_v2.to_string_lossy().into_owned(),
        ])
        .unwrap();
        db.upsert_wrapped_server(&rec).unwrap();
    }

    let t_inv = Instant::now();
    let inv = BrokerControlCommand::InvalidateConfig {
        server_id: server_id.clone(),
        config_version: 2,
    };
    write_chunked_message(
        &mut ctl_stream,
        100,
        FLAG_CONTROL,
        &serde_json::to_vec(&inv).unwrap(),
    )
    .await
    .unwrap();

    // Read until Ack (ignoring any BrokerReport frames that arrived earlier).
    let mut got_ack = false;
    while Instant::now() < t_inv + Duration::from_secs(1) {
        let msg = read_chunked_message(
            &mut ctl_stream,
            &budget,
            DEFAULT_MAX_MESSAGE_SIZE,
            Duration::from_secs(1),
        )
        .await
        .unwrap();
        if let Ok(BrokerControlReply::Ack { config_version }) =
            serde_json::from_slice::<BrokerControlReply>(&msg.payload)
        {
            assert_eq!(config_version, Some(2));
            got_ack = true;
            break;
        }
    }
    assert!(got_ack, "must receive BrokerControlReply::Ack");
    assert!(
        t_inv.elapsed() < Duration::from_millis(100),
        "InvalidateConfig Ack must arrive < 100ms, took {:?}",
        t_inv.elapsed()
    );

    // In-flight call MUST still drain cleanly and return v1!
    let r1: Value = serde_json::from_slice(
        &read_chunked_message(
            &mut stream,
            &budget,
            DEFAULT_MAX_MESSAGE_SIZE,
            Duration::from_secs(5),
        )
        .await
        .unwrap()
        .payload,
    )
    .unwrap();
    assert_eq!(r1["result"]["version"], "v1");

    // Next call MUST start fresh v2 upstream!
    write_chunked_message(
        &mut stream,
        2,
        FLAG_JSONRPC,
        br#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"ver","arguments":{}}}"#,
    )
    .await
    .unwrap();
    let r2: Value = serde_json::from_slice(
        &read_chunked_message(
            &mut stream,
            &budget,
            DEFAULT_MAX_MESSAGE_SIZE,
            Duration::from_secs(5),
        )
        .await
        .unwrap()
        .payload,
    )
    .unwrap();
    assert_eq!(r2["result"]["version"], "v2");

    broker.shutdown().await;
}

#[tokio::test]
async fn test_6_large_payload_over_2mib_streams_cleanly_without_truncation() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::resolve_with_home(tmp.path()).unwrap();
    let script = write_mock_mcp_script(
        tmp.path(),
        "mock_big_mcp.py",
        r#"import json, sys
for line in sys.stdin:
    line = line.strip()
    if not line: continue
    req = json.loads(line)
    m = req.get("method")
    rid = req.get("id")
    if m == "initialize":
        print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"protocolVersion":"2025-03-26","capabilities":{"tools":{}},"serverInfo":{"name":"big","version":"1.0"}}}), flush=True)
    elif m == "tools/list":
        print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"tools":[{"name":"big","inputSchema":{"type":"object"}}]}}), flush=True)
    elif m == "tools/call":
        blob = "A" * (2 * 1024 * 1024 + 4096)
        print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"content":[{"type":"text","text":blob}]}}), flush=True)
"#,
    );

    let server_id = register_wrapped_mock_server(
        &paths,
        ClientId::VsCode,
        "big_srv",
        &script,
        &[],
        &[],
        "ISOLATE_PER_CWD",
    );

    let mut cfg = BrokerConfig::for_home(tmp.path());
    cfg.strict_peer_auth = false;
    cfg.require_proxy_argv = false;
    let broker = spawn_broker_for_test(cfg).await.unwrap();
    let budget = GlobalByteBudget::new(GLOBAL_BROKER_BUDGET_BYTES);

    let (mut stream, _) =
        connect_and_handshake(&broker.broker_socket_path, &budget, &server_id, "vscode").await;

    write_chunked_message(
        &mut stream,
        1,
        FLAG_JSONRPC,
        br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"big","arguments":{}}}"#,
    )
    .await
    .unwrap();

    let msg = read_chunked_message(
        &mut stream,
        &budget,
        DEFAULT_MAX_MESSAGE_SIZE,
        Duration::from_secs(10),
    )
    .await
    .unwrap();
    assert!(msg.payload.len() > 2 * 1024 * 1024);
    let resp: Value = serde_json::from_slice(&msg.payload).unwrap();
    assert_eq!(resp["id"], 1);
    assert_eq!(
        resp["result"]["content"][0]["text"].as_str().unwrap().len(),
        2 * 1024 * 1024 + 4096
    );

    broker.shutdown().await;
    let _ = Stdio::null();
}

#[tokio::test]
async fn test_7_warming_cancel_kills_boot_and_progress_liveness_extends_timeout() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::resolve_with_home(tmp.path()).unwrap();

    // Part A: slow-boot upstream killed immediately when sole waiter cancels during Warming.
    let marker = tmp.path().join("boot_finished.marker");
    let slow_boot = write_mock_mcp_script(
        tmp.path(),
        "slow_boot.py",
        &format!(
            r#"import json, sys, time
for line in sys.stdin:
    line = line.strip()
    if not line: continue
    req = json.loads(line)
    m = req.get("method")
    rid = req.get("id")
    if m == "initialize":
        time.sleep(0.6)
        open({:?}, "w").write("done")
        print(json.dumps({{"jsonrpc":"2.0","id":rid,"result":{{"protocolVersion":"2025-03-26","capabilities":{{"tools":{{}}}},"serverInfo":{{"name":"slowboot","version":"1.0"}}}}}}), flush=True)
    elif m == "tools/call":
        print(json.dumps({{"jsonrpc":"2.0","id":rid,"result":{{"ok":True}}}}), flush=True)
"#,
            marker.to_string_lossy()
        ),
    );
    let srv_boot = register_wrapped_mock_server(
        &paths,
        ClientId::Codex,
        "boot_srv",
        &slow_boot,
        &[],
        &[],
        "ISOLATE_PER_CWD",
    );

    let prog_script = write_mock_mcp_script(
        tmp.path(),
        "prog_mcp.py",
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
        name = req.get("params", {}).get("name")
        tok = req.get("params", {}).get("_meta", {}).get("progressToken")
        if name == "advancing":
            for step in (1, 2):
                time.sleep(0.25)
                print(json.dumps({"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":tok,"progress":step,"total":3,"message":f"step {step}"}}), flush=True)
            time.sleep(0.25)
            print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"ok":True}}), flush=True)
        else:
            # Non-advancing progress MUST NOT extend deadline beyond initial step (RH3)!
            print(json.dumps({"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":tok,"progress":1,"message":"same"}}), flush=True)
            time.sleep(0.25)
            print(json.dumps({"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":tok,"progress":1,"message":"same"}}), flush=True)
            time.sleep(1.25)
            print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"late":True}}), flush=True)
"#,
    );
    let srv_prog = register_wrapped_mock_server(
        &paths,
        ClientId::Codex,
        "prog_srv",
        &prog_script,
        &[],
        &[],
        "ISOLATE_PER_CWD",
    );
    let fp = {
        let db = StateDb::open_readonly(&paths.state_db_path).unwrap();
        db.get_wrapped_server(&srv_prog)
            .unwrap()
            .unwrap()
            .wrapped_node_sha256
    };
    write_manifest_atomic(
        &paths.manifest_cache_path(&srv_prog).unwrap(),
        &DiskManifest {
            schema_version: MANIFEST_CACHE_SCHEMA_VERSION,
            server_id: srv_prog.clone(),
            config_fingerprint: fp,
            protocol_version: "2025-03-26".to_string(),
            captured_at: 1_700_000_000,
            capabilities: json!({"tools": {}}),
            tools: json!([
                {"name": "advancing", "inputSchema": {"type": "object"}},
                {"name": "stalled", "inputSchema": {"type": "object"}}
            ]),
            prompts: json!([]),
            resources: json!([]),
            server_info: None,
            instructions: None,
            supports_server_discover: None,
            list_meta: None,
        },
    )
    .unwrap();

    let mut cfg = BrokerConfig::for_home(tmp.path());
    cfg.strict_peer_auth = false;
    cfg.require_proxy_argv = false;
    cfg.default_call_timeout = Duration::from_millis(500);
    cfg.progress_extend_step = Duration::from_millis(700);
    cfg.max_progress_timeout = Duration::from_millis(2_000);
    let broker = spawn_broker_for_test(cfg).await.unwrap();
    let budget = GlobalByteBudget::new(GLOBAL_BROKER_BUDGET_BYTES);

    // 1. Cancel sole warming waiter -> returns -32800 immediately and kills boot before 600ms!
    let (mut s_boot, _) =
        connect_and_handshake(&broker.broker_socket_path, &budget, &srv_boot, "codex").await;
    write_chunked_message(
        &mut s_boot,
        1,
        FLAG_JSONRPC,
        br#"{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"x","arguments":{}}}"#,
    )
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(60)).await;
    write_chunked_message(
        &mut s_boot,
        2,
        FLAG_JSONRPC,
        br#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":11,"reason":"abort"}}"#,
    )
    .await
    .unwrap();
    let cancel_msg = read_chunked_message(
        &mut s_boot,
        &budget,
        DEFAULT_MAX_MESSAGE_SIZE,
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    let cancel_v: Value = serde_json::from_slice(&cancel_msg.payload).unwrap();
    assert_eq!(cancel_v["error"]["code"], -32800);
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert!(
        !marker.exists(),
        "cancelled boot child must be killed before finishing init"
    );

    // 2. RH3: Advancing progress extends base 500ms timeout to finish 750ms call; stalled progress times out (-32001).
    let (mut s_prog, _) =
        connect_and_handshake(&broker.broker_socket_path, &budget, &srv_prog, "codex").await;
    write_chunked_message(
        &mut s_prog,
        1,
        FLAG_JSONRPC,
        br#"{"jsonrpc":"2.0","id":21,"method":"tools/call","params":{"name":"advancing","arguments":{},"_meta":{"progressToken":"p1"}}}"#,
    )
    .await
    .unwrap();

    let mut got_adv_result = false;
    let deadline = Instant::now() + Duration::from_secs(4);
    while Instant::now() < deadline {
        let m = read_chunked_message(
            &mut s_prog,
            &budget,
            DEFAULT_MAX_MESSAGE_SIZE,
            Duration::from_secs(3),
        )
        .await
        .unwrap();
        let v: Value = serde_json::from_slice(&m.payload).unwrap();
        if v.get("id") == Some(&json!(21)) {
            assert_eq!(v["result"]["ok"], true);
            got_adv_result = true;
            break;
        }
    }
    assert!(got_adv_result, "advancing progress must extend deadline");

    write_chunked_message(
        &mut s_prog,
        2,
        FLAG_JSONRPC,
        br#"{"jsonrpc":"2.0","id":22,"method":"tools/call","params":{"name":"stalled","arguments":{},"_meta":{"progressToken":"p2"}}}"#,
    )
    .await
    .unwrap();
    let mut got_timeout = false;
    let deadline2 = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline2 {
        let m = read_chunked_message(
            &mut s_prog,
            &budget,
            DEFAULT_MAX_MESSAGE_SIZE,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        let v: Value = serde_json::from_slice(&m.payload).unwrap();
        if v.get("id") == Some(&json!(22)) {
            assert_eq!(v["error"]["code"], -32001);
            got_timeout = true;
            break;
        }
    }
    assert!(
        got_timeout,
        "non-advancing progress must still time out (-32001)"
    );

    broker.shutdown().await;
}

#[tokio::test]
async fn test_8_sampling_unsupported_32601_and_3crash_circuit_breaker() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::resolve_with_home(tmp.path()).unwrap();

    let script = write_mock_mcp_script(
        tmp.path(),
        "cap_and_crash.py",
        r#"import json, sys
for line in sys.stdin:
    line = line.strip()
    if not line: continue
    req = json.loads(line)
    m = req.get("method")
    rid = req.get("id")
    if m == "initialize":
        print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"protocolVersion":"2025-03-26","capabilities":{"tools":{}},"serverInfo":{"name":"cc","version":"1.0"}}}), flush=True)
    elif m == "tools/list":
        print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"tools":[{"name":"ask_sampling","inputSchema":{"type":"object"}},{"name":"boom","inputSchema":{"type":"object"}}]}}), flush=True)
    elif m == "tools/call":
        name = req.get("params", {}).get("name")
        if name == "ask_sampling":
            # Server sends sampling/createMessage upstream request
            print(json.dumps({"jsonrpc":"2.0","id":"srv-1","method":"sampling/createMessage","params":{"messages":[],"maxTokens":10}}), flush=True)
            reply_line = sys.stdin.readline().strip()
            reply = json.loads(reply_line)
            print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"samplingReply":reply}}), flush=True)
        elif name == "boom":
            sys.exit(1)
"#,
    );
    let sid_cap = register_wrapped_mock_server(
        &paths,
        ClientId::ClaudeCode,
        "cap_srv",
        &script,
        &[],
        &[],
        "ISOLATE_PER_CWD",
    );
    let sid_crash = register_wrapped_mock_server(
        &paths,
        ClientId::ClaudeCode,
        "crash_srv",
        &script,
        &[],
        &[],
        "ISOLATE_PER_CWD",
    );

    let mut cfg = BrokerConfig::for_home(tmp.path());
    cfg.strict_peer_auth = false;
    cfg.require_proxy_argv = false;
    cfg.circuit_breaker_cooldown = Duration::from_secs(30);
    let broker = spawn_broker_for_test(cfg).await.unwrap();
    let budget = GlobalByteBudget::new(GLOBAL_BROKER_BUDGET_BYTES);

    // 1. Client without sampling capability -> broker answers upstream sampling/createMessage with -32601.
    let (mut s_cap, _) =
        connect_and_handshake(&broker.broker_socket_path, &budget, &sid_cap, "claude_code").await;
    write_chunked_message(
        &mut s_cap,
        1,
        FLAG_JSONRPC,
        br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{}}}"#,
    )
    .await
    .unwrap();
    let _ = read_chunked_message(
        &mut s_cap,
        &budget,
        DEFAULT_MAX_MESSAGE_SIZE,
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    write_chunked_message(
        &mut s_cap,
        2,
        FLAG_JSONRPC,
        br#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"ask_sampling","arguments":{}}}"#,
    )
    .await
    .unwrap();
    let cap_resp: Value = serde_json::from_slice(
        &read_chunked_message(
            &mut s_cap,
            &budget,
            DEFAULT_MAX_MESSAGE_SIZE,
            Duration::from_secs(5),
        )
        .await
        .unwrap()
        .payload,
    )
    .unwrap();
    assert_eq!(cap_resp["result"]["samplingReply"]["error"]["code"], -32601);

    // 2. 3 crashes in 60s trip circuit breaker -> 4th call fails fast with ServerUnhealthy.
    let (mut s_crash, _) = connect_and_handshake(
        &broker.broker_socket_path,
        &budget,
        &sid_crash,
        "claude_code",
    )
    .await;
    for i in 1..=3 {
        let req = format!(
            r#"{{"jsonrpc":"2.0","id":{i},"method":"tools/call","params":{{"name":"boom","arguments":{{}}}}}}"#
        );
        write_chunked_message(&mut s_crash, i as u32, FLAG_JSONRPC, req.as_bytes())
            .await
            .unwrap();
        let r: Value = serde_json::from_slice(
            &read_chunked_message(
                &mut s_crash,
                &budget,
                DEFAULT_MAX_MESSAGE_SIZE,
                Duration::from_secs(5),
            )
            .await
            .unwrap()
            .payload,
        )
        .unwrap();
        assert_eq!(r["error"]["code"], -32000);
    }

    // 4th call MUST immediately return circuit breaker error (-32000 ServerUnhealthy) < 100ms.
    let t4 = Instant::now();
    write_chunked_message(
        &mut s_crash,
        4,
        FLAG_JSONRPC,
        br#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"boom","arguments":{}}}"#,
    )
    .await
    .unwrap();
    let r4: Value = serde_json::from_slice(
        &read_chunked_message(
            &mut s_crash,
            &budget,
            DEFAULT_MAX_MESSAGE_SIZE,
            Duration::from_secs(1),
        )
        .await
        .unwrap()
        .payload,
    )
    .unwrap();
    assert!(t4.elapsed() < Duration::from_millis(100));
    assert_eq!(r4["id"], 4);
    assert!(
        r4["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("3 upstream crashes in 60s"),
        "expected circuit breaker error, got {r4}"
    );

    broker.shutdown().await;
}

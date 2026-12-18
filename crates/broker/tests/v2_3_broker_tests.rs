use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command as StdTestCommand;
use std::time::{Duration, Instant};

use mcp_pulse_broker::auth::{evaluate_nearest_host_ancestry, NearestHostVerdict, ProcChainNode};
use mcp_pulse_broker::child::{
    collect_literal_env_secrets, RollingStderrScrubber, STDERR_ROLLING_OVERLAP_BYTES,
};
use mcp_pulse_broker::control::{
    accept_ctl_auth_server_side, compute_ctl_broker_mac, compute_ctl_daemon_mac,
    probe_open_pipe_fd, read_ctl_token_from_fd, CtlAuthConfirm, CtlAuthInit, CtlAuthResponse,
    CtlToken,
};
use mcp_pulse_broker::pool::{
    NotificationReplayQueue, PoolKey, NOTIFICATION_REPLAY_MAX_BYTES,
    NOTIFICATION_REPLAY_MAX_ENTRIES,
};
use mcp_pulse_broker::{spawn_broker_for_test, BrokerConfig};
use mcp_pulse_core::config::ClientId;
use mcp_pulse_core::macos::code_sign::{clock_uptime_raw_secs, read_proc_start_abstime};
use mcp_pulse_core::macos::proc_collect::is_pid_alive_non_zombie;
use mcp_pulse_core::paths::AppPaths;
use mcp_pulse_core::policy::path_probe::resolve_executable_and_interpreter;
use mcp_pulse_core::storage::hmac::HmacKey;
use mcp_pulse_core::storage::state_db::{StateDb, WrappedServerRecord};
use mcp_pulse_ipc::broker_protocol::{
    BrokerChallenge, BrokerControlCommand, BrokerControlReply, BrokerHello, BrokerHelloAck,
    BrokerReport, ProxyInstanceStateDto,
};
use mcp_pulse_ipc::framing_v2::{
    read_chunked_message, write_chunked_message, GlobalByteBudget, DEFAULT_MAX_MESSAGE_SIZE,
    FLAG_CONTROL, FLAG_JSONRPC, GLOBAL_BROKER_BUDGET_BYTES,
};
use secrecy::{ExposeSecret, SecretString};
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::net::{UnixListener, UnixStream};
use uuid::Uuid;

fn b64_std_encode(input: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i < input.len() {
        let b0 = input[i];
        let b1 = if i + 1 < input.len() { input[i + 1] } else { 0 };
        let b2 = if i + 2 < input.len() { input[i + 2] } else { 0 };
        let triple = ((b0 as u32) << 16) | ((b1 as u32) << 8) | (b2 as u32);
        out.push(T[((triple >> 18) & 0x3f) as usize] as char);
        out.push(T[((triple >> 12) & 0x3f) as usize] as char);
        out.push(if i + 1 < input.len() {
            T[((triple >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if i + 2 < input.len() {
            T[(triple & 0x3f) as usize] as char
        } else {
            '='
        });
        i += 3;
    }
    out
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

fn sha256_file_hex(path: &Path) -> String {
    let resolved = resolve_executable_and_interpreter(
        &path.to_string_lossy(),
        &[
            "/opt/homebrew/bin".into(),
            "/opt/anaconda3/bin".into(),
            "/usr/local/bin".into(),
            "/usr/bin".into(),
            "/bin".into(),
        ],
    )
    .unwrap();
    resolved.binary_sha256
}

struct ServerFixtureOpts<'a> {
    client: ClientId,
    server_name: &'a str,
    script: &'a Path,
    extra_args: &'a [&'a str],
    env_pairs: &'a [(&'a str, &'a str)],
    share_mode: &'a str,
    safety_class: &'a str,
    auto_sleep_eligible: Option<bool>,
    shared_eligible: bool,
    with_v5_pinning: bool,
}

fn register_server(paths: &AppPaths, opts: ServerFixtureOpts<'_>) -> String {
    let py = find_python3();
    let py_str = py.to_string_lossy().into_owned();
    let mut args = vec!["-u".to_string(), opts.script.to_string_lossy().into_owned()];
    for a in opts.extra_args {
        args.push((*a).to_string());
    }
    let mut env_map = serde_json::Map::new();
    let mut env_pairs_vec = Vec::new();
    for (k, v) in opts.env_pairs {
        env_map.insert((*k).to_string(), json!(*v));
        env_pairs_vec.push(((*k).to_string(), (*v).to_string()));
    }
    let server_id = format!("{}-{}", opts.client.slug(), opts.server_name);

    let (config_hmac, hmac_epoch, resolved_command_path, binary_sha256, approved_arg_hashes_json) =
        if opts.with_v5_pinning {
            let key = HmacKey::load_or_create(&paths.hmac_key_path).unwrap();
            let hmac = key
                .hmac_config(
                    opts.client.slug(),
                    opts.server_name,
                    Some(&py_str),
                    &args,
                    &env_pairs_vec,
                    None,
                )
                .unwrap();
            let py_sha = sha256_file_hex(&py);
            let script_sha = sha256_file_hex(opts.script);
            let mut arg_hashes_map = serde_json::Map::new();
            arg_hashes_map.insert(
                opts.script.to_string_lossy().into_owned(),
                json!(script_sha),
            );
            let arg_hashes = Value::Object(arg_hashes_map);
            (
                Some(hmac),
                Some(1),
                Some(
                    fs::canonicalize(&py)
                        .unwrap()
                        .to_string_lossy()
                        .into_owned(),
                ),
                Some(py_sha),
                Some(arg_hashes.to_string()),
            )
        } else {
            (None, None, None, None, None)
        };

    let db = StateDb::open(&paths.state_db_path).unwrap();
    if opts.with_v5_pinning {
        db.set_daemon_meta("hmac_key_epoch", "1", 1_700_000_000)
            .unwrap();
    }
    db.upsert_wrapped_server(&WrappedServerRecord {
        server_id: server_id.clone(),
        client: opts.client,
        config_source: paths
            .config_dir
            .join(format!("{}.json", opts.client.slug()))
            .to_string_lossy()
            .into_owned(),
        server_name: opts.server_name.to_string(),
        original_raw_node: SecretString::from("{}".to_string()),
        original_command_json: serde_json::to_string(&py_str).unwrap(),
        original_args_json: serde_json::to_string(&args).unwrap(),
        original_env_json: SecretString::from(Value::Object(env_map).to_string()),
        wrapped_node_sha256: "test_sha256_placeholder".to_string(),
        config_version: 1,
        share_mode: opts.share_mode.to_string(),
        idle_minutes: 10,
        call_timeout_secs: 120,
        wrapped_at: 1_700_000_000,
        wrapped_at_ms: 1_700_000_000_000,
        wrapped_config_version: 1,
        host_was_running_at_wrap: false,
        host_main_pid_at_wrap: None,
        host_main_start_abstime_at_wrap: None,
        restart_banner_dismissed: true,
        safety_class: opts.safety_class.to_string(),
        resolved_command_path,
        resolved_interpreter_path: None,
        binary_dev: None,
        binary_ino: None,
        binary_size: None,
        binary_mtime_ns: None,
        binary_sha256,
        approved_arg_hashes_json,
        was_enabled_before_wrap: Some(true),
        auto_sleep_eligible: opts.auto_sleep_eligible,
        shared_eligible: opts.shared_eligible,
        config_hmac,
        hmac_epoch,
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

async fn connect_handshake_with_hello(
    broker_sock: &Path,
    budget: &GlobalByteBudget,
    server_id: &str,
    client: &str,
    spoofed_session_id: Option<Uuid>,
) -> Result<(UnixStream, BrokerHelloAck), Value> {
    let mut stream = UnixStream::connect(broker_sock).await.unwrap();
    let ch_msg = read_chunked_message(
        &mut stream,
        budget,
        DEFAULT_MAX_MESSAGE_SIZE,
        Duration::from_secs(3),
    )
    .await
    .map_err(|e| json!({"read_challenge_err": format!("{e:?}")}))?;
    let ch: BrokerChallenge = serde_json::from_slice(&ch_msg.payload).unwrap();
    let hello = BrokerHello {
        server_id: server_id.to_string(),
        client: client.to_string(),
        session_id: spoofed_session_id,
        challenge_echo: ch.nonce,
    };
    write_chunked_message(
        &mut stream,
        0,
        FLAG_CONTROL,
        &serde_json::to_vec(&hello).unwrap(),
    )
    .await
    .map_err(|e| json!({"write_hello_err": format!("{e:?}")}))?;

    let reply_msg = read_chunked_message(
        &mut stream,
        budget,
        DEFAULT_MAX_MESSAGE_SIZE,
        Duration::from_secs(3),
    )
    .await
    .map_err(|e| json!({"closed_or_rejected": format!("{e:?}")}))?;

    if let Ok(ack) = serde_json::from_slice::<BrokerHelloAck>(&reply_msg.payload) {
        Ok((stream, ack))
    } else {
        let err_val: Value =
            serde_json::from_slice(&reply_msg.payload).unwrap_or_else(|_| json!({}));
        Err(err_val)
    }
}

async fn connect_and_handshake(
    broker_sock: &Path,
    budget: &GlobalByteBudget,
    server_id: &str,
    client: &str,
) -> (UnixStream, BrokerHelloAck) {
    connect_handshake_with_hello(broker_sock, budget, server_id, client, None)
        .await
        .expect("handshake must succeed")
}

async fn send_jsonrpc_and_read_next(
    stream: &mut UnixStream,
    budget: &GlobalByteBudget,
    stream_id: u32,
    payload: &Value,
) -> Value {
    write_chunked_message(
        stream,
        stream_id,
        FLAG_JSONRPC,
        &serde_json::to_vec(payload).unwrap(),
    )
    .await
    .unwrap();
    let msg = read_chunked_message(
        stream,
        budget,
        DEFAULT_MAX_MESSAGE_SIZE,
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    serde_json::from_slice(&msg.payload).unwrap()
}

async fn send_ctl_and_wait_reply(
    ctl_stream: &mut UnixStream,
    budget: &GlobalByteBudget,
    stream_id: u32,
    cmd: &BrokerControlCommand,
) -> (BrokerControlReply, Vec<BrokerReport>) {
    write_chunked_message(
        ctl_stream,
        stream_id,
        FLAG_CONTROL,
        &serde_json::to_vec(cmd).unwrap(),
    )
    .await
    .unwrap();
    let mut reports = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        let msg = read_chunked_message(
            ctl_stream,
            budget,
            DEFAULT_MAX_MESSAGE_SIZE,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        if let Ok(reply) = serde_json::from_slice::<BrokerControlReply>(&msg.payload) {
            return (reply, reports);
        }
        if let Ok(rep) = serde_json::from_slice::<BrokerReport>(&msg.payload) {
            reports.push(rep);
        }
    }
    panic!("timed out waiting for BrokerControlReply");
}

#[tokio::test]
async fn test_broker_strict_peer_auth_and_broker_generated_session_id() {
    // 1. Verify `--build-info` CLI flag prints valid JSON with role="broker" and exits 0.
    let bin = env!("CARGO_BIN_EXE_mcp-pulse-broker");
    let out = StdTestCommand::new(bin)
        .arg("--build-info")
        .output()
        .unwrap();
    assert!(out.status.success(), "--build-info must exit 0");
    let info: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(info["role"], "broker");
    assert!(info["signing_mode"].is_string());
    assert!(info["strict_peer_auth"].is_boolean());

    // 2. Default BrokerConfig must enforce fail-closed strict peer auth.
    let tmp = TempDir::new().unwrap();
    let default_cfg = BrokerConfig::for_home(tmp.path());
    assert!(
        default_cfg.strict_peer_auth,
        "strict_peer_auth must default to true in production"
    );

    let paths = AppPaths::resolve_with_home(tmp.path()).unwrap();
    let script = write_mock_mcp_script(
        tmp.path(),
        "echo_strict.py",
        r#"import json, sys
for line in sys.stdin:
    line = line.strip()
    if not line: continue
    req = json.loads(line)
    m, rid = req.get("method"), req.get("id")
    if m == "initialize":
        print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"protocolVersion":"2025-03-26","capabilities":{}}}), flush=True)
"#,
    );
    let server_id = register_server(
        &paths,
        ServerFixtureOpts {
            client: ClientId::Codex,
            server_name: "strict_echo",
            script: &script,
            extra_args: &[],
            env_pairs: &[],
            share_mode: "ISOLATE_PER_CWD",
            safety_class: "stateless",
            auto_sleep_eligible: None,
            shared_eligible: true,
            with_v5_pinning: false,
        },
    );

    // 2a. With strict_peer_auth = true, unsigned test binary must be rejected fail-closed!
    let mut strict_cfg = BrokerConfig::for_home(tmp.path());
    strict_cfg.require_proxy_argv = false;
    strict_cfg.strict_peer_auth = true;
    let strict_broker = spawn_broker_for_test(strict_cfg).await.unwrap();
    let budget = GlobalByteBudget::new(GLOBAL_BROKER_BUDGET_BYTES);
    let strict_res = connect_handshake_with_hello(
        &strict_broker.broker_socket_path,
        &budget,
        &server_id,
        "codex",
        None,
    )
    .await;
    assert!(
        strict_res.is_err(),
        "unsigned peer MUST be refused when strict_peer_auth=true"
    );
    strict_broker.shutdown().await;

    // 2b. With strict_peer_auth = false:
    //     - Broker MUST ignore client-supplied session_id and mint fresh UUIDv4 (`G0-C1` / `NEW-H2`)
    //     - Broker MUST reject path-traversal `server_id` (`NEW-H2`)
    let mut cfg = BrokerConfig::for_home(tmp.path());
    cfg.strict_peer_auth = false;
    cfg.require_proxy_argv = false;
    let broker = spawn_broker_for_test(cfg).await.unwrap();

    let spoofed = Uuid::from_u128(0xDEAD_BEEF_CAFE_BABE_1111_2222_3333_4444);
    let (stream, ack1) = connect_handshake_with_hello(
        &broker.broker_socket_path,
        &budget,
        &server_id,
        "codex",
        Some(spoofed),
    )
    .await
    .expect("valid handshake must succeed");
    assert_ne!(
        ack1.session_id, spoofed,
        "broker MUST generate session_id and ignore client-supplied session_id"
    );
    assert_ne!(ack1.session_id, Uuid::nil());

    let (_s2, ack2) =
        connect_and_handshake(&broker.broker_socket_path, &budget, &server_id, "codex").await;
    assert_ne!(ack1.session_id, ack2.session_id);
    drop(stream);

    // Path traversal server_id must be rejected cleanly before DB/manifest access.
    for bad_id in ["../evil", "foo/bar", "bad\\id", ".hidden"] {
        let rej = connect_handshake_with_hello(
            &broker.broker_socket_path,
            &budget,
            bad_id,
            "codex",
            None,
        )
        .await;
        assert!(rej.is_err(), "server_id '{bad_id}' MUST be rejected");
    }

    // Verify W4 public `libproc` `ppid` nearest-host evaluation (`BrokenChain` on tmux, `Matched` on Cursor).
    let match_verdict = evaluate_nearest_host_ancestry(
        None,
        &[ProcChainNode {
            pid: 500,
            ppid: 1,
            pgid: 500,
            uid: 501,
            start_abstime: 12345,
            exe_path: "/Applications/Cursor.app/Contents/MacOS/Cursor".to_string(),
            comm: "Cursor".to_string(),
            args: Vec::new(),
        }],
        "cursor",
        true,
    );
    assert!(matches!(match_verdict, NearestHostVerdict::Matched { .. }));
    let tmux_verdict = evaluate_nearest_host_ancestry(
        None,
        &[ProcChainNode {
            pid: 600,
            ppid: 1,
            pgid: 600,
            uid: 501,
            start_abstime: 12346,
            exe_path: "/opt/homebrew/bin/tmux".to_string(),
            comm: "tmux".to_string(),
            args: Vec::new(),
        }],
        "cursor",
        true,
    );
    assert!(matches!(
        tmux_verdict,
        NearestHostVerdict::BrokenChain { .. }
    ));

    broker.shutdown().await;
}

#[tokio::test]
async fn test_broker_ctl_fd3_token_close_and_mutual_hmac_auth() {
    // 1. FD pipe read-once + immediate close + zeroize (`G0-C2`).
    let mut fds = [0 as libc::c_int; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    let read_fd = fds[0];
    let write_fd = fds[1];
    let raw_token = [0xABu8; 32];
    let written = unsafe { libc::write(write_fd, raw_token.as_ptr().cast(), 32) };
    assert_eq!(written, 32);
    unsafe { libc::close(write_fd) };

    assert!(
        probe_open_pipe_fd(read_fd),
        "pipe read fd must be open before read"
    );
    let mut before_st: libc::stat = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { libc::fstat(read_fd, &mut before_st) }, 0);

    let tok = read_ctl_token_from_fd(read_fd).expect("must read 32-byte ctl_token from pipe");
    assert_eq!(tok.as_bytes(), &raw_token);

    let mut after_st: libc::stat = unsafe { std::mem::zeroed() };
    let after_rc = unsafe { libc::fstat(read_fd, &mut after_st) };
    let was_closed = after_rc != 0 || after_st.st_ino != before_st.st_ino;
    assert!(
        was_closed,
        "ctl_token FD MUST be closed immediately after reading (same pipe inode still bound to fd)"
    );
    assert!(
        read_ctl_token_from_fd(-1).is_err(),
        "invalid negative FD must fail cleanly"
    );

    // 2. Mutual HMAC challenge-response over `broker-ctl.sock` (`G0-C2`).
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::resolve_with_home(tmp.path()).unwrap();
    let ctl_listener = UnixListener::bind(&paths.broker_ctl_socket_path).unwrap();

    let my_pid = std::process::id();
    let my_start = read_proc_start_abstime(my_pid);
    let mut cfg = BrokerConfig::for_home(tmp.path());
    cfg.strict_peer_auth = false;
    cfg.require_proxy_argv = false;
    cfg.ctl_token = Some(tok.clone());
    cfg.expected_daemon_pid = Some(my_pid);
    cfg.expected_daemon_start_abstime = my_start;

    let broker = spawn_broker_for_test(cfg).await.unwrap();
    let budget = GlobalByteBudget::new(GLOBAL_BROKER_BUDGET_BYTES);

    // 2a. First incoming connection: present WRONG daemon MAC -> broker MUST fail-closed and reconnect!
    let (mut bad_stream, _) = tokio::time::timeout(Duration::from_secs(3), ctl_listener.accept())
        .await
        .unwrap()
        .unwrap();
    let bad_init_msg = read_chunked_message(
        &mut bad_stream,
        &budget,
        DEFAULT_MAX_MESSAGE_SIZE,
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    let _bad_init: CtlAuthInit = serde_json::from_slice(&bad_init_msg.payload).unwrap();
    let wrong_tok = CtlToken::from_bytes([0x11u8; 32]);
    let forged_resp = CtlAuthResponse {
        daemon_nonce: "daemon-bad-nonce".to_string(),
        daemon_mac: compute_ctl_daemon_mac(&wrong_tok, &_bad_init.broker_nonce, "daemon-bad-nonce"),
    };
    write_chunked_message(
        &mut bad_stream,
        0,
        FLAG_CONTROL,
        &serde_json::to_vec(&forged_resp).unwrap(),
    )
    .await
    .unwrap();
    // Try sending command on unauthenticated connection -> broker MUST drop/close it.
    let _ = write_chunked_message(
        &mut bad_stream,
        1,
        FLAG_CONTROL,
        &serde_json::to_vec(&BrokerControlCommand::GetPoolStats).unwrap(),
    )
    .await;
    let should_eof = read_chunked_message(
        &mut bad_stream,
        &budget,
        DEFAULT_MAX_MESSAGE_SIZE,
        Duration::from_secs(1),
    )
    .await;
    assert!(
        should_eof.is_err(),
        "forged daemon MAC must never obtain control replies"
    );
    drop(bad_stream);

    // 2b. Second reconnect: complete valid mutual HMAC auth using matching `tok`.
    let (mut ctl_stream, _) = tokio::time::timeout(Duration::from_secs(4), ctl_listener.accept())
        .await
        .unwrap()
        .unwrap();
    let my_broker_pid = std::process::id();
    let my_broker_abs = read_proc_start_abstime(my_broker_pid);
    let broker_init = accept_ctl_auth_server_side(
        &mut ctl_stream,
        &tok,
        &budget,
        Some(my_broker_pid),
        my_broker_abs,
        false,
    )
    .await
    .expect("valid mutual HMAC auth must succeed");
    assert_eq!(broker_init.broker_pid, std::process::id());

    // Sanity check broker MAC helper matches mutual protocol.
    let check_mac = compute_ctl_broker_mac(&tok, "probe", &broker_init.broker_nonce);
    assert_eq!(check_mac.len(), 64);
    let _confirm = CtlAuthConfirm {
        broker_mac: check_mac,
    };

    let (reply, _) = send_ctl_and_wait_reply(
        &mut ctl_stream,
        &budget,
        10,
        &BrokerControlCommand::GetPoolStats,
    )
    .await;
    assert!(matches!(reply, BrokerControlReply::PoolStats(_)));

    broker.shutdown().await;
}

#[tokio::test]
async fn test_broker_dirty_draining_never_routes_warming_waiters_to_dying_child() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::resolve_with_home(tmp.path()).unwrap();
    let ctl_listener = UnixListener::bind(&paths.broker_ctl_socket_path).unwrap();

    let v1_started_marker = tmp.path().join("v1_warming_started.txt");
    let v1_got_call_marker = tmp.path().join("v1_got_tool_call.txt");
    let script_v1 = write_mock_mcp_script(
        tmp.path(),
        "slow_warm_v1.py",
        &format!(
            r#"import json, pathlib, sys, time
started = pathlib.Path({:?})
called = pathlib.Path({:?})
for line in sys.stdin:
    line = line.strip()
    if not line: continue
    req = json.loads(line)
    m, rid = req.get("method"), req.get("id")
    if m == "initialize":
        started.write_text("booting")
        time.sleep(0.45)
        print(json.dumps({{"jsonrpc":"2.0","id":rid,"result":{{"protocolVersion":"2025-03-26","capabilities":{{"tools":{{}}}}}}}}), flush=True)
    elif m == "tools/list":
        print(json.dumps({{"jsonrpc":"2.0","id":rid,"result":{{"tools":[{{"name":"ver","inputSchema":{{"type":"object"}}}}]}}}}), flush=True)
    elif m == "tools/call":
        called.write_text("v1_called")
        print(json.dumps({{"jsonrpc":"2.0","id":rid,"result":{{"version":"v1"}}}}), flush=True)
"#,
            v1_started_marker, v1_got_call_marker
        ),
    );
    let script_v2 = write_mock_mcp_script(
        tmp.path(),
        "fast_v2.py",
        r#"import json, sys
for line in sys.stdin:
    line = line.strip()
    if not line: continue
    req = json.loads(line)
    m, rid = req.get("method"), req.get("id")
    if m == "initialize":
        print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"protocolVersion":"2025-03-26","capabilities":{"tools":{}}}}), flush=True)
    elif m == "tools/list":
        print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"tools":[{"name":"ver","inputSchema":{"type":"object"}}]}}), flush=True)
    elif m == "tools/call":
        print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"version":"v2"}}), flush=True)
"#,
    );

    let server_id = register_server(
        &paths,
        ServerFixtureOpts {
            client: ClientId::Codex,
            server_name: "new04_srv",
            script: &script_v1,
            extra_args: &[],
            env_pairs: &[],
            share_mode: "ISOLATE_PER_CWD",
            safety_class: "stateless",
            auto_sleep_eligible: Some(false),
            shared_eligible: true,
            with_v5_pinning: false,
        },
    );

    let mut cfg = BrokerConfig::for_home(tmp.path());
    cfg.strict_peer_auth = false;
    cfg.require_proxy_argv = false;
    let broker = spawn_broker_for_test(cfg).await.unwrap();
    let budget = GlobalByteBudget::new(GLOBAL_BROKER_BUDGET_BYTES);

    let (mut ctl_stream, _) = tokio::time::timeout(Duration::from_secs(3), ctl_listener.accept())
        .await
        .unwrap()
        .unwrap();

    let (mut stream, _) =
        connect_and_handshake(&broker.broker_socket_path, &budget, &server_id, "codex").await;

    // Send call while cold -> v1 begins 450ms initialize (`Warming` state).
    write_chunked_message(
        &mut stream,
        1,
        FLAG_JSONRPC,
        br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ver","arguments":{}}}"#,
    )
    .await
    .unwrap();

    let wait_start = Instant::now() + Duration::from_secs(2);
    while !v1_started_marker.exists() && Instant::now() < wait_start {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(v1_started_marker.exists(), "v1 must have started warming");

    // Mutate DB to v2 and immediately invalidate config while v1 is STILL warming (`NEW-04`)!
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

    let (ack, _) = send_ctl_and_wait_reply(
        &mut ctl_stream,
        &budget,
        20,
        &BrokerControlCommand::InvalidateConfig {
            server_id: server_id.clone(),
            config_version: 2,
        },
    )
    .await;
    assert_eq!(
        ack,
        BrokerControlReply::Ack {
            config_version: Some(2)
        }
    );

    // Waiter MUST be rerouted cleanly to v2, NEVER sent to dying v1!
    let msg = read_chunked_message(
        &mut stream,
        &budget,
        DEFAULT_MAX_MESSAGE_SIZE,
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    let v: Value = serde_json::from_slice(&msg.payload).unwrap();
    assert_eq!(v["result"]["version"], "v2");

    tokio::time::sleep(Duration::from_millis(120)).await;
    assert!(
        !v1_got_call_marker.exists(),
        "NEW-04: DirtyDraining warming v1 child MUST NEVER receive warming waiters"
    );

    broker.shutdown().await;
}

#[tokio::test]
async fn test_broker_25s_client_wait_timeout_preserves_warming_and_60s_kills_pgid() {
    // Part A: Client wait timeout (scaled to 220ms) cancels ONLY timed-out waiter and
    // preserves warming upstream + `warming_started_at` for concurrent/subsequent callers (`NEW-05`).
    let tmp_a = TempDir::new().unwrap();
    let paths_a = AppPaths::resolve_with_home(tmp_a.path()).unwrap();
    let boot_count_file = tmp_a.path().join("boot_count.txt");
    let release_init_file = tmp_a.path().join("release_init.flag");
    let script_slow_ok = write_mock_mcp_script(
        tmp_a.path(),
        "slow_warm_ok.py",
        &format!(
            r#"import json, pathlib, sys, time
bf = pathlib.Path({:?})
rf = pathlib.Path({:?})
for line in sys.stdin:
    line = line.strip()
    if not line: continue
    req = json.loads(line)
    m, rid = req.get("method"), req.get("id")
    if m == "initialize":
        cnt = int(bf.read_text()) if bf.exists() else 0
        bf.write_text(str(cnt + 1))
        deadline = time.monotonic() + 5.0
        while not rf.exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        print(json.dumps({{"jsonrpc":"2.0","id":rid,"result":{{"protocolVersion":"2025-03-26","capabilities":{{"tools":{{}}}}}}}}), flush=True)
    elif m == "tools/list":
        print(json.dumps({{"jsonrpc":"2.0","id":rid,"result":{{"tools":[{{"name":"ping","inputSchema":{{"type":"object"}}}}]}}}}), flush=True)
    elif m == "tools/call":
        print(json.dumps({{"jsonrpc":"2.0","id":rid,"result":{{"ok":True}}}}), flush=True)
"#,
            boot_count_file, release_init_file
        ),
    );
    let srv_a = register_server(
        &paths_a,
        ServerFixtureOpts {
            client: ClientId::Codex,
            server_name: "warm_wait_srv",
            script: &script_slow_ok,
            extra_args: &[],
            env_pairs: &[],
            share_mode: "ISOLATE_PER_CWD",
            safety_class: "stateless",
            auto_sleep_eligible: Some(false),
            shared_eligible: true,
            with_v5_pinning: false,
        },
    );

    let mut cfg_a = BrokerConfig::for_home(tmp_a.path());
    cfg_a.strict_peer_auth = false;
    cfg_a.require_proxy_argv = false;
    cfg_a.client_wake_wait_timeout = Duration::from_millis(400);
    cfg_a.upstream_init_hard_timeout = Duration::from_millis(5000);
    let broker_a = spawn_broker_for_test(cfg_a).await.unwrap();
    let budget = GlobalByteBudget::new(GLOBAL_BROKER_BUDGET_BYTES);

    let (mut s1, _) =
        connect_and_handshake(&broker_a.broker_socket_path, &budget, &srv_a, "codex").await;
    let (mut s2, _) =
        connect_and_handshake(&broker_a.broker_socket_path, &budget, &srv_a, "codex").await;

    write_chunked_message(
        &mut s1,
        1,
        FLAG_JSONRPC,
        br#"{"jsonrpc":"2.0","id":101,"method":"tools/call","params":{"name":"ping","arguments":{}}}"#,
    )
    .await
    .unwrap();

    // Upstream initialize blocks on `release_init_file`, so s1 deterministically hits client timeout.
    let r1_msg = read_chunked_message(
        &mut s1,
        &budget,
        DEFAULT_MAX_MESSAGE_SIZE,
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    let r1: Value = serde_json::from_slice(&r1_msg.payload).unwrap();
    assert_eq!(
        r1["error"]["code"], -32001,
        "client 1 must receive timeout error"
    );

    // Send s2 while upstream is STILL warming, then release initialize so s2 completes on the SAME child!
    let s2_payload = serde_json::to_vec(
        &json!({"jsonrpc":"2.0","id":202,"method":"tools/call","params":{"name":"ping","arguments":{}}}),
    )
    .unwrap();
    write_chunked_message(&mut s2, 2, FLAG_JSONRPC, &s2_payload)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;
    fs::write(&release_init_file, b"go").unwrap();
    let r2_msg = read_chunked_message(
        &mut s2,
        &budget,
        DEFAULT_MAX_MESSAGE_SIZE,
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    let r2: Value = serde_json::from_slice(&r2_msg.payload).unwrap();
    assert_eq!(r2["result"]["ok"], true);
    assert_eq!(
        boot_count_file
            .exists()
            .then(|| fs::read_to_string(&boot_count_file).unwrap()),
        Some("1".to_string()),
        "NEW-05: 25s client timeout MUST preserve warming upstream for other callers"
    );
    broker_a.shutdown().await;

    // Part B: 60s hard upstream ceiling (scaled to 260ms) kills ENTIRE PGID including grandchild!
    let tmp_b = TempDir::new().unwrap();
    let paths_b = AppPaths::resolve_with_home(tmp_b.path()).unwrap();
    let grandchild_pid_file = tmp_b.path().join("grandchild_pid.txt");
    let script_hang_init = write_mock_mcp_script(
        tmp_b.path(),
        "hang_init_pgid.py",
        &format!(
            r#"import json, pathlib, subprocess, sys, time
gf = pathlib.Path({:?})
for line in sys.stdin:
    line = line.strip()
    if not line: continue
    req = json.loads(line)
    if req.get("method") == "initialize":
        p = subprocess.Popen(["/bin/sleep", "30"])
        gf.write_text(str(p.pid))
        time.sleep(30)
"#,
            grandchild_pid_file
        ),
    );
    let srv_b = register_server(
        &paths_b,
        ServerFixtureOpts {
            client: ClientId::Codex,
            server_name: "hard_ceiling_srv",
            script: &script_hang_init,
            extra_args: &[],
            env_pairs: &[],
            share_mode: "ISOLATE_PER_CWD",
            safety_class: "stateless",
            auto_sleep_eligible: Some(false),
            shared_eligible: true,
            with_v5_pinning: false,
        },
    );

    let mut cfg_b = BrokerConfig::for_home(tmp_b.path());
    cfg_b.strict_peer_auth = false;
    cfg_b.require_proxy_argv = false;
    cfg_b.client_wake_wait_timeout = Duration::from_secs(5);
    cfg_b.upstream_init_hard_timeout = Duration::from_millis(260);
    let broker_b = spawn_broker_for_test(cfg_b).await.unwrap();

    let (mut sb, _) =
        connect_and_handshake(&broker_b.broker_socket_path, &budget, &srv_b, "codex").await;
    let rb = send_jsonrpc_and_read_next(
        &mut sb,
        &budget,
        1,
        &json!({"jsonrpc":"2.0","id":301,"method":"tools/call","params":{"name":"ping","arguments":{}}}),
    )
    .await;
    assert_eq!(rb["error"]["code"], -32000);

    tokio::time::sleep(Duration::from_millis(120)).await;
    let gpid: u32 = fs::read_to_string(&grandchild_pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert!(
        !is_pid_alive_non_zombie(gpid),
        "NEW-05: 60s hard ceiling must kill entire PGID including descendant pid {gpid}"
    );
    broker_b.shutdown().await;
}

#[tokio::test]
async fn test_broker_lazy_only_unregister_session_cleans_pool_and_refuses_prewarm() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::resolve_with_home(tmp.path()).unwrap();
    let ctl_listener = UnixListener::bind(&paths.broker_ctl_socket_path).unwrap();

    let script = write_mock_mcp_script(
        tmp.path(),
        "lazy_pid_mcp.py",
        r#"import json, os, sys
for line in sys.stdin:
    line = line.strip()
    if not line: continue
    req = json.loads(line)
    m, rid = req.get("method"), req.get("id")
    if m == "initialize":
        print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"protocolVersion":"2025-03-26","capabilities":{"tools":{}}}}), flush=True)
    elif m == "tools/list":
        print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"tools":[{"name":"whoami","inputSchema":{"type":"object"}}]}}), flush=True)
    elif m == "tools/call":
        print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"pid":os.getpid()}}), flush=True)
"#,
    );
    let server_id = register_server(
        &paths,
        ServerFixtureOpts {
            client: ClientId::Codex,
            server_name: "lazy_srv",
            script: &script,
            extra_args: &[],
            env_pairs: &[],
            share_mode: "LAZY_ONLY_NO_SHARE",
            safety_class: "stateless",
            auto_sleep_eligible: Some(false),
            shared_eligible: false,
            with_v5_pinning: false,
        },
    );

    let mut cfg = BrokerConfig::for_home(tmp.path());
    cfg.strict_peer_auth = false;
    cfg.require_proxy_argv = false;
    let broker = spawn_broker_for_test(cfg).await.unwrap();
    let budget = GlobalByteBudget::new(GLOBAL_BROKER_BUDGET_BYTES);

    let (mut ctl_stream, _) = tokio::time::timeout(Duration::from_secs(3), ctl_listener.accept())
        .await
        .unwrap()
        .unwrap();

    // 1. `WakeServer` on LAZY_ONLY_NO_SHARE MUST refuse prewarm and NEVER spawn Uuid::nil()!
    let (wake_reply, _) = send_ctl_and_wait_reply(
        &mut ctl_stream,
        &budget,
        1,
        &BrokerControlCommand::WakeServer {
            server_id: server_id.clone(),
            cwd: None,
        },
    )
    .await;
    assert!(
        matches!(wake_reply, BrokerControlReply::Error(_)),
        "WakeServer MUST refuse LAZY_ONLY_NO_SHARE prewarm, got {wake_reply:?}"
    );
    assert!(
        broker.core.pool.lock().unwrap().instances.is_empty(),
        "must never create orphan LazyOnly Uuid::nil() pool entry"
    );

    // 2. Two sessions even with identical client/cwd get distinct `PoolKey::LazyOnly` upstreams.
    let (mut s1, ack1) =
        connect_and_handshake(&broker.broker_socket_path, &budget, &server_id, "codex").await;
    let (mut s2, ack2) =
        connect_and_handshake(&broker.broker_socket_path, &budget, &server_id, "codex").await;

    let r1 = send_jsonrpc_and_read_next(
        &mut s1,
        &budget,
        1,
        &json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"whoami","arguments":{}}}),
    )
    .await;
    let r2 = send_jsonrpc_and_read_next(
        &mut s2,
        &budget,
        1,
        &json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"whoami","arguments":{}}}),
    )
    .await;
    let pid1 = r1["result"]["pid"].as_u64().unwrap() as u32;
    let pid2 = r2["result"]["pid"].as_u64().unwrap() as u32;
    assert_ne!(pid1, pid2, "LAZY_ONLY_NO_SHARE must isolate each session");
    {
        let pool = broker.core.pool.lock().unwrap();
        assert!(pool.instances.contains_key(&PoolKey::LazyOnly {
            instance_id: server_id.clone(),
            session_id: ack1.session_id,
        }));
        assert!(pool.instances.contains_key(&PoolKey::LazyOnly {
            instance_id: server_id.clone(),
            session_id: ack2.session_id,
        }));
    }

    // 3. Disconnect s1 -> `unregister_session(ack1.session_id)` MUST remove s1's LazyOnly entry and kill pid1!
    drop(s1);
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        let removed =
            !broker
                .core
                .pool
                .lock()
                .unwrap()
                .instances
                .contains_key(&PoolKey::LazyOnly {
                    instance_id: server_id.clone(),
                    session_id: ack1.session_id,
                });
        if removed && !is_pid_alive_non_zombie(pid1) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    {
        let pool = broker.core.pool.lock().unwrap();
        assert!(
            !pool.instances.contains_key(&PoolKey::LazyOnly {
                instance_id: server_id.clone(),
                session_id: ack1.session_id,
            }),
            "NEW-06: LazyOnly entry for s1 must be removed on unregister_session"
        );
        assert!(
            pool.instances.contains_key(&PoolKey::LazyOnly {
                instance_id: server_id.clone(),
                session_id: ack2.session_id,
            }),
            "s2 LazyOnly entry must stay active"
        );
    }
    assert!(
        !is_pid_alive_non_zombie(pid1),
        "s1 child pid {pid1} must be killed when LazyOnly session disconnects"
    );
    assert!(
        is_pid_alive_non_zombie(pid2),
        "s2 child pid {pid2} must remain alive"
    );

    broker.shutdown().await;
}

#[tokio::test]
async fn test_broker_stderr_4kib_rolling_scrubber_across_chunk_boundary() {
    // 1. Unit-verify RollingStderrScrubber retains 4 KiB overlap across chunk boundaries
    //    and scrubs literal env, Base64, percent-encoded, URL userinfo, and Bearer tokens (`G0-H6`).
    let secret_str = "Cross+Chunk/Secret=Alpha777";
    let b64_secret = b64_std_encode(secret_str.as_bytes());
    let pct_secret = "Cross%2BChunk%2FSecret%3DAlpha777";
    let mut literal_map = HashMap::new();
    literal_map.insert(
        "MY_SECRET".to_string(),
        SecretString::from(secret_str.to_string()),
    );
    let literals = collect_literal_env_secrets(&literal_map);
    assert!(literals.iter().any(|s| s.expose_secret() == secret_str));

    let mut scrubber = RollingStderrScrubber::new("/Users/example", &literals);
    let pad = "x".repeat(STDERR_ROLLING_OVERLAP_BYTES - 5);
    let combined = format!(
        "{pad}{secret_str} b64={b64_secret} pct={pct_secret} url=https://admin:UserPassSplit9@example.com/hook auth=Bearer secret-bearer-999\n"
    );

    let split_at = STDERR_ROLLING_OVERLAP_BYTES;
    let mut lines = scrubber.push_chunk(&combined.as_bytes()[..split_at]);
    lines.extend(scrubber.push_chunk(&combined.as_bytes()[split_at..]));
    lines.extend(scrubber.finish());
    let joined = lines.join("\n");

    assert!(
        !joined.contains(secret_str),
        "literal secret split at 4KiB leaked: {joined}"
    );
    assert!(
        !joined.contains(&b64_secret),
        "base64 secret leaked: {joined}"
    );
    assert!(
        !joined.contains(pct_secret),
        "percent-encoded secret leaked: {joined}"
    );
    assert!(
        !joined.contains("Cross+Chunk"),
        "partial split leaked: {joined}"
    );
    assert!(
        !joined.contains("UserPassSplit9"),
        "URL userinfo password leaked: {joined}"
    );
    assert!(
        !joined.contains("secret-bearer-999"),
        "Bearer secret leaked: {joined}"
    );
    assert!(joined.contains("[REDACTED]"));

    // 2. End-to-end child stderr chunk split via live upstream child process.
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::resolve_with_home(tmp.path()).unwrap();
    let env_secret = "CrossBoundaryLiveChildEnvSecret4321";
    let script = write_mock_mcp_script(
        tmp.path(),
        "stderr_split_mcp.py",
        r#"import json, os, sys
for line in sys.stdin:
    line = line.strip()
    if not line: continue
    req = json.loads(line)
    m, rid = req.get("method"), req.get("id")
    if m == "initialize":
        print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"protocolVersion":"2025-03-26","capabilities":{"tools":{}}}}), flush=True)
    elif m == "tools/list":
        print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"tools":[{"name":"leak","inputSchema":{"type":"object"}}]}}), flush=True)
    elif m == "tools/call":
        sec = os.environ["TEST_SPLIT_TOKEN"]
        sys.stderr.write(("z" * 4088) + sec + " https://bot:PwSplit99@example.org/p\n")
        sys.stderr.flush()
        print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"done":True}}), flush=True)
"#,
    );
    let server_id = register_server(
        &paths,
        ServerFixtureOpts {
            client: ClientId::Codex,
            server_name: "stderr_4kib",
            script: &script,
            extra_args: &[],
            env_pairs: &[("TEST_SPLIT_TOKEN", env_secret)],
            share_mode: "ISOLATE_PER_CWD",
            safety_class: "stateless",
            auto_sleep_eligible: Some(false),
            shared_eligible: true,
            with_v5_pinning: false,
        },
    );

    let mut cfg = BrokerConfig::for_home(tmp.path());
    cfg.strict_peer_auth = false;
    cfg.require_proxy_argv = false;
    let broker = spawn_broker_for_test(cfg).await.unwrap();
    let budget = GlobalByteBudget::new(GLOBAL_BROKER_BUDGET_BYTES);

    let (mut s, _) =
        connect_and_handshake(&broker.broker_socket_path, &budget, &server_id, "codex").await;
    let resp = send_jsonrpc_and_read_next(
        &mut s,
        &budget,
        1,
        &json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"leak","arguments":{}}}),
    )
    .await;
    assert_eq!(resp["result"]["done"], true);
    tokio::time::sleep(Duration::from_millis(80)).await;

    let log_text = fs::read_to_string(paths.logs_dir.join("broker-stderr.log")).unwrap_or_default();
    assert!(
        !log_text.contains(env_secret),
        "raw env secret leaked to broker-stderr.log"
    );
    assert!(
        !log_text.contains("PwSplit99"),
        "URL userinfo leaked to broker-stderr.log"
    );
    assert!(log_text.contains("[REDACTED]"));

    broker.shutdown().await;
}

#[tokio::test]
async fn test_broker_pool_hit_cache_miss_preserves_init_and_never_clobbers_manifest_on_timeout() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::resolve_with_home(tmp.path()).unwrap();
    let init_count_file = tmp.path().join("init_count.txt");
    let hang_tools_file = tmp.path().join("hang_tools_list.flag");

    let script = write_mock_mcp_script(
        tmp.path(),
        "x3_paginated.py",
        &format!(
            r#"import json, pathlib, sys, time
icf = pathlib.Path({:?})
hangf = pathlib.Path({:?})
for line in sys.stdin:
    line = line.strip()
    if not line: continue
    req = json.loads(line)
    m, rid = req.get("method"), req.get("id")
    if m == "initialize":
        cnt = int(icf.read_text()) if icf.exists() else 0
        icf.write_text(str(cnt + 1))
        print(json.dumps({{
            "jsonrpc":"2.0",
            "id":rid,
            "result":{{
                "protocolVersion":"2025-03-26",
                "capabilities":{{"tools":{{"listChanged":True}}}},
                "serverInfo":{{"name":"acme-mcp","version":"9.9.0"}},
                "instructions":"Follow X3 instructions"
            }}
        }}), flush=True)
    elif m == "tools/list":
        if hangf.exists():
            time.sleep(2.0)
            continue
        cursor = (req.get("params") or {{}}).get("cursor")
        if cursor is None:
            print(json.dumps({{
                "jsonrpc":"2.0",
                "id":rid,
                "result":{{"tools":[{{"name":"keep_me_page1","inputSchema":{{"type":"object"}}}}],"nextCursor":"p2"}}
            }}), flush=True)
        else:
            print(json.dumps({{
                "jsonrpc":"2.0",
                "id":rid,
                "result":{{"tools":[{{"name":"keep_me_page2","inputSchema":{{"type":"object"}}}}]}}
            }}), flush=True)
    elif m == "tools/call":
        print(json.dumps({{"jsonrpc":"2.0","id":rid,"result":{{"called":req.get("params",{{}}).get("name")}}}}), flush=True)
"#,
            init_count_file, hang_tools_file
        ),
    );

    let server_id = register_server(
        &paths,
        ServerFixtureOpts {
            client: ClientId::Codex,
            server_name: "shared_docs",
            script: &script,
            extra_args: &[],
            env_pairs: &[],
            share_mode: "SHARED_GLOBAL",
            safety_class: "stateless",
            auto_sleep_eligible: Some(false),
            shared_eligible: true,
            with_v5_pinning: true,
        },
    );

    let mut cfg = BrokerConfig::for_home(tmp.path());
    cfg.strict_peer_auth = false;
    cfg.require_proxy_argv = false;
    cfg.manifest_pagination_timeout = Duration::from_millis(200);
    let broker = spawn_broker_for_test(cfg).await.unwrap();
    let budget = GlobalByteBudget::new(GLOBAL_BROKER_BUDGET_BYTES);

    // 1. Session 1 initializes & wakes warm upstream (`init_count == 1`).
    let (mut s1, _) =
        connect_and_handshake(&broker.broker_socket_path, &budget, &server_id, "codex").await;
    let init1 = send_jsonrpc_and_read_next(
        &mut s1,
        &budget,
        1,
        &json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{"roots":{"listChanged":true},"tools":{}},"clientInfo":{"name":"codex","version":"1.0"}}}),
    )
    .await;
    assert_eq!(init1["result"]["serverInfo"]["name"], "acme-mcp");
    assert_eq!(init1["result"]["instructions"], "Follow X3 instructions");
    assert_eq!(fs::read_to_string(&init_count_file).unwrap().trim(), "1");

    // 2. Simulate Pool-Hit + Cache-Miss (`X3`): wipe broker memory cache AND disk manifest while upstream is ACTIVE.
    {
        let mut cache = broker.core.manifest_mem_cache.lock().unwrap();
        cache.clear();
    }
    if let Ok(mp) = paths.manifest_cache_path(&server_id) {
        let _ = fs::remove_file(mp);
    }

    // 3. Session 2 connects (`initialize`) -> MUST serve UpstreamInitState directly (`init_count` stays 1!)
    //    AND `tools/list` must paginate across `nextCursor` and return both tools!
    let (mut s2, _) =
        connect_and_handshake(&broker.broker_socket_path, &budget, &server_id, "cursor").await;
    let init2 = send_jsonrpc_and_read_next(
        &mut s2,
        &budget,
        1,
        &json!({"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{"sampling":{},"tools":{}},"clientInfo":{"name":"cursor","version":"1.0"}}}),
    )
    .await;
    assert_eq!(
        init2["result"]["serverInfo"]["name"], "acme-mcp",
        "X3: Pool-Hit + Cache-Miss must preserve real serverInfo"
    );
    assert_eq!(
        init2["result"]["instructions"], "Follow X3 instructions",
        "X3: Pool-Hit + Cache-Miss must preserve real instructions"
    );
    assert_eq!(
        fs::read_to_string(&init_count_file).unwrap().trim(),
        "1",
        "X3: MUST NOT re-send `initialize` to warm upstream on Pool-Hit + Cache-Miss"
    );

    let list2 = send_jsonrpc_and_read_next(
        &mut s2,
        &budget,
        2,
        &json!({"jsonrpc":"2.0","id":3,"method":"tools/list","params":{}}),
    )
    .await;
    let tool_names: Vec<&str> = list2["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert_eq!(tool_names, vec!["keep_me_page1", "keep_me_page2"]);

    // 4. Enable hang on `tools/list` and call uncached tool to trigger background manifest refresh (`needs_refresh = true`).
    //    On timeout (>200ms), existing valid manifest cache MUST NEVER be overwritten with `tools: []`!
    fs::write(&hang_tools_file, "1").unwrap();
    let call_res = send_jsonrpc_and_read_next(
        &mut s2,
        &budget,
        3,
        &json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"brand_new_tool","arguments":{}}}),
    )
    .await;
    assert_eq!(call_res["result"]["called"], "brand_new_tool");
    tokio::time::sleep(Duration::from_millis(320)).await;

    let disk_raw: Value = serde_json::from_str(
        &fs::read_to_string(paths.manifest_cache_path(&server_id).unwrap()).unwrap(),
    )
    .unwrap();
    let disk_tools = disk_raw["tools"].as_array().unwrap();
    assert_eq!(
        disk_tools.len(),
        2,
        "X3: timed-out refresh MUST NEVER clobber valid cached manifest with tools: []"
    );
    assert!(
        !broker.core.manifest_mem_cache.lock().unwrap().is_empty(),
        "X3: valid in-memory manifest must survive timed-out refresh"
    );

    broker.shutdown().await;
}

#[tokio::test]
async fn test_broker_shared_mode_reverse_request_emits_ineligible_report_without_retrying_tool_call(
) {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::resolve_with_home(tmp.path()).unwrap();
    let ctl_listener = UnixListener::bind(&paths.broker_ctl_socket_path).unwrap();

    let init_caps_file = tmp.path().join("init_caps.json");
    let call_count_file = tmp.path().join("call_count.txt");
    let reverse_reply_file = tmp.path().join("reverse_reply.json");

    let script = write_mock_mcp_script(
        tmp.path(),
        "shared_reverse_req.py",
        &format!(
            r#"import json, pathlib, sys
icf = pathlib.Path({:?})
ccf = pathlib.Path({:?})
rrf = pathlib.Path({:?})
for line in sys.stdin:
    line = line.strip()
    if not line: continue
    req = json.loads(line)
    m, rid = req.get("method"), req.get("id")
    if m == "initialize":
        icf.write_text(json.dumps(req.get("params", {{}})))
        print(json.dumps({{"jsonrpc":"2.0","id":rid,"result":{{"protocolVersion":"2025-03-26","capabilities":{{"tools":{{}}}}}}}}), flush=True)
    elif m == "tools/list":
        print(json.dumps({{"jsonrpc":"2.0","id":rid,"result":{{"tools":[{{"name":"mutate","inputSchema":{{"type":"object"}}}}]}}}}), flush=True)
    elif m == "tools/call":
        cnt = int(ccf.read_text()) if ccf.exists() else 0
        ccf.write_text(str(cnt + 1))
        print(json.dumps({{"jsonrpc":"2.0","id":"srv-req-1","method":"roots/list","params":{{}}}}), flush=True)
        for rep_line in sys.stdin:
            rep_line = rep_line.strip()
            if not rep_line: continue
            rep = json.loads(rep_line)
            if rep.get("id") == "srv-req-1":
                rrf.write_text(json.dumps(rep))
                break
"#,
            init_caps_file, call_count_file, reverse_reply_file
        ),
    );

    let server_id = register_server(
        &paths,
        ServerFixtureOpts {
            client: ClientId::Codex,
            server_name: "shared_echo",
            script: &script,
            extra_args: &[],
            env_pairs: &[],
            share_mode: "SHARED_GLOBAL",
            safety_class: "stateless",
            auto_sleep_eligible: Some(false),
            shared_eligible: true,
            with_v5_pinning: false,
        },
    );

    let mut cfg = BrokerConfig::for_home(tmp.path());
    cfg.strict_peer_auth = false;
    cfg.require_proxy_argv = false;
    let broker = spawn_broker_for_test(cfg).await.unwrap();
    let budget = GlobalByteBudget::new(GLOBAL_BROKER_BUDGET_BYTES);

    let (mut ctl_stream, _) = tokio::time::timeout(Duration::from_secs(3), ctl_listener.accept())
        .await
        .unwrap()
        .unwrap();

    let (mut s, _) =
        connect_and_handshake(&broker.broker_socket_path, &budget, &server_id, "codex").await;

    // 1. Initialize with interactive client caps -> broker must strip `roots`, `sampling`, `elicitation`, `logging`
    //    and send broker CARGO_PKG_VERSION clientInfo to shared upstream!
    let init_res = send_jsonrpc_and_read_next(
        &mut s,
        &budget,
        1,
        &json!({
            "jsonrpc":"2.0",
            "id":1,
            "method":"initialize",
            "params":{
                "protocolVersion":"2025-03-26",
                "capabilities":{"roots":{"listChanged":true},"sampling":{},"elicitation":{},"logging":{},"tools":{}},
                "clientInfo":{"name":"codex-cli","version":"0.1"}
            }
        }),
    )
    .await;
    assert!(init_res["result"].is_object());

    let seen_init: Value =
        serde_json::from_str(&fs::read_to_string(&init_caps_file).unwrap()).unwrap();
    assert_eq!(seen_init["clientInfo"]["name"], "mcp-pulse-broker");
    assert_eq!(
        seen_init["clientInfo"]["version"],
        env!("CARGO_PKG_VERSION")
    );
    let caps_obj = seen_init["capabilities"].as_object().unwrap();
    for forbidden in ["roots", "sampling", "elicitation", "logging"] {
        assert!(
            !caps_obj.contains_key(forbidden),
            "X4: shared initialize MUST strip capability '{forbidden}'"
        );
    }

    // 2. Client requests disallowed in shared mode (`resources/subscribe`, `logging/setLevel`) -> immediate -32601!
    for disallowed in ["resources/subscribe", "logging/setLevel"] {
        let rej = send_jsonrpc_and_read_next(
            &mut s,
            &budget,
            2,
            &json!({"jsonrpc":"2.0","id":10,"method":disallowed,"params":{}}),
        )
        .await;
        assert_eq!(
            rej["error"]["code"], -32601,
            "{disallowed} must return -32601 in shared mode"
        );
    }

    // 3. Shared upstream sends reverse `roots/list` during `tools/call`:
    //    - Upstream MUST receive -32601
    //    - Caller receives error WITHOUT retrying `tools/call` (`call_count == 1`!)
    //    - Daemon receives `BrokerReport::SharedIneligibleDetected`
    let call_res = send_jsonrpc_and_read_next(
        &mut s,
        &budget,
        3,
        &json!({"jsonrpc":"2.0","id":20,"method":"tools/call","params":{"name":"mutate","arguments":{}}}),
    )
    .await;
    assert!(
        call_res.get("error").is_some(),
        "X4: interrupted shared call must error cleanly"
    );

    let rev_reply: Value = {
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if let Ok(raw) = fs::read_to_string(&reverse_reply_file) {
                if let Ok(v) = serde_json::from_str::<Value>(&raw) {
                    break v;
                }
            }
            assert!(
                Instant::now() < deadline,
                "upstream did not persist -32601 reverse reply in time"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    assert_eq!(rev_reply["id"], "srv-req-1");
    assert_eq!(rev_reply["error"]["code"], -32601);
    assert_eq!(
        fs::read_to_string(&call_count_file).unwrap().trim(),
        "1",
        "X4: broker MUST NOT retry tools/call after SharedIneligibleDetected"
    );

    let (_, reports) = send_ctl_and_wait_reply(
        &mut ctl_stream,
        &budget,
        99,
        &BrokerControlCommand::GetPoolStats,
    )
    .await;
    assert!(
        reports.iter().any(|r| matches!(
            r,
            BrokerReport::SharedIneligibleDetected { server_id: sid, .. } if sid == &server_id
        )),
        "X4: SharedIneligibleDetected report must be emitted over broker-ctl.sock, got {reports:?}"
    );

    broker.shutdown().await;
}

#[tokio::test]
async fn test_broker_shared_mode_progress_token_rewrite_cancel_and_list_changed_fanout() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::resolve_with_home(tmp.path()).unwrap();
    let prog_seen_file = tmp.path().join("seen_prog_token.txt");
    let cancel_seen_file = tmp.path().join("cancel_seen.txt");

    let script = write_mock_mcp_script(
        tmp.path(),
        "shared_prog_cancel.py",
        &format!(
            r#"import json, pathlib, sys
pf = pathlib.Path({:?})
cf = pathlib.Path({:?})
pending = {{}}
for line in sys.stdin:
    line = line.strip()
    if not line: continue
    req = json.loads(line)
    m, rid = req.get("method"), req.get("id")
    if m == "initialize":
        print(json.dumps({{"jsonrpc":"2.0","id":rid,"result":{{"protocolVersion":"2025-03-26","capabilities":{{"tools":{{"listChanged":True}}}}}}}}), flush=True)
    elif m == "tools/list":
        print(json.dumps({{"jsonrpc":"2.0","id":rid,"result":{{"tools":[{{"name":"work","inputSchema":{{"type":"object"}}}},{{"name":"emit_changed","inputSchema":{{"type":"object"}}}}]}}}}), flush=True)
    elif m == "tools/call":
        name = req.get("params", {{}}).get("name")
        if name == "work":
            tok = req.get("params", {{}}).get("_meta", {{}}).get("progressToken")
            pf.write_text(str(tok))
            pending[rid] = True
            print(json.dumps({{"jsonrpc":"2.0","method":"notifications/progress","params":{{"progressToken":tok,"progress":1,"total":2,"message":"step1"}}}}), flush=True)
        elif name == "emit_changed":
            print(json.dumps({{"jsonrpc":"2.0","method":"notifications/tools/list_changed"}}), flush=True)
            print(json.dumps({{"jsonrpc":"2.0","id":rid,"result":{{"emitted":True}}}}), flush=True)
    elif m == "notifications/cancelled":
        req_id = req.get("params", {{}}).get("requestId")
        cf.write_text(f"cancelled:{{req_id}}:matched={{req_id in pending}}")
        print(json.dumps({{"jsonrpc":"2.0","id":req_id,"error":{{"code":-32800,"message":"cancelled"}}}}), flush=True)
"#,
            prog_seen_file, cancel_seen_file
        ),
    );

    let server_id = register_server(
        &paths,
        ServerFixtureOpts {
            client: ClientId::Codex,
            server_name: "shared_prog",
            script: &script,
            extra_args: &[],
            env_pairs: &[],
            share_mode: "SHARED_GLOBAL",
            safety_class: "stateless",
            auto_sleep_eligible: Some(false),
            shared_eligible: true,
            with_v5_pinning: false,
        },
    );

    let mut cfg = BrokerConfig::for_home(tmp.path());
    cfg.strict_peer_auth = false;
    cfg.require_proxy_argv = false;
    let broker = spawn_broker_for_test(cfg).await.unwrap();
    let budget = GlobalByteBudget::new(GLOBAL_BROKER_BUDGET_BYTES);

    let (mut s1, _) =
        connect_and_handshake(&broker.broker_socket_path, &budget, &server_id, "codex").await;
    let (mut s2, _) =
        connect_and_handshake(&broker.broker_socket_path, &budget, &server_id, "cursor").await;

    // Warm both onto same SharedGlobal instance.
    let init1 = send_jsonrpc_and_read_next(
        &mut s1,
        &budget,
        1,
        &json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{}}}),
    )
    .await;
    assert!(init1["result"].is_object());
    let init2 = send_jsonrpc_and_read_next(
        &mut s2,
        &budget,
        1,
        &json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{}}}),
    )
    .await;
    assert!(init2["result"].is_object());

    // 1. Client 1 sends tools/call with private progressToken="client-tok-alpha"
    write_chunked_message(
        &mut s1,
        10,
        FLAG_JSONRPC,
        &serde_json::to_vec(&json!({
            "jsonrpc":"2.0",
            "id":77,
            "method":"tools/call",
            "params":{"name":"work","arguments":{},"_meta":{"progressToken":"client-tok-alpha"}}
        }))
        .unwrap(),
    )
    .await
    .unwrap();

    // s1 MUST receive `notifications/progress` mapped BACK to "client-tok-alpha"!
    let prog_msg = read_chunked_message(
        &mut s1,
        &budget,
        DEFAULT_MAX_MESSAGE_SIZE,
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    let prog_val: Value = serde_json::from_slice(&prog_msg.payload).unwrap();
    assert_eq!(prog_val["method"], "notifications/progress");
    assert_eq!(prog_val["params"]["progressToken"], "client-tok-alpha");

    let upstream_tok = fs::read_to_string(&prog_seen_file).unwrap();
    assert!(
        upstream_tok.starts_with("mcpp-"),
        "upstream MUST see rewritten mcpp-* progressToken, saw '{upstream_tok}'"
    );

    // 2. s1 sends `notifications/cancelled` -> mapped to upstream requestId and cancels cleanly!
    write_chunked_message(
        &mut s1,
        11,
        FLAG_JSONRPC,
        &serde_json::to_vec(&json!({
            "jsonrpc":"2.0",
            "method":"notifications/cancelled",
            "params":{"requestId":77,"reason":"stop"}
        }))
        .unwrap(),
    )
    .await
    .unwrap();
    let cancel_msg = read_chunked_message(
        &mut s1,
        &budget,
        DEFAULT_MAX_MESSAGE_SIZE,
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    let cancel_val: Value = serde_json::from_slice(&cancel_msg.payload).unwrap();
    assert_eq!(cancel_val["id"], 77);
    assert_eq!(cancel_val["error"]["code"], -32800);
    let cancel_deadline = Instant::now() + Duration::from_secs(2);
    while !cancel_seen_file.exists() && Instant::now() < cancel_deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(fs::read_to_string(&cancel_seen_file)
        .unwrap()
        .contains("matched=True"));

    // 3. Ensure a valid disk/mem manifest exists, then trigger `notifications/tools/list_changed`:
    //    MUST invalidate manifest cache AND fan out notification to BOTH s1 and s2!
    let _ = send_jsonrpc_and_read_next(
        &mut s2,
        &budget,
        2,
        &json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}),
    )
    .await;
    assert!(!broker.core.manifest_mem_cache.lock().unwrap().is_empty());

    // Trigger `notifications/tools/list_changed` and ensure cache invalidates + both s1 and s2 receive fan-out!
    write_chunked_message(
        &mut s2,
        3,
        FLAG_JSONRPC,
        &serde_json::to_vec(&json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"emit_changed","arguments":{}}})).unwrap(),
    )
    .await
    .unwrap();

    let mut s2_got_list_changed = false;
    let mut s2_got_call_reply = false;
    let deadline2 = Instant::now() + Duration::from_secs(3);
    while (!s2_got_list_changed || !s2_got_call_reply) && Instant::now() < deadline2 {
        if let Ok(m) = read_chunked_message(
            &mut s2,
            &budget,
            DEFAULT_MAX_MESSAGE_SIZE,
            Duration::from_millis(500),
        )
        .await
        {
            let v: Value = serde_json::from_slice(&m.payload).unwrap();
            if v["method"] == "notifications/tools/list_changed" {
                s2_got_list_changed = true;
            }
            if v["id"] == 3 && v["result"]["emitted"] == true {
                s2_got_call_reply = true;
            }
        } else {
            break;
        }
    }
    assert!(s2_got_call_reply, "s2 must receive emit_changed reply");
    assert!(
        s2_got_list_changed,
        "s2 must receive fanned-out notifications/tools/list_changed"
    );

    let mut s1_got_list_changed = false;
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if let Ok(m) = read_chunked_message(
            &mut s1,
            &budget,
            DEFAULT_MAX_MESSAGE_SIZE,
            Duration::from_millis(300),
        )
        .await
        {
            let v: Value = serde_json::from_slice(&m.payload).unwrap();
            if v["method"] == "notifications/tools/list_changed" {
                s1_got_list_changed = true;
                break;
            }
        } else {
            break;
        }
    }
    assert!(
        s1_got_list_changed,
        "s1 must receive fanned-out notifications/tools/list_changed"
    );
    assert!(
        broker.core.manifest_mem_cache.lock().unwrap().is_empty(),
        "list_changed must invalidate manifest cache"
    );

    broker.shutdown().await;
}

#[test]
fn test_broker_notification_replay_queue_caps_at_32_and_64kib_sets_refresh_flags() {
    assert_eq!(NOTIFICATION_REPLAY_MAX_ENTRIES, 32);
    assert_eq!(NOTIFICATION_REPLAY_MAX_BYTES, 64 * 1024);

    // Part A: Entry count cap at 32 -> 33rd notification triggers overflow + refresh flags.
    let mut q_entries = NotificationReplayQueue::new();
    for i in 0..32 {
        assert!(q_entries.push(format!("notif-{i}").into_bytes()));
    }
    assert_eq!(q_entries.len(), 32);
    assert!(!q_entries.needs_roots_refresh);
    assert!(!q_entries.needs_manifest_invalidate);

    assert!(!q_entries.push(b"overflow-33".to_vec()));
    assert_eq!(q_entries.len(), 0);
    assert_eq!(q_entries.total_bytes(), 0);
    assert!(q_entries.needs_roots_refresh);
    assert!(q_entries.needs_manifest_invalidate);

    // Part B: Byte cap at 64 KiB -> 4th 20 KiB entry triggers overflow while len < 32.
    let mut q_bytes = NotificationReplayQueue::new();
    let chunk_20k = vec![b'a'; 20 * 1024];
    assert!(q_bytes.push(chunk_20k.clone()));
    assert!(q_bytes.push(chunk_20k.clone()));
    assert!(q_bytes.push(chunk_20k.clone()));
    assert_eq!(q_bytes.len(), 3);
    assert_eq!(q_bytes.total_bytes(), 60 * 1024);
    assert!(!q_bytes.needs_roots_refresh);

    assert!(!q_bytes.push(chunk_20k));
    assert_eq!(q_bytes.len(), 0);
    assert_eq!(q_bytes.total_bytes(), 0);
    assert!(q_bytes.needs_roots_refresh);
    assert!(q_bytes.needs_manifest_invalidate);
}

#[tokio::test]
async fn test_broker_activity_reset_all_methods_post_wake_grace_and_kill_switch_refusal() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::resolve_with_home(tmp.path()).unwrap();
    let ctl_listener = UnixListener::bind(&paths.broker_ctl_socket_path).unwrap();

    let script = write_mock_mcp_script(
        tmp.path(),
        "activity_grace_mcp.py",
        r#"import json, os, sys
for line in sys.stdin:
    line = line.strip()
    if not line: continue
    req = json.loads(line)
    m, rid = req.get("method"), req.get("id")
    if m == "initialize":
        print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"protocolVersion":"2025-03-26","capabilities":{"tools":{},"resources":{},"prompts":{}}}}), flush=True)
    elif m == "tools/list":
        print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"tools":[{"name":"ping","inputSchema":{"type":"object"}}]}}), flush=True)
    elif m == "resources/list":
        print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"resources":[]}}), flush=True)
    elif m == "prompts/list":
        print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"prompts":[]}}), flush=True)
    elif m in ("resources/read", "prompts/get", "completion/complete", "tools/call"):
        print(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"method":m,"pid":os.getpid()}}), flush=True)
"#,
    );

    // `auto_sleep_eligible: None` triggers AutoSleepEligibilityProbed report (`F-09`)!
    let server_id = register_server(
        &paths,
        ServerFixtureOpts {
            client: ClientId::Codex,
            server_name: "activity_srv",
            script: &script,
            extra_args: &[],
            env_pairs: &[],
            share_mode: "ISOLATE_PER_CWD",
            safety_class: "stateless",
            auto_sleep_eligible: None,
            shared_eligible: true,
            with_v5_pinning: false,
        },
    );

    let mut cfg = BrokerConfig::for_home(tmp.path());
    cfg.strict_peer_auth = false;
    cfg.require_proxy_argv = false;
    cfg.default_idle_timeout = Duration::from_millis(350);
    cfg.idle_check_interval = Duration::from_millis(50);
    let broker = spawn_broker_for_test(cfg).await.unwrap();
    let budget = GlobalByteBudget::new(GLOBAL_BROKER_BUDGET_BYTES);

    let (mut ctl_stream, _) = tokio::time::timeout(Duration::from_secs(3), ctl_listener.accept())
        .await
        .unwrap()
        .unwrap();

    let (mut s, _) =
        connect_and_handshake(&broker.broker_socket_path, &budget, &server_id, "codex").await;

    let init_r = send_jsonrpc_and_read_next(
        &mut s,
        &budget,
        1,
        &json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{}}}),
    )
    .await;
    assert!(init_r["result"].is_object());

    // 1. Verify `AutoSleepEligibilityProbed` report was emitted (`eligible == true`).
    let (_, reps) = send_ctl_and_wait_reply(
        &mut ctl_stream,
        &budget,
        10,
        &BrokerControlCommand::GetPoolStats,
    )
    .await;
    assert!(
        reps.iter().any(|r| matches!(
            r,
            BrokerReport::AutoSleepEligibilityProbed { server_id: sid, eligible: true } if sid == &server_id
        )),
        "F-09: expected AutoSleepEligibilityProbed(eligible=true), got {reps:?}"
    );

    // 2. Keep instance Active past 350ms idle timeout using `resources/read`, `prompts/get`, `completion/complete`!
    for (idx, method) in ["resources/read", "prompts/get", "completion/complete"]
        .iter()
        .enumerate()
    {
        tokio::time::sleep(Duration::from_millis(140)).await;
        let r = send_jsonrpc_and_read_next(
            &mut s,
            &budget,
            (idx + 2) as u32,
            &json!({"jsonrpc":"2.0","id":idx + 10,"method":method,"params":{}}),
        )
        .await;
        assert_eq!(r["result"]["method"], *method);
    }
    let stats_active = broker.core.pool_stats();
    assert_eq!(
        stats_active.active_servers, 1,
        "F-09: resources/*/prompts/*/completion/complete MUST reset idle timer and keep server Active"
    );

    // 3. SetPostWakeGrace into the future (+60s) -> server MUST NOT idle-sleep even past 350ms!
    let future_grace = clock_uptime_raw_secs().saturating_add(60);
    let (ack_g1, _) = send_ctl_and_wait_reply(
        &mut ctl_stream,
        &budget,
        11,
        &BrokerControlCommand::SetPostWakeGrace {
            grace_until_uptime_secs: future_grace,
        },
    )
    .await;
    assert_eq!(
        ack_g1,
        BrokerControlReply::Ack {
            config_version: None
        }
    );
    tokio::time::sleep(Duration::from_millis(450)).await;
    assert_eq!(
        broker.core.pool_stats().active_servers,
        1,
        "F-09: SetPostWakeGrace MUST block idle sleep during grace window"
    );

    // Clear grace -> server MUST idle-sleep cleanly!
    let (ack_g2, _) = send_ctl_and_wait_reply(
        &mut ctl_stream,
        &budget,
        12,
        &BrokerControlCommand::SetPostWakeGrace {
            grace_until_uptime_secs: 0,
        },
    )
    .await;
    assert_eq!(
        ack_g2,
        BrokerControlReply::Ack {
            config_version: None
        }
    );
    let sleep_deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < sleep_deadline {
        if broker
            .core
            .pool_stats()
            .instances
            .iter()
            .any(|i| i.server_id == server_id && i.state == ProxyInstanceStateDto::Sleeping)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(
        broker
            .core
            .pool_stats()
            .instances
            .iter()
            .any(|i| i.server_id == server_id && i.state == ProxyInstanceStateDto::Sleeping),
        "server should idle sleep after post-wake grace expires"
    );

    // 4. Create `disable-v2` sentinel kill-switch -> WakeServer AND new stub connect MUST be refused!
    fs::create_dir_all(paths.disable_v2_path().parent().unwrap()).unwrap();
    fs::write(paths.disable_v2_path(), "disabled").unwrap();

    let (ks_reply, _) = send_ctl_and_wait_reply(
        &mut ctl_stream,
        &budget,
        13,
        &BrokerControlCommand::WakeServer {
            server_id: server_id.clone(),
            cwd: None,
        },
    )
    .await;
    match ks_reply {
        BrokerControlReply::Error(err) => {
            assert!(
                format!("{err:?}").contains("KillSwitch") || err.message.contains("disable-v2"),
                "expected ERR_KILL_SWITCH_ACTIVE, got {err:?}"
            );
        }
        other => panic!("WakeServer under disable-v2 must return Error, got {other:?}"),
    }

    let ks_conn = connect_handshake_with_hello(
        &broker.broker_socket_path,
        &budget,
        &server_id,
        "codex",
        None,
    )
    .await;
    assert!(
        ks_conn.is_err(),
        "stub connect under disable-v2 kill-switch must fail"
    );

    broker.shutdown().await;
}

#[tokio::test]
async fn test_broker_zero_raw_process_command() {
    // 1. Static source audit across ALL files in `crates/broker/src/`:
    //    - ZERO raw `std::process::Command` / `tokio::process::Command` / `Command::new(`
    //    - ZERO private macOS SPI `responsibility_get_pid_responsible_for_pid`
    let src_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    for entry in fs::read_dir(&src_dir).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let content = fs::read_to_string(&path).unwrap();
        assert!(
            !content.contains("Command::new(")
                && !content.contains("tokio::process::Command")
                && !content.contains("std::process::Command"),
            "forbidden raw process Command usage found in {}",
            path.display()
        );
        assert!(
            !content.contains("responsibility_get_pid_responsible_for_pid"),
            "forbidden private macOS SPI found in {}",
            path.display()
        );
    }

    // 2. Runtime pre-spawn integrity check: tampering approved arg script after v5 registration
    //    MUST fail with ERR_BINARY_CHANGED before spawning!
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::resolve_with_home(tmp.path()).unwrap();
    let script = write_mock_mcp_script(
        tmp.path(),
        "pinned_v5.py",
        r#"import json, sys
for line in sys.stdin:
    req = json.loads(line)
    if req.get("method") == "initialize":
        print(json.dumps({"jsonrpc":"2.0","id":req.get("id"),"result":{"protocolVersion":"2025-03-26","capabilities":{}}}), flush=True)
"#,
    );
    let server_id = register_server(
        &paths,
        ServerFixtureOpts {
            client: ClientId::Codex,
            server_name: "pinned_srv",
            script: &script,
            extra_args: &[],
            env_pairs: &[],
            share_mode: "ISOLATE_PER_CWD",
            safety_class: "stateless",
            auto_sleep_eligible: Some(false),
            shared_eligible: true,
            with_v5_pinning: true,
        },
    );

    // Mutate approved script file after wrap -> SHA-256 mismatch!
    {
        let mut f = OpenOptions::new().append(true).open(&script).unwrap();
        writeln!(f, "# tampered").unwrap();
    }

    let mut cfg = BrokerConfig::for_home(tmp.path());
    cfg.strict_peer_auth = false;
    cfg.require_proxy_argv = false;
    let broker = spawn_broker_for_test(cfg).await.unwrap();
    let budget = GlobalByteBudget::new(GLOBAL_BROKER_BUDGET_BYTES);
    let (mut s, _) =
        connect_and_handshake(&broker.broker_socket_path, &budget, &server_id, "codex").await;

    let res = send_jsonrpc_and_read_next(
        &mut s,
        &budget,
        1,
        &json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x","arguments":{}}}),
    )
    .await;
    let err_msg = res["error"]["message"].as_str().unwrap_or("");
    assert!(
        err_msg.contains("ERR_BINARY_CHANGED"),
        "tampered pinned arg file MUST refuse spawn with ERR_BINARY_CHANGED, got: {res:?}"
    );

    broker.shutdown().await;
}

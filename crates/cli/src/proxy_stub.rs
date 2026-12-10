use std::collections::VecDeque;
use std::fs;
use std::io::{self, BufRead, BufWriter, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, TryRecvError};
use std::time::{Duration, Instant};

use mcp_pulse_ipc::broker_protocol::{BrokerChallenge, BrokerHello, BrokerHelloAck};
use mcp_pulse_ipc::errors::{ApiError, ErrorCode};
use mcp_pulse_ipc::framing_v2::{
    sync_framing_v2::{read_chunked_message, write_chunked_message},
    DEFAULT_MAX_MESSAGE_SIZE, FLAG_CONTROL, FLAG_JSONRPC, STREAM_FIN_TIMEOUT_SECS,
};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::client::{current_uid, MAX_SUN_PATH_BYTES};

const MANIFEST_CACHE_SCHEMA_VERSION: u64 = 1;
const MAX_OFFLINE_QUEUE: usize = 8;
const OFFLINE_QUEUE_WINDOW: Duration = Duration::from_secs(5);
const INITIAL_BACKOFF: Duration = Duration::from_millis(100);
const MAX_BACKOFF: Duration = Duration::from_secs(2);

struct PipePair {
    read_fd: RawFd,
    write_fd: RawFd,
}

impl PipePair {
    fn new() -> io::Result<Self> {
        let mut fds = [0 as libc::c_int; 2];
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        unsafe {
            let flags = libc::fcntl(fds[0], libc::F_GETFL);
            if flags >= 0 {
                libc::fcntl(fds[0], libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
            libc::fcntl(fds[0], libc::F_SETFD, libc::FD_CLOEXEC);
            libc::fcntl(fds[1], libc::F_SETFD, libc::FD_CLOEXEC);
        }
        Ok(Self {
            read_fd: fds[0],
            write_fd: fds[1],
        })
    }
}

impl Drop for PipePair {
    fn drop(&mut self) {
        if self.read_fd >= 0 {
            unsafe {
                libc::close(self.read_fd);
            }
        }
        if self.write_fd >= 0 {
            unsafe {
                libc::close(self.write_fd);
            }
        }
    }
}

enum HandshakeResult {
    Connected {
        stream: UnixStream,
        ack: BrokerHelloAck,
    },
    RetryChallengeExpired,
    Failed,
}

/// Zero-Tokio synchronous stdio proxy stub (`std::thread` + `libc::poll` + `sync_framing_v2`).
/// Never exits on broker disconnect; serves discovery/ping from `manifest_cache` while
/// reconnecting with exponential backoff (100ms -> 2s).
pub fn run_proxy_stub(home: &Path, server_id: &str, client: &str) -> i32 {
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }

    let broker_sock = resolve_broker_socket_path(home);
    let mut manifest_path = home
        .join(".local/share/mcp-pulse/manifest_cache")
        .join(format!("{server_id}.json"));

    let mut pipe = match PipePair::new() {
        Ok(p) => p,
        Err(_) => return 1,
    };

    let (stdin_tx, stdin_rx) = mpsc::channel::<Vec<u8>>();
    let wake_write_fd = pipe.write_fd;
    let stdin_thread = std::thread::Builder::new()
        .name("mcp-pulse-stdin".to_string())
        .spawn(move || {
            let stdin = io::stdin();
            let mut reader = io::BufReader::new(stdin.lock());
            let mut line = String::new();
            loop {
                line.clear();
                match reader.read_line(&mut line) {
                    Ok(0) => break,
                    Ok(_) => {
                        let trimmed = line.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        if stdin_tx.send(trimmed.as_bytes().to_vec()).is_err() {
                            break;
                        }
                        let byte = [1u8; 1];
                        unsafe {
                            libc::write(wake_write_fd, byte.as_ptr() as *const libc::c_void, 1);
                        }
                    }
                    Err(_) => break,
                }
            }
            drop(stdin_tx);
            unsafe {
                libc::close(wake_write_fd);
            }
        });
    // Ownership of closing write_fd now belongs to the stdin thread; disarm Drop on write_fd.
    pipe.write_fd = -1;

    let stdout = io::stdout();
    let mut out = BufWriter::new(stdout.lock());

    let mut session_id: Option<Uuid> = None;
    let mut stream: Option<UnixStream> = None;
    let mut disconnected_at: Option<Instant> = None;
    let mut backoff = INITIAL_BACKOFF;
    let mut next_reconnect_at = Instant::now();
    let mut pending_calls: VecDeque<Vec<u8>> = VecDeque::with_capacity(MAX_OFFLINE_QUEUE);
    let mut next_stream_id: u32 = 1;
    let mut stdin_eof = false;

    // Initial connection attempt on boot (non-fatal if broker is still booting/restarting).
    match connect_and_handshake(&broker_sock, server_id, client, &mut session_id) {
        Some((s, ack)) => {
            if !ack.manifest_path.is_empty() {
                manifest_path = PathBuf::from(&ack.manifest_path);
            }
            stream = Some(s);
        }
        None => {
            disconnected_at = Some(Instant::now());
            next_reconnect_at = Instant::now() + backoff;
        }
    }

    loop {
        if stream.is_none() {
            // Fail fast queued calls if the 5s broker outage window elapsed.
            if let Some(disc_at) = disconnected_at {
                if disc_at.elapsed() >= OFFLINE_QUEUE_WINDOW {
                    drain_pending_fail_fast(&mut pending_calls, &mut out);
                }
            }
            if !stdin_eof && Instant::now() >= next_reconnect_at {
                if let Some((s, ack)) =
                    connect_and_handshake(&broker_sock, server_id, client, &mut session_id)
                {
                    if !ack.manifest_path.is_empty() {
                        manifest_path = PathBuf::from(&ack.manifest_path);
                    }
                    stream = Some(s);
                    disconnected_at = None;
                    backoff = INITIAL_BACKOFF;

                    let failed = stream.as_mut().is_some_and(|connected| {
                        !flush_pending_calls(connected, &mut next_stream_id, &mut pending_calls)
                    });
                    if failed {
                        mark_disconnected(
                            &mut stream,
                            &mut disconnected_at,
                            &mut backoff,
                            &mut next_reconnect_at,
                        );
                    }
                } else {
                    backoff = (backoff * 2).min(MAX_BACKOFF);
                    next_reconnect_at = Instant::now() + backoff;
                }
            }
        }

        if stdin_eof {
            break;
        }

        let timeout_ms: libc::c_int = if stream.is_some() {
            200
        } else {
            let until = next_reconnect_at.saturating_duration_since(Instant::now());
            until.as_millis().clamp(10, 100) as libc::c_int
        };

        let mut pollfds = [
            libc::pollfd {
                fd: pipe.read_fd,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: stream.as_ref().map_or(-1, AsRawFd::as_raw_fd),
                events: if stream.is_some() { libc::POLLIN } else { 0 },
                revents: 0,
            },
        ];

        let nfds = if stream.is_some() { 2 } else { 1 };
        let rc = unsafe { libc::poll(pollfds.as_mut_ptr(), nfds, timeout_ms) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }

        // 1. Drain broker socket frames when ready.
        if nfds == 2
            && (pollfds[1].revents
                & (libc::POLLIN | libc::POLLHUP | libc::POLLERR | libc::POLLNVAL))
                != 0
        {
            let mut drop_stream = false;
            if (pollfds[1].revents & libc::POLLIN) != 0 {
                if let Some(ref mut sock) = stream {
                    match read_chunked_message(sock, DEFAULT_MAX_MESSAGE_SIZE) {
                        Ok(msg) => {
                            if (msg.flags & FLAG_JSONRPC) != 0 {
                                let _ = out.write_all(&msg.payload);
                                let _ = out.write_all(b"\n");
                                let _ = out.flush();
                            }
                        }
                        Err(_) => drop_stream = true,
                    }
                }
            } else {
                drop_stream = true;
            }
            if drop_stream {
                mark_disconnected(
                    &mut stream,
                    &mut disconnected_at,
                    &mut backoff,
                    &mut next_reconnect_at,
                );
            }
        }

        // 2. Drain stdin wake bytes and messages.
        if (pollfds[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0 {
            let mut scratch = [0u8; 64];
            loop {
                let n = unsafe {
                    libc::read(
                        pipe.read_fd,
                        scratch.as_mut_ptr() as *mut libc::c_void,
                        scratch.len(),
                    )
                };
                if n <= 0 {
                    break;
                }
            }
        }

        loop {
            match stdin_rx.try_recv() {
                Ok(line) => {
                    let mut handled_online = false;
                    if let Some(ref mut sock) = stream {
                        let sid = next_stream_id;
                        next_stream_id = next_stream_id.wrapping_add(1).max(1);
                        if write_chunked_message(sock, sid, FLAG_JSONRPC, &line).is_ok() {
                            handled_online = true;
                        } else {
                            mark_disconnected(
                                &mut stream,
                                &mut disconnected_at,
                                &mut backoff,
                                &mut next_reconnect_at,
                            );
                        }
                    }
                    if !handled_online {
                        handle_offline_line(
                            line,
                            &manifest_path,
                            server_id,
                            disconnected_at,
                            &mut pending_calls,
                            &mut out,
                        );
                    }
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    stdin_eof = true;
                    break;
                }
            }
        }
    }

    let _ = out.flush();
    if let Ok(handle) = stdin_thread {
        let _ = handle;
    }
    0
}

fn mark_disconnected(
    stream: &mut Option<UnixStream>,
    disconnected_at: &mut Option<Instant>,
    backoff: &mut Duration,
    next_reconnect_at: &mut Instant,
) {
    *stream = None;
    if disconnected_at.is_none() {
        *disconnected_at = Some(Instant::now());
    }
    *backoff = INITIAL_BACKOFF;
    *next_reconnect_at = Instant::now() + *backoff;
}

fn flush_pending_calls(
    connected: &mut UnixStream,
    next_stream_id: &mut u32,
    pending_calls: &mut VecDeque<Vec<u8>>,
) -> bool {
    while let Some(line) = pending_calls.pop_front() {
        let sid = *next_stream_id;
        *next_stream_id = next_stream_id.wrapping_add(1).max(1);
        if write_chunked_message(connected, sid, FLAG_JSONRPC, &line).is_err() {
            pending_calls.push_front(line);
            return false;
        }
    }
    true
}

fn connect_and_handshake(
    broker_sock: &Path,
    server_id: &str,
    client: &str,
    session_id: &mut Option<Uuid>,
) -> Option<(UnixStream, BrokerHelloAck)> {
    for attempt in 0..2 {
        match try_single_handshake(broker_sock, server_id, client, *session_id) {
            HandshakeResult::Connected { stream, ack } => {
                *session_id = Some(ack.session_id);
                return Some((stream, ack));
            }
            HandshakeResult::RetryChallengeExpired if attempt == 0 => continue,
            HandshakeResult::RetryChallengeExpired | HandshakeResult::Failed => return None,
        }
    }
    None
}

fn try_single_handshake(
    broker_sock: &Path,
    server_id: &str,
    client: &str,
    session_id: Option<Uuid>,
) -> HandshakeResult {
    let Ok(mut stream) = UnixStream::connect(broker_sock) else {
        return HandshakeResult::Failed;
    };
    set_socket_timeouts(&stream, Duration::from_secs(STREAM_FIN_TIMEOUT_SECS));

    let ch_msg = match read_chunked_message(&mut stream, DEFAULT_MAX_MESSAGE_SIZE) {
        Ok(m) => m,
        Err(_) => return HandshakeResult::Failed,
    };
    if (ch_msg.flags & FLAG_CONTROL) == 0 {
        return HandshakeResult::Failed;
    }
    let challenge: BrokerChallenge = match serde_json::from_slice(&ch_msg.payload) {
        Ok(c) => c,
        Err(_) => return HandshakeResult::Failed,
    };

    let hello = BrokerHello {
        server_id: server_id.to_string(),
        client: client.to_string(),
        session_id,
        challenge_echo: challenge.nonce,
    };
    let Ok(hello_bytes) = serde_json::to_vec(&hello) else {
        return HandshakeResult::Failed;
    };
    if write_chunked_message(&mut stream, 0, FLAG_CONTROL, &hello_bytes).is_err() {
        return HandshakeResult::Failed;
    }

    let ack_msg = match read_chunked_message(&mut stream, DEFAULT_MAX_MESSAGE_SIZE) {
        Ok(m) => m,
        Err(_) => return HandshakeResult::Failed,
    };
    if let Ok(ack) = serde_json::from_slice::<BrokerHelloAck>(&ack_msg.payload) {
        return HandshakeResult::Connected { stream, ack };
    }
    if let Ok(api_err) = serde_json::from_slice::<ApiError>(&ack_msg.payload) {
        if api_err.code == ErrorCode::ErrChallengeExpired {
            return HandshakeResult::RetryChallengeExpired;
        }
    }
    HandshakeResult::Failed
}

fn handle_offline_line<W: Write>(
    line: Vec<u8>,
    manifest_path: &Path,
    server_id: &str,
    disconnected_at: Option<Instant>,
    pending_calls: &mut VecDeque<Vec<u8>>,
    out: &mut BufWriter<W>,
) {
    let Ok(val) = serde_json::from_slice::<Value>(&line) else {
        return;
    };
    let method = val.get("method").and_then(|v| v.as_str()).unwrap_or("");
    let id = val.get("id").cloned();

    match (method, id) {
        ("notifications/initialized", None) => return,
        ("ping", Some(req_id)) => {
            write_jsonrpc_line(
                out,
                &json!({ "jsonrpc": "2.0", "id": req_id, "result": {} }),
            );
            return;
        }
        ("initialize", Some(req_id)) => {
            if let Some(m) = read_verified_disk_manifest(manifest_path) {
                write_jsonrpc_line(
                    out,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "protocolVersion": m.get("protocol_version").and_then(|v| v.as_str()).unwrap_or("2025-03-26"),
                            "capabilities": m.get("capabilities").cloned().unwrap_or_else(|| json!({})),
                            "serverInfo": { "name": server_id, "version": "2.0.0" }
                        }
                    }),
                );
                return;
            }
        }
        ("tools/list", Some(req_id)) => {
            if let Some(m) = read_verified_disk_manifest(manifest_path) {
                write_jsonrpc_line(
                    out,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": { "tools": m.get("tools").cloned().unwrap_or_else(|| json!([])) }
                    }),
                );
                return;
            }
        }
        ("resources/list", Some(req_id)) => {
            if let Some(m) = read_verified_disk_manifest(manifest_path) {
                write_jsonrpc_line(
                    out,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": { "resources": m.get("resources").cloned().unwrap_or_else(|| json!([])) }
                    }),
                );
                return;
            }
        }
        ("prompts/list", Some(req_id)) => {
            if let Some(m) = read_verified_disk_manifest(manifest_path) {
                write_jsonrpc_line(
                    out,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": { "prompts": m.get("prompts").cloned().unwrap_or_else(|| json!([])) }
                    }),
                );
                return;
            }
        }
        (_, None) => return,
        _ => {}
    }

    let within_window = disconnected_at
        .map(|t| t.elapsed() < OFFLINE_QUEUE_WINDOW)
        .unwrap_or(true);

    if within_window && pending_calls.len() < MAX_OFFLINE_QUEUE {
        pending_calls.push_back(line);
    } else if let Some(req_id) = val.get("id") {
        write_jsonrpc_line(
            out,
            &json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "error": { "code": -32000, "message": "MCP Pulse broker unavailable" }
            }),
        );
    }
}

fn drain_pending_fail_fast<W: Write>(
    pending_calls: &mut VecDeque<Vec<u8>>,
    out: &mut BufWriter<W>,
) {
    while let Some(line) = pending_calls.pop_front() {
        if let Ok(val) = serde_json::from_slice::<Value>(&line) {
            if let Some(req_id) = val.get("id") {
                write_jsonrpc_line(
                    out,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": { "code": -32000, "message": "MCP Pulse broker unavailable" }
                    }),
                );
            }
        }
    }
}

fn read_verified_disk_manifest(path: &Path) -> Option<Value> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    if meta.uid() != current_uid() || (meta.permissions().mode() & 0o077) != 0 {
        return None;
    }
    let bytes = fs::read(path).ok()?;
    let val: Value = serde_json::from_slice(&bytes).ok()?;
    let schema = val.get("schema_version")?.as_u64()?;
    if schema != MANIFEST_CACHE_SCHEMA_VERSION {
        return None;
    }
    Some(val)
}

fn write_jsonrpc_line<W: Write>(out: &mut BufWriter<W>, val: &Value) {
    if let Ok(line) = serde_json::to_string(val) {
        let _ = out.write_all(line.as_bytes());
        let _ = out.write_all(b"\n");
        let _ = out.flush();
    }
}

pub fn resolve_broker_socket_path(home: &Path) -> PathBuf {
    let primary = home.join(".local/share/mcp-pulse/broker.sock");
    if primary.as_os_str().as_encoded_bytes().len() <= MAX_SUN_PATH_BYTES {
        primary
    } else {
        let uid = current_uid();
        PathBuf::from(format!("/tmp/mcp-pulse-{uid}/broker.sock"))
    }
}

fn set_socket_timeouts(stream: &UnixStream, dur: Duration) {
    let tv = libc::timeval {
        tv_sec: dur.as_secs() as libc::time_t,
        tv_usec: dur.subsec_micros() as libc::suseconds_t,
    };
    let fd = stream.as_raw_fd();
    let tv_len = std::mem::size_of::<libc::timeval>() as libc::socklen_t;
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&tv as *const libc::timeval) as *const libc::c_void,
            tv_len,
        );
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_SNDTIMEO,
            (&tv as *const libc::timeval) as *const libc::c_void,
            tv_len,
        );
    }
}

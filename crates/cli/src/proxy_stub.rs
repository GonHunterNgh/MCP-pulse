use std::collections::{HashSet, VecDeque};
use std::ffi::OsStr;
use std::fs;
use std::io::{self, BufRead, BufWriter, ErrorKind, Read, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Component, Path, PathBuf};
use std::sync::mpsc::{self, TryRecvError};
use std::time::{Duration, Instant};

use mcp_pulse_core::paths::{validate_server_id, AppPaths};
use mcp_pulse_ipc::broker_protocol::{BrokerChallenge, BrokerHello, BrokerHelloAck};
use mcp_pulse_ipc::errors::{ApiError, ErrorCode};
use mcp_pulse_ipc::framing_v2::{
    sync_framing_v2::{read_chunked_message, write_chunked_message, SyncChunkedMessage},
    FrameV2Error, DEFAULT_MAX_MESSAGE_SIZE, FLAG_CONTROL, FLAG_FIN, FLAG_JSONRPC, MAX_CHUNK_SIZE,
    PROTOCOL_V2_VERSION, STREAM_FIN_TIMEOUT_SECS,
};
use serde_json::{json, Value};
use uuid::Uuid;

pub use crate::client::resolve_broker_socket_path;
use crate::client::{allowed_broker_exes, verify_peer_identity_on_fd};

const MANIFEST_CACHE_SCHEMA_VERSION: u64 = 1;
const MAX_OFFLINE_QUEUE: usize = 8;
const OFFLINE_QUEUE_WINDOW: Duration = Duration::from_secs(5);
const DRAIN_AFTER_EOF_TIMEOUT: Duration = Duration::from_secs(15);
const INITIAL_BACKOFF: Duration = Duration::from_millis(100);
const MAX_BACKOFF: Duration = Duration::from_secs(2);
const MAX_AUTH_REJECT_BACKOFF: Duration = Duration::from_secs(60);
const AUTH_REJECT_ESCALATION_THRESHOLD: u32 = 3;
const FAST_AUTH_REJECT_WINDOW: Duration = Duration::from_secs(1);
const V2_HEADER_LEN: usize = 10;
const REPLAY_INIT_ID_PREFIX: &str = "__mcp_pulse_replay_init_";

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
    /// Broker accepted the connection then rejected auth (or closed immediately before HelloAck).
    AuthRejected {
        upgrade_mismatch: bool,
    },
    Failed,
}

#[derive(Debug, Default)]
struct ReconnectBackoffState {
    consecutive_auth_rejects: u32,
    logged_upgrade_hint: bool,
}

impl ReconnectBackoffState {
    fn on_connected(&mut self, backoff: &mut Duration) {
        *backoff = INITIAL_BACKOFF;
        self.consecutive_auth_rejects = 0;
        self.logged_upgrade_hint = false;
    }

    /// Updates `backoff` for a failed connect attempt. Returns `true` the single time
    /// an upgrade/auth-mismatch stderr hint should be emitted.
    fn on_failure(&mut self, backoff: &mut Duration, auth_rejected: Option<bool>) -> bool {
        match auth_rejected {
            Some(upgrade_mismatch) => {
                self.consecutive_auth_rejects = self.consecutive_auth_rejects.saturating_add(1);
                if upgrade_mismatch
                    || self.consecutive_auth_rejects >= AUTH_REJECT_ESCALATION_THRESHOLD
                {
                    *backoff = (*backoff * 2).min(MAX_AUTH_REJECT_BACKOFF);
                    if !self.logged_upgrade_hint {
                        self.logged_upgrade_hint = true;
                        return true;
                    }
                    false
                } else {
                    *backoff = (*backoff * 2).min(MAX_BACKOFF);
                    false
                }
            }
            None => {
                self.consecutive_auth_rejects = 0;
                *backoff = (*backoff * 2).min(MAX_BACKOFF);
                false
            }
        }
    }
}

fn compute_poll_timeout_ms(
    now: Instant,
    connected: bool,
    stdin_eof_at: Option<Instant>,
    disconnected_at: Option<Instant>,
    next_reconnect_at: Instant,
    has_pending_calls: bool,
    has_in_flight: bool,
) -> libc::c_int {
    let stdin_eof = stdin_eof_at.is_some();
    if connected {
        let Some(eof_at) = stdin_eof_at else {
            return -1;
        };
        let rem = eof_at
            .checked_add(DRAIN_AFTER_EOF_TIMEOUT)
            .unwrap_or(now)
            .saturating_duration_since(now);
        return rem.as_millis().clamp(10, 15_000) as libc::c_int;
    }

    let mut min_wait: Option<Duration> = None;
    let mut push_deadline = |d: Duration| {
        min_wait = Some(match min_wait {
            Some(cur) => cur.min(d),
            None => d,
        });
    };

    let can_reconnect = !stdin_eof || has_pending_calls || has_in_flight;
    if can_reconnect {
        push_deadline(next_reconnect_at.saturating_duration_since(now));
    }
    if (has_pending_calls || stdin_eof) && disconnected_at.is_some() {
        if let Some(disc_at) = disconnected_at {
            push_deadline(
                disc_at
                    .checked_add(OFFLINE_QUEUE_WINDOW)
                    .unwrap_or(now)
                    .saturating_duration_since(now),
            );
        }
    }
    if stdin_eof {
        if let Some(eof_at) = stdin_eof_at {
            push_deadline(
                eof_at
                    .checked_add(DRAIN_AFTER_EOF_TIMEOUT)
                    .unwrap_or(now)
                    .saturating_duration_since(now),
            );
        }
    }

    min_wait
        .map(|d| d.as_millis().clamp(10, 60_000) as libc::c_int)
        .unwrap_or(-1)
}

/// Incremental non-blocking v2 frame decoder so partial reads (`WouldBlock`) inside
/// `poll()` never corrupt or discard partially received frame headers/payloads (`NEW-08`).
struct NonblockingV2Reader {
    raw_buf: Vec<u8>,
    expected_stream_id: Option<u32>,
    msg_flags: u8,
    payload: Vec<u8>,
    max_msg_bytes: usize,
}

impl NonblockingV2Reader {
    fn new(max_msg_bytes: usize) -> Self {
        Self {
            raw_buf: Vec::new(),
            expected_stream_id: None,
            msg_flags: 0,
            payload: Vec::new(),
            max_msg_bytes,
        }
    }

    fn reset(&mut self) {
        self.raw_buf.clear();
        self.expected_stream_id = None;
        self.msg_flags = 0;
        self.payload.clear();
    }

    fn poll_read_messages(
        &mut self,
        sock: &mut UnixStream,
    ) -> Result<Vec<SyncChunkedMessage>, FrameV2Error> {
        let mut tmp = [0u8; 8192];
        let mut saw_eof = false;
        loop {
            match sock.read(&mut tmp) {
                Ok(0) => {
                    saw_eof = true;
                    break;
                }
                Ok(n) => {
                    self.raw_buf.extend_from_slice(&tmp[..n]);
                    if self.raw_buf.len() >= MAX_CHUNK_SIZE {
                        break;
                    }
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) => return Err(FrameV2Error::Io(e)),
            }
        }

        let mut out = Vec::new();
        loop {
            if self.raw_buf.len() < V2_HEADER_LEN {
                break;
            }
            if self.raw_buf[0] != PROTOCOL_V2_VERSION {
                return Err(FrameV2Error::UnsupportedVersion(self.raw_buf[0]));
            }
            let flags = self.raw_buf[1];
            let stream_id = u32::from_be_bytes([
                self.raw_buf[2],
                self.raw_buf[3],
                self.raw_buf[4],
                self.raw_buf[5],
            ]);
            let len = u32::from_be_bytes([
                self.raw_buf[6],
                self.raw_buf[7],
                self.raw_buf[8],
                self.raw_buf[9],
            ]) as usize;

            if let Some(expected) = self.expected_stream_id {
                if stream_id != expected {
                    return Err(FrameV2Error::StreamIdMismatch {
                        expected,
                        got: stream_id,
                    });
                }
            }
            if len > MAX_CHUNK_SIZE {
                return Err(FrameV2Error::FrameTooLarge(len));
            }
            let next_total =
                self.payload
                    .len()
                    .checked_add(len)
                    .ok_or(FrameV2Error::MessageTooLarge {
                        size: usize::MAX,
                        max: self.max_msg_bytes,
                    })?;
            if next_total > self.max_msg_bytes {
                return Err(FrameV2Error::MessageTooLarge {
                    size: next_total,
                    max: self.max_msg_bytes,
                });
            }
            if self.raw_buf.len() < V2_HEADER_LEN + len {
                break;
            }

            if len > 0 {
                self.payload
                    .extend_from_slice(&self.raw_buf[V2_HEADER_LEN..V2_HEADER_LEN + len]);
            }
            self.raw_buf.drain(..V2_HEADER_LEN + len);
            self.expected_stream_id = Some(stream_id);
            self.msg_flags |= flags;

            if (flags & FLAG_FIN) != 0 {
                out.push(SyncChunkedMessage {
                    stream_id,
                    flags: self.msg_flags,
                    payload: std::mem::take(&mut self.payload),
                });
                self.expected_stream_id = None;
                self.msg_flags = 0;
            }
        }

        if saw_eof && out.is_empty() {
            return Err(FrameV2Error::Io(io::Error::new(
                ErrorKind::UnexpectedEof,
                "broker socket closed",
            )));
        }
        Ok(out)
    }
}

/// Write wrapper for non-blocking `UnixStream` that waits for `POLLOUT` on `WouldBlock`
/// so large JSON-RPC messages flush cleanly without failing `write_all`.
struct PollOutWriter<'a>(&'a mut UnixStream);

impl Write for PollOutWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let fd = self.0.as_raw_fd();
        let deadline = Instant::now() + Duration::from_secs(STREAM_FIN_TIMEOUT_SECS);
        loop {
            match self.0.write(buf) {
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        return Err(io::Error::new(
                            ErrorKind::TimedOut,
                            "timed out waiting for broker socket write readiness",
                        ));
                    }
                    let mut pfd = libc::pollfd {
                        fd,
                        events: libc::POLLOUT,
                        revents: 0,
                    };
                    let ms = rem.as_millis().clamp(1, 500) as libc::c_int;
                    let rc = unsafe { libc::poll(&mut pfd, 1, ms) };
                    if rc < 0 {
                        let err = io::Error::last_os_error();
                        if err.kind() == ErrorKind::Interrupted {
                            continue;
                        }
                        return Err(err);
                    }
                }
                other => return other,
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

fn write_jsonrpc_frame(
    sock: &mut UnixStream,
    sid: u32,
    payload: &[u8],
) -> Result<(), FrameV2Error> {
    let mut writer = PollOutWriter(sock);
    write_chunked_message(&mut writer, sid, FLAG_JSONRPC, payload)
}

/// Validates that a broker-supplied `manifest_path` points strictly to `<manifest_cache_dir>/<server_id>.json`
/// without path traversal or symlink escape (`NEW-H2`).
pub fn validate_manifest_path_containment(
    manifest_cache_dir: &Path,
    server_id: &str,
    candidate: &str,
) -> Option<PathBuf> {
    if candidate.is_empty() || validate_server_id(server_id).is_err() {
        return None;
    }
    let cand = Path::new(candidate);
    if !cand.is_absolute() {
        return None;
    }
    if cand.components().any(|c| matches!(c, Component::ParentDir)) {
        return None;
    }
    let expected_name = format!("{server_id}.json");
    if cand.file_name() != Some(OsStr::new(&expected_name)) {
        return None;
    }
    if let Ok(meta) = fs::symlink_metadata(cand) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return None;
        }
    }
    let cand_parent = cand.parent()?;
    if cand_parent.exists() && manifest_cache_dir.exists() {
        let canon_parent = fs::canonicalize(cand_parent).ok()?;
        let canon_dir = fs::canonicalize(manifest_cache_dir).ok()?;
        if canon_parent != canon_dir {
            return None;
        }
        return Some(canon_dir.join(expected_name));
    }
    if cand_parent == manifest_cache_dir {
        Some(cand.to_path_buf())
    } else {
        None
    }
}

fn canonical_jsonrpc_id(val: &Value) -> Option<String> {
    let id = val.get("id")?;
    if id.is_null() {
        return None;
    }
    serde_json::to_string(id).ok()
}

/// Zero-Tokio synchronous stdio proxy stub (`std::thread` + `libc::poll` + `sync_framing_v2`).
/// Never exits on broker disconnect; serves discovery/ping from `manifest_cache` while
/// reconnecting with exponential backoff (100ms -> 2s).
pub fn run_proxy_stub(home: &Path, server_id: &str, client: &str) -> i32 {
    if validate_server_id(server_id).is_err() {
        return 2;
    }

    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }

    let broker_sock = resolve_broker_socket_path(home);
    let manifest_cache_dir = AppPaths::resolve_with_home(home)
        .map(|p| p.data_dir.join("manifest_cache"))
        .unwrap_or_else(|_| home.join(".local/share/mcp-pulse/manifest_cache"));
    let mut manifest_path = manifest_cache_dir.join(format!("{server_id}.json"));
    let allowed_exes = allowed_broker_exes(home);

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
    let mut frame_reader = NonblockingV2Reader::new(DEFAULT_MAX_MESSAGE_SIZE);
    let mut disconnected_at: Option<Instant> = None;
    let mut backoff = INITIAL_BACKOFF;
    let mut backoff_state = ReconnectBackoffState::default();
    let mut next_reconnect_at = Instant::now();
    let mut pending_calls: VecDeque<Vec<u8>> = VecDeque::with_capacity(MAX_OFFLINE_QUEUE);
    let mut in_flight_ids: HashSet<String> = HashSet::new();
    let mut last_init_line: Option<Vec<u8>> = None;
    let mut last_initialized_notif: Option<Vec<u8>> = None;
    let mut pending_replay_init = false;
    let mut suppressed_stream_ids: HashSet<u32> = HashSet::new();
    let mut next_stream_id: u32 = 1;
    let mut stdin_eof = false;
    let mut stdin_eof_at: Option<Instant> = None;

    // Initial connection attempt on boot (non-fatal if broker is still booting/restarting).
    match connect_and_handshake(
        &broker_sock,
        &allowed_exes,
        server_id,
        client,
        &mut session_id,
    ) {
        HandshakeResult::Connected { stream: s, ack } => {
            if let Some(safe_manifest) = validate_manifest_path_containment(
                &manifest_cache_dir,
                server_id,
                &ack.manifest_path,
            ) {
                manifest_path = safe_manifest;
            }
            stream = Some(s);
            frame_reader.reset();
            backoff_state.on_connected(&mut backoff);
        }
        HandshakeResult::AuthRejected { upgrade_mismatch } => {
            disconnected_at = Some(Instant::now());
            if backoff_state.on_failure(&mut backoff, Some(upgrade_mismatch)) {
                eprintln!(
                    "mcp-pulse proxy ({server_id}): broker rejected connection (likely binary/code-signature mismatch after mcp-pulse upgrade); backing off up to 60s. Reload MCP servers in {client}."
                );
            }
            next_reconnect_at = Instant::now() + backoff;
        }
        HandshakeResult::Failed | HandshakeResult::RetryChallengeExpired => {
            disconnected_at = Some(Instant::now());
            next_reconnect_at = Instant::now() + backoff;
        }
    }

    loop {
        if stream.is_none() {
            // Fail fast queued calls if the 5s broker outage window elapsed.
            if let Some(disc_at) = disconnected_at {
                if disc_at.elapsed() >= OFFLINE_QUEUE_WINDOW {
                    drain_pending_fail_fast(&mut pending_calls, &mut in_flight_ids, &mut out);
                }
            }
            let can_reconnect =
                !stdin_eof || !pending_calls.is_empty() || !in_flight_ids.is_empty();
            if can_reconnect && Instant::now() >= next_reconnect_at {
                match connect_and_handshake(
                    &broker_sock,
                    &allowed_exes,
                    server_id,
                    client,
                    &mut session_id,
                ) {
                    HandshakeResult::Connected { stream: s, ack } => {
                        if let Some(safe_manifest) = validate_manifest_path_containment(
                            &manifest_cache_dir,
                            server_id,
                            &ack.manifest_path,
                        ) {
                            manifest_path = safe_manifest;
                        }
                        stream = Some(s);
                        frame_reader.reset();
                        disconnected_at = None;
                        backoff_state.on_connected(&mut backoff);

                        let failed = stream.as_mut().is_some_and(|connected| {
                            if pending_replay_init && last_initialized_notif.is_some() {
                                if let Some(ref init_bytes) = last_init_line {
                                    if !replay_offline_handshake_state(
                                        connected,
                                        &mut next_stream_id,
                                        init_bytes,
                                        last_initialized_notif.as_deref(),
                                        &mut suppressed_stream_ids,
                                    ) {
                                        return true;
                                    }
                                }
                                pending_replay_init = false;
                            }
                            !flush_pending_calls(connected, &mut next_stream_id, &mut pending_calls)
                        });
                        if failed {
                            mark_disconnected(
                                &mut stream,
                                &mut frame_reader,
                                &mut disconnected_at,
                                &mut backoff,
                                &mut next_reconnect_at,
                                &mut pending_replay_init,
                                last_init_line.is_some() && last_initialized_notif.is_some(),
                            );
                        }
                    }
                    HandshakeResult::AuthRejected { upgrade_mismatch } => {
                        if backoff_state.on_failure(&mut backoff, Some(upgrade_mismatch)) {
                            eprintln!(
                                "mcp-pulse proxy ({server_id}): broker rejected connection (likely binary/code-signature mismatch after mcp-pulse upgrade); backing off up to 60s. Reload MCP servers in {client}."
                            );
                        }
                        next_reconnect_at = Instant::now() + backoff;
                    }
                    HandshakeResult::Failed | HandshakeResult::RetryChallengeExpired => {
                        let _ = backoff_state.on_failure(&mut backoff, None);
                        next_reconnect_at = Instant::now() + backoff;
                    }
                }
            }
        }

        if stdin_eof {
            if pending_calls.is_empty() && in_flight_ids.is_empty() {
                break;
            }
            if stdin_eof_at.is_some_and(|t| t.elapsed() >= DRAIN_AFTER_EOF_TIMEOUT) {
                drain_pending_fail_fast(&mut pending_calls, &mut in_flight_ids, &mut out);
                break;
            }
            if stream.is_none()
                && pending_calls.is_empty()
                && disconnected_at.is_some_and(|t| t.elapsed() >= OFFLINE_QUEUE_WINDOW)
            {
                break;
            }
        }

        let timeout_ms = compute_poll_timeout_ms(
            Instant::now(),
            stream.is_some(),
            stdin_eof_at,
            disconnected_at,
            next_reconnect_at,
            !pending_calls.is_empty(),
            !in_flight_ids.is_empty(),
        );

        let mut pollfds = [
            libc::pollfd {
                fd: if stdin_eof { -1 } else { pipe.read_fd },
                events: if stdin_eof { 0 } else { libc::POLLIN },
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

        // 1. Drain broker socket frames when ready (non-blocking partial-frame safe).
        if nfds == 2
            && (pollfds[1].revents
                & (libc::POLLIN | libc::POLLHUP | libc::POLLERR | libc::POLLNVAL))
                != 0
        {
            let mut drop_stream = false;
            if let Some(ref mut sock) = stream {
                if (pollfds[1].revents & libc::POLLIN) != 0 {
                    match frame_reader.poll_read_messages(sock) {
                        Ok(msgs) => {
                            for msg in msgs {
                                if (msg.flags & FLAG_JSONRPC) != 0 {
                                    if suppressed_stream_ids.remove(&msg.stream_id)
                                        || is_suppressed_replay_payload(&msg.payload)
                                    {
                                        continue;
                                    }
                                    if let Ok(val) = serde_json::from_slice::<Value>(&msg.payload) {
                                        if val.get("method").is_none() {
                                            if let Some(id_key) = canonical_jsonrpc_id(&val) {
                                                in_flight_ids.remove(&id_key);
                                            }
                                        }
                                    }
                                    let _ = out.write_all(&msg.payload);
                                    let _ = out.write_all(b"\n");
                                    let _ = out.flush();
                                }
                            }
                        }
                        Err(_) => drop_stream = true,
                    }
                } else {
                    drop_stream = true;
                }
            }
            if drop_stream {
                mark_disconnected(
                    &mut stream,
                    &mut frame_reader,
                    &mut disconnected_at,
                    &mut backoff,
                    &mut next_reconnect_at,
                    &mut pending_replay_init,
                    last_init_line.is_some() && last_initialized_notif.is_some(),
                );
                if stdin_eof && pending_calls.is_empty() {
                    // Broker closed our active socket after stdin EOF; avoid hanging if peer already exited.
                    in_flight_ids.clear();
                }
            }
        }

        // 2. Drain stdin wake bytes and messages.
        if !stdin_eof && (pollfds[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0
        {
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

        if !stdin_eof {
            loop {
                match stdin_rx.try_recv() {
                    Ok(line) => {
                        let mut is_initialized_notif = false;
                        if let Ok(val) = serde_json::from_slice::<Value>(&line) {
                            match val.get("method").and_then(|v| v.as_str()) {
                                Some("initialize") if val.get("id").is_some() => {
                                    last_init_line = Some(line.clone());
                                }
                                Some("notifications/initialized") if val.get("id").is_none() => {
                                    last_initialized_notif = Some(line.clone());
                                    is_initialized_notif = true;
                                }
                                _ => {}
                            }
                            if val.get("method").is_some() {
                                if let Some(id_key) = canonical_jsonrpc_id(&val) {
                                    in_flight_ids.insert(id_key);
                                }
                            }
                        }

                        let mut handled_online = false;
                        if let Some(ref mut sock) = stream {
                            if is_initialized_notif && pending_replay_init {
                                if let Some(ref init_bytes) = last_init_line {
                                    if replay_offline_handshake_state(
                                        sock,
                                        &mut next_stream_id,
                                        init_bytes,
                                        Some(&line),
                                        &mut suppressed_stream_ids,
                                    ) {
                                        handled_online = true;
                                        pending_replay_init = false;
                                    } else {
                                        mark_disconnected(
                                            &mut stream,
                                            &mut frame_reader,
                                            &mut disconnected_at,
                                            &mut backoff,
                                            &mut next_reconnect_at,
                                            &mut pending_replay_init,
                                            last_init_line.is_some()
                                                && last_initialized_notif.is_some(),
                                        );
                                    }
                                }
                            }
                            if !handled_online && stream.is_some() {
                                if let Some(ref mut sock) = stream {
                                    let sid = next_stream_id;
                                    next_stream_id = next_stream_id.wrapping_add(1).max(1);
                                    if write_jsonrpc_frame(sock, sid, &line).is_ok() {
                                        handled_online = true;
                                    } else {
                                        mark_disconnected(
                                            &mut stream,
                                            &mut frame_reader,
                                            &mut disconnected_at,
                                            &mut backoff,
                                            &mut next_reconnect_at,
                                            &mut pending_replay_init,
                                            last_init_line.is_some()
                                                && last_initialized_notif.is_some(),
                                        );
                                    }
                                }
                            }
                        }
                        if !handled_online {
                            handle_offline_line(
                                line,
                                &manifest_path,
                                server_id,
                                disconnected_at,
                                &mut pending_calls,
                                &mut in_flight_ids,
                                &mut pending_replay_init,
                                &mut out,
                            );
                        }
                    }
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        stdin_eof = true;
                        stdin_eof_at = Some(Instant::now());
                        break;
                    }
                }
            }
        }
    }

    let _ = out.flush();
    if let Ok(handle) = stdin_thread {
        let _ = handle.join();
    }
    0
}

fn mark_disconnected(
    stream: &mut Option<UnixStream>,
    frame_reader: &mut NonblockingV2Reader,
    disconnected_at: &mut Option<Instant>,
    backoff: &mut Duration,
    next_reconnect_at: &mut Instant,
    pending_replay_init: &mut bool,
    has_saved_init: bool,
) {
    *stream = None;
    frame_reader.reset();
    if disconnected_at.is_none() {
        *disconnected_at = Some(Instant::now());
    }
    if has_saved_init {
        *pending_replay_init = true;
    }
    *backoff = INITIAL_BACKOFF;
    *next_reconnect_at = Instant::now() + *backoff;
}

fn replay_offline_handshake_state(
    connected: &mut UnixStream,
    next_stream_id: &mut u32,
    init_line: &[u8],
    initialized_notif: Option<&[u8]>,
    suppressed_stream_ids: &mut HashSet<u32>,
) -> bool {
    let init_sid = *next_stream_id;
    *next_stream_id = next_stream_id.wrapping_add(1).max(1);

    let replay_payload = if let Ok(mut val) = serde_json::from_slice::<Value>(init_line) {
        if let Some(obj) = val.as_object_mut() {
            obj.insert(
                "id".to_string(),
                Value::String(format!("{REPLAY_INIT_ID_PREFIX}{init_sid}")),
            );
        }
        serde_json::to_vec(&val).unwrap_or_else(|_| init_line.to_vec())
    } else {
        init_line.to_vec()
    };

    suppressed_stream_ids.insert(init_sid);
    if write_jsonrpc_frame(connected, init_sid, &replay_payload).is_err() {
        suppressed_stream_ids.remove(&init_sid);
        return false;
    }

    if let Some(notif) = initialized_notif {
        let notif_sid = *next_stream_id;
        *next_stream_id = next_stream_id.wrapping_add(1).max(1);
        if write_jsonrpc_frame(connected, notif_sid, notif).is_err() {
            return false;
        }
    }
    true
}

fn is_suppressed_replay_payload(payload: &[u8]) -> bool {
    let Ok(val) = serde_json::from_slice::<Value>(payload) else {
        return false;
    };
    val.get("id")
        .and_then(|v| v.as_str())
        .is_some_and(|s| s.starts_with(REPLAY_INIT_ID_PREFIX))
}

fn flush_pending_calls(
    connected: &mut UnixStream,
    next_stream_id: &mut u32,
    pending_calls: &mut VecDeque<Vec<u8>>,
) -> bool {
    while let Some(line) = pending_calls.pop_front() {
        let sid = *next_stream_id;
        *next_stream_id = next_stream_id.wrapping_add(1).max(1);
        if write_jsonrpc_frame(connected, sid, &line).is_err() {
            pending_calls.push_front(line);
            return false;
        }
    }
    true
}

fn connect_and_handshake(
    broker_sock: &Path,
    allowed_broker_exes: &[PathBuf],
    server_id: &str,
    client: &str,
    session_id: &mut Option<Uuid>,
) -> HandshakeResult {
    for attempt in 0..2 {
        match try_single_handshake(
            broker_sock,
            allowed_broker_exes,
            server_id,
            client,
            *session_id,
        ) {
            HandshakeResult::Connected { stream, ack } => {
                *session_id = Some(ack.session_id);
                return HandshakeResult::Connected { stream, ack };
            }
            HandshakeResult::RetryChallengeExpired if attempt == 0 => continue,
            other => return other,
        }
    }
    HandshakeResult::Failed
}

fn try_single_handshake(
    broker_sock: &Path,
    allowed_broker_exes: &[PathBuf],
    server_id: &str,
    client: &str,
    session_id: Option<Uuid>,
) -> HandshakeResult {
    let connect_started = Instant::now();
    let Ok(mut stream) = UnixStream::connect(broker_sock) else {
        return HandshakeResult::Failed;
    };
    if let Err(err) = verify_peer_identity_on_fd(stream.as_raw_fd(), "broker", allowed_broker_exes)
    {
        return HandshakeResult::AuthRejected {
            upgrade_mismatch: err.contains("-67034") || err.contains("non-symlink helper binary"),
        };
    }
    set_socket_timeouts(&stream, Duration::from_secs(STREAM_FIN_TIMEOUT_SECS));

    let ch_msg = match read_chunked_message(&mut stream, DEFAULT_MAX_MESSAGE_SIZE) {
        Ok(m) => m,
        Err(_) => {
            return if connect_started.elapsed() < FAST_AUTH_REJECT_WINDOW {
                HandshakeResult::AuthRejected {
                    upgrade_mismatch: false,
                }
            } else {
                HandshakeResult::Failed
            };
        }
    };
    if (ch_msg.flags & FLAG_CONTROL) == 0 {
        return HandshakeResult::Failed;
    }
    let challenge: BrokerChallenge = match serde_json::from_slice(&ch_msg.payload) {
        Ok(c) => c,
        Err(_) => {
            if let Ok(api_err) = serde_json::from_slice::<ApiError>(&ch_msg.payload) {
                let msg_l = api_err.message.to_ascii_lowercase();
                if msg_l.contains("-67034") || msg_l.contains("upgrade") {
                    return HandshakeResult::AuthRejected {
                        upgrade_mismatch: true,
                    };
                }
                if api_err.code == ErrorCode::ErrBrokerUnavailable && msg_l.contains("draining") {
                    return HandshakeResult::Failed;
                }
            }
            return HandshakeResult::Failed;
        }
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
        return if connect_started.elapsed() < FAST_AUTH_REJECT_WINDOW {
            HandshakeResult::AuthRejected {
                upgrade_mismatch: false,
            }
        } else {
            HandshakeResult::Failed
        };
    }

    let ack_msg = match read_chunked_message(&mut stream, DEFAULT_MAX_MESSAGE_SIZE) {
        Ok(m) => m,
        Err(_) => {
            return if connect_started.elapsed() < FAST_AUTH_REJECT_WINDOW {
                HandshakeResult::AuthRejected {
                    upgrade_mismatch: false,
                }
            } else {
                HandshakeResult::Failed
            };
        }
    };
    if let Ok(ack) = serde_json::from_slice::<BrokerHelloAck>(&ack_msg.payload) {
        if stream.set_nonblocking(true).is_err() {
            return HandshakeResult::Failed;
        }
        return HandshakeResult::Connected { stream, ack };
    }
    if let Ok(api_err) = serde_json::from_slice::<ApiError>(&ack_msg.payload) {
        if api_err.code == ErrorCode::ErrChallengeExpired {
            return HandshakeResult::RetryChallengeExpired;
        }
        if matches!(
            api_err.code,
            ErrorCode::ErrProtocolOrder | ErrorCode::ErrStubClientMismatch
        ) {
            let msg_l = api_err.message.to_ascii_lowercase();
            return HandshakeResult::AuthRejected {
                upgrade_mismatch: msg_l.contains("allowlisted binary") || msg_l.contains("-67034"),
            };
        }
    }
    HandshakeResult::Failed
}

#[allow(clippy::too_many_arguments)]
fn handle_offline_line<W: Write>(
    line: Vec<u8>,
    manifest_path: &Path,
    server_id: &str,
    disconnected_at: Option<Instant>,
    pending_calls: &mut VecDeque<Vec<u8>>,
    in_flight_ids: &mut HashSet<String>,
    pending_replay_init: &mut bool,
    out: &mut BufWriter<W>,
) {
    let Ok(val) = serde_json::from_slice::<Value>(&line) else {
        return;
    };
    let method = val.get("method").and_then(|v| v.as_str()).unwrap_or("");
    let id = val.get("id").cloned();
    let id_key = canonical_jsonrpc_id(&val);

    match (method, id) {
        ("notifications/initialized", None) => return,
        ("ping", Some(req_id)) => {
            write_jsonrpc_line(
                out,
                &json!({ "jsonrpc": "2.0", "id": req_id, "result": {} }),
            );
            if let Some(k) = id_key {
                in_flight_ids.remove(&k);
            }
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
                if let Some(k) = id_key {
                    in_flight_ids.remove(&k);
                }
                *pending_replay_init = true;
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
                if let Some(k) = id_key {
                    in_flight_ids.remove(&k);
                }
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
                if let Some(k) = id_key {
                    in_flight_ids.remove(&k);
                }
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
                if let Some(k) = id_key {
                    in_flight_ids.remove(&k);
                }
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
        if let Some(k) = id_key {
            in_flight_ids.remove(&k);
        }
    }
}

fn drain_pending_fail_fast<W: Write>(
    pending_calls: &mut VecDeque<Vec<u8>>,
    in_flight_ids: &mut HashSet<String>,
    out: &mut BufWriter<W>,
) {
    while let Some(line) = pending_calls.pop_front() {
        if let Ok(val) = serde_json::from_slice::<Value>(&line) {
            if let Some(k) = canonical_jsonrpc_id(&val) {
                in_flight_ids.remove(&k);
            }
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
    let current_uid = unsafe { libc::getuid() };
    if meta.uid() != current_uid || (meta.permissions().mode() & 0o077) != 0 {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_reconnect_backoff_escalates_to_60s_on_auth_reject_and_logs_once() {
        let mut state = ReconnectBackoffState::default();
        let mut backoff = INITIAL_BACKOFF;

        // First two immediate EOF rejects stay capped at MAX_BACKOFF and do not spam stderr.
        assert!(!state.on_failure(&mut backoff, Some(false)));
        assert_eq!(backoff, Duration::from_millis(200));
        assert!(!state.on_failure(&mut backoff, Some(false)));
        assert_eq!(backoff, Duration::from_millis(400));

        // 3rd consecutive reject escalates cap to 60s and emits the single-shot hint.
        assert!(state.on_failure(&mut backoff, Some(false)));
        assert_eq!(backoff, Duration::from_millis(800));

        // Repeated rejects climb exponentially up to 60s without re-printing hint.
        for _ in 0..10 {
            assert!(!state.on_failure(&mut backoff, Some(false)));
        }
        assert_eq!(backoff, MAX_AUTH_REJECT_BACKOFF);

        // Reconnect resets state cleanly.
        state.on_connected(&mut backoff);
        assert_eq!(backoff, INITIAL_BACKOFF);

        // Explicit upgrade mismatch (-67034 / inode mismatch) emits hint immediately.
        assert!(state.on_failure(&mut backoff, Some(true)));
        for _ in 0..12 {
            assert!(!state.on_failure(&mut backoff, Some(true)));
        }
        assert_eq!(backoff, MAX_AUTH_REJECT_BACKOFF);

        // Ordinary broker-down failures stay capped at 2s.
        state.on_connected(&mut backoff);
        for _ in 0..10 {
            assert!(!state.on_failure(&mut backoff, None));
        }
        assert_eq!(backoff, MAX_BACKOFF);
    }

    #[test]
    fn test_poll_timeout_blocks_when_connected_idle_and_respects_deadlines() {
        let now = Instant::now();
        // Connected + idle -> infinite blocking poll (-1) (0 Hz wakeups).
        assert_eq!(
            compute_poll_timeout_ms(now, true, None, None, now, false, false),
            -1
        );
        // Connected + stdin_eof -> bounded by DRAIN_AFTER_EOF_TIMEOUT.
        let eof_timeout = compute_poll_timeout_ms(now, true, Some(now), None, now, false, true);
        assert!((14_000..=15_000).contains(&eof_timeout));
        // Disconnected with 60s auth-reject backoff and no queued calls -> sleeps full ~60s!
        let long_wait = compute_poll_timeout_ms(
            now,
            false,
            None,
            Some(now),
            now + Duration::from_secs(60),
            false,
            false,
        );
        assert!((59_000..=60_000).contains(&long_wait));
        // Disconnected with queued calls -> wakes at OFFLINE_QUEUE_WINDOW (5s) to fail fast!
        let queued_wait = compute_poll_timeout_ms(
            now,
            false,
            None,
            Some(now),
            now + Duration::from_secs(60),
            true,
            true,
        );
        assert!((4_500..=5_000).contains(&queued_wait));
    }
}

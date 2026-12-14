use std::collections::{HashMap, HashSet, VecDeque};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mcp_pulse_core::fs_sync::RotatingLogWriter;
use mcp_pulse_core::macos::proc_collect::{
    collect_descendant_pids, is_pid_alive_non_zombie, verify_pid_identity,
};
use mcp_pulse_core::model::fingerprint::{
    compute_logical_fingerprint, compute_secret_scope_digest, redact_log_line,
};
use mcp_pulse_core::paths::AppPaths;
use mcp_pulse_core::policy::killer::execute_leaf_first_kill;
use mcp_pulse_core::storage::state_db::{StateDb, WrappedServerRecord};
use mcp_pulse_ipc::framing_v2::HARD_MAX_MESSAGE_SIZE;
use secrecy::{ExposeSecret, SecretString};
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::mpsc;

use crate::epoch::{BrokerEpochFile, ExpectedServerEpoch};

pub const STDERR_RING_MAX_BYTES: usize = 256 * 1024;
const STDERR_LINE_CAP: usize = 16 * 1024;

static TOTAL_DROPPED_STDERR_LINES: AtomicU64 = AtomicU64::new(0);

pub fn total_dropped_stderr_lines() -> u64 {
    TOTAL_DROPPED_STDERR_LINES.load(Ordering::Relaxed)
}

#[derive(Debug, Default)]
pub struct StderrRing {
    lines: VecDeque<String>,
    total_bytes: usize,
    dropped_lines: u64,
}

impl StderrRing {
    pub fn push_redacted(&mut self, line: String) {
        let line_len = line.len();
        self.lines.push_back(line);
        self.total_bytes = self.total_bytes.saturating_add(line_len);

        while self.total_bytes > STDERR_RING_MAX_BYTES {
            if let Some(old) = self.lines.pop_front() {
                self.total_bytes = self.total_bytes.saturating_sub(old.len());
                self.dropped_lines = self.dropped_lines.saturating_add(1);
                TOTAL_DROPPED_STDERR_LINES.fetch_add(1, Ordering::Relaxed);
            } else {
                break;
            }
        }
    }

    pub fn dropped_lines(&self) -> u64 {
        self.dropped_lines
    }
}

#[derive(Debug, Clone)]
pub struct UpstreamLaunchSpec {
    pub record: WrappedServerRecord,
    pub command: String,
    pub exe_realpath: String,
    pub args: Vec<String>,
    pub env_map: HashMap<String, SecretString>,
    pub server_only_env_secrets: Vec<SecretString>,
    pub logical_fingerprint: String,
    pub secret_scope_digest: Option<String>,
}

impl UpstreamLaunchSpec {
    pub fn load_from_state_db(
        db_path: &Path,
        server_id: &str,
        salt: &[u8; 32],
    ) -> Result<Self, String> {
        let db = StateDb::open_readonly(db_path).map_err(|e| e.to_string())?;
        let rec = db
            .get_wrapped_server(server_id)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("server '{server_id}' not found in wrapped_servers"))?;

        let command: String = serde_json::from_str(&rec.original_command_json)
            .map_err(|e| format!("invalid original_command_json: {e}"))?;
        let args: Vec<String> = serde_json::from_str(&rec.original_args_json)
            .map_err(|e| format!("invalid original_args_json: {e}"))?;
        let raw_env: HashMap<String, Value> =
            serde_json::from_str(rec.original_env_json.expose_secret())
                .map_err(|e| format!("invalid original_env_json: {e}"))?;

        let mut env_map: HashMap<String, SecretString> = HashMap::new();
        for (k, v) in env::vars() {
            if k != "MCP_PULSE_BROKER_EPOCH" {
                env_map.insert(k, SecretString::from(v));
            }
        }
        let mut server_only_env: HashMap<String, SecretString> = HashMap::new();
        for (k, v) in raw_env {
            let s = match v {
                Value::String(s) => s,
                Value::Bool(b) => b.to_string(),
                Value::Number(n) => n.to_string(),
                other => other.to_string(),
            };
            let secret = SecretString::from(s);
            server_only_env.insert(k.clone(), secret.clone());
            env_map.insert(k, secret);
        }
        let server_only_env_secrets = collect_literal_env_secrets(&server_only_env);

        let resolved_cmd = resolve_executable(&command);
        let exe_realpath = fs::canonicalize(&resolved_cmd)
            .unwrap_or_else(|_| PathBuf::from(&resolved_cmd))
            .to_string_lossy()
            .into_owned();

        let mut argv_with_cmd = Vec::with_capacity(1 + args.len());
        argv_with_cmd.push(resolved_cmd.clone());
        argv_with_cmd.extend(args.iter().cloned());

        let env_pairs: Vec<(String, SecretString)> = env_map
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let logical_fingerprint =
            compute_logical_fingerprint(&exe_realpath, &argv_with_cmd, &env_pairs, salt);
        let secret_scope_digest = compute_secret_scope_digest(&env_pairs, salt);

        Ok(Self {
            record: rec,
            command: resolved_cmd,
            exe_realpath,
            args,
            env_map,
            server_only_env_secrets,
            logical_fingerprint,
            secret_scope_digest,
        })
    }
}

#[derive(Debug)]
pub enum UpstreamStdoutEvent {
    Json(Value),
    LineTooLarge(usize),
    Eof,
}

pub struct UpstreamChildHandle {
    pub pid: u32,
    pub start_abstime: u64,
    pub stdin_tx: mpsc::UnboundedSender<String>,
    pub stderr_ring: Arc<Mutex<StderrRing>>,
    child: Arc<tokio::sync::Mutex<Child>>,
    stdout_task: tokio::task::JoinHandle<()>,
    stderr_task: tokio::task::JoinHandle<()>,
    stdin_task: tokio::task::JoinHandle<()>,
}

impl UpstreamChildHandle {
    pub async fn terminate_gracefully(&self) {
        let pid = self.pid;
        let start_abstime = self.start_abstime;

        // Collect descendants before killing root so workers don't outlive the parent.
        let desc_pids = tokio::task::spawn_blocking(move || collect_descendant_pids(pid))
            .await
            .unwrap_or_default();

        if let Ok(Some(ident)) = verify_pid_identity(pid) {
            if ident.start_abstime == start_abstime {
                let _ = unsafe { libc::kill(pid as libc::c_int, libc::SIGTERM) };
            }
        }

        for _ in 0..20 {
            if !is_pid_alive_non_zombie(pid) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        if is_pid_alive_non_zombie(pid) {
            if let Ok(Some(ident)) = verify_pid_identity(pid) {
                if ident.start_abstime == start_abstime {
                    let _ = unsafe { libc::kill(pid as libc::c_int, libc::SIGKILL) };
                }
            }
        }

        if !desc_pids.is_empty() {
            let _ = tokio::task::spawn_blocking(move || {
                let mut identities = Vec::new();
                for dpid in desc_pids {
                    if let Ok(Some(id)) = verify_pid_identity(dpid) {
                        identities.push(id);
                    }
                }
                if !identities.is_empty() {
                    let _ = execute_leaf_first_kill(&identities, false, false);
                }
            })
            .await;
        }

        let mut child = self.child.lock().await;
        let _ = tokio::time::timeout(Duration::from_secs(1), child.wait()).await;
        self.stdin_task.abort();
        self.stdout_task.abort();
        self.stderr_task.abort();
    }
}

#[allow(clippy::too_many_arguments)]
pub fn spawn_upstream_child(
    spec: &UpstreamLaunchSpec,
    cwd: Option<&str>,
    epoch: &str,
    epoch_file: &BrokerEpochFile,
    paths: &AppPaths,
    soft_stdout_limit: usize,
    stderr_logger: RotatingLogWriter,
    stdout_tx: mpsc::UnboundedSender<UpstreamStdoutEvent>,
) -> Result<UpstreamChildHandle, String> {
    // VF1: Atomically persist epoch record (F_FULLFSYNC) BEFORE spawning child!
    epoch_file
        .record_server_before_spawn(ExpectedServerEpoch {
            server_id: spec.record.server_id.clone(),
            exe_path: spec.exe_realpath.clone(),
            logical_fingerprint: spec.logical_fingerprint.clone(),
        })
        .map_err(|e| format!("failed to write epoch file before spawn: {e}"))?;

    let mut cmd = Command::new(&spec.command);
    cmd.args(&spec.args);
    cmd.env_clear();
    for (k, v) in &spec.env_map {
        cmd.env(k, v.expose_secret());
    }
    cmd.env("MCP_PULSE_BROKER_EPOCH", epoch);

    if let Some(dir) = cwd {
        if Path::new(dir).is_dir() {
            cmd.current_dir(dir);
        }
    }

    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn upstream '{}': {e}", spec.command))?;
    let pid = child.id().unwrap_or(0);
    let start_abstime = verify_pid_identity(pid)
        .ok()
        .flatten()
        .map(|i| i.start_abstime)
        .unwrap_or(0);

    let stdin = child.stdin.take().ok_or("missing child stdin")?;
    let stdout = child.stdout.take().ok_or("missing child stdout")?;
    let stderr = child.stderr.take().ok_or("missing child stderr")?;

    let (stdin_tx, mut stdin_rx) = mpsc::unbounded_channel::<String>();
    let stdin_task = tokio::spawn(async move {
        let mut writer = stdin;
        while let Some(mut line) = stdin_rx.recv().await {
            if !line.ends_with('\n') {
                line.push('\n');
            }
            if writer.write_all(line.as_bytes()).await.is_err() {
                break;
            }
            if writer.flush().await.is_err() {
                break;
            }
        }
    });

    let effective_limit = soft_stdout_limit.min(HARD_MAX_MESSAGE_SIZE);
    let stdout_task = tokio::spawn(async move {
        let mut reader = BufReader::new(stdout);
        loop {
            match read_bounded_ndjson_line(&mut reader, effective_limit).await {
                Ok(Some(line)) => {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
                        if stdout_tx.send(UpstreamStdoutEvent::Json(val)).is_err() {
                            break;
                        }
                    }
                }
                Ok(None) => {
                    let _ = stdout_tx.send(UpstreamStdoutEvent::Eof);
                    break;
                }
                Err(LineReadError::TooLarge(len)) => {
                    let _ = stdout_tx.send(UpstreamStdoutEvent::LineTooLarge(len));
                    break;
                }
                Err(LineReadError::Io) => {
                    let _ = stdout_tx.send(UpstreamStdoutEvent::Eof);
                    break;
                }
            }
        }
    });

    let stderr_ring = Arc::new(Mutex::new(StderrRing::default()));
    let stderr_ring_clone = Arc::clone(&stderr_ring);
    let home_dir = paths
        .config_dir
        .parent()
        .and_then(|p| p.parent())
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let server_label = spec.record.server_id.clone();
    let literal_secrets = spec.server_only_env_secrets.clone();

    let stderr_task = tokio::spawn(async move {
        let mut reader = BufReader::new(stderr);
        loop {
            match read_bounded_ndjson_line(&mut reader, STDERR_LINE_CAP).await {
                Ok(Some(line)) => {
                    let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
                    let redacted = scrub_stderr_line(trimmed, &home_dir, &literal_secrets);
                    if let Ok(mut ring) = stderr_ring_clone.lock() {
                        ring.push_redacted(redacted.clone());
                    }
                    let log_entry = format!("[{server_label}] {redacted}\n");
                    let _ = stderr_logger.write_all_and_flush(log_entry.as_bytes());
                }
                Ok(None) | Err(LineReadError::Io) => break,
                Err(LineReadError::TooLarge(_)) => {
                    let redacted = format!("[{server_label}] [stderr line truncated > 16KB]\n");
                    if let Ok(mut ring) = stderr_ring_clone.lock() {
                        ring.push_redacted(redacted.clone());
                    }
                    let _ = stderr_logger.write_all_and_flush(redacted.as_bytes());
                }
            }
        }
    });

    Ok(UpstreamChildHandle {
        pid,
        start_abstime,
        stdin_tx,
        stderr_ring,
        child: Arc::new(tokio::sync::Mutex::new(child)),
        stdout_task,
        stderr_task,
        stdin_task,
    })
}

enum LineReadError {
    TooLarge(usize),
    Io,
}

/// Reads one `\n`-delimited line bounded at `max_bytes` via `take(max_bytes + 1)` — never OOM!
async fn read_bounded_ndjson_line<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    max_bytes: usize,
) -> Result<Option<String>, LineReadError> {
    let mut buf = Vec::new();
    let cap = (max_bytes as u64).saturating_add(1);
    let n = (&mut *reader)
        .take(cap)
        .read_until(b'\n', &mut buf)
        .await
        .map_err(|_| LineReadError::Io)?;
    if n == 0 {
        return Ok(None);
    }
    if buf.len() > max_bytes {
        // Drain rest of oversized line in small discarded chunks so stream stays clean or closes.
        let mut discard = Vec::with_capacity(1024);
        loop {
            discard.clear();
            let more = (&mut *reader)
                .take(4096)
                .read_until(b'\n', &mut discard)
                .await
                .unwrap_or(0);
            if more == 0 || discard.ends_with(b"\n") {
                break;
            }
        }
        return Err(LineReadError::TooLarge(buf.len()));
    }
    Ok(Some(String::from_utf8_lossy(&buf).into_owned()))
}

fn resolve_executable(cmd: &str) -> String {
    let p = Path::new(cmd);
    if p.is_absolute() || cmd.contains('/') {
        return cmd.to_string();
    }
    if let Some(path_os) = env::var_os("PATH") {
        for dir in env::split_paths(&path_os) {
            let cand = dir.join(cmd);
            if cand.is_file() {
                return cand.to_string_lossy().into_owned();
            }
        }
    }
    cmd.to_string()
}

pub fn collect_literal_env_secrets(env_map: &HashMap<String, SecretString>) -> Vec<SecretString> {
    let mut unique = HashSet::new();
    for val in env_map.values() {
        let raw = val.expose_secret();
        if raw.len() >= 6 && raw != "[REDACTED]" && raw != "[REDACTED_ENV]" {
            unique.insert(raw.to_string());
        }
    }
    let mut sorted: Vec<String> = unique.into_iter().collect();
    sorted.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    sorted.into_iter().map(SecretString::from).collect()
}

pub fn scrub_stderr_line(
    trimmed: &str,
    home_dir: &str,
    literal_secrets: &[SecretString],
) -> String {
    let mut ordered: Vec<&str> = literal_secrets
        .iter()
        .map(|s| s.expose_secret())
        .filter(|raw| raw.len() >= 6 && *raw != "[REDACTED]" && *raw != "[REDACTED_ENV]")
        .collect();
    ordered.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    ordered.dedup();

    let mut pre_scrubbed = trimmed.to_string();
    for raw in ordered {
        if pre_scrubbed.contains(raw) {
            pre_scrubbed = pre_scrubbed.replace(raw, "[REDACTED_ENV]");
        }
    }
    redact_log_line(&pre_scrubbed, home_dir)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mcp_pulse_core::config::ClientId;
    use tempfile::TempDir;

    #[test]
    fn test_scrub_stderr_line_replaces_server_env_secrets_before_redact_log_line() {
        let home_dir = "/Users/example";
        let mut server_env = HashMap::new();
        server_env.insert(
            "TOKEN_PATH".to_string(),
            SecretString::from("/Users/example/.tokens/secret_part_123".to_string()),
        );
        server_env.insert(
            "API_KEY".to_string(),
            SecretString::from("sk-abc123.tail_secret".to_string()),
        );
        server_env.insert(
            "AUTH_HEADER".to_string(),
            SecretString::from("Bearer tok1 extra_secret".to_string()),
        );
        let literal_secrets = collect_literal_env_secrets(&server_env);

        let line = concat!(
            "failed reading /Users/example/.tokens/secret_part_123; ",
            "key sk-abc123.tail_secret; ",
            "hdr Bearer tok1 extra_secret; ",
            "cwd /Users/example/projects/demo; ",
            "dyn sk-dynamic999999"
        );
        let scrubbed = scrub_stderr_line(line, home_dir, &literal_secrets);

        assert!(
            !scrubbed.contains("secret_part_123"),
            "home-prefixed server env secret leaked: {scrubbed}"
        );
        assert!(
            !scrubbed.contains("tail_secret"),
            "dotted sk- server env secret tail leaked: {scrubbed}"
        );
        assert!(
            !scrubbed.contains("extra_secret"),
            "multi-token Bearer server env secret tail leaked: {scrubbed}"
        );
        assert!(
            !scrubbed.contains("sk-dynamic999999"),
            "dynamic sk- secret should still be redacted: {scrubbed}"
        );
        assert!(
            !scrubbed.contains("/Users/example"),
            "host home_dir must not remain in plaintext: {scrubbed}"
        );
        assert_eq!(
            scrubbed,
            "failed reading [REDACTED_ENV]; key [REDACTED_ENV]; hdr [REDACTED_ENV]; cwd $HOME/projects/demo; dyn [REDACTED]"
        );
    }

    #[test]
    fn test_upstream_launch_spec_collects_server_only_env_secrets_excluding_host_env() {
        let tmp = TempDir::new().unwrap();
        let db_path = tmp.path().join("state.db");
        let db = StateDb::open(&db_path).unwrap();
        db.upsert_wrapped_server(&WrappedServerRecord {
            server_id: "cursor:demo".to_string(),
            client: ClientId::Cursor,
            config_source: tmp.path().join("mcp.json").display().to_string(),
            server_name: "demo".to_string(),
            original_raw_node: SecretString::from("{}".to_string()),
            original_command_json: "\"/bin/echo\"".to_string(),
            original_args_json: "[\"hi\"]".to_string(),
            original_env_json: SecretString::from(
                serde_json::json!({
                    "SHORT": "12345",
                    "LONG_TOKEN": "srv-secret-longest-999",
                    "SUB_TOKEN": "srv-secret"
                })
                .to_string(),
            ),
            share_mode: "ISOLATE_PER_CWD".to_string(),
            safety_class: "stateless".to_string(),
            idle_minutes: 10,
            call_timeout_secs: 120,
            config_version: 1,
            wrapped_node_sha256: "deadbeef".to_string(),
            wrapped_at: 1,
            wrapped_at_ms: 1,
            wrapped_config_version: 1,
            host_was_running_at_wrap: false,
            host_main_pid_at_wrap: None,
            host_main_start_abstime_at_wrap: None,
            restart_banner_dismissed: false,
        })
        .unwrap();

        let salt = [7u8; 32];
        let spec = UpstreamLaunchSpec::load_from_state_db(&db_path, "cursor:demo", &salt).unwrap();
        let collected: Vec<&str> = spec
            .server_only_env_secrets
            .iter()
            .map(|s| s.expose_secret())
            .collect();
        assert_eq!(collected, vec!["srv-secret-longest-999", "srv-secret"]);

        for host_var in ["HOME", "PATH"] {
            if let Ok(val) = env::var(host_var) {
                if val.len() >= 6 {
                    assert!(
                        !collected.contains(&val.as_str()),
                        "host env {host_var} must NOT be in server_only_env_secrets"
                    );
                    assert!(spec.env_map.contains_key(host_var));
                }
            }
        }
    }
}

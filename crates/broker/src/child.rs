use std::collections::{HashMap, VecDeque};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::Child as StdChild;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mcp_pulse_core::config::parse_original_env_json_pairs;
use mcp_pulse_core::fs_sync::RotatingLogWriter;
use mcp_pulse_core::macos::code_sign::static_signing_identifier;
use mcp_pulse_core::macos::keychain::{
    is_keychain_uri, parse_keychain_uri, read_secret as read_keychain_secret, KeychainRef,
    KeychainResult,
};
use mcp_pulse_core::macos::proc_collect::{
    collect_descendants_via_proc_listchildpids, is_pid_alive_non_zombie, kill_pgid_and_descendants,
    read_process_pidpath, verify_pid_identity,
};
use mcp_pulse_core::macos::spawn::{spawn_clean, CleanSpawnSpec, CleanStdio};
use mcp_pulse_core::model::fingerprint::{
    compute_logical_fingerprint, compute_secret_scope_digest, redact_log_line,
};
use mcp_pulse_core::paths::AppPaths;
use mcp_pulse_core::policy::killer::execute_leaf_first_kill;
use mcp_pulse_core::policy::path_probe::{
    build_deterministic_macos_path, resolve_executable_and_interpreter, validate_path_entries,
    ResolvedBinaryInfo,
};
use mcp_pulse_core::storage::hmac::HmacKey;
use mcp_pulse_core::storage::state_db::{StateDb, WrappedServerRecord};
use mcp_pulse_ipc::framing_v2::HARD_MAX_MESSAGE_SIZE;
use secrecy::zeroize::{Zeroize, Zeroizing};
use secrecy::{ExposeSecret, SecretString};
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::unix::pipe::{Receiver as PipeReceiver, Sender as PipeSender};
use tokio::sync::mpsc;

use crate::constant_time_eq;
use crate::epoch::{BrokerEpochFile, ExpectedServerEpoch};
use crate::sha256_hex;

pub const STDERR_RING_MAX_BYTES: usize = 256 * 1024;
const STDERR_LINE_CAP: usize = 16 * 1024;
pub const STDERR_ROLLING_OVERLAP_BYTES: usize = 4096;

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
    pub resolved: ResolvedBinaryInfo,
    pub args: Vec<String>,
    pub env_map: HashMap<String, SecretString>,
    pub server_only_env_map: HashMap<String, SecretString>,
    pub server_only_env_secrets: Vec<SecretString>,
    pub effective_path_env: String,
    pub logical_fingerprint: String,
    pub secret_scope_digest: Option<String>,
}

impl UpstreamLaunchSpec {
    pub fn load_from_state_db(
        db_path: &Path,
        server_id: &str,
        salt: &[u8; 32],
    ) -> Result<Self, String> {
        let home = infer_home_from_db_path(db_path);
        let paths = AppPaths::resolve_with_home(&home).ok();
        let mut path_entries: Vec<String> = build_deterministic_macos_path(&home).entries;
        if let Some(env_path) = env::var_os("PATH") {
            let euid = unsafe { libc::geteuid() };
            let raw_entries: Vec<String> = env::split_paths(&env_path)
                .map(|p| p.to_string_lossy().into_owned())
                .collect();
            for entry in validate_path_entries(&raw_entries, euid) {
                if !path_entries.contains(&entry) {
                    path_entries.push(entry);
                }
            }
        }
        Self::load_from_state_db_with_context(
            db_path,
            server_id,
            salt,
            paths.as_ref(),
            &path_entries,
        )
    }

    /// Loads wrapped server config from read-only `state.db` and executes full pre-spawn
    /// revalidation (`SPEC_V2_3.md §4.4`):
    /// - Revalidates `config_hmac` against `hmac.key` when present
    /// - Resolves executable & interpreter via `resolve_executable_and_interpreter`
    /// - Revalidates `binary_sha256` & `resolved_interpreter_path` when present
    /// - Revalidates every file hash in `approved_arg_hashes_json` when present
    pub fn load_from_state_db_with_context(
        db_path: &Path,
        server_id: &str,
        salt: &[u8; 32],
        paths: Option<&AppPaths>,
        path_entries: &[String],
    ) -> Result<Self, String> {
        let db = StateDb::open_readonly(db_path).map_err(|e| e.to_string())?;
        let rec = db
            .get_wrapped_server(server_id)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("server '{server_id}' not found in wrapped_servers"))?;

        if rec.unwrapping_tombstone {
            return Err(format!("server '{server_id}' is currently unwrapping"));
        }

        let command: String = serde_json::from_str(&rec.original_command_json)
            .map_err(|e| format!("invalid original_command_json: {e}"))?;
        let args: Vec<String> = serde_json::from_str(&rec.original_args_json)
            .map_err(|e| format!("invalid original_args_json: {e}"))?;
        let server_only_env_pairs =
            parse_original_env_json_pairs(rec.original_env_json.expose_secret())
                .map_err(|e| format!("invalid original_env_json: {e}"))?;
        let mut server_only_env: HashMap<String, SecretString> =
            HashMap::with_capacity(server_only_env_pairs.len());
        for (k, s) in &server_only_env_pairs {
            server_only_env.insert(k.clone(), SecretString::from(s.clone()));
        }

        // 1. Revalidate `config_hmac` when present (`ERR_CONFIG_DRIFT` on mismatch).
        if let Some(ref expected_config_hmac) = rec.config_hmac {
            let hmac_key_path = paths
                .map(|p| p.hmac_key_path.clone())
                .unwrap_or_else(|| db_path.with_file_name("hmac.key"));
            if let Ok(Some(epoch_json)) = db.get_daemon_meta("hmac_key_epoch") {
                if let Ok(active_epoch) = serde_json::from_str::<i64>(&epoch_json) {
                    if rec.hmac_epoch != Some(active_epoch) {
                        return Err(format!(
                            "ERR_CONFIG_DRIFT: hmac_epoch {:?} does not match active {active_epoch}",
                            rec.hmac_epoch
                        ));
                    }
                }
            }
            let key = read_hmac_key_readonly(&hmac_key_path)?;
            let computed = key
                .hmac_config(
                    rec.client.slug(),
                    &rec.server_name,
                    Some(&command),
                    &args,
                    &server_only_env_pairs,
                    None,
                )
                .map_err(|e| format!("ERR_CONFIG_DRIFT: failed computing config_hmac: {e}"))?;
            if !constant_time_eq(computed.as_bytes(), expected_config_hmac.as_bytes()) {
                return Err(format!(
                    "ERR_CONFIG_DRIFT: config_hmac verification failed for '{server_id}'"
                ));
            }
        }

        // 2. Resolve executable & interpreter using live PATH snapshot merged with deterministic fallback.
        let mut effective_entries = path_entries.to_vec();
        let det_home = paths
            .and_then(|p| p.config_dir.parent())
            .and_then(|p| p.parent())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| infer_home_from_db_path(db_path));
        for fallback in build_deterministic_macos_path(&det_home).entries {
            if !effective_entries.contains(&fallback) {
                effective_entries.push(fallback);
            }
        }
        if effective_entries.is_empty() {
            effective_entries = vec![
                "/opt/homebrew/bin".into(),
                "/usr/local/bin".into(),
                "/usr/bin".into(),
                "/bin".into(),
            ];
        }
        let effective_path_env = effective_entries.join(":");

        let needs_strict_hash = rec.binary_sha256.is_some()
            || rec.resolved_interpreter_path.is_some()
            || rec.resolved_command_path.is_some()
            || rec.binary_dev.is_some()
            || rec.binary_ino.is_some()
            || rec.approved_arg_hashes_json.is_some()
            || rec.config_hmac.is_some();

        let resolved = if needs_strict_hash {
            resolve_executable_and_interpreter(&command, &effective_entries)
                .map_err(|e| format!("ERR_BINARY_CHANGED: failed resolving '{command}': {e}"))?
        } else {
            fast_resolve_executable_for_unpinned(&command, &effective_entries)
                .map_err(|e| format!("ERR_BINARY_CHANGED: failed resolving '{command}': {e}"))?
        };

        // 3. Revalidate `binary_sha256` & `resolved_interpreter_path` against approved DB metadata.
        if let Some(ref approved_sha) = rec.binary_sha256 {
            if !constant_time_eq(resolved.binary_sha256.as_bytes(), approved_sha.as_bytes()) {
                return Err(format!(
                    "ERR_BINARY_CHANGED: executable SHA-256 changed for '{}' (expected {approved_sha}, found {})",
                    resolved.resolved_canonical_path, resolved.binary_sha256
                ));
            }
        }
        if let Some(ref approved_interp) = rec.resolved_interpreter_path {
            let interp_matches =
                resolved
                    .resolved_interpreter_path
                    .as_deref()
                    .is_some_and(|actual| {
                        actual == approved_interp
                            || fs::canonicalize(actual).ok()
                                == fs::canonicalize(approved_interp).ok()
                    });
            if !interp_matches {
                return Err(format!(
                    "ERR_BINARY_CHANGED: interpreter changed for '{}' (expected {approved_interp}, found {:?})",
                    resolved.resolved_canonical_path, resolved.resolved_interpreter_path
                ));
            }
        }

        // 4. Revalidate all approved script/entrypoint file hashes in `approved_arg_hashes_json`.
        if let Some(ref approved_arg_json) = rec.approved_arg_hashes_json {
            verify_approved_arg_hashes(approved_arg_json)?;
        }

        let mut env_map: HashMap<String, SecretString> = HashMap::new();
        for (k, v) in env::vars() {
            if k != "MCP_PULSE_BROKER_EPOCH" && k != "PATH" {
                env_map.insert(k, SecretString::from(v));
            }
        }
        env_map.insert(
            "PATH".to_string(),
            SecretString::from(effective_path_env.clone()),
        );
        for (k, secret) in &server_only_env {
            env_map.insert(k.clone(), secret.clone());
        }
        let server_only_env_secrets = collect_literal_env_secrets(&server_only_env);

        let resolved_cmd = resolved.resolved_canonical_path.clone();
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
            resolved,
            args,
            env_map,
            server_only_env_map: server_only_env,
            server_only_env_secrets,
            effective_path_env,
            logical_fingerprint,
            secret_scope_digest,
        })
    }
}

fn fast_resolve_executable_for_unpinned(
    cmd: &str,
    path_entries: &[String],
) -> Result<ResolvedBinaryInfo, String> {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return Err("command must not be empty".to_string());
    }
    let canon = if trimmed.contains('/') {
        let p = Path::new(trimmed);
        let c = fs::canonicalize(p).map_err(|e| format!("canonicalize '{trimmed}': {e}"))?;
        let m = fs::metadata(&c).map_err(|e| format!("metadata '{trimmed}': {e}"))?;
        if !m.is_file() || (m.mode() & 0o111) == 0 {
            return Err(format!("'{trimmed}' is not an executable file"));
        }
        c
    } else {
        let mut found = None;
        for dir in path_entries {
            if dir.trim().is_empty() {
                continue;
            }
            let cand = Path::new(dir).join(trimmed);
            if let Ok(c) = fs::canonicalize(&cand) {
                if let Ok(m) = fs::metadata(&c) {
                    if m.is_file() && (m.mode() & 0o111) != 0 {
                        found = Some(c);
                        break;
                    }
                }
            }
        }
        found.ok_or_else(|| format!("executable '{trimmed}' not found in PATH"))?
    };

    let meta = fs::metadata(&canon).map_err(|e| e.to_string())?;
    let mut header = [0u8; 256];
    let n = OpenOptions::new()
        .read(true)
        .open(&canon)
        .and_then(|mut f| f.read(&mut header))
        .unwrap_or(0);
    let head = &header[..n];
    let is_script = head.starts_with(b"#!");
    let is_macho = head.len() >= 4
        && matches!(
            [head[0], head[1], head[2], head[3]],
            [0xfe, 0xed, 0xfa, 0xce]
                | [0xce, 0xfa, 0xed, 0xfe]
                | [0xfe, 0xed, 0xfa, 0xcf]
                | [0xcf, 0xfa, 0xed, 0xfe]
                | [0xca, 0xfe, 0xba, 0xbe]
                | [0xbe, 0xba, 0xfe, 0xca]
        );
    Ok(ResolvedBinaryInfo {
        resolved_canonical_path: canon.to_string_lossy().into_owned(),
        resolved_interpreter_path: None,
        is_macho,
        is_script,
        binary_dev: meta.dev(),
        binary_ino: meta.ino(),
        binary_size: meta.size(),
        binary_mtime_ns: meta
            .mtime()
            .saturating_mul(1_000_000_000)
            .saturating_add(meta.mtime_nsec()),
        binary_sha256: String::new(),
    })
}

fn infer_home_from_db_path(db_path: &Path) -> PathBuf {
    db_path
        .parent()
        .and_then(|p| p.parent())
        .and_then(|p| p.parent())
        .and_then(|p| p.parent())
        .map(Path::to_path_buf)
        .or_else(|| env::var_os("HOME").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("/tmp"))
}

fn read_hmac_key_readonly(path: &Path) -> Result<HmacKey, String> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| format!("ERR_CONFIG_DRIFT: failed opening {}: {e}", path.display()))?;
    let meta = file.metadata().map_err(|e| e.to_string())?;
    let euid = unsafe { libc::geteuid() };
    if !meta.is_file() || meta.uid() != euid {
        return Err(format!(
            "ERR_CONFIG_DRIFT: unsafe hmac.key metadata at {}",
            path.display()
        ));
    }
    let mut bytes = Vec::with_capacity(33);
    file.read_to_end(&mut bytes).map_err(|e| e.to_string())?;
    if bytes.len() != 32 {
        return Err(format!(
            "ERR_CONFIG_DRIFT: invalid hmac.key length {} at {}",
            bytes.len(),
            path.display()
        ));
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&bytes);
    Ok(HmacKey::from_bytes(key))
}

fn verify_approved_arg_hashes(raw_json: &str) -> Result<(), String> {
    let parsed: Value = serde_json::from_str(raw_json)
        .map_err(|e| format!("ERR_BINARY_CHANGED: invalid approved_arg_hashes_json: {e}"))?;

    let mut checks: Vec<(String, String)> = Vec::new();
    match parsed {
        Value::Object(map) => {
            for (path, val) in map {
                let sha = val.as_str().ok_or_else(|| {
                    format!("ERR_BINARY_CHANGED: non-string arg hash for '{path}'")
                })?;
                checks.push((path, sha.to_string()));
            }
        }
        Value::Array(arr) => {
            for item in arr {
                let path = item.get("path").and_then(|v| v.as_str()).ok_or_else(|| {
                    "ERR_BINARY_CHANGED: approved_arg_hashes_json array entry missing 'path'"
                        .to_string()
                })?;
                let sha = item.get("sha256").and_then(|v| v.as_str()).ok_or_else(|| {
                    "ERR_BINARY_CHANGED: approved_arg_hashes_json array entry missing 'sha256'"
                        .to_string()
                })?;
                checks.push((path.to_string(), sha.to_string()));
            }
        }
        _ => {
            return Err(
                "ERR_BINARY_CHANGED: approved_arg_hashes_json must be an object or array"
                    .to_string(),
            );
        }
    }

    for (file_path, expected_sha) in checks {
        let bytes = fs::read(&file_path).map_err(|e| {
            format!("ERR_BINARY_CHANGED: failed reading approved arg file '{file_path}': {e}")
        })?;
        let actual_sha = sha256_hex(&bytes);
        if !constant_time_eq(actual_sha.as_bytes(), expected_sha.as_bytes()) {
            return Err(format!(
                "ERR_BINARY_CHANGED: approved arg file '{file_path}' SHA-256 changed (expected {expected_sha}, found {actual_sha})"
            ));
        }
    }

    Ok(())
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
    child: Arc<Mutex<Option<StdChild>>>,
    stdout_task: tokio::task::JoinHandle<()>,
    stderr_task: tokio::task::JoinHandle<()>,
    stdin_task: tokio::task::JoinHandle<()>,
}

impl Drop for UpstreamChildHandle {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.child.lock() {
            if let Some(mut c) = guard.take() {
                if let Ok(None) = c.try_wait() {
                    // Best-effort non-blocking reap if already dead; do not block drop.
                }
            }
        }
    }
}

fn pipe_fd_nonblocking<F: Into<OwnedFd>>(handle: F) -> Result<OwnedFd, String> {
    let fd: OwnedFd = handle.into();
    let raw = fd.as_raw_fd();
    unsafe {
        let flags = libc::fcntl(raw, libc::F_GETFL);
        if flags < 0 {
            return Err(format!(
                "fcntl(F_GETFL) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        if libc::fcntl(raw, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            return Err(format!(
                "fcntl(F_SETFL, O_NONBLOCK) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
    }
    Ok(fd)
}

impl UpstreamChildHandle {
    pub async fn terminate_gracefully(&self) {
        let pid = self.pid;
        let start_abstime = self.start_abstime;

        // Collect descendants before killing root so workers don't outlive the parent.
        let desc_pids =
            tokio::task::spawn_blocking(move || collect_descendants_via_proc_listchildpids(pid))
                .await
                .unwrap_or_default();

        let self_pgid = unsafe { libc::getpgrp() };
        if let Ok(Some(ident)) = verify_pid_identity(pid) {
            if ident.start_abstime == start_abstime {
                let pgid = unsafe { libc::getpgid(pid as libc::pid_t) };
                if pgid > 1 && pgid != self_pgid {
                    unsafe { libc::kill(-pgid, libc::SIGTERM) };
                }
                let _ = unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) };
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
                    kill_pgid_and_descendants(pid);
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

        let child_arc = Arc::clone(&self.child);
        let _ = tokio::time::timeout(
            Duration::from_secs(1),
            tokio::task::spawn_blocking(move || {
                if let Ok(mut guard) = child_arc.lock() {
                    if let Some(mut c) = guard.take() {
                        let _ = c.wait();
                    }
                }
            }),
        )
        .await;
        self.stdin_task.abort();
        self.stdout_task.abort();
        self.stderr_task.abort();
    }
}

pub type KeychainSecretResolver =
    Arc<dyn Fn(&KeychainRef) -> KeychainResult<SecretString> + Send + Sync>;

/// Optional override hook for resolving `keychain://...` environment references at child spawn
/// time. Production leaves this `None` (calling `mcp_pulse_core::macos::keychain::read_secret`);
/// tests inject a deterministic in-memory closure without touching the host login Keychain.
#[derive(Clone)]
pub struct KeychainResolverHook(pub KeychainSecretResolver);

impl std::fmt::Debug for KeychainResolverHook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KeychainResolverHook(<fn>)")
    }
}

fn zeroize_env_vec(env_vec: &mut Vec<(String, String)>) {
    for (_, val) in env_vec.iter_mut() {
        val.zeroize();
    }
    env_vec.clear();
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
    spawn_upstream_child_with_resolver(
        spec,
        cwd,
        epoch,
        epoch_file,
        paths,
        soft_stdout_limit,
        stderr_logger,
        stdout_tx,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn spawn_upstream_child_with_resolver(
    spec: &UpstreamLaunchSpec,
    cwd: Option<&str>,
    epoch: &str,
    epoch_file: &BrokerEpochFile,
    paths: &AppPaths,
    soft_stdout_limit: usize,
    stderr_logger: RotatingLogWriter,
    stdout_tx: mpsc::UnboundedSender<UpstreamStdoutEvent>,
    keychain_resolver: Option<&KeychainResolverHook>,
) -> Result<UpstreamChildHandle, String> {
    // Resolve `keychain://...` references ONLY at spawn time (never on sleeping discovery!)
    // so `config_hmac` stays stable across secret rotation and Keychain is never touched idle.
    let mut clean_env: Vec<(String, String)> = Vec::with_capacity(spec.env_map.len() + 1);
    let mut resolved_keychain_secrets: Vec<SecretString> = Vec::new();
    for (k, v) in &spec.env_map {
        // Keep spawn-time exclusion for broker-managed env keys (paired with daemon bind-time
        // rejection so ordinary launches always receive broker-controlled PATH and epoch).
        if k.as_str() == "PATH" || k.as_str() == "MCP_PULSE_BROKER_EPOCH" {
            continue;
        }
        let raw_val = v.expose_secret();
        if spec.server_only_env_map.contains_key(k) && is_keychain_uri(raw_val) {
            let kref = match parse_keychain_uri(raw_val) {
                Ok(Some(r)) => r,
                Ok(None) => {
                    zeroize_env_vec(&mut clean_env);
                    return Err(format!(
                        "ERR_KEYCHAIN_UNAVAILABLE: invalid keychain URI for env '{k}'"
                    ));
                }
                Err(e) => {
                    zeroize_env_vec(&mut clean_env);
                    return Err(format!(
                        "ERR_KEYCHAIN_UNAVAILABLE: invalid keychain URI for env '{k}': {e}"
                    ));
                }
            };
            let resolved = match keychain_resolver {
                Some(hook) => (hook.0)(&kref),
                None => read_keychain_secret(&kref),
            };
            match resolved {
                Ok(secret) => {
                    clean_env.push((k.clone(), secret.expose_secret().to_string()));
                    resolved_keychain_secrets.push(secret);
                }
                Err(err) => {
                    zeroize_env_vec(&mut clean_env);
                    if err.is_locked() {
                        return Err(format!(
                            "ERR_KEYCHAIN_LOCKED: failed resolving Keychain env '{k}' ({}): {err}",
                            kref.format_keychain_uri()
                        ));
                    }
                    return Err(format!(
                        "ERR_KEYCHAIN_UNAVAILABLE: failed resolving Keychain env '{k}' ({}): {err}",
                        kref.format_keychain_uri()
                    ));
                }
            }
        } else {
            clean_env.push((k.clone(), raw_val.to_string()));
        }
    }
    clean_env.push(("MCP_PULSE_BROKER_EPOCH".to_string(), epoch.to_string()));

    // VF1: Atomically persist epoch record (F_FULLFSYNC) BEFORE spawning child!
    if let Err(e) = epoch_file.record_server_before_spawn(ExpectedServerEpoch {
        server_id: spec.record.server_id.clone(),
        exe_path: spec.exe_realpath.clone(),
        logical_fingerprint: spec.logical_fingerprint.clone(),
    }) {
        zeroize_env_vec(&mut clean_env);
        return Err(format!("failed to write epoch file before spawn: {e}"));
    }

    let valid_cwd = cwd.map(PathBuf::from).filter(|p| p.is_dir());

    let expected_signing_id =
        if spec.record.binary_sha256.is_some() || spec.record.resolved_command_path.is_some() {
            static_signing_identifier(Path::new(&spec.resolved.resolved_canonical_path))
        } else {
            None
        };

    let mut clean_spec = CleanSpawnSpec {
        program: PathBuf::from(&spec.command),
        args: spec.args.clone(),
        cwd: valid_cwd,
        env: clean_env,
        clear_env: true,
        path_env: Some(spec.effective_path_env.clone()),
        stdin: CleanStdio::Piped,
        stdout: CleanStdio::Piped,
        stderr: CleanStdio::Piped,
        new_process_group: true,
    };

    let spawn_res = spawn_clean(&clean_spec, &[]);
    // Immediately zeroize the broker-owned `clean_spec.env` buffer (including resolved Keychain
    // secrets); note that the OS process builder inside `spawn_clean` holds its own temporary env
    // copy until dropped, and resolved values are never logged or sent over IPC.
    zeroize_env_vec(&mut clean_spec.env);

    let mut std_child = spawn_res.map_err(|e| {
        format!(
            "failed to spawn upstream '{}' via spawn_clean: {e}",
            spec.command
        )
    })?;
    let pid = std_child.id();

    // Post-spawn integrity verification (`SPEC_V2_3.md §4.4`):
    // verify disk executable metadata unchanged AND `proc_pidpath` matches expected exe/interpreter.
    if let Err(err) = verify_post_spawn_integrity(
        pid,
        &mut std_child,
        &spec.resolved,
        expected_signing_id.as_deref(),
    ) {
        kill_pgid_and_descendants(pid);
        let _ = std_child.wait();
        return Err(err);
    }

    let start_abstime = verify_pid_identity(pid)
        .ok()
        .flatten()
        .map(|i| i.start_abstime)
        .unwrap_or(0);

    let std_stdin = std_child.stdin.take().ok_or("missing child stdin")?;
    let std_stdout = std_child.stdout.take().ok_or("missing child stdout")?;
    let std_stderr = std_child.stderr.take().ok_or("missing child stderr")?;

    let stdin = PipeSender::from_owned_fd(pipe_fd_nonblocking(std_stdin)?)
        .map_err(|e| format!("failed attaching tokio child stdin: {e}"))?;
    let stdout = PipeReceiver::from_owned_fd(pipe_fd_nonblocking(std_stdout)?)
        .map_err(|e| format!("failed attaching tokio child stdout: {e}"))?;
    let stderr = PipeReceiver::from_owned_fd(pipe_fd_nonblocking(std_stderr)?)
        .map_err(|e| format!("failed attaching tokio child stderr: {e}"))?;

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
    let inferred_secrets = spec.server_only_env_secrets.clone();

    let stderr_task = tokio::spawn(async move {
        let mut stderr = stderr;
        let mut scrubber = RollingStderrScrubber::new_with_explicit_secrets(
            &home_dir,
            &inferred_secrets,
            &resolved_keychain_secrets,
        );
        drop(inferred_secrets);
        drop(resolved_keychain_secrets);
        let mut buf = Zeroizing::new([0u8; STDERR_ROLLING_OVERLAP_BYTES]);

        loop {
            match stderr.read(&mut *buf).await {
                Ok(0) | Err(_) => {
                    for line in scrubber.finish() {
                        record_scrubbed_stderr_chunk(
                            &server_label,
                            line,
                            &stderr_ring_clone,
                            &stderr_logger,
                        );
                    }
                    break;
                }
                Ok(n) => {
                    for line in scrubber.push_chunk(&buf[..n]) {
                        record_scrubbed_stderr_chunk(
                            &server_label,
                            line,
                            &stderr_ring_clone,
                            &stderr_logger,
                        );
                    }
                }
            }
        }
    });

    Ok(UpstreamChildHandle {
        pid,
        start_abstime,
        stdin_tx,
        stderr_ring,
        child: Arc::new(Mutex::new(Some(std_child))),
        stdout_task,
        stderr_task,
        stdin_task,
    })
}

fn verify_post_spawn_integrity(
    pid: u32,
    std_child: &mut std::process::Child,
    resolved: &ResolvedBinaryInfo,
    expected_signing_id: Option<&str>,
) -> Result<(), String> {
    if let Ok(meta) = fs::metadata(&resolved.resolved_canonical_path) {
        let mtime_ns = meta
            .mtime()
            .saturating_mul(1_000_000_000)
            .saturating_add(meta.mtime_nsec());
        if meta.dev() != resolved.binary_dev
            || meta.ino() != resolved.binary_ino
            || meta.size() != resolved.binary_size
            || mtime_ns != resolved.binary_mtime_ns
        {
            return Err(format!(
                "ERR_BINARY_CHANGED: executable metadata changed during spawn for '{}'",
                resolved.resolved_canonical_path
            ));
        }
    }

    if let Some(actual_pidpath) = read_process_pidpath(pid) {
        if !pidpath_matches_resolved(&actual_pidpath, resolved, expected_signing_id) {
            return Err(format!(
                "ERR_BINARY_CHANGED: post-spawn proc_pidpath '{actual_pidpath}' does not match '{}'",
                resolved.resolved_canonical_path
            ));
        }
    } else if matches!(std_child.try_wait(), Ok(None)) {
        // Process is alive yet proc_pidpath could not be queried.
        return Err(format!(
            "ERR_BINARY_CHANGED: post-spawn proc_pidpath unavailable for pid {pid}"
        ));
    }

    Ok(())
}

fn pidpath_matches_resolved(
    actual_pidpath: &str,
    resolved: &ResolvedBinaryInfo,
    expected_signing_id: Option<&str>,
) -> bool {
    let actual_path = Path::new(actual_pidpath);
    let mut expected_paths = vec![Path::new(&resolved.resolved_canonical_path)];
    if let Some(ref interp) = resolved.resolved_interpreter_path {
        expected_paths.push(Path::new(interp));
    }

    let actual_meta = fs::metadata(actual_path).ok();
    let actual_canon = fs::canonicalize(actual_path).ok();

    for exp in &expected_paths {
        if actual_path == *exp {
            if let Some(exp_id) = expected_signing_id {
                if !resolved.is_script {
                    let actual_id = static_signing_identifier(actual_path);
                    if actual_id.as_deref() != Some(exp_id) {
                        return false;
                    }
                }
            }
            return true;
        }
        if let Some(ref ac) = actual_canon {
            if fs::canonicalize(exp).ok().as_ref() == Some(ac) {
                return true;
            }
        }
        if let (Some(ref am), Ok(em)) = (&actual_meta, fs::metadata(exp)) {
            if am.dev() == em.dev() && am.ino() == em.ino() {
                return true;
            }
        }
    }

    // Allow legitimate macOS Xcode select shim / Framework Python re-exec when the
    // disk executable metadata already passed pre-spawn and post-spawn stat checks.
    if expected_signing_id == Some("com.apple.dt.xcode_select.tool-shim-public")
        && (actual_pidpath.contains("/CommandLineTools/") || actual_pidpath.contains("/Xcode.app/"))
    {
        return true;
    }
    if expected_paths.iter().any(|p| {
        let s = p.to_string_lossy();
        (s.contains("/Cellar/python") || s.contains("/Python.framework/"))
            && actual_pidpath.contains("/Python.framework/")
    }) {
        return true;
    }

    false
}

fn record_scrubbed_stderr_chunk(
    server_label: &str,
    chunk_line: String,
    stderr_ring: &Arc<Mutex<StderrRing>>,
    stderr_logger: &RotatingLogWriter,
) {
    let trimmed = chunk_line.trim_end_matches(&['\r', '\n'][..]);
    if trimmed.is_empty() {
        return;
    }
    if let Ok(mut ring) = stderr_ring.lock() {
        ring.push_redacted(trimmed.to_string());
    }
    let log_entry = format!("[{server_label}] {trimmed}\n");
    let _ = stderr_logger.write_all_and_flush(log_entry.as_bytes());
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

pub fn collect_literal_env_secrets(env_map: &HashMap<String, SecretString>) -> Vec<SecretString> {
    let mut ordered: Vec<Zeroizing<String>> = Vec::new();
    for val in env_map.values() {
        let raw = val.expose_secret();
        if raw.len() >= 6 && raw != "[REDACTED]" && raw != "[REDACTED_ENV]" {
            ordered.push(Zeroizing::new(raw.to_string()));
        }
    }
    ordered.sort_by(|a, b| {
        b.len()
            .cmp(&a.len())
            .then_with(|| a.as_str().cmp(b.as_str()))
    });
    ordered.dedup_by(|a, b| a.as_str() == b.as_str());
    ordered
        .into_iter()
        .map(|s| SecretString::from(s.as_str()))
        .collect()
}

/// 4 KiB rolling-overlap `stderr` secret scrubber (`G0-H6`):
/// Retains a tail overlap of at least 4 KiB (or max encoded secret length + 128) across chunk
/// boundaries — and retains any possible prefix of a multiline secret even across `\n` — so
/// split secrets NEVER leak. Scrubs literal env secrets, all nonempty resolved Keychain secrets
/// (regardless of length), Base64/URL-encoded forms, URL userinfo (`scheme://user:pass@host`),
/// `Bearer`/`Authorization:`, `sk-*`, sensitive KV pairs, and `$HOME` normalization.
pub struct RollingStderrScrubber {
    home_dir: String,
    expanded_secrets: Vec<SecretString>,
    first_bytes: [bool; 256],
    max_pattern_len: usize,
    overlap_bytes: usize,
    pending: Vec<u8>,
    /// Merged byte ranges `[start, end)` within `pending` that were already confirmed as secret
    /// bytes before being retained (e.g., clamped overlapping spans or spans inside a held-back
    /// strict-prefix tail). Every range lies within the valid-UTF-8 prefix of `pending`, so byte
    /// offsets remain exact across subsequent `push_chunk` appends and `finish()`.
    covered_spans: Vec<(usize, usize)>,
}

impl Drop for RollingStderrScrubber {
    fn drop(&mut self) {
        self.pending.zeroize();
        self.covered_spans.clear();
    }
}

impl RollingStderrScrubber {
    pub fn new(home_dir: &str, literal_secrets: &[SecretString]) -> Self {
        Self::new_with_explicit_secrets(home_dir, literal_secrets, &[])
    }

    pub fn new_with_explicit_secrets(
        home_dir: &str,
        inferred_secrets: &[SecretString],
        explicit_secrets: &[SecretString],
    ) -> Self {
        let expanded_secrets =
            expand_secret_variants_with_explicit(inferred_secrets, explicit_secrets);
        let mut first_bytes = [false; 256];
        let mut max_pattern_len = 0usize;
        for secret in &expanded_secrets {
            let bytes = secret.expose_secret().as_bytes();
            if let Some(&b0) = bytes.first() {
                first_bytes[b0 as usize] = true;
                max_pattern_len = max_pattern_len.max(bytes.len());
            }
        }
        let overlap_bytes = STDERR_ROLLING_OVERLAP_BYTES.max(max_pattern_len.saturating_add(128));
        Self {
            home_dir: home_dir.to_string(),
            expanded_secrets,
            first_bytes,
            max_pattern_len,
            overlap_bytes,
            pending: Vec::with_capacity(overlap_bytes * 2),
            covered_spans: Vec::new(),
        }
    }

    fn set_next_pending(
        &mut self,
        next_pending: Vec<u8>,
        raw_start: usize,
        retained_covered: Vec<(usize, usize)>,
    ) {
        self.pending.zeroize();
        self.pending = next_pending;
        self.covered_spans = retained_covered
            .into_iter()
            .map(|(s, e)| (raw_start.saturating_add(s), raw_start.saturating_add(e)))
            .collect();
    }

    pub fn push_chunk(&mut self, chunk: &[u8]) -> Vec<String> {
        self.pending.extend_from_slice(chunk);
        let mut emitted = Vec::new();

        // 1. Emit complete newline-delimited lines from left-to-right confirmed literal-scrubbed
        //    output, retaining ONLY the unresolved suffix (< max_pattern_len bytes) across reads
        //    even across internal newlines or overlapping repeated matches.
        if self.pending.contains(&b'\n') {
            let valid_len = utf8_complete_prefix_len(&self.pending);
            if valid_len > 0 {
                let tail_raw = Zeroizing::new(self.pending[valid_len..].to_vec());
                let window_text = Zeroizing::new(
                    String::from_utf8_lossy(&self.pending[..valid_len]).into_owned(),
                );
                let (confirmed, unresolved_start, retained_covered) =
                    consume_confirmed_literals_preserving_tail(
                        &window_text,
                        &self.expanded_secrets,
                        &self.first_bytes,
                        self.max_pattern_len,
                        &self.covered_spans,
                    );
                if let Some(last_nl) = confirmed.rfind('\n') {
                    let completed_scrubbed =
                        scrub_regex_only(&confirmed[..last_nl], &self.home_dir);
                    for line in completed_scrubbed.split('\n') {
                        push_bounded_emitted_lines(line, &mut emitted);
                    }
                    let rest_confirmed = &confirmed[last_nl + 1..];
                    let retained_raw = &window_text[unresolved_start..];
                    let mut next_pending = Vec::with_capacity(
                        rest_confirmed.len() + retained_raw.len() + tail_raw.len(),
                    );
                    next_pending.extend_from_slice(rest_confirmed.as_bytes());
                    next_pending.extend_from_slice(retained_raw.as_bytes());
                    next_pending.extend_from_slice(&tail_raw);
                    self.set_next_pending(next_pending, rest_confirmed.len(), retained_covered);
                    return emitted;
                }
            }
        }

        // 2. When buffered output reaches 2 * overlap_bytes without an emittable newline, consume
        //    confirmed literal matches left-to-right (bounding unresolved tail strictly below
        //    `max_pattern_len`), emit excess beyond `overlap_bytes`, and retain bounded tail.
        if self.pending.len() >= self.overlap_bytes.saturating_mul(2) {
            let valid_len = utf8_complete_prefix_len(&self.pending);
            if valid_len > self.overlap_bytes {
                let tail_raw = Zeroizing::new(self.pending[valid_len..].to_vec());
                let window_text = Zeroizing::new(
                    String::from_utf8_lossy(&self.pending[..valid_len]).into_owned(),
                );
                let (confirmed, unresolved_start, retained_covered) =
                    consume_confirmed_literals_preserving_tail(
                        &window_text,
                        &self.expanded_secrets,
                        &self.first_bytes,
                        self.max_pattern_len,
                        &self.covered_spans,
                    );
                let retained_raw = &window_text[unresolved_start..];
                if confirmed.len() > self.overlap_bytes {
                    let scrubbed_confirmed =
                        Zeroizing::new(scrub_regex_only(&confirmed, &self.home_dir));
                    if scrubbed_confirmed.len() > self.overlap_bytes {
                        let target_split = scrubbed_confirmed.len() - self.overlap_bytes;
                        let emit_end = safe_scrubbed_split_index(&scrubbed_confirmed, target_split);
                        if emit_end > 0 {
                            push_bounded_emitted_lines(
                                &scrubbed_confirmed[..emit_end],
                                &mut emitted,
                            );
                            let rest_scrubbed = &scrubbed_confirmed[emit_end..];
                            let mut next_pending = Vec::with_capacity(
                                rest_scrubbed.len() + retained_raw.len() + tail_raw.len(),
                            );
                            next_pending.extend_from_slice(rest_scrubbed.as_bytes());
                            next_pending.extend_from_slice(retained_raw.as_bytes());
                            next_pending.extend_from_slice(&tail_raw);
                            self.set_next_pending(
                                next_pending,
                                rest_scrubbed.len(),
                                retained_covered,
                            );
                        }
                    } else {
                        let mut next_pending = Vec::with_capacity(
                            confirmed.len() + retained_raw.len() + tail_raw.len(),
                        );
                        next_pending.extend_from_slice(confirmed.as_bytes());
                        next_pending.extend_from_slice(retained_raw.as_bytes());
                        next_pending.extend_from_slice(&tail_raw);
                        self.set_next_pending(next_pending, confirmed.len(), retained_covered);
                    }
                } else {
                    // Literal replacement already compressed >= 2*overlap_bytes down to <= overlap_bytes:
                    // store the compressed literal-scrubbed buffer so memory stays strictly bounded.
                    let mut next_pending =
                        Vec::with_capacity(confirmed.len() + retained_raw.len() + tail_raw.len());
                    next_pending.extend_from_slice(confirmed.as_bytes());
                    next_pending.extend_from_slice(retained_raw.as_bytes());
                    next_pending.extend_from_slice(&tail_raw);
                    self.set_next_pending(next_pending, confirmed.len(), retained_covered);
                }
            }
        }

        emitted
    }

    pub fn finish(&mut self) -> Vec<String> {
        if self.pending.is_empty() {
            self.covered_spans.clear();
            return Vec::new();
        }
        let pre_covered = std::mem::take(&mut self.covered_spans);
        let raw = Zeroizing::new(std::mem::take(&mut self.pending));
        let text = Zeroizing::new(String::from_utf8_lossy(&raw).into_owned());
        let (confirmed, _, _) = consume_confirmed_literals(
            &text,
            &self.expanded_secrets,
            &self.first_bytes,
            self.max_pattern_len,
            false,
            &pre_covered,
        );
        let scrubbed = scrub_regex_only(&confirmed, &self.home_dir);
        let mut out = Vec::new();
        for line in scrubbed.split('\n') {
            push_bounded_emitted_lines(line, &mut out);
        }
        out
    }
}

/// Scans `text` for ALL confirmed literal secret matches, merges overlapping or adjacent match
/// intervals `[start, end)` (including any pre-covered retained spans `pre_covered`) into union
/// spans so an earlier shorter secret never exposes the trailing suffix of an overlapping longer
/// secret (nor expands short diagnostics past 16 KiB), and replaces each merged span with a single
/// `[REDACTED_ENV]` marker. When `preserve_tail` is true, returns
/// `(confirmed, unresolved_start, retained_covered)` where `retained_covered` holds exact byte
/// ranges relative to `unresolved_start` for already-confirmed bytes retained across reads.
fn consume_confirmed_literals_preserving_tail(
    text: &str,
    patterns: &[SecretString],
    first_bytes: &[bool; 256],
    max_pattern_len: usize,
    pre_covered: &[(usize, usize)],
) -> (Zeroizing<String>, usize, Vec<(usize, usize)>) {
    consume_confirmed_literals(
        text,
        patterns,
        first_bytes,
        max_pattern_len,
        true,
        pre_covered,
    )
}

fn consume_confirmed_literals(
    text: &str,
    patterns: &[SecretString],
    first_bytes: &[bool; 256],
    max_pattern_len: usize,
    preserve_tail: bool,
    pre_covered: &[(usize, usize)],
) -> (Zeroizing<String>, usize, Vec<(usize, usize)>) {
    if (patterns.is_empty() || max_pattern_len == 0) && pre_covered.is_empty() {
        return (Zeroizing::new(text.to_string()), text.len(), Vec::new());
    }
    let bytes = text.as_bytes();
    let len = bytes.len();

    // 1. Collect all confirmed literal match spans `[start, end)` across every starting byte
    //    position, include any pre-covered retained spans, and merge overlapping/adjacent
    //    intervals (`start <= prev_end`).
    let mut raw_spans: Vec<(usize, usize)> = Vec::new();
    for &(ps, pe) in pre_covered {
        if ps < pe && ps < len {
            let mut pre_start = ps.min(len);
            while pre_start > 0 && !text.is_char_boundary(pre_start) {
                pre_start -= 1;
            }
            let mut pre_end = pe.min(len);
            while pre_end < len && !text.is_char_boundary(pre_end) {
                pre_end += 1;
            }
            if pre_start < pre_end {
                raw_spans.push((pre_start, pre_end));
            }
        }
    }
    let mut i = 0usize;
    while i < len {
        let b = bytes[i];
        if !first_bytes[b as usize] {
            i += 1;
            continue;
        }
        let rem = &bytes[i..];
        let mut longest_match = 0usize;
        for secret in patterns {
            let p = secret.expose_secret().as_bytes();
            if !p.is_empty() && rem.starts_with(p) {
                // `patterns` is sorted longest-first, so the first match at `i` is the longest.
                longest_match = p.len();
                break;
            }
        }
        if longest_match > 0 {
            raw_spans.push((i, i + longest_match));
        }
        let ch_len = text[i..].chars().next().map_or(1, char::len_utf8);
        i += ch_len;
    }
    raw_spans.sort_unstable_by_key(|&(s, e)| (s, e));
    let mut spans: Vec<(usize, usize)> = Vec::with_capacity(raw_spans.len());
    for (s, e) in raw_spans {
        if let Some(last) = spans.last_mut() {
            if s <= last.1 {
                last.1 = last.1.max(e);
            } else {
                spans.push((s, e));
            }
        } else {
            spans.push((s, e));
        }
    }

    // 2. When streaming (`preserve_tail`), locate the earliest unresolved strict-prefix tail in
    //    the final `max_pattern_len - 1` bytes so a split pattern completes on the next chunk.
    let mut unresolved_start = len;
    let mut retained_covered_abs: Vec<(usize, usize)> = Vec::new();
    if preserve_tail && max_pattern_len > 1 {
        let scan_start = len.saturating_sub(max_pattern_len - 1);
        for pos in scan_start..len {
            if !first_bytes[bytes[pos] as usize] {
                continue;
            }
            let rem = &bytes[pos..];
            let is_strict_prefix = patterns.iter().any(|s| {
                let p = s.expose_secret().as_bytes();
                p.len() > rem.len() && p.starts_with(rem)
            });
            if is_strict_prefix {
                unresolved_start = pos;
                break;
            }
        }

        // Handle any trailing merged spans extending past `unresolved_start`:
        // - If `s >= unresolved_start`, keep `unresolved_start` untouched (never advance past an
        //   earlier strict prefix) and record `[s, e)` in `retained_covered_abs`.
        // - If a short span straddles `unresolved_start` (`len - s <= 2 * max_pattern_len`), hold
        //   the whole span back (`unresolved_start = s`) while preserving its coverage.
        // - For long repeated streams exceeding `2 * max_pattern_len`, clamp at `unresolved_start`
        //   so buffered memory stays O(`max_pattern_len`), and record `[unresolved_start, e)` so
        //   clamped secret bytes NEVER leak at EOF or on subsequent chunks.
        while let Some(&(s, e)) = spans.last() {
            if e <= unresolved_start {
                break;
            }
            if s >= unresolved_start {
                retained_covered_abs.push((s, e));
                spans.pop();
            } else if len.saturating_sub(s) <= max_pattern_len.saturating_mul(2) {
                unresolved_start = s;
                retained_covered_abs.push((s, e));
                spans.pop();
            } else {
                retained_covered_abs.push((unresolved_start, e));
                if let Some(last) = spans.last_mut() {
                    last.1 = unresolved_start;
                }
                break;
            }
        }
    }
    retained_covered_abs.reverse();
    let retained_covered: Vec<(usize, usize)> = retained_covered_abs
        .into_iter()
        .map(|(s, e)| (s - unresolved_start, e - unresolved_start))
        .collect();

    // 3. Emit confirmed prefix `[0..unresolved_start)`, replacing each merged span with one
    //    `[REDACTED_ENV]` marker (and collapsing adjacent markers across chunk re-scans).
    let mut confirmed = Zeroizing::new(String::with_capacity(unresolved_start));
    let mut cursor = 0usize;
    for (start, end) in spans {
        if start >= unresolved_start {
            break;
        }
        let clamped_end = end.min(unresolved_start);
        if start > cursor {
            confirmed.push_str(&text[cursor..start]);
        }
        if !confirmed.ends_with("[REDACTED_ENV]") {
            confirmed.push_str("[REDACTED_ENV]");
        }
        cursor = clamped_end;
    }
    if cursor < unresolved_start {
        confirmed.push_str(&text[cursor..unresolved_start]);
    }

    (confirmed, unresolved_start, retained_covered)
}

fn scrub_regex_only(input: &str, home_dir: &str) -> String {
    let url_scrubbed = Zeroizing::new(redact_url_userinfo(input));
    redact_log_line(&url_scrubbed, home_dir)
}

fn push_bounded_emitted_lines(line: &str, out: &mut Vec<String>) {
    let trimmed = line.trim_end_matches('\r');
    if trimmed.is_empty() {
        return;
    }
    if trimmed.len() <= STDERR_LINE_CAP {
        out.push(trimmed.to_string());
    } else {
        let mut end = STDERR_LINE_CAP;
        while end > 0 && !trimmed.is_char_boundary(end) {
            end -= 1;
        }
        out.push(format!(
            "{} [stderr chunk truncated > 16KB]",
            &trimmed[..end]
        ));
    }
}

fn utf8_complete_prefix_len(bytes: &[u8]) -> usize {
    match std::str::from_utf8(bytes) {
        Ok(_) => bytes.len(),
        Err(err) => {
            if err.error_len().is_none() {
                // Incomplete multi-byte UTF-8 sequence at end of buffer.
                err.valid_up_to()
            } else {
                // Invalid UTF-8 byte sequence inside buffer; allow lossy conversion of full slice.
                bytes.len()
            }
        }
    }
}

fn safe_scrubbed_split_index(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    let bytes = s.as_bytes();
    for marker in ["[REDACTED_ENV]", "[REDACTED]", "$HOME"] {
        let mbytes = marker.as_bytes();
        let search_from = idx.saturating_sub(mbytes.len());
        let search_end = (idx + mbytes.len()).min(bytes.len());
        let window = &bytes[search_from..search_end];
        if let Some((rel, _)) = window.windows(mbytes.len()).enumerate().find(|(rel, w)| {
            *w == mbytes && {
                let start = search_from + *rel;
                start < idx && idx < start + mbytes.len()
            }
        }) {
            let start = search_from + rel;
            let end = start + mbytes.len();
            idx = if start > 0 { start } else { end };
            break;
        }
    }
    idx
}

pub fn scrub_stderr_line(
    trimmed: &str,
    home_dir: &str,
    literal_secrets: &[SecretString],
) -> String {
    let expanded = expand_secret_variants_with_explicit(literal_secrets, &[]);
    scrub_expanded_text(trimmed, home_dir, &expanded)
}

fn scrub_expanded_text(input: &str, home_dir: &str, expanded_secrets: &[SecretString]) -> String {
    let mut pre = Zeroizing::new(input.to_string());
    for secret in expanded_secrets {
        let pat = secret.expose_secret();
        if !pat.is_empty() && pre.contains(pat) {
            pre = Zeroizing::new(pre.replace(pat, "[REDACTED_ENV]"));
        }
    }
    let url_scrubbed = Zeroizing::new(redact_url_userinfo(&pre));
    redact_log_line(&url_scrubbed, home_dir)
}

fn push_expanded_variants(raw: &str, min_len: usize, out: &mut Vec<Zeroizing<String>>) {
    if raw.len() < min_len || raw.is_empty() {
        return;
    }
    let bytes = raw.as_bytes();
    let mut push_if_valid = |cand: String| {
        if cand.len() >= min_len
            && !cand.is_empty()
            && cand != "[REDACTED]"
            && cand != "[REDACTED_ENV]"
        {
            out.push(Zeroizing::new(cand));
        } else {
            let mut z = cand;
            z.zeroize();
        }
    };
    push_if_valid(raw.to_string());
    push_if_valid(encode_base64(bytes, false, true));
    push_if_valid(encode_base64(bytes, false, false));
    push_if_valid(encode_base64(bytes, true, true));
    push_if_valid(encode_base64(bytes, true, false));
    push_if_valid(percent_encode(bytes, true, false));
    push_if_valid(percent_encode(bytes, false, false));
    if raw.contains(' ') {
        push_if_valid(percent_encode(bytes, true, true));
    }
}

fn expand_secret_variants_with_explicit(
    inferred_secrets: &[SecretString],
    explicit_secrets: &[SecretString],
) -> Vec<SecretString> {
    let mut ordered: Vec<Zeroizing<String>> = Vec::new();
    // Inferred ordinary env secrets retain the >= 6 byte heuristic to avoid redacting short
    // non-secret flags like `true`/`1`/`dev`.
    for s in inferred_secrets {
        push_expanded_variants(s.expose_secret(), 6, &mut ordered);
    }
    // Resolved Keychain secrets are explicitly user-designated credentials: include EVERY
    // nonempty value regardless of byte length.
    for s in explicit_secrets {
        push_expanded_variants(s.expose_secret(), 1, &mut ordered);
    }
    ordered.sort_by(|a, b| {
        b.len()
            .cmp(&a.len())
            .then_with(|| a.as_str().cmp(b.as_str()))
    });
    ordered.dedup_by(|a, b| a.as_str() == b.as_str());
    ordered
        .into_iter()
        .map(|s| SecretString::from(s.as_str()))
        .collect()
}

fn encode_base64(input: &[u8], url_safe: bool, padded: bool) -> String {
    const STD_ALPHA: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const URL_ALPHA: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let alpha = if url_safe { URL_ALPHA } else { STD_ALPHA };

    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as usize;
        let b1 = chunk.get(1).copied().unwrap_or(0) as usize;
        let b2 = chunk.get(2).copied().unwrap_or(0) as usize;

        out.push(alpha[b0 >> 2] as char);
        out.push(alpha[((b0 & 0x03) << 4) | (b1 >> 4)] as char);
        if chunk.len() > 1 {
            out.push(alpha[((b1 & 0x0f) << 2) | (b2 >> 6)] as char);
        } else if padded {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(alpha[b2 & 0x3f] as char);
        } else if padded {
            out.push('=');
        }
    }
    out
}

fn percent_encode(input: &[u8], uppercase: bool, space_as_plus: bool) -> String {
    const HEX_UP: &[u8; 16] = b"0123456789ABCDEF";
    const HEX_LO: &[u8; 16] = b"0123456789abcdef";
    let hex = if uppercase { HEX_UP } else { HEX_LO };

    let mut out = String::with_capacity(input.len() * 3);
    for &b in input {
        if space_as_plus && b == b' ' {
            out.push('+');
        } else if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(hex[(b >> 4) as usize] as char);
            out.push(hex[(b & 0x0f) as usize] as char);
        }
    }
    out
}

fn redact_url_userinfo(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    let mut last_copied = 0usize;

    while i + 3 <= bytes.len() {
        if &bytes[i..i + 3] == b"://" {
            // Verify valid URL scheme immediately before `://`
            let mut s = i;
            while s > last_copied
                && (bytes[s - 1].is_ascii_alphanumeric()
                    || matches!(bytes[s - 1], b'+' | b'-' | b'.'))
            {
                s -= 1;
            }
            if s < i && bytes[s].is_ascii_alphabetic() {
                let userinfo_start = i + 3;
                let mut j = userinfo_start;
                let mut found_at = None;
                while j < bytes.len() {
                    let b = bytes[j];
                    if b == b'@' {
                        found_at = Some(j);
                        break;
                    }
                    if matches!(
                        b,
                        b'/' | b'?'
                            | b'#'
                            | b' '
                            | b'\t'
                            | b'\r'
                            | b'\n'
                            | b'"'
                            | b'\''
                            | b'<'
                            | b'>'
                    ) {
                        break;
                    }
                    j += 1;
                }
                if let Some(at_pos) = found_at {
                    if at_pos > userinfo_start {
                        out.push_str(&input[last_copied..userinfo_start]);
                        out.push_str("[REDACTED]");
                        last_copied = at_pos;
                        i = at_pos + 1;
                        continue;
                    }
                }
            }
        }
        i += 1;
    }

    out.push_str(&input[last_copied..]);
    out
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

    #[test]
    fn test_rolling_stderr_scrubber_across_4kib_chunk_boundaries() {
        let mut server_env = HashMap::new();
        let raw_secret = "opaque/secret+val=987654";
        server_env.insert(
            "API_SECRET".to_string(),
            SecretString::from(raw_secret.to_string()),
        );
        let literal_secrets = collect_literal_env_secrets(&server_env);

        let b64 = encode_base64(raw_secret.as_bytes(), false, true);
        let pct = percent_encode(raw_secret.as_bytes(), true, false);

        let mut scrubber = RollingStderrScrubber::new("/Users/example", &literal_secrets);

        // Build stream where secrets straddle exact 4096-byte and 8192-byte chunk boundaries without newlines!
        let mut stream = String::new();
        stream.push_str(&"A".repeat(4090));
        stream.push_str(raw_secret); // spans 4090..4114 (crosses 4096!)
        stream.push_str(&"B".repeat(4070));
        stream.push_str("https://alice:pass123@db.example.com/v1 "); // spans across 8192!
        stream.push_str(&"C".repeat(4050));
        stream.push_str(&format!("Bearer {b64} {pct}"));

        let mut output = Vec::new();
        for chunk in stream.as_bytes().chunks(4096) {
            output.extend(scrubber.push_chunk(chunk));
        }
        output.extend(scrubber.finish());
        let joined = output.join("");

        assert!(
            !joined.contains(raw_secret),
            "literal secret leaked: {joined}"
        );
        assert!(
            !joined.contains("pass123"),
            "url userinfo password leaked: {joined}"
        );
        assert!(
            !joined.contains("alice"),
            "url userinfo username leaked: {joined}"
        );
        assert!(!joined.contains(&b64), "base64 secret leaked: {joined}");
        assert!(
            !joined.contains(&pct),
            "percent-encoded secret leaked: {joined}"
        );
        assert!(joined.contains("https://[REDACTED]@db.example.com/v1"));
        assert!(joined.contains("[REDACTED_ENV]"));
    }

    #[test]
    fn test_rolling_stderr_scrubber_retains_multiline_keychain_prefix_across_newlines() {
        let multiline_secret = "KEYCHAIN_LINE_ONE\nKEYCHAIN_LINE_TWO";
        let explicit = vec![SecretString::from(multiline_secret.to_string())];
        let mut scrubber =
            RollingStderrScrubber::new_with_explicit_secrets("/Users/example", &[], &explicit);

        // Chunk 1 ends right at the internal newline: "before" may emit, but "KEYCHAIN_LINE_ONE"
        // MUST NOT leak before chunk 2 arrives!
        let out1 = scrubber.push_chunk(b"before\nKEYCHAIN_LINE_ONE\n");
        assert_eq!(out1, vec!["before".to_string()]);
        assert!(
            !out1.join("\n").contains("KEYCHAIN_LINE_ONE"),
            "partial multiline Keychain secret leaked on chunk 1: {out1:?}"
        );

        // Chunk 2 completes the multiline secret: full secret must be redacted.
        let out2 = scrubber.push_chunk(b"KEYCHAIN_LINE_TWO\nafter\n");
        let joined2 = out2.join("\n");
        assert!(
            !joined2.contains("KEYCHAIN_LINE_ONE"),
            "leaked line 1: {joined2}"
        );
        assert!(
            !joined2.contains("KEYCHAIN_LINE_TWO"),
            "leaked line 2: {joined2}"
        );
        assert!(
            joined2.contains("[REDACTED_ENV]"),
            "missing redaction marker: {joined2}"
        );
        assert!(
            joined2.contains("after"),
            "missing trailing line: {joined2}"
        );

        // False-alarm prefix: chunk 1 holds partial prefix, chunk 2 disambiguates and flushes.
        let out3 = scrubber.push_chunk(b"KEYCHAIN_LINE_ONE\n");
        assert!(
            out3.is_empty(),
            "must hold ambiguous multiline prefix: {out3:?}"
        );
        let out4 = scrubber.push_chunk(b"DIFFERENT_SECOND_LINE\n");
        assert_eq!(
            out4,
            vec![
                "KEYCHAIN_LINE_ONE".to_string(),
                "DIFFERENT_SECOND_LINE".to_string()
            ]
        );
        assert!(scrubber.finish().is_empty());
    }

    #[test]
    fn test_rolling_stderr_scrubber_redacts_short_keychain_secrets_only() {
        let inferred_short = vec![SecretString::from("dev".to_string())];
        let explicit_short = vec![SecretString::from("k9z".to_string())];
        let mut scrubber = RollingStderrScrubber::new_with_explicit_secrets(
            "/Users/example",
            &inferred_short,
            &explicit_short,
        );

        let b64_short = encode_base64(b"k9z", false, true);
        let line = format!("mode=dev raw=k9z b64={b64_short}\n");
        let mut out = scrubber.push_chunk(line.as_bytes());
        out.extend(scrubber.finish());
        let joined = out.join("\n");

        assert!(
            joined.contains("mode=dev"),
            "short inferred env value should keep >= 6 byte heuristic: {joined}"
        );
        assert!(
            !joined.contains("k9z"),
            "short explicit Keychain secret MUST be redacted: {joined}"
        );
        assert!(
            !joined.contains(&b64_short),
            "encoded short explicit Keychain secret MUST be redacted: {joined}"
        );
        assert!(joined.contains("[REDACTED_ENV]"));
    }

    #[test]
    fn test_rolling_stderr_scrubber_bounds_buffering_on_overlapping_short_secret() {
        let explicit = vec![SecretString::from("xxx".to_string())];
        let mut scrubber =
            RollingStderrScrubber::new_with_explicit_secrets("/Users/example", &[], &explicit);

        // Stream 32 KiB of pure repeated `'x'` without newlines: adjacent matches collapse to one
        // `[REDACTED_ENV]` marker so `pending` stays strictly bounded at O(1) bytes!
        let chunk = vec![b'x'; 4096];
        for _ in 0..8 {
            let out = scrubber.push_chunk(&chunk);
            assert!(
                scrubber.pending.len() <= scrubber.overlap_bytes.saturating_mul(2) + 256,
                "pending buffer grew unboundedly on overlapping matches: {}",
                scrubber.pending.len()
            );
            for line in &out {
                assert!(
                    !line.contains("xxx"),
                    "overlapping short secret leaked during rolling emission: {line}"
                );
            }
        }
        let tail = scrubber.finish();
        assert!(
            tail.iter().any(|l| l.contains("[REDACTED_ENV]")),
            "collapsed repeated secret stream must emit [REDACTED_ENV] at EOF"
        );
        for line in &tail {
            assert!(
                !line.contains("xxx"),
                "overlapping short secret leaked at EOF: {line}"
            );
        }

        // Stream 32 KiB of separated `"xxx "` without newlines: scrubber MUST make streaming
        // progress before EOF while keeping `pending` strictly bounded.
        let mut scrubber2 =
            RollingStderrScrubber::new_with_explicit_secrets("/Users/example", &[], &explicit);
        let sep_chunk = "xxx ".repeat(1024);
        let mut emitted_count = 0usize;
        for _ in 0..8 {
            let out = scrubber2.push_chunk(sep_chunk.as_bytes());
            emitted_count += out.len();
            assert!(
                scrubber2.pending.len() <= scrubber2.overlap_bytes.saturating_mul(2) + 256,
                "pending buffer grew unboundedly on separated matches: {}",
                scrubber2.pending.len()
            );
            for line in &out {
                assert!(
                    !line.contains("xxx"),
                    "overlapping short secret leaked during rolling emission: {line}"
                );
            }
        }
        assert!(
            emitted_count > 0,
            "separated short secret stream MUST make streaming progress before EOF"
        );
        for line in scrubber2.finish() {
            assert!(
                !line.contains("xxx"),
                "overlapping short secret leaked at EOF: {line}"
            );
        }
    }

    #[test]
    fn test_original_env_json_non_string_values_match_config_hmac() {
        let tmp = TempDir::new().unwrap();
        let db_path = tmp.path().join("state.db");
        let hmac_key_path = tmp.path().join("hmac.key");
        let key = mcp_pulse_core::storage::hmac::HmacKey::load_or_create(&hmac_key_path).unwrap();
        let db = StateDb::open(&db_path).unwrap();
        db.set_daemon_meta("hmac_key_epoch", "1", 1_700_000_000)
            .unwrap();

        let env_json = serde_json::json!({ "PORT": 8080, "DEBUG": true }).to_string();
        let daemon_pairs = parse_original_env_json_pairs(&env_json).unwrap();
        assert_eq!(
            daemon_pairs,
            vec![
                ("DEBUG".to_string(), "true".to_string()),
                ("PORT".to_string(), "8080".to_string()),
            ]
        );
        let cfg_hmac = key
            .hmac_config(
                "cursor",
                "num_env_srv",
                Some("/bin/echo"),
                &["ok".to_string()],
                &daemon_pairs,
                None,
            )
            .unwrap();

        let resolved = resolve_executable_and_interpreter(
            "/bin/echo",
            &["/bin".to_string(), "/usr/bin".to_string()],
        )
        .unwrap();
        db.upsert_wrapped_server(&WrappedServerRecord {
            server_id: "cursor__num_env_srv".to_string(),
            client: ClientId::Cursor,
            config_source: tmp.path().join("mcp.json").display().to_string(),
            server_name: "num_env_srv".to_string(),
            original_raw_node: SecretString::from("{}".to_string()),
            original_command_json: "\"/bin/echo\"".to_string(),
            original_args_json: "[\"ok\"]".to_string(),
            original_env_json: SecretString::from(env_json),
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
            resolved_command_path: Some(resolved.resolved_canonical_path),
            resolved_interpreter_path: resolved.resolved_interpreter_path,
            binary_dev: Some(resolved.binary_dev as i64),
            binary_ino: Some(resolved.binary_ino as i64),
            binary_size: Some(resolved.binary_size as i64),
            binary_mtime_ns: Some(resolved.binary_mtime_ns),
            binary_sha256: Some(resolved.binary_sha256),
            approved_arg_hashes_json: None,
            was_enabled_before_wrap: Some(true),
            auto_sleep_eligible: Some(false),
            shared_eligible: true,
            config_hmac: Some(cfg_hmac),
            hmac_epoch: Some(1),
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

        let salt = [7u8; 32];
        let spec = UpstreamLaunchSpec::load_from_state_db_with_context(
            &db_path,
            "cursor__num_env_srv",
            &salt,
            None,
            &["/bin".to_string(), "/usr/bin".to_string()],
        )
        .expect("broker config_hmac must match daemon for non-string env JSON values");
        assert_eq!(
            spec.env_map.get("PORT").map(ExposeSecret::expose_secret),
            Some("8080")
        );
        assert_eq!(
            spec.env_map.get("DEBUG").map(ExposeSecret::expose_secret),
            Some("true")
        );
    }

    #[test]
    fn test_safe_scrubbed_split_index_multibyte_char_boundary_no_panic() {
        // Reproduces exact boundary where `idx - marker.len()` falls inside a multibyte `é`:
        // `é` at bytes 4094..4096 with 1-byte secret replacement shifting target_split to 4109
        // (`4109 - "[REDACTED_ENV]".len() == 4095`, the continuation byte of `é`).
        let mut s = "a".repeat(4094);
        s.push('é'); // bytes 4094..4096
        s.push_str(&"b".repeat(4096));
        assert!(!s.is_char_boundary(4095));
        let split = safe_scrubbed_split_index(&s, 4109);
        assert!(s.is_char_boundary(split));
        assert_eq!(split, 4109);

        // Also ensure rolling scrubber does not panic on multibyte stderr with 1-byte Keychain secret.
        let mut scrubber = RollingStderrScrubber::new_with_explicit_secrets(
            "/tmp/test-home",
            &[],
            &[SecretString::from("z".to_string())],
        );
        let mut chunk = "a".repeat(4094);
        chunk.push('é');
        chunk.push_str(&"b".repeat(4000));
        chunk.push('z');
        chunk.push_str(&"c".repeat(200));
        let mut out = scrubber.push_chunk(chunk.as_bytes());
        out.extend(scrubber.finish());
        let joined = out.join("");
        assert!(joined.contains('é'));
        assert!(joined.contains("[REDACTED_ENV]"));
    }

    #[test]
    fn test_marker_shaped_keychain_secret_still_scrubs_base64_and_percent_encoded() {
        let mut scrubber = RollingStderrScrubber::new_with_explicit_secrets(
            "/tmp/test-home",
            &[],
            &[
                SecretString::from("[REDACTED]".to_string()),
                SecretString::from("[REDACTED_ENV]".to_string()),
            ],
        );
        // Base64 of "[REDACTED]" is "W1JFREFDVEVEXQ=="; percent-encoded is "%5BREDACTED%5D".
        // Base64 of "[REDACTED_ENV]" is "W1JFREFDVEVEX0VOVl0=".
        let line =
            "b64=W1JFREFDVEVEXQ== pct=%5BREDACTED%5D envb64=W1JFREFDVEVEX0VOVl0= lit=[REDACTED]\n";
        let mut out = scrubber.push_chunk(line.as_bytes());
        out.extend(scrubber.finish());
        let joined = out.join("\n");
        assert!(
            !joined.contains("W1JFREFDVEVEXQ=="),
            "Base64 of [REDACTED] must be scrubbed: {joined}"
        );
        assert!(
            !joined.contains("%5BREDACTED%5D"),
            "percent-encoded [REDACTED] must be scrubbed: {joined}"
        );
        assert!(
            !joined.contains("W1JFREFDVEVEX0VOVl0="),
            "Base64 of [REDACTED_ENV] must be scrubbed: {joined}"
        );
        assert!(
            joined.contains("lit=[REDACTED]"),
            "literal [REDACTED] marker must remain intact without self-redaction: {joined}"
        );
    }

    #[test]
    fn test_adjacent_one_byte_secret_matches_collapse_without_16kib_truncation() {
        let mut scrubber = RollingStderrScrubber::new_with_explicit_secrets(
            "/tmp/test-home",
            &[],
            &[SecretString::from("x".to_string())],
        );
        // 1,200 adjacent matches would expand to 16,800 bytes without collapsing and truncate the
        // diagnostic suffix at the 16 KiB line cap!
        let mut line = "x".repeat(1200);
        line.push_str(" ERROR: trailing diagnostic preserved (x sep x)\n");
        let mut out = scrubber.push_chunk(line.as_bytes());
        out.extend(scrubber.finish());
        assert_eq!(out.len(), 1);
        assert!(
            out[0].contains(
                "ERROR: trailing diagnostic preserved ([REDACTED_ENV] sep [REDACTED_ENV])"
            ),
            "adjacent matches must collapse to one marker while keeping unmatched text intact: {}",
            out[0]
        );
        assert!(
            !out[0].contains("truncated > 16KB"),
            "collapsed short diagnostic must not be truncated: {}",
            out[0]
        );
    }

    #[test]
    fn test_overlapping_keychain_literal_matches_merge_without_leaking_suffix() {
        // Case 1: `["abc", "bcdef"]` on `"abcdef"` (both streaming with newline and EOF `finish()`).
        let mut s1 = RollingStderrScrubber::new_with_explicit_secrets(
            "/tmp/test-home",
            &[],
            &[
                SecretString::from("abc".to_string()),
                SecretString::from("bcdef".to_string()),
            ],
        );
        let mut out1 = s1.push_chunk(b"lead abcdef tail\n");
        out1.extend(s1.finish());
        assert_eq!(out1, vec!["lead [REDACTED_ENV] tail"]);

        // Case 2: `["xxab", "abcdef"]` on `"xxabcdef"` via `finish()` (no trailing newline) AND
        // split across two streaming chunks (`"xxabc"` + `"def\n"`).
        let explicit2 = [
            SecretString::from("xxab".to_string()),
            SecretString::from("abcdef".to_string()),
        ];
        let mut s2_eof =
            RollingStderrScrubber::new_with_explicit_secrets("/tmp/test-home", &[], &explicit2);
        let mut out2 = s2_eof.push_chunk(b"xxabcdef");
        out2.extend(s2_eof.finish());
        assert_eq!(out2, vec!["[REDACTED_ENV]"]);

        let mut s2_split =
            RollingStderrScrubber::new_with_explicit_secrets("/tmp/test-home", &[], &explicit2);
        let mut out3 = s2_split.push_chunk(b"pre xxabc");
        out3.extend(s2_split.push_chunk(b"def post\n"));
        out3.extend(s2_split.finish());
        assert_eq!(out3, vec!["pre [REDACTED_ENV] post"]);
    }

    #[test]
    fn test_clamped_overlapping_span_preserves_coverage_through_eof_and_next_chunk() {
        // Reproduces exact PRRT_kwDOWMZQe87GIE1G scenario: long merged span (`"x".repeat(30) +
        // "SECRET_TAIL"`) clamped before strict prefix `"SECRET_TAIL"` (prefix of `"SECRET_TAILz"`).
        // `SECRET_TAIL` was already matched by `"xxxSECRET_TAIL"` and MUST remain redacted both at
        // EOF (`finish()`) AND when a subsequent non-matching chunk arrives!
        let explicit = [
            SecretString::from("xxx".to_string()),
            SecretString::from("xxxSECRET_TAIL".to_string()),
            SecretString::from("SECRET_TAILz".to_string()),
        ];

        // Case 1: EOF immediately after clamped newline chunk.
        let mut s_eof =
            RollingStderrScrubber::new_with_explicit_secrets("/tmp/test-home", &[], &explicit);
        let payload = format!("lead\n{}SECRET_TAIL", "x".repeat(30));
        let mut out_eof = s_eof.push_chunk(payload.as_bytes());
        out_eof.extend(s_eof.finish());
        assert_eq!(out_eof, vec!["lead", "[REDACTED_ENV]"]);
        assert!(
            !out_eof.join("\n").contains("SECRET_TAIL"),
            "clamped covered suffix must never leak at EOF: {out_eof:?}"
        );

        // Case 2: Subsequent chunk does NOT complete `SECRET_TAILz`, yet `SECRET_TAIL` stays redacted.
        let mut s_nonmatch =
            RollingStderrScrubber::new_with_explicit_secrets("/tmp/test-home", &[], &explicit);
        let mut out_nm = s_nonmatch.push_chunk(payload.as_bytes());
        out_nm.extend(s_nonmatch.push_chunk(b"_plain after\n"));
        out_nm.extend(s_nonmatch.finish());
        assert_eq!(out_nm, vec!["lead", "[REDACTED_ENV]_plain after"]);

        // Case 3: Subsequent chunk DOES complete `SECRET_TAILz`, redacting the entire `SECRET_TAILz`.
        let mut s_match =
            RollingStderrScrubber::new_with_explicit_secrets("/tmp/test-home", &[], &explicit);
        let mut out_m = s_match.push_chunk(payload.as_bytes());
        out_m.extend(s_match.push_chunk(b"z after\n"));
        out_m.extend(s_match.finish());
        assert_eq!(out_m, vec!["lead", "[REDACTED_ENV] after"]);

        // Case 4: Long newline-free stream hits Branch 2 clamp while keeping `pending` strictly
        // bounded and redacting `SECRET_TAIL` at EOF.
        let mut s_nonl =
            RollingStderrScrubber::new_with_explicit_secrets("/tmp/test-home", &[], &explicit);
        let nonl_payload = format!("{}SECRET_TAIL", "x".repeat(20_000));
        let mut out_nonl = s_nonl.push_chunk(nonl_payload.as_bytes());
        assert!(
            s_nonl.pending.len() <= s_nonl.overlap_bytes * 2,
            "pending buffer must stay strictly bounded: {}",
            s_nonl.pending.len()
        );
        out_nonl.extend(s_nonl.finish());
        assert_eq!(out_nonl, vec!["[REDACTED_ENV]"]);

        // Case 5: Short secret (`XY`) inside an earlier strict prefix (`AB_XY` of `AB_XY_ZZ`)
        // must NOT advance `unresolved_start` past `AB_` nor leak `AB_` when `_ZZ` completes.
        let nested_explicit = [
            SecretString::from("AB_XY_ZZ".to_string()),
            SecretString::from("XY".to_string()),
        ];
        let mut s_nested = RollingStderrScrubber::new_with_explicit_secrets(
            "/tmp/test-home",
            &[],
            &nested_explicit,
        );
        let mut out_n = s_nested.push_chunk(b"lead\nAB_XY");
        out_n.extend(s_nested.push_chunk(b"_ZZ\n"));
        out_n.extend(s_nested.finish());
        assert_eq!(out_n, vec!["lead", "[REDACTED_ENV]"]);

        // Case 6: Long clamped span (`xxx...AB`) + plaintext gap (`_p_`) + trailing short secret
        // (`XY`) inside strict prefix (`AB_p_XY` of `AB_p_XY_ZZ`) preserves exact per-span
        // coverage without falsely redacting `_p_` at EOF or leaking `AB`/`XY`.
        let gapped_explicit = [
            SecretString::from("xxx".to_string()),
            SecretString::from("xxxAB".to_string()),
            SecretString::from("XY".to_string()),
            SecretString::from("AB_p_XY_ZZ".to_string()),
        ];
        let gapped_payload = format!("lead\n{}AB_p_XY", "x".repeat(30));
        let mut s_gap_eof = RollingStderrScrubber::new_with_explicit_secrets(
            "/tmp/test-home",
            &[],
            &gapped_explicit,
        );
        let mut out_ge = s_gap_eof.push_chunk(gapped_payload.as_bytes());
        out_ge.extend(s_gap_eof.finish());
        assert_eq!(out_ge, vec!["lead", "[REDACTED_ENV]_p_[REDACTED_ENV]"]);

        let mut s_gap_complete = RollingStderrScrubber::new_with_explicit_secrets(
            "/tmp/test-home",
            &[],
            &gapped_explicit,
        );
        let mut out_gc = s_gap_complete.push_chunk(gapped_payload.as_bytes());
        out_gc.extend(s_gap_complete.push_chunk(b"_ZZ\n"));
        out_gc.extend(s_gap_complete.finish());
        assert_eq!(out_gc, vec!["lead", "[REDACTED_ENV]"]);
    }
}

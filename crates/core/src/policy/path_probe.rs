use std::collections::{HashMap, HashSet};
use std::ffi::CStr;
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::macos::proc_collect::kill_pgid_and_descendants;
use crate::macos::spawn::{spawn_clean, CleanSpawnSpec, CleanStdio};
use crate::{CoreError, Result};

pub const MAX_PATH_ENTRIES: usize = 64;
pub const MAX_PATH_BYTES: usize = 8192;
pub const SHELL_PROBE_TIMEOUT: Duration = Duration::from_secs(3);

const ALLOWED_POSIX_SHELLS: &[&str] =
    &["/bin/zsh", "/bin/bash", "/bin/sh", "/bin/ksh", "/bin/dash"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathSnapshot {
    pub entries: Vec<String>,
    pub source: String,
    pub captured_at: i64,
    pub path_sha256: String,
}

impl PathSnapshot {
    pub fn from_entries(entries: Vec<String>, source: impl Into<String>, captured_at: i64) -> Self {
        let joined = entries.join(":");
        let path_sha256 = hex::encode(Sha256::digest(joined.as_bytes()));
        Self {
            entries,
            source: source.into(),
            captured_at,
            path_sha256,
        }
    }

    pub fn joined_path(&self) -> String {
        self.entries.join(":")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ShellProbeOutcome {
    Probed {
        shell: String,
        snapshot: PathSnapshot,
    },
    FallbackToDeterministicBase {
        reason: String,
        snapshot: PathSnapshot,
    },
}

impl ShellProbeOutcome {
    pub fn snapshot(&self) -> &PathSnapshot {
        match self {
            Self::Probed { snapshot, .. } | Self::FallbackToDeterministicBase { snapshot, .. } => {
                snapshot
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedBinaryInfo {
    pub resolved_canonical_path: String,
    pub resolved_interpreter_path: Option<String>,
    pub is_macho: bool,
    pub is_script: bool,
    pub binary_dev: u64,
    pub binary_ino: u64,
    pub binary_size: u64,
    pub binary_mtime_ns: i64,
    pub binary_sha256: String,
}

/// Deterministic macOS `PATH` scan (`SPEC_V2_3.md §4.4`), zero shell execution.
pub fn build_deterministic_macos_path(home: &Path) -> PathSnapshot {
    let mut candidates: Vec<String> = vec![
        "/opt/homebrew/bin".to_string(),
        "/usr/local/bin".to_string(),
        home.join(".local/bin").to_string_lossy().into_owned(),
        home.join(".cargo/bin").to_string_lossy().into_owned(),
        home.join(".volta/bin").to_string_lossy().into_owned(),
        home.join(".asdf/shims").to_string_lossy().into_owned(),
        home.join(".mise/shims").to_string_lossy().into_owned(),
    ];

    let euid = unsafe { libc::geteuid() };
    if let Some(nvm_bin) = find_highest_semver_nvm_bin(home, euid) {
        candidates.push(nvm_bin);
    }

    candidates.extend([
        "/usr/bin".to_string(),
        "/bin".to_string(),
        "/usr/sbin".to_string(),
        "/sbin".to_string(),
    ]);

    let entries = validate_path_entries(&candidates, euid);
    PathSnapshot::from_entries(entries, "deterministic_base", now_epoch_secs())
}

fn find_highest_semver_nvm_bin(home: &Path, euid: u32) -> Option<String> {
    let nvm_root = home.join(".nvm").join("versions").join("node");
    let read_dir = fs::read_dir(&nvm_root).ok()?;

    let mut versions: Vec<((u64, u64, u64), String)> = Vec::new();
    for entry in read_dir.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if let Some(ver) = parse_semver_triple(&name_str) {
            let bin_dir = entry.path().join("bin");
            let bin_str = bin_dir.to_string_lossy().into_owned();
            if !validate_path_entries(std::slice::from_ref(&bin_str), euid).is_empty() {
                versions.push((ver, bin_str));
            }
        }
    }

    versions.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    versions.into_iter().next().map(|(_, p)| p)
}

fn parse_semver_triple(raw: &str) -> Option<(u64, u64, u64)> {
    let trimmed = raw.trim().strip_prefix('v').unwrap_or(raw.trim());
    let mut parts = trimmed.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts
        .next()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    let patch_raw = parts.next().unwrap_or("0");
    let patch = patch_raw
        .split(['-', '+'])
        .next()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    Some((major, minor, patch))
}

/// Validates and sanitizes `PATH` entries (`SPEC_V2_3.md §4.4`):
/// - Rejects empty/relative paths (`.`, `..`, etc.)
/// - Canonicalizes symlinks and verifies existing directory
/// - Verifies `uid == 0 || uid == euid` and NOT world-writable (`mode & 0o002 == 0`)
/// - Strips `.venv` and `node_modules/.bin`
/// - Deduplicates and caps at 64 entries / 8 KiB total.
pub fn validate_path_entries(entries: &[String], euid: u32) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut total_bytes = 0usize;

    for raw in entries {
        let trimmed = raw.trim();
        if trimmed.is_empty() || !trimmed.starts_with('/') {
            continue;
        }
        let raw_path = Path::new(trimmed);
        if raw_path
            .components()
            .any(|c| matches!(c, Component::CurDir | Component::ParentDir))
        {
            continue;
        }
        if is_excluded_workspace_bin_dir(raw_path) {
            continue;
        }

        let Ok(sym_meta) = fs::symlink_metadata(raw_path) else {
            continue;
        };
        if sym_meta.file_type().is_symlink() && sym_meta.uid() != 0 && sym_meta.uid() != euid {
            continue;
        }

        let Ok(canon) = fs::canonicalize(raw_path) else {
            continue;
        };
        if is_excluded_workspace_bin_dir(&canon) {
            continue;
        }
        let Ok(meta) = fs::metadata(&canon) else {
            continue;
        };
        if !meta.is_dir() {
            continue;
        }
        if meta.uid() != 0 && meta.uid() != euid {
            continue;
        }
        if (meta.mode() & 0o002) != 0 {
            continue;
        }

        let Some(canon_str) = canon.to_str() else {
            continue;
        };
        if !seen.insert(canon_str.to_string()) {
            continue;
        }

        let added_bytes = if out.is_empty() {
            canon_str.len()
        } else {
            1 + canon_str.len()
        };
        if out.len() >= MAX_PATH_ENTRIES || total_bytes + added_bytes > MAX_PATH_BYTES {
            break;
        }
        total_bytes += added_bytes;
        out.push(canon_str.to_string());
    }

    out
}

fn is_excluded_workspace_bin_dir(path: &Path) -> bool {
    let comps: Vec<String> = path
        .components()
        .filter_map(|c| match c {
            Component::Normal(os) => Some(os.to_string_lossy().to_ascii_lowercase()),
            _ => None,
        })
        .collect();
    if comps.iter().any(|c| c == ".venv") {
        return true;
    }
    comps
        .windows(2)
        .any(|w| w[0] == "node_modules" && w[1] == ".bin")
}

/// Hardened login non-interactive POSIX shell `$PATH` probe (`SPEC_V2_3.md §4.4`):
/// - Validates original & canonical `$SHELL` verbatim in `/etc/shells`, root-owned, safe parent perms,
///   and POSIX shell allowlist (`/bin/{zsh,bash,sh,ksh,dash}`).
/// - Non-root / Homebrew / non-POSIX shells return graceful `FallbackToDeterministicBase`.
/// - Runs via `spawn_clean` with `<shell> -l -c 'printf "%s" "$PATH" >&3'`, FD 3 pipe only,
///   clean allowlist env ONLY (`HOME`, `USER`, `LOGNAME`, `SHELL`, `TERM=dumb`), bounded 8192B / 3s timeout,
///   and PGID + recursive descendant `SIGKILL` on timeout.
pub fn probe_interactive_posix_shell_path(
    home: &Path,
    shell_env: Option<&str>,
) -> ShellProbeOutcome {
    probe_interactive_posix_shell_path_inner(
        home,
        shell_env,
        Path::new("/etc/shells"),
        SHELL_PROBE_TIMEOUT,
        &["-l", "-c", r#"printf "%s" "$PATH" >&3"#],
    )
}

#[doc(hidden)]
pub fn probe_posix_shell_with_custom_invocation_for_test(
    home: &Path,
    shell_env: Option<&str>,
    etc_shells_path: &Path,
    timeout: Duration,
    args: &[&str],
) -> ShellProbeOutcome {
    probe_interactive_posix_shell_path_inner(home, shell_env, etc_shells_path, timeout, args)
}

fn probe_interactive_posix_shell_path_inner(
    home: &Path,
    shell_env: Option<&str>,
    etc_shells_path: &Path,
    timeout: Duration,
    args: &[&str],
) -> ShellProbeOutcome {
    let fallback = |reason: String| ShellProbeOutcome::FallbackToDeterministicBase {
        reason,
        snapshot: build_deterministic_macos_path(home),
    };

    let canon_shell = match validate_posix_shell(shell_env, etc_shells_path) {
        Ok(s) => s,
        Err(reason) => return fallback(reason),
    };

    let mut pipe_fds = [-1 as libc::c_int; 2];
    if unsafe { libc::pipe(pipe_fds.as_mut_ptr()) } != 0 {
        return fallback(format!("pipe failed: {}", io::Error::last_os_error()));
    }
    let read_fd = unsafe { OwnedFd::from_raw_fd(pipe_fds[0]) };
    let write_fd = unsafe { OwnedFd::from_raw_fd(pipe_fds[1]) };
    unsafe {
        libc::fcntl(read_fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC);
        libc::fcntl(write_fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC);
        let flags = libc::fcntl(read_fd.as_raw_fd(), libc::F_GETFL);
        if flags >= 0 {
            let _ = libc::fcntl(read_fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
    }

    let (user, logname) = clean_user_and_logname();
    let home_str = home.to_string_lossy().into_owned();
    let spec = CleanSpawnSpec {
        program: PathBuf::from(&canon_shell),
        args: args.iter().map(|s| (*s).to_string()).collect(),
        cwd: home.is_dir().then(|| home.to_path_buf()),
        env: vec![
            ("HOME".to_string(), home_str),
            ("USER".to_string(), user),
            ("LOGNAME".to_string(), logname),
            ("SHELL".to_string(), canon_shell.clone()),
            ("TERM".to_string(), "dumb".to_string()),
        ],
        clear_env: true,
        path_env: None,
        stdin: CleanStdio::Null,
        stdout: CleanStdio::Null,
        stderr: CleanStdio::Null,
        new_process_group: true,
    };

    let mut child = match spawn_clean(&spec, &[(write_fd.as_raw_fd(), 3)]) {
        Ok(c) => c,
        Err(e) => return fallback(format!("spawn_clean failed for {canon_shell}: {e}")),
    };
    let child_pid = child.id();
    drop(write_fd);

    let mut read_file = std::fs::File::from(read_fd);
    let deadline = Instant::now() + timeout;
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];

    loop {
        let now = Instant::now();
        if now >= deadline {
            kill_pgid_and_descendants(child_pid);
            let _ = child.wait();
            return fallback(format!(
                "shell probe timed out after {}ms",
                timeout.as_millis()
            ));
        }
        let rem_ms = deadline
            .saturating_duration_since(now)
            .as_millis()
            .min(i32::MAX as u128) as libc::c_int;

        let mut pfd = libc::pollfd {
            fd: read_file.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd as *mut libc::pollfd, 1, rem_ms) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            kill_pgid_and_descendants(child_pid);
            let _ = child.wait();
            return fallback(format!("poll failed during shell probe: {err}"));
        }
        if rc == 0 {
            kill_pgid_and_descendants(child_pid);
            let _ = child.wait();
            return fallback(format!(
                "shell probe timed out after {}ms",
                timeout.as_millis()
            ));
        }

        match read_file.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let take = n.min(MAX_PATH_BYTES.saturating_sub(buf.len()));
                buf.extend_from_slice(&chunk[..take]);
                if buf.len() >= MAX_PATH_BYTES {
                    break;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                kill_pgid_and_descendants(child_pid);
                let _ = child.wait();
                return fallback(format!("pipe read failed during shell probe: {e}"));
            }
        }
    }
    drop(read_file);

    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    kill_pgid_and_descendants(child_pid);
                    let _ = child.wait();
                    return fallback("shell probe child did not exit before deadline".to_string());
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                kill_pgid_and_descendants(child_pid);
                let _ = child.wait();
                return fallback(format!("wait failed during shell probe: {e}"));
            }
        }
    };

    if !status.success() {
        return fallback(format!("shell probe exited with status {status}"));
    }

    let raw_path_str = String::from_utf8_lossy(&buf);
    let raw_entries: Vec<String> = raw_path_str.split(':').map(str::to_string).collect();
    let euid = unsafe { libc::geteuid() };
    let validated = validate_path_entries(&raw_entries, euid);
    if validated.is_empty() {
        return fallback("shell probe produced zero valid PATH entries".to_string());
    }

    ShellProbeOutcome::Probed {
        shell: canon_shell,
        snapshot: PathSnapshot::from_entries(validated, "posix_shell_probe", now_epoch_secs()),
    }
}

fn validate_posix_shell(
    shell_env: Option<&str>,
    etc_shells_path: &Path,
) -> std::result::Result<String, String> {
    let raw = shell_env
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "SHELL environment variable is unset or empty".to_string())?;
    if !raw.starts_with('/') {
        return Err(format!("SHELL '{raw}' is not an absolute path"));
    }

    let allowed_shells = read_etc_shells(etc_shells_path)?;
    if !allowed_shells.contains(raw) {
        return Err(format!(
            "SHELL '{raw}' is not listed verbatim in {}",
            etc_shells_path.display()
        ));
    }

    let orig_path = Path::new(raw);
    verify_root_owned_safe_ancestors(orig_path)?;

    let canon = fs::canonicalize(orig_path)
        .map_err(|e| format!("failed to canonicalize SHELL '{raw}': {e}"))?;
    let canon_str = canon
        .to_str()
        .ok_or_else(|| "canonical SHELL path is not valid UTF-8".to_string())?;

    if !allowed_shells.contains(canon_str) {
        return Err(format!(
            "canonical SHELL '{canon_str}' is not listed verbatim in {}",
            etc_shells_path.display()
        ));
    }

    if !ALLOWED_POSIX_SHELLS.contains(&canon_str) {
        return Err(format!(
            "SHELL '{canon_str}' is not an allowed POSIX shell ({ALLOWED_POSIX_SHELLS:?})"
        ));
    }

    verify_root_owned_safe_ancestors(&canon)?;
    let meta = fs::metadata(&canon)
        .map_err(|e| format!("failed to stat canonical SHELL '{canon_str}': {e}"))?;
    if !meta.is_file() || meta.uid() != 0 || (meta.mode() & 0o022) != 0 {
        return Err(format!(
            "SHELL '{canon_str}' must be a root-owned non-group/world-writable regular file"
        ));
    }

    Ok(canon_str.to_string())
}

fn read_etc_shells(path: &Path) -> std::result::Result<HashSet<String>, String> {
    let content =
        fs::read_to_string(path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    let set = content
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_string)
        .collect();
    Ok(set)
}

fn verify_root_owned_safe_ancestors(path: &Path) -> std::result::Result<(), String> {
    let sym_meta = fs::symlink_metadata(path)
        .map_err(|e| format!("lstat failed for '{}': {e}", path.display()))?;
    if sym_meta.uid() != 0 || (sym_meta.mode() & 0o022) != 0 {
        return Err(format!(
            "shell path '{}' has unsafe ownership or group/world-write permissions",
            path.display()
        ));
    }

    let mut cur = path.parent();
    while let Some(dir) = cur {
        if dir.as_os_str().is_empty() {
            break;
        }
        let dir_meta = fs::symlink_metadata(dir)
            .map_err(|e| format!("lstat failed for parent dir '{}': {e}", dir.display()))?;
        if dir_meta.uid() != 0 || (dir_meta.mode() & 0o022) != 0 {
            return Err(format!(
                "shell parent dir '{}' is not root-owned with mode & 0o022 == 0",
                dir.display()
            ));
        }
        cur = dir.parent();
    }
    Ok(())
}

fn clean_user_and_logname() -> (String, String) {
    let env_user = std::env::var("USER").ok().filter(|s| !s.trim().is_empty());
    let env_logname = std::env::var("LOGNAME")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let pw_name = lookup_current_uid_username();
    let user = env_user
        .or_else(|| env_logname.clone())
        .or_else(|| pw_name.clone())
        .unwrap_or_default();
    let logname = env_logname.or(pw_name).unwrap_or_else(|| user.clone());
    (user, logname)
}

fn lookup_current_uid_username() -> Option<String> {
    let uid = unsafe { libc::geteuid() };
    let pw = unsafe { libc::getpwuid(uid) };
    if pw.is_null() {
        return None;
    }
    let name_ptr = unsafe { (*pw).pw_name };
    if name_ptr.is_null() {
        return None;
    }
    let cstr = unsafe { CStr::from_ptr(name_ptr) };
    Some(cstr.to_string_lossy().into_owned())
}

const BINARY_SHA256_CACHE_MAX_ENTRIES: usize = 256;

type BinarySha256CacheKey = (String, u64, u64, u64, i64, i64);

static BINARY_SHA256_CACHE: OnceLock<Mutex<HashMap<BinarySha256CacheKey, String>>> =
    OnceLock::new();

fn binary_sha256_cache() -> &'static Mutex<HashMap<BinarySha256CacheKey, String>> {
    BINARY_SHA256_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Fast zero-hash resolution of `command` against `path_entries`, parsing up to depth-2
/// shebangs (`#!/usr/bin/env [-S]` + `\r\n`) without computing SHA-256.
pub fn resolve_executable_and_interpreter_paths_only(
    command: &str,
    path_entries: &[String],
) -> std::result::Result<(String, Option<String>), String> {
    let canon_exe = resolve_command_path(command, path_entries).map_err(|e| e.to_string())?;
    let header_bytes = read_file_header(&canon_exe).map_err(|e| e.to_string())?;
    let resolved_interpreter_path = if header_bytes.starts_with(b"#!") {
        Some(resolve_shebang_chain(&header_bytes, path_entries, 1).map_err(|e| e.to_string())?)
    } else {
        None
    };
    Ok((
        canon_exe.to_string_lossy().into_owned(),
        resolved_interpreter_path,
    ))
}

/// Resolves `cmd` against `path_entries`, parses up to depth-2 shebangs (`#!/usr/bin/env [-S]` + `\r\n`),
/// inspects Mach-O vs script, and computes `(dev, ino, size, mtime_ns, sha256)`.
pub fn resolve_executable_and_interpreter(
    cmd: &str,
    path_entries: &[String],
) -> Result<ResolvedBinaryInfo> {
    let canon_exe = resolve_command_path(cmd, path_entries)?;
    let meta = fs::metadata(&canon_exe)?;
    let binary_dev = meta.dev();
    let binary_ino = meta.ino();
    let binary_size = meta.size();
    let binary_mtime_ns = (meta.mtime())
        .saturating_mul(1_000_000_000)
        .saturating_add(meta.mtime_nsec());
    let binary_ctime_ns = (meta.ctime())
        .saturating_mul(1_000_000_000)
        .saturating_add(meta.ctime_nsec());

    let canon_str = canon_exe.to_string_lossy().into_owned();
    let cache_key = (
        canon_str.clone(),
        binary_dev,
        binary_ino,
        binary_size,
        binary_mtime_ns,
        binary_ctime_ns,
    );
    let cached_sha = {
        let cache = binary_sha256_cache()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        cache.get(&cache_key).cloned()
    };

    let (binary_sha256, header_bytes) = if let Some(sha) = cached_sha {
        (sha, read_file_header(&canon_exe)?)
    } else {
        let (sha, hdr) = hash_and_read_header(&canon_exe)?;
        let mut cache = binary_sha256_cache()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if !cache.contains_key(&cache_key) && cache.len() >= BINARY_SHA256_CACHE_MAX_ENTRIES {
            cache.clear();
        }
        cache.insert(cache_key, sha.clone());
        (sha, hdr)
    };

    let is_macho = is_macho_magic(&header_bytes);
    let is_script = header_bytes.starts_with(b"#!");

    let resolved_interpreter_path = if is_script {
        Some(resolve_shebang_chain(&header_bytes, path_entries, 1)?)
    } else {
        None
    };

    Ok(ResolvedBinaryInfo {
        resolved_canonical_path: canon_str,
        resolved_interpreter_path,
        is_macho,
        is_script,
        binary_dev,
        binary_ino,
        binary_size,
        binary_mtime_ns,
        binary_sha256,
    })
}

fn resolve_command_path(cmd: &str, path_entries: &[String]) -> Result<PathBuf> {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return Err(CoreError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "command must not be empty",
        )));
    }

    if trimmed.contains('/') {
        let p = Path::new(trimmed);
        let canon = fs::canonicalize(p)?;
        let meta = fs::metadata(&canon)?;
        if meta.is_file() && (meta.mode() & 0o111) != 0 {
            return Ok(canon);
        }
        return Err(CoreError::Io(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("executable '{}' is not an executable regular file", trimmed),
        )));
    }

    for dir in path_entries {
        if dir.trim().is_empty() {
            continue;
        }
        let candidate = Path::new(dir).join(trimmed);
        let Ok(canon) = fs::canonicalize(&candidate) else {
            continue;
        };
        let Ok(meta) = fs::metadata(&canon) else {
            continue;
        };
        if meta.is_file() && (meta.mode() & 0o111) != 0 {
            return Ok(canon);
        }
    }

    Err(CoreError::Io(io::Error::new(
        io::ErrorKind::NotFound,
        format!("executable '{trimmed}' not found in PATH"),
    )))
}

fn read_file_header(path: &Path) -> Result<Vec<u8>> {
    let file = File::open(path)?;
    let mut header = Vec::with_capacity(512);
    file.take(512).read_to_end(&mut header)?;
    Ok(header)
}

fn hash_and_read_header(path: &Path) -> Result<(String, Vec<u8>)> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut header = Vec::with_capacity(512);
    let mut buf = [0u8; 8192];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        if header.len() < 512 {
            let take = (512 - header.len()).min(n);
            header.extend_from_slice(&buf[..take]);
        }
    }
    Ok((hex::encode(hasher.finalize()), header))
}

/// Verifies macOS Mach-O magic (`MH_MAGIC_64`, `MH_CIGAM_64`, `MH_MAGIC`, `MH_CIGAM`, `FAT_MAGIC`, `FAT_CIGAM`).
pub fn is_macho_magic(bytes: &[u8]) -> bool {
    if bytes.len() < 4 {
        return false;
    }
    let magic_be = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    match magic_be {
        0xFEED_FACF | 0xCF_FA_ED_FE | 0xFEED_FACE | 0xCE_FA_ED_FE | 0xBEBA_FECA => true,
        0xCAFE_BABE => {
            if bytes.len() < 8 {
                return false;
            }
            // Distinguish Mach-O universal binary (`nfat_arch` <= 32) from Java `.class` (`major >= 45`).
            let nfat_arch = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
            (1..=32).contains(&nfat_arch)
        }
        _ => false,
    }
}

fn resolve_shebang_chain(header: &[u8], path_entries: &[String], depth: usize) -> Result<String> {
    if depth > 2 {
        return Err(CoreError::InvalidState(
            "shebang interpreter nesting exceeds maximum depth 2".into(),
        ));
    }

    let interp_cmd = parse_shebang_command(header)?;
    let interp_canon = resolve_command_path(&interp_cmd, path_entries)?;
    let next_hdr = read_file_header(&interp_canon)?;

    if next_hdr.starts_with(b"#!") {
        if depth >= 2 {
            return Err(CoreError::InvalidState(
                "shebang interpreter nesting exceeds maximum depth 2".into(),
            ));
        }
        return resolve_shebang_chain(&next_hdr, path_entries, depth + 1);
    }

    Ok(interp_canon.to_string_lossy().into_owned())
}

fn parse_shebang_command(header: &[u8]) -> Result<String> {
    let rest = header
        .strip_prefix(b"#!")
        .ok_or_else(|| CoreError::InvalidState("missing shebang prefix".into()))?;
    let line_end = rest.iter().position(|&b| b == b'\n').unwrap_or(rest.len());
    let line_bytes = rest[..line_end]
        .strip_suffix(b"\r")
        .unwrap_or(&rest[..line_end]);
    let line = std::str::from_utf8(line_bytes)
        .map_err(|e| CoreError::InvalidState(format!("non-UTF-8 shebang line: {e}")))?
        .trim();

    let mut tokens = line.split_whitespace();
    let first = tokens
        .next()
        .ok_or_else(|| CoreError::InvalidState("empty shebang line".into()))?;
    let first_base = Path::new(first)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(first);

    if first == "/usr/bin/env" || first_base == "env" {
        let mut skip_next = false;
        for tok in tokens {
            if skip_next {
                skip_next = false;
                continue;
            }
            if tok == "-S" || tok == "-i" || tok == "--ignore-environment" || tok == "-0" {
                continue;
            }
            if tok == "-u" || tok == "-C" || tok == "--unset" || tok == "--chdir" {
                skip_next = true;
                continue;
            }
            if tok.starts_with('-') {
                continue;
            }
            if tok.contains('=') {
                continue;
            }
            return Ok(tok.to_string());
        }
        return Err(CoreError::InvalidState(
            "shebang /usr/bin/env missing target interpreter".into(),
        ));
    }

    Ok(first.to_string())
}

fn now_epoch_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use tempfile::TempDir;

    #[test]
    fn test_paths_only_and_sha256_cache_invalidation() {
        let tmp = TempDir::new().unwrap();
        let bin_dir = tmp.path().join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        let canon_bin_dir = fs::canonicalize(&bin_dir)
            .unwrap()
            .to_string_lossy()
            .into_owned();

        let runtime = bin_dir.join("my-runtime");
        fs::write(&runtime, b"\xCF\xFA\xED\xFErest-of-macho").unwrap();
        fs::set_permissions(&runtime, fs::Permissions::from_mode(0o755)).unwrap();

        let script = bin_dir.join("my-mcp");
        fs::write(&script, b"#!/usr/bin/env my-runtime\nconsole.log(1);\n").unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();

        let paths = vec![canon_bin_dir];
        let (resolved_bin, interp_bin) =
            resolve_executable_and_interpreter_paths_only("my-runtime", &paths).unwrap();
        assert_eq!(
            resolved_bin,
            fs::canonicalize(&runtime).unwrap().to_string_lossy()
        );
        assert_eq!(interp_bin, None);

        let (resolved_script, interp_script) =
            resolve_executable_and_interpreter_paths_only("my-mcp", &paths).unwrap();
        assert_eq!(
            resolved_script,
            fs::canonicalize(&script).unwrap().to_string_lossy()
        );
        assert_eq!(interp_script.as_deref(), Some(resolved_bin.as_str()));

        // Full resolution caches sha256 and invalidates immediately when content/mtime changes.
        let info1 = resolve_executable_and_interpreter("my-mcp", &paths).unwrap();
        let info2 = resolve_executable_and_interpreter("my-mcp", &paths).unwrap();
        assert_eq!(info1.binary_sha256, info2.binary_sha256);

        // Even with identical byte length, updating mtime_ns invalidates cache and re-hashes.
        let new_body = b"#!/usr/bin/env my-runtime\nconsole.log(2);\n";
        assert_eq!(
            new_body.len(),
            b"#!/usr/bin/env my-runtime\nconsole.log(1);\n".len()
        );
        std::thread::sleep(Duration::from_millis(10));
        fs::write(&script, new_body).unwrap();
        // Bump mtime explicitly in case filesystem mtime granularity coarsens sub-ms writes.
        let meta = fs::metadata(&script).unwrap();
        let bumped_sec = meta.mtime() + 2;
        let times = [
            libc::timespec {
                tv_sec: bumped_sec,
                tv_nsec: 123_456_789,
            },
            libc::timespec {
                tv_sec: bumped_sec,
                tv_nsec: 123_456_789,
            },
        ];
        let c_script = std::ffi::CString::new(script.as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(
            unsafe { libc::utimensat(libc::AT_FDCWD, c_script.as_ptr(), times.as_ptr(), 0) },
            0
        );

        let info3 = resolve_executable_and_interpreter("my-mcp", &paths).unwrap();
        assert_ne!(info3.binary_sha256, info1.binary_sha256);
    }
}

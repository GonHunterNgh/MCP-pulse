use std::fs;
use std::path::Path;

use hmac::{Hmac, Mac};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;

use crate::fs_sync::atomic_write_0600;
pub use crate::storage::hmac::{CwdState, HmacKey};
use crate::{CoreError, Result};

type HmacSha256 = Hmac<Sha256>;

const SECRET_KEY_PATTERNS: &[&str] = &[
    "KEY",
    "TOKEN",
    "SECRET",
    "PASS",
    "AUTH",
    "COOKIE",
    "CREDENTIAL",
    "PRIVATE",
    "CERT",
    "BEARER",
];

const URL_QUERY_SECRET_PATTERNS: &[&str] = &[
    "KEY",
    "TOKEN",
    "SECRET",
    "PASS",
    "AUTH",
    "COOKIE",
    "CREDENTIAL",
    "PRIVATE",
    "CERT",
    "BEARER",
    "SIG",
    "SIGNATURE",
    "APIKEY",
];

const IDENTITY_ALLOWLIST_SUFFIXES: &[&str] = &[
    "_DIR", "_PATH", "_PROFILE", "_CHANNEL", "_PORT", "_HOST", "_MODE",
];

const IDENTITY_ALLOWLIST_EXACT: &[&str] = &["PORT", "HOST", "MODE", "PROFILE"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvClassification {
    Secret,
    IdentityAllowlist,
    KeyOnly,
}

pub fn load_or_create_salt(path: &Path) -> Result<[u8; 32]> {
    if path.exists() {
        let bytes = fs::read(path)?;
        if bytes.len() != 32 {
            return Err(CoreError::InvalidState(format!(
                "invalid fingerprint salt length {} at {}",
                bytes.len(),
                path.display()
            )));
        }
        let mut salt = [0u8; 32];
        salt.copy_from_slice(&bytes);
        return Ok(salt);
    }

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let mut salt = [0u8; 32];
    getrandom::fill(&mut salt).map_err(|e| CoreError::Syscall {
        op: "getrandom",
        detail: e.to_string(),
    })?;
    atomic_write_0600(path, &salt)?;
    Ok(salt)
}

pub fn classify_env(key: &str, value: &str) -> EnvClassification {
    let upper = key.to_ascii_uppercase();

    // Denylist ALWAYS wins over allowlist.
    if SECRET_KEY_PATTERNS.iter().any(|pat| upper.contains(pat)) {
        return EnvClassification::Secret;
    }

    if value
        .trim_start()
        .starts_with(crate::macos::keychain::KEYCHAIN_URI_PREFIX)
    {
        return EnvClassification::Secret;
    }

    if url_has_sensitive_parts(value) {
        return EnvClassification::Secret;
    }

    if IDENTITY_ALLOWLIST_SUFFIXES
        .iter()
        .any(|suf| upper.ends_with(suf))
        || IDENTITY_ALLOWLIST_EXACT.contains(&upper.as_str())
    {
        return EnvClassification::IdentityAllowlist;
    }

    EnvClassification::KeyOnly
}

pub fn describe_env_for_fingerprint(
    key: &str,
    value: &SecretString,
    salt: &[u8; 32],
) -> (EnvClassification, String) {
    let raw_val = value.expose_secret();
    let class = classify_env(key, raw_val);
    let descriptor = match class {
        EnvClassification::Secret => {
            let mut mac =
                HmacSha256::new_from_slice(salt).expect("HMAC-SHA256 accepts 32-byte key");
            mac.update(key.as_bytes());
            mac.update(&[0u8]);
            mac.update(raw_val.as_bytes());
            let out = mac.finalize().into_bytes();
            // 16 bytes (32 hex chars) HMAC tag — deterministic & non-reversible.
            format!("S:{key}={}", hex::encode(&out[..16]))
        }
        EnvClassification::IdentityAllowlist => {
            let mut hasher = Sha256::new();
            hasher.update(key.as_bytes());
            hasher.update(b"=");
            hasher.update(raw_val.as_bytes());
            let digest = hasher.finalize();
            format!("A:{key}={}", hex::encode(digest))
        }
        EnvClassification::KeyOnly => format!("K:{key}"),
    };
    (class, descriptor)
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct WorkspaceScopedLogicalId(pub String);

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CrossClientServerGroup(pub String);

/// Computes Layer-1/2 `WorkspaceScopedLogicalId` via `HmacKey::hmac_identity` (`"mcpp.v5.id\0"`)
/// over canonical executable, args, strict `CwdState` (NEVER normalizing `Unknown` to `Global`),
/// and sorted deduped env kv pairs (`SPEC_V2_3.md §4.1`).
pub fn compute_workspace_scoped_logical_id(
    hmac_key: &HmacKey,
    exe_realpath: &str,
    args: &[String],
    cwd_state: &CwdState,
    env_pairs: &[(String, SecretString)],
) -> WorkspaceScopedLogicalId {
    let canonical_exe = canonicalize_or_keep(exe_realpath);
    let canonical_cwd = match cwd_state {
        CwdState::Known(path) => CwdState::Known(canonicalize_or_keep(path)),
        CwdState::Global => CwdState::Global,
        CwdState::Unknown => CwdState::Unknown,
    };
    let kv: Vec<(String, String)> = env_pairs
        .iter()
        .map(|(k, v)| (k.clone(), v.expose_secret().to_string()))
        .collect();
    WorkspaceScopedLogicalId(hmac_key.hmac_identity(&canonical_exe, args, &canonical_cwd, &kv))
}

/// Normalizes a server/package/script identifier into a canonical stem (`_` == `-`, lowercase),
/// returning `None` for generic runtimes/entrypoints (`node`, `python`, `python3`, `bun`, `npx`,
/// `uvx`, `index.js`, `main.py`, `server.js`, etc.).
pub fn normalize_server_stem(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('-') {
        return None;
    }

    // Handle scoped npm packages like `@playwright/mcp` or `@modelcontextprotocol/server-filesystem`.
    let candidate = if trimmed.starts_with('@') && trimmed.contains('/') {
        let mut parts = trimmed.split('/');
        let scope = parts.next().unwrap_or("").trim_start_matches('@');
        let pkg = parts.next().unwrap_or("");
        let pkg_norm = normalize_raw_token(pkg);
        if pkg_norm.is_empty() || is_generic_stem(&pkg_norm) {
            scope.to_string()
        } else {
            pkg.to_string()
        }
    } else {
        // If path-like, inspect filename first; if filename is generic (e.g. `dist/index.js`),
        // walk up parent directories until a non-generic package directory name is found.
        let path = std::path::Path::new(trimmed);
        if trimmed.contains('/') || trimmed.contains('\\') {
            let mut chosen: Option<String> = None;
            let mut cur = Some(path);
            while let Some(p) = cur {
                if let Some(name) = p.file_name().and_then(|s| s.to_str()) {
                    if let Some(stem) = normalize_single_segment(name) {
                        chosen = Some(stem);
                        break;
                    }
                }
                cur = p.parent();
            }
            return chosen;
        } else {
            trimmed.to_string()
        }
    };

    normalize_single_segment(&candidate)
}

fn normalize_single_segment(seg: &str) -> Option<String> {
    let mut s = normalize_raw_token(seg);
    if s.is_empty() || is_generic_stem(&s) {
        return None;
    }

    for prefix in ["mcp-server-", "server-", "mcp-"] {
        if let Some(rest) = s.strip_prefix(prefix) {
            if !rest.is_empty() && !is_generic_stem(rest) {
                s = rest.to_string();
                break;
            }
        }
    }
    for suffix in ["-mcp-server", "-server-mcp", "-mcp", "-server"] {
        if let Some(rest) = s.strip_suffix(suffix) {
            if !rest.is_empty() && !is_generic_stem(rest) {
                s = rest.to_string();
                break;
            }
        }
    }

    if s.is_empty() || is_generic_stem(&s) {
        None
    } else {
        Some(s)
    }
}

fn normalize_raw_token(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    let stripped = lower
        .strip_suffix(".mjs")
        .or_else(|| lower.strip_suffix(".cjs"))
        .or_else(|| lower.strip_suffix(".js"))
        .or_else(|| lower.strip_suffix(".ts"))
        .or_else(|| lower.strip_suffix(".py"))
        .or_else(|| lower.strip_suffix(".sh"))
        .unwrap_or(&lower);
    stripped.replace('_', "-")
}

pub fn is_generic_stem(stem: &str) -> bool {
    let s = stem.trim().to_ascii_lowercase();
    if s.is_empty() {
        return true;
    }
    if s.starts_with("python3.") || s.starts_with("python2.") {
        return true;
    }
    matches!(
        s.as_str(),
        "node"
            | "nodejs"
            | "python"
            | "python2"
            | "python3"
            | "bun"
            | "deno"
            | "npx"
            | "uvx"
            | "bunx"
            | "pnpm"
            | "yarn"
            | "npm"
            | "uv"
            | "pipx"
            | "dlx"
            | "sh"
            | "bash"
            | "zsh"
            | "dash"
            | "ksh"
            | "fish"
            | "env"
            | "index"
            | "main"
            | "server"
            | "cli"
            | "app"
            | "dist"
            | "build"
            | "src"
            | "bin"
            | "lib"
            | "node-modules"
            | "run"
            | "serve"
            | "stdio"
            | "mcp"
            | "mcp-pulse"
            | "mcp-pulsed"
            | "mcp-pulse-broker"
            | "mcppulse"
    )
}

/// Computes `CrossClientServerGroup` (advisory multi-app duplicate grouping ONLY, NEVER auto-killed).
pub fn normalize_cross_client_server_group(
    server_name: &str,
    command: Option<&str>,
    args: &[String],
) -> Option<CrossClientServerGroup> {
    if let Some(stem) = normalize_server_stem(server_name) {
        return Some(CrossClientServerGroup(stem));
    }
    for arg in args {
        if arg.starts_with('-') {
            continue;
        }
        if let Some(stem) = normalize_server_stem(arg) {
            return Some(CrossClientServerGroup(stem));
        }
    }
    if let Some(cmd) = command {
        if let Some(stem) = normalize_server_stem(cmd) {
            return Some(CrossClientServerGroup(stem));
        }
    }
    None
}

pub fn compute_fingerprint(
    exe_realpath: &str,
    args: &[String],
    cwd: Option<&str>,
    env_pairs: &[(String, SecretString)],
    salt: &[u8; 32],
) -> String {
    let canonical_exe = canonicalize_or_keep(exe_realpath);
    compute_fingerprint_precanonical(&canonical_exe, args, cwd, env_pairs, salt)
}

/// Same as `compute_fingerprint` when the caller has already canonicalized `canonical_exe`
/// (avoids redundant `std::fs::canonicalize` syscalls in hot process-classification loops).
pub fn compute_fingerprint_precanonical(
    canonical_exe: &str,
    args: &[String],
    cwd: Option<&str>,
    env_pairs: &[(String, SecretString)],
    salt: &[u8; 32],
) -> String {
    let normalized_args = args.join("\x1f");
    let cwd_norm = cwd.unwrap_or("");

    let mut env_descriptors: Vec<String> = env_pairs
        .iter()
        .map(|(k, v)| describe_env_for_fingerprint(k, v, salt).1)
        .collect();
    env_descriptors.sort_unstable();

    let mut hasher = Sha256::new();
    hasher.update(canonical_exe.as_bytes());
    hasher.update([0u8]);
    hasher.update(normalized_args.as_bytes());
    hasher.update([0u8]);
    hasher.update(cwd_norm.as_bytes());
    hasher.update([0u8]);
    for (idx, desc) in env_descriptors.iter().enumerate() {
        if idx > 0 {
            hasher.update([0x1f]);
        }
        hasher.update(desc.as_bytes());
    }

    hex::encode(hasher.finalize())
}

/// Computes the 2-tier logical fingerprint used to group redundant MCP instances
/// across different workspace directories (`cwd` and `--path`/`--cwd`/`--workspace` flags),
/// while preserving distinct profile env vars and salted HMAC secret digests.
pub fn compute_logical_fingerprint(
    exe_realpath: &str,
    args: &[String],
    env_pairs: &[(String, SecretString)],
    salt: &[u8; 32],
) -> String {
    let stripped_args = strip_cwd_flags(args);
    compute_fingerprint(exe_realpath, &stripped_args, None, env_pairs, salt)
}

pub(crate) fn compute_logical_fingerprint_precanonical(
    canonical_exe: &str,
    args: &[String],
    env_pairs: &[(String, SecretString)],
    salt: &[u8; 32],
) -> String {
    let stripped_args = strip_cwd_flags(args);
    compute_fingerprint_precanonical(canonical_exe, &stripped_args, None, env_pairs, salt)
}

/// Computes a salted digest over secret environment variables ONLY (for Share Test #6).
/// Returns `None` when no secret env vars are present.
pub fn compute_secret_scope_digest(
    env_pairs: &[(String, SecretString)],
    salt: &[u8; 32],
) -> Option<String> {
    let mut secret_descriptors: Vec<String> = env_pairs
        .iter()
        .filter_map(|(k, v)| {
            let (class, desc) = describe_env_for_fingerprint(k, v, salt);
            (class == EnvClassification::Secret).then_some(desc)
        })
        .collect();

    if secret_descriptors.is_empty() {
        return None;
    }

    secret_descriptors.sort_unstable();
    let mut hasher = Sha256::new();
    for (idx, desc) in secret_descriptors.iter().enumerate() {
        if idx > 0 {
            hasher.update([0x1f]);
        }
        hasher.update(desc.as_bytes());
    }
    Some(hex::encode(hasher.finalize()))
}

/// Central redactor for stderr/log lines (RM2):
/// masks `sk-...`, `Bearer ...`, `key=...`, `token=...`, `secret=...`, `password=...`,
/// `Authorization: ...`, and normalizes `home_dir` to `$HOME`.
pub fn redact_log_line(line: &str, home_dir: &str) -> String {
    let step1 = redact_authorization_headers(line);
    let step2 = redact_bearer_tokens(&step1);
    let step3 = redact_sk_keys(&step2);
    let step4 = redact_sensitive_kv(&step3);

    let trimmed_home = home_dir.trim_end_matches('/');
    if !trimmed_home.is_empty() {
        step4.replace(trimmed_home, "$HOME")
    } else {
        step4
    }
}

fn strip_cwd_flags(args: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len());
    let mut i = 0usize;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--path" || arg == "--cwd" || arg == "--workspace" {
            // Skip flag and its separate value argument if present.
            i += if i + 1 < args.len() { 2 } else { 1 };
            continue;
        }
        if arg.starts_with("--path=")
            || arg.starts_with("--cwd=")
            || arg.starts_with("--workspace=")
        {
            i += 1;
            continue;
        }
        out.push(arg.clone());
        i += 1;
    }
    out
}

fn redact_authorization_headers(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    let mut last_copied = 0usize;

    while i < bytes.len() {
        if i + 13 <= bytes.len()
            && bytes[i..i + 13].eq_ignore_ascii_case(b"authorization")
            && (i == 0 || !is_ident_char(bytes[i - 1]))
        {
            let mut j = i + 13;
            if j < bytes.len() && (bytes[j] == b'"' || bytes[j] == b'\'') {
                j += 1;
            }
            while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b':' {
                j += 1;
                while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                    j += 1;
                }
                if j < bytes.len() {
                    if bytes[j] == b'"' || bytes[j] == b'\'' {
                        let quote = bytes[j];
                        let val_start = j + 1;
                        let val_end = find_closing_quote(bytes, val_start, quote);
                        out.push_str(&input[last_copied..val_start]);
                        out.push_str("[REDACTED]");
                        last_copied = val_end;
                        i = val_end;
                        continue;
                    }
                    // Check if auth scheme like `Bearer ` or `Basic ` precedes the token.
                    let token_end = find_unquoted_value_end(bytes, j);
                    let first_tok = &input[j..token_end];
                    if matches!(
                        first_tok.to_ascii_lowercase().as_str(),
                        "bearer" | "basic" | "token" | "digest" | "apikey"
                    ) {
                        let mut k = token_end;
                        while k < bytes.len() && matches!(bytes[k], b' ' | b'\t') {
                            k += 1;
                        }
                        if k < bytes.len() {
                            let cred_end = find_unquoted_value_end(bytes, k);
                            if cred_end > k {
                                out.push_str(&input[last_copied..k]);
                                out.push_str("[REDACTED]");
                                last_copied = cred_end;
                                i = cred_end;
                                continue;
                            }
                        }
                    }
                    if token_end > j {
                        out.push_str(&input[last_copied..j]);
                        out.push_str("[REDACTED]");
                        last_copied = token_end;
                        i = token_end;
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

fn redact_bearer_tokens(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    let mut last_copied = 0usize;

    while i < bytes.len() {
        if i + 7 <= bytes.len()
            && bytes[i..i + 6].eq_ignore_ascii_case(b"bearer")
            && (i == 0 || !is_ident_char(bytes[i - 1]))
            && matches!(bytes[i + 6], b' ' | b'\t')
        {
            let mut val_start = i + 6;
            while val_start < bytes.len() && matches!(bytes[val_start], b' ' | b'\t') {
                val_start += 1;
            }
            if val_start < bytes.len() {
                let val_end = find_unquoted_value_end(bytes, val_start);
                if val_end > val_start {
                    out.push_str(&input[last_copied..val_start]);
                    out.push_str("[REDACTED]");
                    last_copied = val_end;
                    i = val_end;
                    continue;
                }
            }
        }
        i += 1;
    }

    out.push_str(&input[last_copied..]);
    out
}

fn redact_sk_keys(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    let mut last_copied = 0usize;

    while i < bytes.len() {
        if i + 6 <= bytes.len()
            && &bytes[i..i + 3] == b"sk-"
            && (i == 0 || !is_ident_char(bytes[i - 1]))
        {
            let mut end = i + 3;
            while end < bytes.len()
                && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_' || bytes[end] == b'-')
            {
                end += 1;
            }
            if end - (i + 3) >= 3 {
                out.push_str(&input[last_copied..i]);
                out.push_str("[REDACTED]");
                last_copied = end;
                i = end;
                continue;
            }
        }
        i += 1;
    }

    out.push_str(&input[last_copied..]);
    out
}

fn redact_sensitive_kv(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    let mut last_copied = 0usize;

    while i < bytes.len() {
        if bytes[i] == b'=' || bytes[i] == b':' {
            // Walk backward past optional whitespace and optional quote around key.
            let mut key_end = i;
            while key_end > last_copied && matches!(bytes[key_end - 1], b' ' | b'\t') {
                key_end -= 1;
            }
            let had_quote = key_end > last_copied
                && (bytes[key_end - 1] == b'"' || bytes[key_end - 1] == b'\'');
            if had_quote {
                key_end -= 1;
            }
            let mut key_start = key_end;
            while key_start > last_copied && is_kv_key_char(bytes[key_start - 1]) {
                key_start -= 1;
            }
            let key = &input[key_start..key_end];
            let valid_boundary = key_start == last_copied || !is_kv_key_char(bytes[key_start - 1]);

            if !key.is_empty() && valid_boundary && is_sensitive_kv_key(key) {
                let mut val_start = i + 1;
                while val_start < bytes.len() && matches!(bytes[val_start], b' ' | b'\t') {
                    val_start += 1;
                }
                if val_start < bytes.len() {
                    if bytes[val_start] == b'"' || bytes[val_start] == b'\'' {
                        let quote = bytes[val_start];
                        let inner_start = val_start + 1;
                        let inner_end = find_closing_quote(bytes, inner_start, quote);
                        out.push_str(&input[last_copied..inner_start]);
                        out.push_str("[REDACTED]");
                        last_copied = inner_end;
                        i = inner_end;
                        continue;
                    } else if bytes[i] == b'=' {
                        // Only redact unquoted values after `=` (or avoid URL `https://` after `:`).
                        let val_end = find_unquoted_value_end(bytes, val_start);
                        if val_end > val_start {
                            out.push_str(&input[last_copied..val_start]);
                            out.push_str("[REDACTED]");
                            last_copied = val_end;
                            i = val_end;
                            continue;
                        }
                    }
                }
            }
        }
        i += 1;
    }

    out.push_str(&input[last_copied..]);
    out
}

fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_kv_key_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn is_sensitive_kv_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "key" | "apikey" | "token" | "secret" | "password" | "passwd" | "credential"
    ) {
        return true;
    }
    for suffix in [
        "_key",
        "-key",
        "_apikey",
        "-apikey",
        "_token",
        "-token",
        "_secret",
        "-secret",
        "_password",
        "-password",
        "_passwd",
        "-passwd",
        "_credential",
        "-credential",
    ] {
        if lower.ends_with(suffix) {
            return true;
        }
    }
    // CamelCase suffixes such as `apiKey`, `accessToken`, `clientSecret`, `dbPassword`
    ["Key", "Token", "Secret", "Password", "Passwd", "Credential"]
        .iter()
        .any(|suf| key.len() > suf.len() && key.ends_with(suf))
}

fn find_closing_quote(bytes: &[u8], start: usize, quote: u8) -> usize {
    let mut i = start;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        if bytes[i] == quote || bytes[i] == b'\r' || bytes[i] == b'\n' {
            return i;
        }
        i += 1;
    }
    bytes.len()
}

fn find_unquoted_value_end(bytes: &[u8], start: usize) -> usize {
    let mut i = start;
    while i < bytes.len() {
        if matches!(
            bytes[i],
            b' ' | b'\t' | b'\r' | b'\n' | b'&' | b',' | b';' | b')' | b']' | b'}' | b'"' | b'\''
        ) {
            break;
        }
        i += 1;
    }
    i
}

fn canonicalize_or_keep(path: &str) -> String {
    if path.is_empty() {
        return String::new();
    }
    match fs::canonicalize(path) {
        Ok(p) => p.to_string_lossy().into_owned(),
        Err(_) => path.to_string(),
    }
}

fn url_has_sensitive_parts(raw: &str) -> bool {
    let trimmed = raw.trim();
    if !trimmed.contains("://") {
        return false;
    }
    let Ok(parsed) = Url::parse(trimmed) else {
        return false;
    };
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return true;
    }
    parsed.query_pairs().any(|(k, _)| {
        let ku = k.to_ascii_uppercase();
        URL_QUERY_SECRET_PATTERNS.iter().any(|pat| ku.contains(pat))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_classify_env_always_marks_keychain_uris_as_secret() {
        // Overrides IdentityAllowlist (`_PORT`, `HOST`, etc.) and KeyOnly names.
        assert_eq!(
            classify_env("DB_PORT", "keychain://dev.mcppulse.secrets/db_port"),
            EnvClassification::Secret
        );
        assert_eq!(
            classify_env("HOST", "keychain://my_host_secret"),
            EnvClassification::Secret
        );
        assert_eq!(
            classify_env("CUSTOM_VALUE", "keychain://custom_item"),
            EnvClassification::Secret
        );
        assert_eq!(
            classify_env("CUSTOM_VALUE", "  keychain://trimmed_item"),
            EnvClassification::Secret
        );

        // Non-keychain values preserve existing classification behavior.
        assert_eq!(
            classify_env("DB_PORT", "5432"),
            EnvClassification::IdentityAllowlist
        );
        assert_eq!(
            classify_env("CUSTOM_VALUE", "plain_text"),
            EnvClassification::KeyOnly
        );
    }
}

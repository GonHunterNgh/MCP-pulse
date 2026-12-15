use std::collections::BTreeSet;
use std::path::Path;

use serde::{Deserialize, Serialize};
use url::Url;

use crate::config::wrap::wrap_denylist_reason;
use crate::config::{ClientId, ParsedServer, TransportKind};
use crate::macos::code_sign::static_signing_identifier;
use crate::model::classifier::{classify_safety_class, SafetyClass};
use crate::model::fingerprint::redact_log_line;
use crate::policy::path_probe::{resolve_executable_and_interpreter, ResolvedBinaryInfo};

pub const AUTO_WRAP_SHARE_MODE: &str = "lazy_only_no_share";

const FROZEN_SAFE_FLAGS: &[&str] = &[
    "stdio",
    "--stdio",
    "mcp",
    "serve",
    "--transport=stdio",
    "--transport",
    "--quiet",
    "-q",
    "--verbose",
    "-v",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactedReviewPreview {
    pub share_mode: String,
    pub redacted_command_preview: String,
    pub redacted_args_preview: Vec<String>,
    pub redacted_env_keys: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AutoWrapClassification {
    AutoEligibleLazyOnly {
        share_mode: String,
        resolved_binary: ResolvedBinaryInfo,
        safety_class: SafetyClass,
    },
    NeedsReview {
        reason_codes: Vec<String>,
        redacted_preview: RedactedReviewPreview,
    },
    Excluded {
        reason_code: String,
    },
}

#[derive(Debug, Clone)]
pub struct AutoWrapCandidateInput {
    pub client: ClientId,
    pub server_name: String,
    pub parsed: ParsedServer,
    pub env_pairs: Vec<(String, String)>,
    pub path_snapshot_entries: Vec<String>,
    pub live_host_path_entries: Option<Vec<String>>,
    pub already_wrapped: bool,
    pub is_synced_stub: bool,
}

/// Evaluates whether a configured MCP server passes the strict allowlist Auto-Wrap gate (`SPEC_V2_3.md §4.4`).
/// - Always enforces `auto_wrap != auto_share` (`lazy_only_no_share`).
/// - Allows ONLY standalone Mach-O executables with frozen safe flags, strict Tier-1 env,
///   `Stateless` safety class, matching host PATH, and unambiguous config.
/// - Routes interpreters, scripts, runners (`npx`/`uvx`/`bunx`/`pnpm dlx`/`yarn dlx`/`deno run`/`docker`),
///   non-allowlisted flags/paths, non-Tier-1 env (`DEBUG`, `FORCE_COLOR`, `${VAR}`), Browser/Stateful servers,
///   and OpenCode dual-schema ambiguities to `NeedsReview` with redacted preview.
pub fn evaluate_auto_wrap_eligibility(input: &AutoWrapCandidateInput) -> AutoWrapClassification {
    if input.client == ClientId::Hermes {
        return AutoWrapClassification::Excluded {
            reason_code: "hermes_no_wrap_v2".to_string(),
        };
    }
    if input.already_wrapped {
        return AutoWrapClassification::Excluded {
            reason_code: "already_wrapped".to_string(),
        };
    }
    if input.is_synced_stub {
        return AutoWrapClassification::Excluded {
            reason_code: "synced_stub".to_string(),
        };
    }
    if input.parsed.project_scoped {
        return AutoWrapClassification::Excluded {
            reason_code: "project_scoped_read_only".to_string(),
        };
    }
    if input.parsed.transport == TransportKind::Remote {
        return AutoWrapClassification::Excluded {
            reason_code: "remote_transport_no_wrap".to_string(),
        };
    }
    if !input.parsed.ambiguous
        && (input.parsed.transport == TransportKind::InvalidOrEmpty || !input.parsed.wrappable)
    {
        return AutoWrapClassification::Excluded {
            reason_code: "non_wrappable_entry".to_string(),
        };
    }
    if !input.parsed.ambiguous {
        if let Some(reason) = wrap_denylist_reason(&input.parsed) {
            return AutoWrapClassification::Excluded {
                reason_code: reason.to_string(),
            };
        }
    }

    let Some(cmd) = input
        .parsed
        .command
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return AutoWrapClassification::Excluded {
            reason_code: "missing_command".to_string(),
        };
    };

    let mut reasons: Vec<String> = Vec::new();
    let mut push_reason = |code: &str| {
        if !reasons.iter().any(|r| r == code) {
            reasons.push(code.to_string());
        }
    };

    if input.parsed.ambiguous {
        push_reason("ambiguous_opencode_schema");
    }

    if is_package_runner_or_container_invocation(cmd, &input.parsed.args) {
        push_reason("package_runner_or_container");
    }

    if cmd.contains('/') && !cmd.starts_with('/') {
        push_reason("relative_command_path");
    }

    if let Some(ref live_path) = input.live_host_path_entries {
        if !cmd.contains('/') {
            let snap_res = resolve_executable_and_interpreter(cmd, &input.path_snapshot_entries)
                .ok()
                .map(|r| r.resolved_canonical_path);
            let live_res = resolve_executable_and_interpreter(cmd, live_path)
                .ok()
                .map(|r| r.resolved_canonical_path);
            if snap_res != live_res {
                push_reason("host_path_mismatch");
            }
        }
    }

    let resolved_bin = match resolve_executable_and_interpreter(cmd, &input.path_snapshot_entries) {
        Ok(info) => {
            if info.is_script || info.resolved_interpreter_path.is_some() {
                push_reason("script_or_shebang");
            }
            if !info.is_macho {
                push_reason("not_standalone_macho");
            }
            if is_forbidden_interpreter_or_runner_path(cmd)
                || is_forbidden_interpreter_or_runner_path(&info.resolved_canonical_path)
            {
                push_reason("interpreter_or_runner_binary");
            }
            if let Some(signing_id) =
                static_signing_identifier(Path::new(&info.resolved_canonical_path))
            {
                if is_forbidden_signing_identifier(&signing_id) {
                    push_reason("interpreter_signing_id");
                }
            }
            Some(info)
        }
        Err(_) => {
            if is_forbidden_interpreter_or_runner_path(cmd) {
                push_reason("interpreter_or_runner_binary");
            }
            push_reason("unresolved_executable");
            None
        }
    };

    validate_args_against_frozen_allowlist(&input.parsed.args, &mut push_reason);

    // Enforce strict Tier-1 env allowlist (both key+value pairs and parsed env_refs).
    if !validate_tier1_env(&input.env_pairs, &input.parsed) {
        push_reason("non_tier1_env");
    }

    let mut env_keys: Vec<String> = input.env_pairs.iter().map(|(k, _)| k.clone()).collect();
    for k in &input.parsed.env_refs {
        if !env_keys.contains(k) {
            env_keys.push(k.clone());
        }
    }
    let safety_class =
        classify_safety_class(&input.server_name, Some(cmd), &input.parsed.args, &env_keys);
    if safety_class != SafetyClass::Stateless {
        push_reason("browser_or_stateful_safety_class");
    }

    if !reasons.is_empty() {
        return AutoWrapClassification::NeedsReview {
            reason_codes: reasons,
            redacted_preview: redact_review_preview(cmd, &input.parsed.args, &input.env_pairs),
        };
    }

    match resolved_bin {
        Some(bin) => AutoWrapClassification::AutoEligibleLazyOnly {
            share_mode: AUTO_WRAP_SHARE_MODE.to_string(),
            resolved_binary: bin,
            safety_class,
        },
        None => AutoWrapClassification::NeedsReview {
            reason_codes: vec!["unresolved_executable".to_string()],
            redacted_preview: redact_review_preview(cmd, &input.parsed.args, &input.env_pairs),
        },
    }
}

fn validate_args_against_frozen_allowlist(args: &[String], push_reason: &mut impl FnMut(&str)) {
    let mut i = 0usize;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--transport" {
            let next_ok = args.get(i + 1).is_some_and(|v| v == "stdio");
            if !next_ok {
                push_reason("non_allowlisted_arg");
            }
            i += if args.get(i + 1).is_some() { 2 } else { 1 };
            continue;
        }
        if !FROZEN_SAFE_FLAGS.contains(&arg.as_str()) {
            if is_relative_path_like(arg) {
                push_reason("relative_path_arg");
            }
            push_reason("non_allowlisted_arg");
        }
        i += 1;
    }
}

fn is_relative_path_like(arg: &str) -> bool {
    let trimmed = arg.trim();
    if trimmed.starts_with("./") || trimmed.starts_with("../") || trimmed == "." || trimmed == ".."
    {
        return true;
    }
    if !trimmed.starts_with('-')
        && !trimmed.starts_with('/')
        && !trimmed.contains("://")
        && trimmed.contains('/')
    {
        return true;
    }
    false
}

fn is_package_runner_or_container_invocation(cmd: &str, args: &[String]) -> bool {
    let base = file_name_lower(cmd);
    if matches!(
        base.as_str(),
        "npx" | "uvx" | "bunx" | "pipx" | "docker" | "podman" | "nerdctl" | "nix" | "nix-shell"
    ) {
        return true;
    }
    let first_non_flag = args
        .iter()
        .find(|a| !a.starts_with('-'))
        .map(|s| s.to_ascii_lowercase());
    match base.as_str() {
        "pnpm" | "yarn" => first_non_flag.as_deref() == Some("dlx"),
        "deno" => first_non_flag.as_deref() == Some("run"),
        "uv" => matches!(first_non_flag.as_deref(), Some("run" | "tool")),
        _ => false,
    }
}

fn is_forbidden_interpreter_or_runner_path(path_or_cmd: &str) -> bool {
    let base = file_name_lower(path_or_cmd);
    if base.starts_with("python3.") || base.starts_with("python2.") {
        return true;
    }
    matches!(
        base.as_str(),
        "sh" | "bash"
            | "zsh"
            | "dash"
            | "ksh"
            | "csh"
            | "tcsh"
            | "fish"
            | "env"
            | "osascript"
            | "node"
            | "nodejs"
            | "python"
            | "python2"
            | "python3"
            | "bun"
            | "deno"
            | "ruby"
            | "perl"
            | "php"
            | "lua"
            | "java"
            | "npx"
            | "uv"
            | "uvx"
            | "pipx"
            | "bunx"
            | "pnpm"
            | "yarn"
            | "npm"
            | "docker"
            | "podman"
            | "nerdctl"
            | "orbctl"
            | "kubectl"
            | "ssh"
            | "sudo"
            | "su"
    )
}

fn is_forbidden_signing_identifier(signing_id: &str) -> bool {
    let id = signing_id.trim().to_ascii_lowercase();
    if id.is_empty() {
        return false;
    }
    const EXACT_OR_PREFIXES: &[&str] = &[
        "com.apple.sh",
        "com.apple.bash",
        "com.apple.zsh",
        "com.apple.dash",
        "com.apple.ksh",
        "com.apple.csh",
        "com.apple.tcsh",
        "com.apple.env",
        "com.apple.osascript",
        "com.apple.dt.xcode_select.tool-shim-public",
        "com.apple.python",
        "com.apple.ruby",
        "com.apple.perl",
        "org.python.",
        "org.nodejs.",
        "com.nodejs.",
        "com.oven.bun",
        "sh.bun.",
        "land.deno.",
        "com.docker.",
        "org.ruby-lang.",
        "org.perl.",
    ];
    if EXACT_OR_PREFIXES
        .iter()
        .any(|p| id == *p || id.starts_with(p))
    {
        return true;
    }

    // Homebrew/custom-built interpreter signing identifiers such as `python3-<hash>` or `node-<hash>`.
    for stem in [
        "python", "node", "bun", "deno", "ruby", "perl", "bash", "zsh", "fish", "docker", "podman",
    ] {
        if id == stem
            || id.starts_with(&format!("{stem}-"))
            || id.starts_with(&format!("{stem}."))
            || id
                .strip_prefix(stem)
                .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
        {
            return true;
        }
    }

    false
}

/// Validates strict Tier-1 env allowlist (`SPEC_V2_3.md §4.4`):
/// - `NODE_ENV ∈ {production, development, test}`
/// - `TZ` `^[A-Za-z0-9_/+.-]{1,64}$`
/// - `LANG` / `LC_ALL` `^[A-Za-z0-9_.-]{1,32}$`
/// - `NO_COLOR ∈ {0, 1, true, false}`
/// - `LOG_LEVEL` / `RUST_LOG ∈ {error, warn, info, debug, trace}`
/// - NO `DEBUG`, NO `FORCE_COLOR`, NO `${VAR}`!
pub fn is_tier1_env_kv(key: &str, value: &str) -> bool {
    if value.contains("${") || value.contains('$') {
        return false;
    }
    match key {
        "NODE_ENV" => matches!(value, "production" | "development" | "test"),
        "TZ" => {
            !value.is_empty()
                && value.len() <= 64
                && !value.contains("..")
                && value.bytes().all(|b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'/' | b'+' | b'.' | b'-')
                })
        }
        "LANG" | "LC_ALL" => {
            !value.is_empty()
                && value.len() <= 32
                && !value.contains("..")
                && value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
        }
        "NO_COLOR" => matches!(value, "0" | "1" | "true" | "false"),
        "LOG_LEVEL" | "RUST_LOG" => {
            matches!(value, "error" | "warn" | "info" | "debug" | "trace")
        }
        _ => false,
    }
}

fn validate_tier1_env(env_pairs: &[(String, String)], parsed: &ParsedServer) -> bool {
    for (k, v) in env_pairs {
        if !is_tier1_env_kv(k, v) {
            return false;
        }
    }
    if parsed.has_env && env_pairs.is_empty() {
        return false;
    }
    for k in &parsed.env_refs {
        if !matches!(
            k.as_str(),
            "NODE_ENV" | "TZ" | "LANG" | "LC_ALL" | "NO_COLOR" | "LOG_LEVEL" | "RUST_LOG"
        ) {
            return false;
        }
    }
    true
}

/// Produces a secret-free Review Queue preview (`SPEC_V2_3.md §4.4`):
/// - Redacts ALL env values (shows keys only)
/// - Redacts secret-looking arg values (`Bearer ...`, `://user:pass@`, `--token`/`--key`/`--secret`/`--header`,
///   and high-entropy strings `>= 24` chars).
pub fn redact_review_preview(
    command: &str,
    args: &[String],
    env_pairs: &[(String, String)],
) -> RedactedReviewPreview {
    let env_keys: BTreeSet<String> = env_pairs.iter().map(|(k, _)| k.clone()).collect();

    let mut redacted_args = Vec::with_capacity(args.len());
    let mut redact_next = false;
    for arg in args {
        if redact_next {
            redacted_args.push("[REDACTED]".to_string());
            redact_next = false;
            continue;
        }
        if is_secret_flag_expecting_next_value(arg) {
            redacted_args.push(arg.clone());
            redact_next = true;
            continue;
        }
        redacted_args.push(redact_single_arg_token(arg));
    }

    RedactedReviewPreview {
        share_mode: AUTO_WRAP_SHARE_MODE.to_string(),
        redacted_command_preview: redact_single_arg_token(command),
        redacted_args_preview: redacted_args,
        redacted_env_keys: env_keys.into_iter().collect(),
    }
}

fn is_secret_flag_expecting_next_value(arg: &str) -> bool {
    let trimmed = arg.trim();
    if trimmed == "-H" {
        return true;
    }
    if trimmed.contains('=') || !trimmed.starts_with('-') {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    is_secret_flag_name(&lower)
}

fn is_secret_flag_name(flag_lower: &str) -> bool {
    let name = flag_lower.trim_start_matches('-');
    if matches!(
        name,
        "token"
            | "key"
            | "apikey"
            | "api-key"
            | "api_key"
            | "secret"
            | "password"
            | "passwd"
            | "auth"
            | "bearer"
            | "header"
            | "credential"
            | "authorization"
    ) {
        return true;
    }
    [
        "-token",
        "_token",
        "-key",
        "_key",
        "-secret",
        "_secret",
        "-password",
        "_password",
        "-passwd",
        "_passwd",
        "-auth",
        "_auth",
        "-header",
        "_header",
        "-credential",
        "_credential",
    ]
    .iter()
    .any(|suf| name.ends_with(suf))
}

fn redact_single_arg_token(arg: &str) -> String {
    // 1. `--secret-flag=val` -> `--secret-flag=[REDACTED]` (or redact `val` when secret-like).
    if arg.trim_start().starts_with('-') {
        if let Some((lhs, rhs)) = arg.split_once('=') {
            let lhs_lower = lhs.trim().to_ascii_lowercase();
            if is_secret_flag_name(&lhs_lower) {
                return format!("{lhs}=[REDACTED]");
            }
            let redacted_rhs = redact_value_payload(rhs);
            return format!("{lhs}={redacted_rhs}");
        }
    }

    redact_value_payload(arg)
}

fn redact_value_payload(raw: &str) -> String {
    let step1 = redact_url_userinfo_and_query(raw);
    let step2 = redact_log_line(&step1, "");
    if step2 != raw {
        return step2;
    }
    if is_high_entropy_secret(raw) {
        return "[REDACTED]".to_string();
    }
    step2
}

fn redact_url_userinfo_and_query(raw: &str) -> String {
    if !raw.contains("://") {
        return raw.to_string();
    }
    if let Ok(mut parsed) = Url::parse(raw.trim()) {
        let had_userinfo = !parsed.username().is_empty() || parsed.password().is_some();
        if had_userinfo {
            let _ = parsed.set_username("REDACTED");
            let _ = parsed.set_password(None);
        }
        let query_pairs: Vec<(String, String)> = parsed
            .query_pairs()
            .map(|(k, v)| {
                let ku = k.to_ascii_uppercase();
                let sensitive = [
                    "KEY",
                    "TOKEN",
                    "SECRET",
                    "PASS",
                    "AUTH",
                    "COOKIE",
                    "CREDENTIAL",
                    "BEARER",
                    "SIG",
                ]
                .iter()
                .any(|p| ku.contains(p));
                if sensitive {
                    (k.into_owned(), "[REDACTED]".to_string())
                } else {
                    (k.into_owned(), v.into_owned())
                }
            })
            .collect();
        if !query_pairs.is_empty() {
            let mut qp = parsed.query_pairs_mut();
            qp.clear();
            for (k, v) in query_pairs {
                qp.append_pair(&k, &v);
            }
        }
        let mut s = parsed.to_string();
        if had_userinfo {
            s = s.replace("://REDACTED@", "://[REDACTED]@");
        }
        s = s.replace("%5BREDACTED%5D", "[REDACTED]");
        return s;
    }

    // Fallback if malformed URL contains `://user:pass@`.
    if let Some(scheme_idx) = raw.find("://") {
        let after_scheme = &raw[scheme_idx + 3..];
        if let Some(at_rel) = after_scheme.find('@') {
            if !after_scheme[..at_rel].contains('/') {
                return format!(
                    "{}://[REDACTED]@{}",
                    &raw[..scheme_idx],
                    &after_scheme[at_rel + 1..]
                );
            }
        }
    }
    raw.to_string()
}

fn is_high_entropy_secret(raw: &str) -> bool {
    let s = raw.trim();
    if s.len() < 24 || s.chars().any(char::is_whitespace) {
        return false;
    }
    // Preserve regular paths, npm package specs, URLs without userinfo, and plain kebab flags.
    if s.starts_with('/')
        || s.starts_with("./")
        || s.starts_with("../")
        || s.starts_with("~/")
        || s.starts_with('@')
        || s.contains("://")
    {
        return false;
    }
    if s.starts_with("--")
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b == b'-' || b.is_ascii_digit())
    {
        return false;
    }

    let mut counts = [0u32; 256];
    let bytes = s.as_bytes();
    let mut has_upper = false;
    let mut has_lower = false;
    let mut has_digit = false;
    for &b in bytes {
        counts[b as usize] += 1;
        has_upper |= b.is_ascii_uppercase();
        has_lower |= b.is_ascii_lowercase();
        has_digit |= b.is_ascii_digit();
    }

    let len = bytes.len() as f64;
    let mut entropy = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / len;
            entropy -= p * p.log2();
        }
    }

    let mixed_classes = (has_upper as u8 + has_lower as u8 + has_digit as u8) >= 2;
    entropy >= 3.2 || (mixed_classes && bytes.len() >= 24 && entropy >= 2.5)
}

fn file_name_lower(path: &str) -> String {
    Path::new(path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(path)
        .to_ascii_lowercase()
}

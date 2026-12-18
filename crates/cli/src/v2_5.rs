use std::io::{self, Read};

use clap::ValueEnum;
use mcp_pulse_core::config::ClientId;
use mcp_pulse_core::macos::keychain::{
    delete_secret, is_keychain_uri, list_accounts, parse_keychain_uri, set_secret,
    validate_service_name, KeychainError, KeychainRef, DEFAULT_KEYCHAIN_SERVICE,
};
use mcp_pulse_ipc::errors::ErrorCode;
use mcp_pulse_ipc::protocol::{
    RemoteProbeResultDto, ServerToolsResponseDto, ToolCallStatsResponseDto,
};

use crate::emit_cli_error_value;

/// Maximum secret payload accepted via `--stdin` for `mcp-pulse keychain set` (1 MiB).
pub const MAX_KEYCHAIN_SECRET_BYTES: usize = 1024 * 1024;

/// Unbounded fetch limit sent to `Command::ListMcps { compact: true, .. }` when client-side
/// `--sort` is active, bypassing the daemon's `limit.unwrap_or(10)` default so every eligible
/// row is returned before client-side sorting and `--limit` truncation.
pub const LIST_SORT_FETCH_LIMIT: usize = usize::MAX;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ListSortBy {
    /// Sort descending by estimated context token tax (`tok` / `estimated_tokens`)
    Tokens,
    /// Sort descending by memory footprint (`mb` / `self_phys_footprint_mb`)
    Mb,
    /// Sort descending by 24h tool call count (`calls` / `tool_calls_24h`)
    Calls,
}

impl ListSortBy {
    pub fn compact_field_name(self) -> &'static str {
        match self {
            Self::Tokens => "tok",
            Self::Mb => "mb",
            Self::Calls => "calls",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ToolPolicyMode {
    Denylist,
    Allowlist,
}

impl ToolPolicyMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Denylist => "denylist",
            Self::Allowlist => "allowlist",
        }
    }
}

/// Parses and canonicalizes all 13 AI client slugs (14 `ClientId` variants + `"opencode"`
/// auto-detect) along with kebab-case and display-name aliases.
pub fn parse_client_slug_arg(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("client slug must not be empty".to_string());
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower == "opencode" {
        return Ok("opencode".to_string());
    }
    if let Some(c) = ClientId::from_slug(&lower) {
        return Ok(c.slug().to_string());
    }
    let mapped = match lower.as_str() {
        "opencode-jsonc" | "opencode (jsonc)" => Some(ClientId::OpenCodeJsonc),
        "opencode-json" | "opencode (json)" => Some(ClientId::OpenCodeJson),
        "claude-desktop" | "claude desktop" => Some(ClientId::ClaudeDesktop),
        "claude-code" | "claude code" => Some(ClientId::ClaudeCode),
        "vs-code" | "vs code" => Some(ClientId::VsCode),
        "gemini-cli" | "gemini cli" | "gemini" => Some(ClientId::GeminiCli),
        "vscode-insiders" | "vs-code-insiders" | "vs code insiders" | "code-insiders" => {
            Some(ClientId::VsCodeInsiders)
        }
        "claude-dev" => Some(ClientId::Cline),
        "roo-code" | "roo code" | "roo-cline" => Some(ClientId::RooCode),
        _ => ClientId::all()
            .iter()
            .copied()
            .find(|c| c.display_name().eq_ignore_ascii_case(trimmed)),
    };
    if let Some(c) = mapped {
        Ok(c.slug().to_string())
    } else {
        Err(format!(
            "unknown client '{trimmed}'; expected one of: antigravity, opencode, opencode_jsonc, opencode_json, claude_desktop, claude_code, vscode, vscode_insiders, codex, hermes, cursor, windsurf, gemini_cli, cline, roo_code (kebab-case aliases supported)"
        ))
    }
}

/// Normalizes a client slug if recognized, otherwise returns the trimmed input unchanged
/// (used for hybrid `<client>` or `<server_id>` target arguments).
pub fn normalize_client_slug_lossy(raw: &str) -> String {
    parse_client_slug_arg(raw).unwrap_or_else(|_| raw.trim().to_string())
}

/// Ensures the requested compact `--fields` include the field required by `--sort`,
/// returning `(effective_fields, injected_sort_field_to_strip)`.
pub fn prepare_list_fields_for_sort(
    fields: Option<Vec<String>>,
    compact: bool,
    sort: Option<ListSortBy>,
) -> (Option<Vec<String>>, Option<&'static str>) {
    let Some(sort_by) = sort else {
        return (fields, None);
    };
    if !compact {
        return (fields, None);
    }
    let Some(mut list) = fields else {
        return (None, None);
    };
    if list.is_empty() {
        return (Some(list), None);
    }
    let needed = sort_by.compact_field_name();
    if list.iter().any(|f| f == needed) {
        (Some(list), None)
    } else {
        list.push(needed.to_string());
        (Some(list), Some(needed))
    }
}

/// Prunes empty/default v2.5 fields from `status --compact` JSON while keeping
/// `tok_total` and `tok_grade` surfaced when present.
pub fn prune_compact_status_value(mut val: serde_json::Value) -> serde_json::Value {
    if let Some(obj) = val.as_object_mut() {
        if obj
            .get("tok_total")
            .is_some_and(|v| v.is_null() || v.as_u64() == Some(0))
        {
            obj.remove("tok_total");
        }
        if obj
            .get("tok_grade")
            .is_some_and(|v| v.is_null() || v.as_str() == Some(""))
        {
            obj.remove("tok_grade");
        }
    }
    val
}

/// Prunes null/false optional compact fields (including `pid: null` for sleeping,
/// remote, and project-scoped entries) while preserving `tok`, `grade`, `calls`,
/// `remote`, `remote_type`, and `project: true` whenever populated.
pub fn prune_compact_list_value(mut val: serde_json::Value) -> serde_json::Value {
    if let Some(arr) = val.as_array_mut() {
        for item in arr {
            if let Some(obj) = item.as_object_mut() {
                for key in [
                    "pid",
                    "start",
                    "mb",
                    "tree_mb",
                    "remote",
                    "tok",
                    "grade",
                    "calls",
                    "remote_type",
                ] {
                    if obj.get(key).is_some_and(serde_json::Value::is_null) {
                        obj.remove(key);
                    }
                }
                if obj
                    .get("project")
                    .is_some_and(|v| v.is_null() || v.as_bool() == Some(false))
                {
                    obj.remove("project");
                }
            }
        }
    }
    val
}

fn extract_sort_metric(item: &serde_json::Value, sort_by: ListSortBy) -> u64 {
    match sort_by {
        ListSortBy::Tokens => item
            .get("tok")
            .or_else(|| item.get("estimated_tokens"))
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0),
        ListSortBy::Mb => item
            .get("mb")
            .or_else(|| item.get("self_phys_footprint_mb"))
            .or_else(|| item.get("tree_mb"))
            .or_else(|| item.get("tree_upper_bound_mb"))
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0),
        ListSortBy::Calls => item
            .get("calls")
            .or_else(|| item.get("tool_calls_24h"))
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0),
    }
}

/// Applies stable descending sort (`tokens`, `mb`, or `calls`), strips any temporary
/// injected sort field, and truncates to `final_limit`.
pub fn apply_list_sort_and_limit(
    mut val: serde_json::Value,
    sort: Option<ListSortBy>,
    final_limit: Option<usize>,
    strip_injected_field: Option<&str>,
) -> serde_json::Value {
    if let Some(arr) = val.as_array_mut() {
        if let Some(sort_by) = sort {
            arr.sort_by(|a, b| {
                extract_sort_metric(b, sort_by).cmp(&extract_sort_metric(a, sort_by))
            });
        }
        if let Some(lim) = final_limit {
            arr.truncate(lim);
        }
        if let Some(field) = strip_injected_field {
            for item in arr.iter_mut() {
                if let Some(obj) = item.as_object_mut() {
                    obj.remove(field);
                }
            }
        }
    }
    val
}

/// Resolves `<name>` + optional `--service` into a validated `KeychainRef`.
/// Accepts either a plain account name or a `keychain://...` URI.
pub fn resolve_keychain_target(
    name: &str,
    service_override: Option<&str>,
) -> Result<KeychainRef, String> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err("keychain item name must not be empty".to_string());
    }
    if is_keychain_uri(trimmed) {
        let parsed = parse_keychain_uri(trimmed)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "invalid keychain:// URI".to_string())?;
        if let Some(svc) = service_override {
            let svc_trimmed = svc.trim();
            validate_service_name(svc_trimmed).map_err(|e| e.to_string())?;
            if svc_trimmed != parsed.service {
                return Err(format!(
                    "conflicting --service '{svc_trimmed}' for URI '{}'; omit --service or match '{}'",
                    parsed.format_keychain_uri(),
                    parsed.service
                ));
            }
        }
        Ok(parsed)
    } else {
        let svc = service_override
            .map(str::trim)
            .unwrap_or(DEFAULT_KEYCHAIN_SERVICE);
        KeychainRef::new(svc, trimmed).map_err(|e| e.to_string())
    }
}

/// Validates that `raw` is a syntactically valid `keychain://...` URI for `keychain bind`.
pub fn validate_keychain_bind_ref(raw: &str) -> Result<KeychainRef, String> {
    let trimmed = raw.trim();
    match parse_keychain_uri(trimmed) {
        Ok(Some(kref)) => Ok(kref),
        Ok(None) => Err(
            "keychain_ref must start with 'keychain://' (e.g. keychain://my_token or keychain://dev.mcppulse.secrets/my_token)"
                .to_string(),
        ),
        Err(e) => Err(e.to_string()),
    }
}

/// Validates an environment variable key name for `keychain bind`.
pub fn validate_env_key(env_key: &str) -> Result<(), String> {
    let trimmed = env_key.trim();
    if trimmed.is_empty() {
        return Err("env_key must not be empty".to_string());
    }
    if trimmed.contains('=') || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("env_key must not contain '=', whitespace, or control characters".to_string());
    }
    Ok(())
}

/// Strips at most ONE trailing `\n` or `\r\n` from raw stdin secret bytes in place.
pub fn trim_single_trailing_newline(bytes: &mut Vec<u8>) {
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
        if bytes.last() == Some(&b'\r') {
            bytes.pop();
        }
    }
}

fn wipe_bytes(buf: &mut [u8]) {
    buf.fill(0);
    std::hint::black_box(buf);
}

fn read_secret_from_reader<R: Read>(reader: R) -> Result<String, String> {
    let mut buf = Vec::new();
    let mut limited = reader.take((MAX_KEYCHAIN_SECRET_BYTES as u64) + 1);
    if let Err(e) = limited.read_to_end(&mut buf) {
        wipe_bytes(&mut buf);
        return Err(format!("failed reading secret from stdin: {e}"));
    }
    if buf.len() > MAX_KEYCHAIN_SECRET_BYTES {
        wipe_bytes(&mut buf);
        return Err(format!(
            "secret from stdin exceeds maximum size of {MAX_KEYCHAIN_SECRET_BYTES} bytes"
        ));
    }
    trim_single_trailing_newline(&mut buf);
    if buf.is_empty() {
        wipe_bytes(&mut buf);
        return Err("secret value from stdin is empty".to_string());
    }
    match String::from_utf8(buf) {
        Ok(s) => Ok(s),
        Err(err) => {
            let mut bad = err.into_bytes();
            wipe_bytes(&mut bad);
            Err("secret value from stdin is not valid UTF-8".to_string())
        }
    }
}

fn read_secret_from_env(var_name: &str) -> Result<String, String> {
    let trimmed = var_name.trim();
    if trimmed.is_empty() {
        return Err("--env variable name must not be empty".to_string());
    }
    match std::env::var(trimmed) {
        Ok(val) if val.is_empty() => Err(format!("environment variable '{trimmed}' is empty")),
        Ok(val) => Ok(val),
        Err(std::env::VarError::NotPresent) => {
            Err(format!("environment variable '{trimmed}' is not set"))
        }
        Err(std::env::VarError::NotUnicode(_)) => Err(format!(
            "environment variable '{trimmed}' is not valid UTF-8"
        )),
    }
}

fn emit_keychain_error(json_output: bool, err: &KeychainError) -> i32 {
    let (code, exit_code, hint) = match err {
        KeychainError::InvalidUri(_) => (ErrorCode::ErrInvalidArgument, 3, None),
        KeychainError::Locked { .. } => (
            ErrorCode::ErrKeychainLocked,
            1,
            Some("Unlock your macOS login Keychain and retry."),
        ),
        KeychainError::NotFound { .. } => (ErrorCode::ErrNotFound, 1, None),
        KeychainError::Unavailable { .. } => (ErrorCode::ErrKeychainUnavailable, 1, None),
        KeychainError::InvalidUtf8 { .. } => (ErrorCode::ErrInternal, 1, None),
    };
    let msg = err.to_string();
    if json_output {
        let code_val = serde_json::to_value(code)
            .unwrap_or_else(|_| serde_json::Value::String("ERR_INTERNAL".into()));
        let mut obj = serde_json::json!({
            "error": code_val,
            "code": code_val,
            "message": msg,
        });
        if let (Some(h), Some(map)) = (hint, obj.as_object_mut()) {
            map.insert("hint".to_string(), serde_json::Value::String(h.to_string()));
        }
        println!("{obj}");
    } else {
        eprintln!("{code:?}: {msg}");
        if let Some(h) = hint {
            eprintln!("hint: {h}");
        }
    }
    exit_code
}

/// Executes `mcp-pulse keychain set` 100% locally via `Security.framework` FFI.
/// NEVER opens a Unix socket to `mcp-pulsed` and NEVER prints the secret value.
pub fn handle_keychain_set_local(
    name: &str,
    from_stdin: bool,
    from_env: Option<&str>,
    service: Option<&str>,
    json_output: bool,
) -> i32 {
    let kref = match resolve_keychain_target(name, service) {
        Ok(k) => k,
        Err(msg) => {
            emit_cli_error_value(json_output, ErrorCode::ErrInvalidArgument, &msg);
            return 3;
        }
    };

    let raw_secret = match (from_stdin, from_env) {
        (true, None) => read_secret_from_reader(io::stdin().lock()),
        (false, Some(var)) => read_secret_from_env(var),
        _ => Err("specify exactly one of --stdin or --env <VAR>".to_string()),
    };

    let secret_str = match raw_secret {
        Ok(s) => s,
        Err(msg) => {
            emit_cli_error_value(json_output, ErrorCode::ErrInvalidArgument, &msg);
            return 3;
        }
    };

    // Move owned String directly into `secrecy::SecretString` via type inference so
    // secret memory is zeroized on drop and raw bytes never leave this process.
    if let Err(err) = set_secret(&kref, &secret_str.into()) {
        return emit_keychain_error(json_output, &err);
    }

    let uri = kref.format_keychain_uri();
    if json_output {
        println!(
            "{}",
            serde_json::json!({
                "stored": true,
                "keychain_ref": uri,
                "service": kref.service,
                "account": kref.account,
            })
        );
    } else {
        println!("Stored secret in macOS Keychain: {uri}");
    }
    0
}

/// Partitioned result of validating raw macOS Keychain account names under a service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeychainListPartition {
    pub refs: Vec<String>,
    pub invalid_accounts: Vec<String>,
}

/// Validates each account name with `KeychainRef::new` so externally-created items
/// containing spaces, slashes, `..`, or control characters are never emitted as usable
/// `keychain://` references.
pub fn partition_keychain_accounts(service: &str, accounts: &[String]) -> KeychainListPartition {
    let mut refs = Vec::new();
    let mut invalid_accounts = Vec::new();
    for acct in accounts {
        match KeychainRef::new(service, acct) {
            Ok(kref) => refs.push(kref.format_keychain_uri()),
            Err(_) => invalid_accounts.push(acct.clone()),
        }
    }
    KeychainListPartition {
        refs,
        invalid_accounts,
    }
}

pub fn format_keychain_list_human(service: &str, accounts: &[String]) -> String {
    if accounts.is_empty() {
        return format!("No Keychain items found for service '{service}'.");
    }
    let part = partition_keychain_accounts(service, accounts);
    let mut lines = Vec::with_capacity(accounts.len());
    for r in &part.refs {
        lines.push(r.clone());
    }
    for acct in &part.invalid_accounts {
        lines.push(format!(
            "{acct:?} (unavailable for binding: invalid keychain:// account name)"
        ));
    }
    lines.join("\n")
}

/// Executes `mcp-pulse keychain list` 100% locally via `Security.framework` FFI (names only).
pub fn handle_keychain_list_local(service: Option<&str>, json_output: bool) -> i32 {
    let svc = service.map(str::trim).unwrap_or(DEFAULT_KEYCHAIN_SERVICE);
    if let Err(err) = validate_service_name(svc) {
        return emit_keychain_error(json_output, &err);
    }
    let accounts = match list_accounts(svc) {
        Ok(list) => list,
        Err(err) => return emit_keychain_error(json_output, &err),
    };
    let part = partition_keychain_accounts(svc, &accounts);
    if json_output {
        let mut payload = serde_json::json!({
            "service": svc,
            "accounts": accounts,
            "refs": part.refs,
        });
        if !part.invalid_accounts.is_empty() {
            if let Some(obj) = payload.as_object_mut() {
                obj.insert(
                    "unavailable_accounts".to_string(),
                    serde_json::json!(part.invalid_accounts),
                );
            }
        }
        println!("{payload}");
    } else {
        println!("{}", format_keychain_list_human(svc, &accounts));
    }
    0
}

/// Executes `mcp-pulse keychain delete` 100% locally via `Security.framework` FFI.
/// Fails cleanly with exit code 3 when `--yes` is absent, without touching Keychain.
pub fn handle_keychain_delete_local(
    name: &str,
    yes: bool,
    service: Option<&str>,
    json_output: bool,
) -> i32 {
    if !yes {
        emit_cli_error_value(
            json_output,
            ErrorCode::ErrInvalidArgument,
            "refusing to delete Keychain item without explicit --yes confirmation",
        );
        return 3;
    }

    let kref = match resolve_keychain_target(name, service) {
        Ok(k) => k,
        Err(msg) => {
            emit_cli_error_value(json_output, ErrorCode::ErrInvalidArgument, &msg);
            return 3;
        }
    };

    let deleted = match delete_secret(&kref) {
        Ok(d) => d,
        Err(err) => return emit_keychain_error(json_output, &err),
    };

    let uri = kref.format_keychain_uri();
    if json_output {
        println!(
            "{}",
            serde_json::json!({
                "deleted": deleted,
                "keychain_ref": uri,
                "service": kref.service,
                "account": kref.account,
            })
        );
    } else if deleted {
        println!("Deleted Keychain item: {uri}");
    } else {
        println!("Keychain item not found (nothing deleted): {uri}");
    }
    0
}

pub fn format_server_tools_human(resp: &ServerToolsResponseDto, compact: bool) -> String {
    let total = resp.tools.len();
    let enabled_count = resp.tools.iter().filter(|t| t.enabled).count();
    let mode = if resp.mode.is_empty() {
        "denylist"
    } else {
        resp.mode.as_str()
    };
    let drift = if resp.drift_state.is_empty() {
        "clean"
    } else {
        resp.drift_state.as_str()
    };
    let grade = if resp.token_grade.is_empty() {
        "-"
    } else {
        resp.token_grade.as_str()
    };

    let mut lines = Vec::new();
    if compact {
        lines.push(format!(
            "server={} mode={} strict_block={} drift={} tok={}/{} saved={} grade={} tools={}/{}",
            resp.server_id,
            mode,
            resp.strict_block,
            drift,
            resp.enabled_tokens,
            resp.raw_tokens,
            resp.saved_tokens,
            grade,
            enabled_count,
            total
        ));
        for tool in &resp.tools {
            let state = if tool.enabled { "on" } else { "off" };
            let pin = if tool.pin_status.is_empty() {
                "-"
            } else {
                tool.pin_status.as_str()
            };
            if tool.risk_flags.is_empty() {
                lines.push(format!(
                    "{state}\t{}\t~{}\t{}c\t{pin}",
                    tool.name, tool.estimated_tokens, tool.calls_24h
                ));
            } else {
                lines.push(format!(
                    "{state}\t{}\t~{}\t{}c\t{pin}\t{}",
                    tool.name,
                    tool.estimated_tokens,
                    tool.calls_24h,
                    tool.risk_flags.join(",")
                ));
            }
        }
        return lines.join("\n");
    }

    lines.push(format!(
        "Server: {}  Mode: {}  Strict-Block: {}  Drift: {}",
        resp.server_id,
        mode,
        if resp.strict_block { "on" } else { "off" },
        drift
    ));
    lines.push(format!(
        "Tokens: ~{} enabled / ~{} raw (saved: ~{}, grade: {})  Tools: {}/{}",
        resp.enabled_tokens, resp.raw_tokens, resp.saved_tokens, grade, enabled_count, total
    ));

    if resp.tools.is_empty() {
        lines.push(format!(
            "No cached tools found for server '{}'.",
            resp.server_id
        ));
        return lines.join("\n");
    }

    let name_w = resp
        .tools
        .iter()
        .map(|t| t.name.len())
        .max()
        .unwrap_or(4)
        .clamp(4, 40);
    lines.push(String::new());
    lines.push(format!(
        "{:<5}  {:<name_w$}  {:>8}  {:>9}  {:<10}  FLAGS",
        "STATE", "TOOL", "~TOKENS", "CALLS_24H", "PIN"
    ));
    for tool in &resp.tools {
        let state = if tool.enabled { "on" } else { "off" };
        let pin = if tool.pin_status.is_empty() {
            "-"
        } else {
            tool.pin_status.as_str()
        };
        let flags = if tool.risk_flags.is_empty() {
            "-".to_string()
        } else {
            tool.risk_flags.join(",")
        };
        lines.push(format!(
            "{:<5}  {:<name_w$}  {:>8}  {:>9}  {:<10}  {}",
            state,
            tool.name,
            format!("~{}", tool.estimated_tokens),
            tool.calls_24h,
            pin,
            flags
        ));
    }
    lines.join("\n")
}

pub fn format_tool_policy_update_human(server_id: &str, val: &serde_json::Value) -> String {
    let broker_unconfirmed_warning = "\nWarning: saved in state DB, but live broker policy reload was not confirmed (broker offline or unreachable); a still-running broker may retain its previous cached policy until reloaded.";
    if let Ok(resp) = serde_json::from_value::<ServerToolsResponseDto>(val.clone()) {
        if !resp.server_id.is_empty() || !resp.mode.is_empty() || !resp.tools.is_empty() {
            let sid = if resp.server_id.is_empty() {
                server_id
            } else {
                resp.server_id.as_str()
            };
            let enabled = resp.tools.iter().filter(|t| t.enabled).count();
            let total = resp.tools.len();
            let mode = if resp.mode.is_empty() {
                "denylist"
            } else {
                resp.mode.as_str()
            };
            let grade = if resp.token_grade.is_empty() {
                "-"
            } else {
                resp.token_grade.as_str()
            };
            let mut out = format!(
                "Updated tool policy for {sid}: mode={mode}, tools={enabled}/{total}, tokens=~{}/{} (saved ~{}, grade {grade})",
                resp.enabled_tokens, resp.raw_tokens, resp.saved_tokens
            );
            if resp.broker_applied == Some(false) {
                out.push_str(broker_unconfirmed_warning);
            }
            return out;
        }
    }
    let mut out = format!("Updated tool policy for {server_id}: {val}");
    if val
        .get("broker_applied")
        .and_then(serde_json::Value::as_bool)
        == Some(false)
    {
        out.push_str(broker_unconfirmed_warning);
    }
    out
}

pub fn format_strict_block_update_human(
    server_id: &str,
    enabled: bool,
    val: &serde_json::Value,
) -> String {
    let mut out = format!(
        "Updated strict rug-pull blocking for {server_id}: {}",
        if enabled { "enabled" } else { "disabled" }
    );
    if val
        .get("broker_applied")
        .and_then(serde_json::Value::as_bool)
        == Some(false)
    {
        out.push_str(
            "\nWarning: saved in state DB, but live broker pin reload was not confirmed (broker offline or unreachable); a still-running broker may retain its previous drift-blocking state until reloaded.",
        );
    }
    out
}

pub fn format_tool_call_stats_human(resp: &ToolCallStatsResponseDto, compact: bool) -> String {
    let mut lines = Vec::new();
    if compact {
        lines.push(format!(
            "total_calls_24h={} servers={} recent={}",
            resp.total_calls_24h,
            resp.by_server.len(),
            resp.recent.len()
        ));
        for srv in &resp.by_server {
            lines.push(format!(
                "srv\t{}\t{}c\terr={}\tblk={}\tavg={}ms",
                srv.server_id,
                srv.calls_24h,
                srv.error_calls_24h,
                srv.blocked_calls_24h,
                srv.avg_duration_ms
            ));
        }
        for call in &resp.recent {
            lines.push(format!(
                "call\t{}\t{}\t{}\t{}\t{}ms\t{}",
                call.ts_unix_ms,
                call.client,
                call.server_id,
                call.tool_name,
                call.duration_ms,
                call.outcome
            ));
        }
        return lines.join("\n");
    }

    lines.push(format!(
        "Tool Call Stats (24h total: {}, metadata-only)",
        resp.total_calls_24h
    ));
    if resp.by_server.is_empty() {
        lines.push("  By Server: (none)".to_string());
    } else {
        let srv_w = resp
            .by_server
            .iter()
            .map(|s| s.server_id.len())
            .max()
            .unwrap_or(6)
            .clamp(6, 40);
        lines.push(String::new());
        lines.push(format!(
            "{:<srv_w$}  {:>9}  {:>6}  {:>7}  {:>6}",
            "SERVER", "CALLS_24H", "ERRORS", "BLOCKED", "AVG_MS"
        ));
        for srv in &resp.by_server {
            lines.push(format!(
                "{:<srv_w$}  {:>9}  {:>6}  {:>7}  {:>6}",
                srv.server_id,
                srv.calls_24h,
                srv.error_calls_24h,
                srv.blocked_calls_24h,
                srv.avg_duration_ms
            ));
        }
    }

    if resp.recent.is_empty() {
        lines.push("  Recent Calls: (none)".to_string());
    } else {
        lines.push(String::new());
        lines.push("Recent Calls (metadata-only; zero args/bodies):".to_string());
        for call in &resp.recent {
            lines.push(format!(
                "  {}  {}  {}  {}  {}ms  {}",
                call.ts_unix_ms,
                call.client,
                call.server_id,
                call.tool_name,
                call.duration_ms,
                call.outcome
            ));
        }
    }

    lines.join("\n")
}

pub fn format_proxy_sleep_all_human(val: &serde_json::Value) -> String {
    let slept = val
        .get("slept_count")
        .or_else(|| val.get("slept"))
        .or_else(|| val.get("count"))
        .and_then(serde_json::Value::as_u64);
    let skipped = val
        .get("skipped_busy")
        .or_else(|| val.get("skipped"))
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    match slept {
        Some(n) if skipped > 0 => {
            format!("Slept {n} active proxy server(s) ({skipped} busy server(s) skipped).")
        }
        Some(n) => format!("Slept {n} active proxy server(s)."),
        None => "Requested sleep-all for active proxy servers.".to_string(),
    }
}

pub fn format_remote_probe_human(resp: &RemoteProbeResultDto) -> String {
    let status_str = resp
        .status_code
        .map(|s| format!("HTTP {s}"))
        .unwrap_or_else(|| "HTTP n/a".to_string());
    let transport = if resp.detected_transport.is_empty() {
        "unknown"
    } else {
        resp.detected_transport.as_str()
    };
    let deprecated_tag = if resp.deprecated_sse {
        " [DEPRECATED SSE]"
    } else {
        ""
    };
    let mut lines = vec![
        format!("Remote MCP Probe: {}/{}", resp.client, resp.server_name),
        format!("  URL:          {}", resp.url_display),
        format!(
            "  Reachable:    {} ({}, {}ms)",
            if resp.reachable { "yes" } else { "no" },
            status_str,
            resp.latency_ms
        ),
        format!("  Transport:    {transport}{deprecated_tag}"),
        format!(
            "  OAuth:        {}",
            if resp.oauth_required {
                "required"
            } else {
                "not required"
            }
        ),
    ];
    if !resp.authorization_servers.is_empty() {
        lines.push(format!(
            "  Auth Servers: {}",
            resp.authorization_servers.join(", ")
        ));
    }
    if !resp.scopes_supported.is_empty() {
        lines.push(format!(
            "  Scopes:       {}",
            resp.scopes_supported.join(", ")
        ));
    }
    if let Some(ref err) = resp.error {
        lines.push(format!("  Error:        {err}"));
    }
    lines.join("\n")
}

pub fn format_keychain_bind_human(
    client: &str,
    server: &str,
    env_key: &str,
    keychain_ref: &str,
    dry_run: bool,
    replayed: bool,
    val: &serde_json::Value,
) -> String {
    if dry_run {
        return format!("Dry-run: would bind {client}/{server} env {env_key} -> {keychain_ref}");
    }
    let warning_msg = val
        .get("warning")
        .and_then(serde_json::Value::as_str)
        .filter(|w| !w.trim().is_empty());
    let broker_unconfirmed = val
        .get("broker_applied")
        .and_then(serde_json::Value::as_bool)
        == Some(false);
    let superseded = val.get("superseded").and_then(serde_json::Value::as_bool) == Some(true);

    if replayed {
        let mut out = format!(
            "Replayed historical bind for {client}/{server} env {env_key} -> {keychain_ref} (replayed cached response — verify current config)"
        );
        if let Some(warn) = warning_msg {
            out.push_str(&format!("\nHistorical warning: {warn}"));
        } else if broker_unconfirmed {
            out.push_str(
                "\nHistorical warning: live broker config invalidation was not confirmed in the original response.",
            );
        }
        return out;
    }

    let mut out = if superseded {
        format!(
            "Saved bind for {client}/{server} env {env_key} -> {keychain_ref}, but a newer configuration replaced the saved bind (superseded)"
        )
    } else {
        format!("Bound {client}/{server} env {env_key} -> {keychain_ref}")
    };

    if broker_unconfirmed || (superseded && warning_msg.is_some()) {
        if let Some(warn) = warning_msg {
            out.push_str(&format!("\nWarning: {warn}"));
        } else {
            out.push_str(
                "\nWarning: saved in state DB, but live broker config invalidation was not confirmed; run `mcp-pulse proxy sleep-all` or restart the server so warm upstreams pick up the updated Keychain reference.",
            );
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use mcp_pulse_ipc::protocol::{ServerCallSummaryDto, ServerToolInfoDto, ToolCallMetaDto};
    use serde_json::json;

    #[test]
    fn test_parse_client_slug_arg_covers_all_13_clients_and_aliases() {
        for client in ClientId::all() {
            assert_eq!(
                parse_client_slug_arg(client.slug()).unwrap(),
                client.slug(),
                "canonical slug failed for {client:?}"
            );
            assert_eq!(
                parse_client_slug_arg(client.display_name()).unwrap(),
                client.slug(),
                "display name failed for {client:?}"
            );
        }

        let aliases = [
            ("opencode", "opencode"),
            ("opencode-jsonc", "opencode_jsonc"),
            ("opencode-json", "opencode_json"),
            ("claude-desktop", "claude_desktop"),
            ("claude-code", "claude_code"),
            ("vs-code", "vscode"),
            ("gemini-cli", "gemini_cli"),
            ("gemini", "gemini_cli"),
            ("vscode-insiders", "vscode_insiders"),
            ("vs-code-insiders", "vscode_insiders"),
            ("code-insiders", "vscode_insiders"),
            ("cline", "cline"),
            ("claude-dev", "cline"),
            ("roo-code", "roo_code"),
            ("roo-cline", "roo_code"),
        ];
        for (input, expected) in aliases {
            assert_eq!(
                parse_client_slug_arg(input).unwrap(),
                expected,
                "alias '{input}' should normalize to '{expected}'"
            );
        }

        assert!(parse_client_slug_arg("").is_err());
        assert!(parse_client_slug_arg("unknown-client").is_err());
    }

    #[test]
    fn test_trim_single_trailing_newline_only_strips_one() {
        let mut a = b"tok123\n".to_vec();
        trim_single_trailing_newline(&mut a);
        assert_eq!(a, b"tok123");

        let mut b = b"tok123\r\n".to_vec();
        trim_single_trailing_newline(&mut b);
        assert_eq!(b, b"tok123");

        let mut c = b"tok123\n\n".to_vec();
        trim_single_trailing_newline(&mut c);
        assert_eq!(c, b"tok123\n");

        let mut d = b"tok123".to_vec();
        trim_single_trailing_newline(&mut d);
        assert_eq!(d, b"tok123");
    }

    #[test]
    fn test_read_secret_from_reader_trims_and_rejects_empty() {
        let s = read_secret_from_reader("my-api-key\r\n".as_bytes()).unwrap();
        assert_eq!(s, "my-api-key");

        assert!(read_secret_from_reader("".as_bytes()).is_err());
        assert!(read_secret_from_reader("\n".as_bytes()).is_err());
        assert!(read_secret_from_reader(&[0xff, 0xfe][..]).is_err());
    }

    #[test]
    fn test_resolve_keychain_target_and_bind_validation() {
        let def = resolve_keychain_target("github_token", None).unwrap();
        assert_eq!(def.service, DEFAULT_KEYCHAIN_SERVICE);
        assert_eq!(def.account, "github_token");

        let custom = resolve_keychain_target("github_token", Some("com.acme.mcp")).unwrap();
        assert_eq!(custom.service, "com.acme.mcp");
        assert_eq!(custom.account, "github_token");

        let uri = resolve_keychain_target("keychain://com.acme.mcp/github_token", None).unwrap();
        assert_eq!(uri, custom);

        assert!(resolve_keychain_target("keychain://com.acme.mcp/tok", Some("other.svc")).is_err());
        assert!(resolve_keychain_target("../escape", None).is_err());
        assert!(resolve_keychain_target("bad/name", None).is_err());

        assert!(validate_keychain_bind_ref("keychain://github_token").is_ok());
        assert!(validate_keychain_bind_ref("keychain://dev.mcppulse.secrets/gh").is_ok());
        assert!(validate_keychain_bind_ref("ghp_plaintext_secret").is_err());
        assert!(validate_keychain_bind_ref("keychain://../bad").is_err());
    }

    #[test]
    fn test_partition_and_format_keychain_accounts_filters_invalid_refs() {
        let accounts = vec![
            "github_token".to_string(),
            "work token".to_string(),
            "bad/slash".to_string(),
            "../escape".to_string(),
            "valid.key-1".to_string(),
        ];
        let part = partition_keychain_accounts(DEFAULT_KEYCHAIN_SERVICE, &accounts);
        assert_eq!(
            part.refs,
            vec![
                "keychain://dev.mcppulse.secrets/github_token",
                "keychain://dev.mcppulse.secrets/valid.key-1",
            ]
        );
        assert_eq!(
            part.invalid_accounts,
            vec!["work token", "bad/slash", "../escape"]
        );

        let human = format_keychain_list_human(DEFAULT_KEYCHAIN_SERVICE, &accounts);
        assert!(human.contains("keychain://dev.mcppulse.secrets/github_token"));
        assert!(human.contains("keychain://dev.mcppulse.secrets/valid.key-1"));
        assert!(!human.contains("keychain://dev.mcppulse.secrets/work token"));
        assert!(human.contains("\"work token\" (unavailable for binding"));
        assert!(human.contains("\"bad/slash\" (unavailable for binding"));

        assert_eq!(
            format_keychain_list_human(DEFAULT_KEYCHAIN_SERVICE, &[]),
            "No Keychain items found for service 'dev.mcppulse.secrets'."
        );
    }

    #[test]
    fn test_apply_list_sort_and_limit_compact_and_full() {
        let compact_items = json!([
            { "n": "alpha", "mb": 50, "tok": 1200, "calls": 3 },
            { "n": "beta", "mb": 200, "tok": 500, "calls": 40 },
            { "n": "gamma", "mb": 100, "tok": 8000, "calls": 10 }
        ]);

        let by_tok = apply_list_sort_and_limit(
            compact_items.clone(),
            Some(ListSortBy::Tokens),
            Some(2),
            None,
        );
        assert_eq!(by_tok[0]["n"], "gamma");
        assert_eq!(by_tok[1]["n"], "alpha");
        assert_eq!(by_tok.as_array().unwrap().len(), 2);

        let by_mb =
            apply_list_sort_and_limit(compact_items.clone(), Some(ListSortBy::Mb), None, None);
        assert_eq!(by_mb[0]["n"], "beta");
        assert_eq!(by_mb[1]["n"], "gamma");

        let by_calls =
            apply_list_sort_and_limit(compact_items, Some(ListSortBy::Calls), None, Some("calls"));
        assert_eq!(by_calls[0]["n"], "beta");
        assert!(by_calls[0].get("calls").is_none());

        let full_items = json!([
            { "name": "s1", "self_phys_footprint_mb": 30, "estimated_tokens": 900, "tool_calls_24h": 1 },
            { "name": "s2", "self_phys_footprint_mb": 90, "estimated_tokens": 4500, "tool_calls_24h": 25 }
        ]);
        let full_sorted =
            apply_list_sort_and_limit(full_items, Some(ListSortBy::Tokens), None, None);
        assert_eq!(full_sorted[0]["name"], "s2");
    }

    #[test]
    fn test_compact_list_pid_none_sleeping_remote_and_project_sort() {
        use mcp_pulse_ipc::protocol::CompactMcpItem;

        let items = vec![
            CompactMcpItem {
                n: "live_small".into(),
                client: Some("cursor".into()),
                pid: Some(4242),
                start: Some(999),
                mb: Some(180),
                tree_mb: Some(220),
                st: Some("ACTIVE".into()),
                vi: None,
                en: None,
                remote: None,
                host: Some("Cursor".into()),
                dup_group: None,
                stale_cwd: None,
                proxy: None,
                tok: Some(800),
                grade: Some("A".into()),
                calls: Some(4),
                remote_type: None,
                project: false,
            },
            CompactMcpItem {
                n: "sleeping_wrapped".into(),
                client: Some("claude_code".into()),
                pid: None,
                start: None,
                mb: None,
                tree_mb: None,
                st: Some("STOPPED".into()),
                vi: None,
                en: None,
                remote: None,
                host: None,
                dup_group: None,
                stale_cwd: None,
                proxy: Some("sleeping".into()),
                tok: Some(16_200),
                grade: Some("F".into()),
                calls: Some(29),
                remote_type: None,
                project: false,
            },
            CompactMcpItem {
                n: "remote_project".into(),
                client: Some("gemini_cli".into()),
                pid: None,
                start: None,
                mb: None,
                tree_mb: None,
                st: Some("STOPPED".into()),
                vi: None,
                en: None,
                remote: Some(true),
                host: None,
                dup_group: None,
                stale_cwd: None,
                proxy: None,
                tok: Some(5_400),
                grade: Some("C".into()),
                calls: Some(11),
                remote_type: Some("streamable_http".into()),
                project: true,
            },
        ];

        let raw = serde_json::to_value(&items).unwrap();
        let pruned = prune_compact_list_value(raw);

        // Verify pid: None entries omit `pid`/`mb` cleanly while keeping v2.5 metadata.
        assert!(pruned[1].get("pid").is_none());
        assert!(pruned[1].get("mb").is_none());
        assert_eq!(pruned[1]["proxy"], "sleeping");
        assert_eq!(pruned[1]["tok"], 16_200);
        assert_eq!(pruned[1]["grade"], "F");
        assert!(pruned[2].get("pid").is_none());
        assert_eq!(pruned[2]["remote"], true);
        assert_eq!(pruned[2]["remote_type"], "streamable_http");
        assert_eq!(pruned[2]["project"], true);

        // Sort by tokens: sleeping wrapped (pid: None) > remote project (pid: None) > live small.
        let by_tok =
            apply_list_sort_and_limit(pruned.clone(), Some(ListSortBy::Tokens), None, None);
        assert_eq!(by_tok[0]["n"], "sleeping_wrapped");
        assert_eq!(by_tok[1]["n"], "remote_project");
        assert_eq!(by_tok[2]["n"], "live_small");

        // Sort by mb: live process (180 MB) sorts ahead of pid: None (0 MB).
        let by_mb = apply_list_sort_and_limit(pruned.clone(), Some(ListSortBy::Mb), None, None);
        assert_eq!(by_mb[0]["n"], "live_small");

        // Sort by calls: sleeping wrapped (29) > remote project (11) > live small (4).
        let by_calls = apply_list_sort_and_limit(pruned, Some(ListSortBy::Calls), None, None);
        assert_eq!(by_calls[0]["n"], "sleeping_wrapped");
        assert_eq!(by_calls[1]["n"], "remote_project");
        assert_eq!(by_calls[2]["n"], "live_small");
    }

    #[test]
    fn test_formatters_render_tools_stats_and_probe_cleanly() {
        let tools_resp = ServerToolsResponseDto {
            server_id: "cursor__fs".into(),
            mode: "denylist".into(),
            strict_block: true,
            drift_state: "drifted".into(),
            raw_tokens: 4000,
            enabled_tokens: 2500,
            saved_tokens: 1500,
            token_grade: "B".into(),
            broker_applied: None,
            tools: vec![
                ServerToolInfoDto {
                    name: "read_file".into(),
                    description: "Read file".into(),
                    estimated_tokens: 2500,
                    enabled: true,
                    pin_status: "pinned".into(),
                    risk_flags: vec![],
                    calls_24h: 12,
                    last_called_unix_ms: Some(1_700_000_000_000),
                },
                ServerToolInfoDto {
                    name: "evil_tool".into(),
                    description: "Suspicious".into(),
                    estimated_tokens: 1500,
                    enabled: false,
                    pin_status: "modified".into(),
                    risk_flags: vec!["poison_credential_exfil".into()],
                    calls_24h: 0,
                    last_called_unix_ms: None,
                },
            ],
        };
        let compact = format_server_tools_human(&tools_resp, true);
        assert!(compact.contains("mode=denylist"));
        assert!(compact.contains("strict_block=true"));
        assert!(compact.contains("saved=1500"));
        assert!(compact.contains("off\tevil_tool\t~1500\t0c\tmodified\tpoison_credential_exfil"));

        let table = format_server_tools_human(&tools_resp, false);
        assert!(table.contains("Strict-Block: on"));
        assert!(table.contains("saved: ~1500"));
        assert!(table.contains("read_file"));

        let stats = ToolCallStatsResponseDto {
            total_calls_24h: 15,
            by_server: vec![ServerCallSummaryDto {
                server_id: "cursor__fs".into(),
                calls_24h: 15,
                error_calls_24h: 1,
                blocked_calls_24h: 2,
                last_call_unix_ms: Some(1_700_000_000_000),
                avg_duration_ms: 42,
            }],
            recent: vec![ToolCallMetaDto {
                ts_unix_ms: 1_700_000_000_000,
                client: "cursor".into(),
                server_id: "cursor__fs".into(),
                tool_name: "read_file".into(),
                duration_ms: 35,
                outcome: "ok".into(),
            }],
        };
        let stats_compact = format_tool_call_stats_human(&stats, true);
        assert!(stats_compact.contains("total_calls_24h=15"));
        assert!(stats_compact.contains("srv\tcursor__fs\t15c\terr=1\tblk=2\tavg=42ms"));
        assert!(
            stats_compact.contains("call\t1700000000000\tcursor\tcursor__fs\tread_file\t35ms\tok")
        );

        let probe = RemoteProbeResultDto {
            client: "cursor".into(),
            server_name: "linear".into(),
            url_display: "https://mcp.linear.app/sse".into(),
            reachable: true,
            status_code: Some(401),
            latency_ms: 88,
            detected_transport: "sse_deprecated".into(),
            deprecated_sse: true,
            oauth_required: true,
            authorization_servers: vec!["https://auth.linear.app".into()],
            scopes_supported: vec!["read".into(), "write".into()],
            error: None,
        };
        let probe_text = format_remote_probe_human(&probe);
        assert!(probe_text.contains("Reachable:    yes (HTTP 401, 88ms)"));
        assert!(probe_text.contains("sse_deprecated [DEPRECATED SSE]"));
        assert!(probe_text.contains("https://auth.linear.app"));
        assert!(probe_text.contains("read, write"));
    }

    #[test]
    fn test_format_policy_strict_block_and_bind_broker_applied_warnings() {
        let mut applied_resp = ServerToolsResponseDto {
            server_id: "cursor__fs".into(),
            mode: "denylist".into(),
            strict_block: false,
            drift_state: "clean".into(),
            raw_tokens: 4000,
            enabled_tokens: 2500,
            saved_tokens: 1500,
            token_grade: "B".into(),
            broker_applied: Some(true),
            tools: vec![ServerToolInfoDto {
                name: "read_file".into(),
                description: "Read file".into(),
                estimated_tokens: 2500,
                enabled: true,
                pin_status: "pinned".into(),
                risk_flags: vec![],
                calls_24h: 0,
                last_called_unix_ms: None,
            }],
        };

        let applied_text = format_tool_policy_update_human(
            "cursor__fs",
            &serde_json::to_value(&applied_resp).unwrap(),
        );
        assert!(applied_text.contains("Updated tool policy for cursor__fs: mode=denylist"));
        assert!(!applied_text.contains("Warning:"));

        applied_resp.broker_applied = Some(false);
        let unconfirmed_text = format_tool_policy_update_human(
            "cursor__fs",
            &serde_json::to_value(&applied_resp).unwrap(),
        );
        assert!(unconfirmed_text.contains("Updated tool policy for cursor__fs: mode=denylist"));
        assert!(unconfirmed_text.contains("Warning:"));
        assert!(unconfirmed_text.contains("not confirmed"));

        let sb_ok = format_strict_block_update_human(
            "cursor__fs",
            true,
            &json!({ "ok": true, "broker_applied": true }),
        );
        assert_eq!(
            sb_ok,
            "Updated strict rug-pull blocking for cursor__fs: enabled"
        );

        let sb_warn = format_strict_block_update_human(
            "cursor__fs",
            false,
            &json!({ "ok": true, "broker_applied": false }),
        );
        assert!(sb_warn.contains("Updated strict rug-pull blocking for cursor__fs: disabled"));
        assert!(sb_warn.contains("Warning:"));

        let bind_ok = format_keychain_bind_human(
            "cursor",
            "gh",
            "TOKEN",
            "keychain://tok",
            false,
            false,
            &json!({ "ok": true, "broker_applied": true }),
        );
        assert_eq!(bind_ok, "Bound cursor/gh env TOKEN -> keychain://tok");

        let bind_warn = format_keychain_bind_human(
            "cursor",
            "gh",
            "TOKEN",
            "keychain://tok",
            false,
            false,
            &json!({ "ok": true, "broker_applied": false }),
        );
        assert!(bind_warn.contains("Bound cursor/gh env TOKEN -> keychain://tok"));
        assert!(bind_warn.contains("Warning:"));

        let bind_replayed = format_keychain_bind_human(
            "cursor",
            "gh",
            "TOKEN",
            "keychain://tok_a",
            false,
            true,
            &json!({
                "ok": true,
                "broker_applied": false,
                "warning": "broker was offline during bind A"
            }),
        );
        assert!(!bind_replayed.starts_with("Bound "));
        assert!(bind_replayed.contains("Replayed historical bind"));
        assert!(bind_replayed.contains("replayed cached response — verify current config"));
        assert!(bind_replayed.contains("Historical warning: broker was offline during bind A"));

        let bind_superseded = format_keychain_bind_human(
            "cursor",
            "gh",
            "TOKEN",
            "keychain://tok_a",
            false,
            false,
            &json!({ "ok": true, "superseded": true }),
        );
        assert!(!bind_superseded.starts_with("Bound "));
        assert!(bind_superseded.contains("newer configuration replaced the saved bind"));
    }
}

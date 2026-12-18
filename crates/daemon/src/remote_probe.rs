use std::collections::BTreeSet;
use std::io::Read;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use mcp_pulse_core::config::{sanitize_remote_url_display, RemoteTransportSubtype};
use mcp_pulse_core::macos::spawn::{spawn_clean, CleanSpawnSpec, CleanStdio};
use mcp_pulse_ipc::errors::{ApiError, ErrorCode};
use mcp_pulse_ipc::protocol::RemoteProbeResultDto;

pub const REMOTE_PROBE_TIMEOUT_SECS: u64 = 5;
pub const REMOTE_PROBE_MAX_BYTES: usize = 65_536;
const REMOTE_PROBE_STDERR_MAX_BYTES: usize = 4_096;
const REMOTE_PROBE_MAX_URL_LEN: usize = 2_048;
const MAX_AUTH_SERVERS: usize = 16;
const MAX_SCOPES: usize = 64;
const MAX_SCOPE_LEN: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedRemoteUrl {
    /// Real `scheme://host[:port]/path` (stripped of userinfo, query, and fragment) for curl.
    /// Never contains `<redacted>` display placeholders.
    pub probe_url: String,
    /// Strictly secret-free display URL (`sanitize_remote_url_display(&probe_url)`).
    pub url_display: String,
    pub origin: String,
    pub normalized_origin: String,
    pub scheme: String,
    pub host_port: String,
    pub path: String,
}

impl ValidatedRemoteUrl {
    /// Returns `true` when `sanitize_remote_url_display` replaced any path segment with
    /// `<redacted>`, indicating the path cannot be probed without risking path-secret exposure
    /// or requesting a placeholder path.
    pub fn path_requires_redaction(&self) -> bool {
        self.url_display != self.probe_url
    }
}

/// Validates and parses a remote MCP endpoint URL for on-demand probing.
/// Keeps ONLY `scheme://host[:port]/path` (strips userinfo, query string, fragment)
/// and rejects any non-`http`/`https` scheme or malformed authority.
/// Keeps display redaction (`url_display`) strictly separate from `probe_url`.
#[allow(clippy::result_large_err)]
pub fn parse_and_validate_probe_url(raw_url: &str) -> Result<ValidatedRemoteUrl, ApiError> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return Err(ApiError::new(
            ErrorCode::ErrRemoteProbeFailed,
            "remote MCP URL is empty",
        ));
    }
    if trimmed.len() > REMOTE_PROBE_MAX_URL_LEN {
        return Err(ApiError::new(
            ErrorCode::ErrRemoteProbeFailed,
            "remote MCP URL exceeds maximum allowed length",
        ));
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(ApiError::new(
            ErrorCode::ErrRemoteProbeFailed,
            "remote MCP URL contains whitespace or control characters",
        ));
    }

    // Strip query string and fragment before parsing scheme, authority, and raw path.
    let before_qf = trimmed.split(['?', '#']).next().unwrap_or(trimmed);
    let Some(scheme_sep) = before_qf.find("://") else {
        return Err(ApiError::new(
            ErrorCode::ErrRemoteProbeFailed,
            "remote MCP URL must include an explicit http:// or https:// scheme",
        ));
    };

    let scheme = before_qf[..scheme_sep].to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(ApiError::new(
            ErrorCode::ErrRemoteProbeFailed,
            format!(
                "unsupported remote MCP URL scheme '{scheme}' (only http and https are supported)"
            ),
        ));
    }

    let rest = &before_qf[scheme_sep + 3..];
    let (authority_raw, path_raw) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    // Strip userinfo (`user:pass@`) so credentials in authority never reach curl or DTOs.
    let host_port_raw = match authority_raw.rfind('@') {
        Some(at) => &authority_raw[at + 1..],
        None => authority_raw,
    };

    if host_port_raw.is_empty()
        || host_port_raw.contains('@')
        || host_port_raw.contains('?')
        || host_port_raw.contains('#')
        || host_port_raw.starts_with('-')
    {
        return Err(ApiError::new(
            ErrorCode::ErrRemoteProbeFailed,
            "remote MCP URL has an invalid host authority",
        ));
    }

    let (host, port_opt) = split_host_and_port(host_port_raw)?;
    if host.is_empty() {
        return Err(ApiError::new(
            ErrorCode::ErrRemoteProbeFailed,
            "remote MCP URL is missing a host",
        ));
    }
    let host_lower = host.to_ascii_lowercase();
    let host_port = match port_opt {
        Some(port) => format!("{host_lower}:{port}"),
        None => host_lower.clone(),
    };
    let effective_port = port_opt.unwrap_or(if scheme == "https" { 443 } else { 80 });
    let origin = format!("{scheme}://{host_port}");
    let normalized_origin = format!("{scheme}://{host_lower}:{effective_port}");
    let probe_url = format!("{origin}{path_raw}");
    let url_display = sanitize_remote_url_display(&probe_url);

    Ok(ValidatedRemoteUrl {
        probe_url,
        url_display,
        origin,
        normalized_origin,
        scheme,
        host_port,
        path: path_raw.to_string(),
    })
}

#[allow(clippy::result_large_err)]
fn split_host_and_port(host_port: &str) -> Result<(&str, Option<u16>), ApiError> {
    if let Some(rest) = host_port.strip_prefix('[') {
        let Some(end_bracket) = rest.find(']') else {
            return Err(ApiError::new(
                ErrorCode::ErrRemoteProbeFailed,
                "invalid IPv6 host authority in remote MCP URL",
            ));
        };
        let inner = &rest[..end_bracket];
        if inner.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(ApiError::new(
                ErrorCode::ErrRemoteProbeFailed,
                "invalid IPv6 literal in remote MCP URL",
            ));
        }
        let host = &host_port[..=end_bracket + 1];
        let after = &rest[end_bracket + 1..];
        if after.is_empty() {
            return Ok((host, None));
        }
        let Some(port_str) = after.strip_prefix(':') else {
            return Err(ApiError::new(
                ErrorCode::ErrRemoteProbeFailed,
                "invalid port suffix after IPv6 host",
            ));
        };
        let port = port_str.parse::<u16>().map_err(|_| {
            ApiError::new(
                ErrorCode::ErrRemoteProbeFailed,
                "invalid port number in remote MCP URL",
            )
        })?;
        return Ok((host, Some(port)));
    }

    if host_port.contains('[') || host_port.contains(']') {
        return Err(ApiError::new(
            ErrorCode::ErrRemoteProbeFailed,
            "malformed bracketed host authority in remote MCP URL",
        ));
    }

    if let Some((host, port_str)) = host_port.rsplit_once(':') {
        if host.is_empty() {
            return Err(ApiError::new(
                ErrorCode::ErrRemoteProbeFailed,
                "remote MCP URL is missing a host",
            ));
        }
        if host.contains(':') {
            return Err(ApiError::new(
                ErrorCode::ErrRemoteProbeFailed,
                "unbracketed IPv6 address in remote MCP URL",
            ));
        }
        let port = port_str.parse::<u16>().map_err(|_| {
            ApiError::new(
                ErrorCode::ErrRemoteProbeFailed,
                "invalid port number in remote MCP URL",
            )
        })?;
        return Ok((host, Some(port)));
    }

    Ok((host_port, None))
}

#[derive(Debug, Default)]
struct ParsedHttpHeaders {
    status_code: Option<u16>,
    content_type: Option<String>,
    has_mcp_session_id: bool,
    www_authenticate: Vec<String>,
}

fn parse_http_status_code(status_line: &str) -> Option<u16> {
    if !status_line.starts_with("HTTP/") {
        return None;
    }
    let mut parts = status_line.split_whitespace();
    let _proto = parts.next()?;
    parts.next()?.parse::<u16>().ok()
}

fn parse_last_http_header_block(raw: &str, require_terminated: bool) -> ParsedHttpHeaders {
    let mut blocks: Vec<(Vec<&str>, bool)> = Vec::new();
    let mut current: Vec<&str> = Vec::new();

    for line in raw.lines() {
        let trimmed = line.trim_end_matches('\r');
        if trimmed.is_empty() {
            if !current.is_empty() {
                blocks.push((std::mem::take(&mut current), true));
            }
            continue;
        }
        if trimmed.starts_with("HTTP/") && !current.is_empty() {
            blocks.push((std::mem::take(&mut current), false));
        }
        current.push(trimmed);
    }
    if !current.is_empty() {
        blocks.push((current, false));
    }

    // Ignore 1xx informational responses (e.g., 100 Continue, 103 Early Hints) as final status.
    // When curl exited non-zero, also require the final header block to have terminated cleanly.
    let Some((last_block, status_code)) = blocks.into_iter().rev().find_map(|(blk, terminated)| {
        if require_terminated && !terminated {
            return None;
        }
        let code = blk.first().and_then(|l| parse_http_status_code(l))?;
        if (100..=199).contains(&code) {
            return None;
        }
        Some((blk, code))
    }) else {
        return ParsedHttpHeaders::default();
    };

    let mut parsed = ParsedHttpHeaders {
        status_code: Some(status_code),
        ..ParsedHttpHeaders::default()
    };

    for header_line in last_block.iter().skip(1) {
        let Some((name, value)) = header_line.split_once(':') else {
            continue;
        };
        let key = name.trim().to_ascii_lowercase();
        let val = value.trim();
        match key.as_str() {
            "content-type" => {
                parsed.content_type = Some(val.to_string());
            }
            "mcp-session-id" if !val.is_empty() => {
                parsed.has_mcp_session_id = true;
            }
            "www-authenticate" if !val.is_empty() => {
                parsed.www_authenticate.push(val.to_string());
            }
            _ => {}
        }
    }

    parsed
}

fn is_http_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

#[derive(Debug, Default)]
struct ParsedWwwAuthenticate {
    schemes: Vec<String>,
    resource_metadata_values: Vec<String>,
}

/// Quote-aware RFC 9110 `WWW-Authenticate` challenge/parameter scanner.
/// Never matches scheme names or parameter keys inside quoted parameter values.
fn parse_www_authenticate(header: &str) -> ParsedWwwAuthenticate {
    let mut out = ParsedWwwAuthenticate::default();
    let bytes = header.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut expect_scheme_or_param = true;
    let mut in_challenge = false;

    while i < len {
        // Skip whitespace and stray commas.
        while i < len && matches!(bytes[i], b' ' | b'\t') {
            i += 1;
        }
        if i >= len {
            break;
        }
        if bytes[i] == b',' {
            i += 1;
            expect_scheme_or_param = true;
            continue;
        }

        // Read a token.
        let tok_start = i;
        while i < len && is_http_tchar(bytes[i]) {
            i += 1;
        }
        if i == tok_start {
            // Skip unexpected character or quoted string safely.
            if bytes[i] == b'"' {
                i += 1;
                while i < len {
                    if bytes[i] == b'\\' && i + 1 < len {
                        i += 2;
                    } else if bytes[i] == b'"' {
                        i += 1;
                        break;
                    } else {
                        i += 1;
                    }
                }
            } else {
                i += 1;
            }
            continue;
        }
        let token = &header[tok_start..i];

        // Peek past optional whitespace for `=` (auth-param).
        let mut peek = i;
        while peek < len && matches!(bytes[peek], b' ' | b'\t') {
            peek += 1;
        }
        if peek < len && bytes[peek] == b'=' {
            // Auth-param: `token = (quoted-string | token)`
            i = peek + 1;
            while i < len && matches!(bytes[i], b' ' | b'\t') {
                i += 1;
            }
            let val = if i < len && bytes[i] == b'"' {
                i += 1;
                let mut unescaped = String::new();
                while i < len {
                    if bytes[i] == b'\\' && i + 1 < len {
                        unescaped.push(bytes[i + 1] as char);
                        i += 2;
                    } else if bytes[i] == b'"' {
                        i += 1;
                        break;
                    } else {
                        unescaped.push(bytes[i] as char);
                        i += 1;
                    }
                }
                unescaped
            } else {
                let val_start = i;
                while i < len && !matches!(bytes[i], b',' | b';' | b' ' | b'\t') {
                    i += 1;
                }
                header[val_start..i].to_string()
            };

            if token.eq_ignore_ascii_case("resource_metadata") {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    out.resource_metadata_values.push(trimmed.to_string());
                }
            }
            expect_scheme_or_param = false;
            in_challenge = true;
            continue;
        }

        if expect_scheme_or_param || !in_challenge {
            out.schemes.push(token.to_ascii_lowercase());
            expect_scheme_or_param = false;
            in_challenge = true;
        } else {
            // Unquoted token68 / extra challenge value: advance to next comma.
            while i < len && bytes[i] != b',' {
                i += 1;
            }
        }
    }

    out
}

fn is_valid_resource_metadata_url(base: &ValidatedRemoteUrl, candidate: &str) -> bool {
    if candidate.starts_with('/') && !candidate.starts_with("//") {
        let joined = format!("{}{}", base.origin, candidate);
        parse_and_validate_probe_url(&joined).is_ok_and(|parsed| {
            parsed.normalized_origin == base.normalized_origin && !parsed.path_requires_redaction()
        })
    } else {
        parse_and_validate_probe_url(candidate)
            .is_ok_and(|parsed| !parsed.path_requires_redaction())
    }
}

fn www_authenticate_indicates_oauth(www_authenticate: &str, base: &ValidatedRemoteUrl) -> bool {
    let parsed = parse_www_authenticate(www_authenticate);
    if parsed.schemes.iter().any(|s| s == "bearer") {
        return true;
    }
    parsed
        .resource_metadata_values
        .iter()
        .any(|cand| is_valid_resource_metadata_url(base, cand))
}

fn format_curl_secs(secs: f64) -> String {
    format!("{:.3}", secs.max(0.01))
}

fn build_probe_curl_args(probe_url: &str, connect_secs: f64, max_time_secs: f64) -> Vec<String> {
    vec![
        "--disable".to_string(),
        "--globoff".to_string(),
        "--silent".to_string(),
        "--show-error".to_string(),
        "--proto".to_string(),
        "=http,https".to_string(),
        "--proto-redir".to_string(),
        "=http,https".to_string(),
        "--max-redirs".to_string(),
        "3".to_string(),
        "--connect-timeout".to_string(),
        format_curl_secs(connect_secs),
        "--max-time".to_string(),
        format_curl_secs(max_time_secs),
        "--max-filesize".to_string(),
        REMOTE_PROBE_MAX_BYTES.to_string(),
        "--header".to_string(),
        "Accept: application/json, text/event-stream".to_string(),
        "--dump-header".to_string(),
        "-".to_string(),
        "--output".to_string(),
        "/dev/null".to_string(),
        "--".to_string(),
        probe_url.to_string(),
    ]
}

fn build_meta_curl_args(meta_url: &str, connect_secs: f64, max_time_secs: f64) -> Vec<String> {
    vec![
        "--disable".to_string(),
        "--globoff".to_string(),
        "--silent".to_string(),
        "--show-error".to_string(),
        "--proto".to_string(),
        "=http,https".to_string(),
        "--max-redirs".to_string(),
        "0".to_string(),
        "--connect-timeout".to_string(),
        format_curl_secs(connect_secs),
        "--max-time".to_string(),
        format_curl_secs(max_time_secs),
        "--max-filesize".to_string(),
        REMOTE_PROBE_MAX_BYTES.to_string(),
        "--fail".to_string(),
        "--".to_string(),
        meta_url.to_string(),
    ]
}

fn classify_remote_transport(
    parsed: &ParsedHttpHeaders,
    configured_subtype: Option<RemoteTransportSubtype>,
    path: &str,
) -> (&'static str, bool) {
    let path_is_sse = path
        .trim_end_matches('/')
        .to_ascii_lowercase()
        .ends_with("/sse");
    let default_transport = configured_subtype
        .map(RemoteTransportSubtype::as_str)
        .unwrap_or(if path_is_sse {
            "sse_deprecated"
        } else {
            "http"
        });
    let content_type_lower = parsed
        .content_type
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase();

    if parsed.has_mcp_session_id {
        ("streamable_http", false)
    } else if content_type_lower.contains("text/event-stream") {
        match configured_subtype {
            // Streamable HTTP endpoints legitimately serve text/event-stream on GET
            // without Mcp-Session-Id; preserve the configured subtype unless a
            // protocol-specific deprecated SSE signal is present.
            Some(RemoteTransportSubtype::StreamableHttp) => ("streamable_http", false),
            Some(RemoteTransportSubtype::HttpGeneric) if !path_is_sse => ("http", false),
            _ => ("sse_deprecated", true),
        }
    } else if default_transport == "sse_deprecated" {
        ("sse_deprecated", true)
    } else {
        (default_transport, false)
    }
}

fn has_complete_final_header_block(bytes: &[u8]) -> bool {
    let headers_str = String::from_utf8_lossy(bytes);
    // Probe curl invocations do not pass `--location`, so any terminated non-1xx
    // header block (including 3xx redirects) is terminal.
    parse_last_http_header_block(&headers_str, true)
        .status_code
        .is_some()
}

async fn run_curl_bounded<F>(
    deadline: Instant,
    connect_cap_secs: f64,
    max_stdout_bytes: usize,
    stop_on_final_headers: bool,
    build_args: F,
) -> (Option<i32>, Vec<u8>, String, bool)
where
    F: FnOnce(f64, f64) -> Vec<String> + Send + 'static,
{
    if deadline.saturating_duration_since(Instant::now()) < Duration::from_millis(10) {
        return (
            None,
            Vec::new(),
            "probe timed out after 5s".to_string(),
            true,
        );
    }

    let shared_stdout = Arc::new(Mutex::new(Vec::<u8>::new()));
    let shared_stdout_worker = Arc::clone(&shared_stdout);
    let headers_complete = Arc::new(AtomicBool::new(false));
    let headers_complete_worker = Arc::clone(&headers_complete);

    let blocking = tokio::task::spawn_blocking(move || {
        // Re-check absolute probe deadline inside the blocking worker BEFORE spawning curl so
        // blocking-pool scheduling lag can never launch a transfer past the 5s budget.
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining < Duration::from_millis(10) {
            return (
                None,
                Vec::new(),
                "probe timed out after 5s".to_string(),
                true,
            );
        }

        let max_time_secs = remaining.as_secs_f64();
        let connect_secs = max_time_secs.min(connect_cap_secs);
        let args_owned = build_args(connect_secs, max_time_secs);

        let spec = CleanSpawnSpec {
            program: PathBuf::from("/usr/bin/curl"),
            args: args_owned,
            cwd: None,
            env: Vec::new(),
            clear_env: true,
            path_env: None,
            stdin: CleanStdio::Null,
            stdout: CleanStdio::Piped,
            stderr: CleanStdio::Piped,
            new_process_group: true,
        };

        let mut child = match spawn_clean(&spec, &[]) {
            Ok(c) => c,
            Err(e) => {
                return (
                    None,
                    Vec::new(),
                    format!("failed spawning curl: {e}"),
                    false,
                );
            }
        };

        let child_pid = child.id();
        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();

        let shared_stdout_reader = Arc::clone(&shared_stdout_worker);
        let headers_complete_reader = Arc::clone(&headers_complete_worker);
        let stdout_reader = std::thread::spawn(move || {
            if let Some(mut out) = stdout_pipe {
                let mut total = 0usize;
                let mut chunk = [0u8; 4096];
                while total < max_stdout_bytes {
                    let want = (max_stdout_bytes - total).min(chunk.len());
                    match out.read(&mut chunk[..want]) {
                        Ok(0) => break,
                        Ok(n) => {
                            total += n;
                            let mut guard = shared_stdout_reader
                                .lock()
                                .unwrap_or_else(|e| e.into_inner());
                            guard.extend_from_slice(&chunk[..n]);
                            if stop_on_final_headers
                                && !headers_complete_reader.load(Ordering::Acquire)
                                && has_complete_final_header_block(&guard)
                            {
                                headers_complete_reader.store(true, Ordering::Release);
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => break,
                    }
                }
            }
        });

        let stderr_reader = std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(err) = stderr_pipe {
                let _ = err
                    .take(REMOTE_PROBE_STDERR_MAX_BYTES as u64)
                    .read_to_end(&mut buf);
            }
            String::from_utf8_lossy(&buf).trim().to_string()
        });

        let mut timed_out = false;
        let exit_code = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status.code(),
                Ok(None) => {
                    if stop_on_final_headers && headers_complete_worker.load(Ordering::Acquire) {
                        unsafe {
                            let _ = libc::kill(-(child_pid as libc::pid_t), libc::SIGKILL);
                        }
                        let _ = child.kill();
                        let _ = child.wait();
                        break None;
                    }
                    let left = deadline.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        timed_out = true;
                        unsafe {
                            let _ = libc::kill(-(child_pid as libc::pid_t), libc::SIGKILL);
                        }
                        let _ = child.kill();
                        let _ = child.wait();
                        break None;
                    }
                    std::thread::sleep(Duration::from_millis(10).min(left));
                }
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
            }
        };

        let _ = stdout_reader.join();
        let stdout_bytes = shared_stdout_worker
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let stderr_str = if timed_out {
            "probe timed out after 5s".to_string()
        } else {
            stderr_reader.join().unwrap_or_default()
        };

        (exit_code, stdout_bytes, stderr_str, timed_out)
    });

    let outer_wait = deadline.saturating_duration_since(Instant::now());
    match tokio::time::timeout(outer_wait, blocking).await {
        Ok(Ok(res)) => res,
        _ => {
            // Preserve any complete final response headers that flushed before the deadline even
            // when the outer timeout wins during child termination/cleanup.
            let captured = shared_stdout
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            (None, captured, "probe timed out after 5s".to_string(), true)
        }
    }
}

fn sanitize_error_message(raw: &str) -> String {
    let first_line = raw.lines().next().unwrap_or(raw).trim();
    let mut out = String::new();
    for ch in first_line.chars().take(160) {
        if !ch.is_control() {
            out.push(ch);
        }
    }
    if out.is_empty() {
        "remote endpoint unreachable".to_string()
    } else {
        out
    }
}

fn candidate_has_query(candidate: &str) -> bool {
    candidate
        .split('#')
        .next()
        .unwrap_or(candidate)
        .contains('?')
}

fn resolve_oauth_metadata_url(base: &ValidatedRemoteUrl, www_authenticate: &[String]) -> String {
    for header in www_authenticate {
        for candidate in parse_www_authenticate(header).resource_metadata_values {
            // Reject candidates containing a query string BEFORE normalization so we never strip
            // `?version=...` and fetch a different metadata resource than advertised.
            if candidate_has_query(&candidate) {
                continue;
            }
            let parsed = if candidate.starts_with('/') && !candidate.starts_with("//") {
                let joined = format!("{}{}", base.origin, candidate);
                parse_and_validate_probe_url(&joined).ok()
            } else {
                parse_and_validate_probe_url(&candidate).ok()
            };
            if let Some(p) = parsed {
                if p.normalized_origin == base.normalized_origin && !p.path_requires_redaction() {
                    return p.probe_url;
                }
            }
        }
    }
    format!("{}/.well-known/oauth-protected-resource", base.origin)
}

fn parse_oauth_protected_resource_json(body: &[u8]) -> (Vec<String>, Vec<String>) {
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(body) else {
        return (Vec::new(), Vec::new());
    };
    let Some(obj) = val.as_object() else {
        return (Vec::new(), Vec::new());
    };

    let mut auth_servers = BTreeSet::new();
    if let Some(arr) = obj.get("authorization_servers").and_then(|v| v.as_array()) {
        for item in arr {
            if auth_servers.len() >= MAX_AUTH_SERVERS {
                break;
            }
            if let Some(raw_s) = item.as_str() {
                if let Ok(validated) = parse_and_validate_probe_url(raw_s) {
                    auth_servers.insert(validated.url_display);
                }
            }
        }
    }

    let mut scopes = BTreeSet::new();
    if let Some(arr) = obj.get("scopes_supported").and_then(|v| v.as_array()) {
        for item in arr {
            if scopes.len() >= MAX_SCOPES {
                break;
            }
            if let Some(raw_s) = item.as_str() {
                let trimmed = raw_s.trim();
                if !trimmed.is_empty() && !trimmed.chars().any(|c| c.is_control()) {
                    let clamped: String = trimmed.chars().take(MAX_SCOPE_LEN).collect();
                    scopes.insert(clamped);
                }
            }
        }
    }

    (
        auth_servers.into_iter().collect(),
        scopes.into_iter().collect(),
    )
}

/// Executes an on-demand, secret-free HTTP/HTTPS probe against a configured remote MCP server.
/// Never passes credentials, auth headers, userinfo, or query strings to `/usr/bin/curl`.
#[allow(clippy::result_large_err)]
pub async fn probe_remote_endpoint(
    client_slug: &str,
    server_name: &str,
    raw_url: &str,
    configured_subtype: Option<RemoteTransportSubtype>,
) -> Result<RemoteProbeResultDto, ApiError> {
    if candidate_has_query(raw_url.trim()) {
        return Err(ApiError::new(
            ErrorCode::ErrRemoteProbeFailed,
            "refusing to probe remote URL containing a query string; query parameters are never sent and stripping them would probe a different resource",
        ));
    }
    let validated = parse_and_validate_probe_url(raw_url)?;
    if validated.path_requires_redaction() {
        return Err(ApiError::new(
            ErrorCode::ErrRemoteProbeFailed,
            "refusing to probe remote URL whose path may contain an embedded credential or opaque token; use header-based auth instead",
        ));
    }
    let started = Instant::now();
    let deadline = started + Duration::from_secs(REMOTE_PROBE_TIMEOUT_SECS);

    let probe_url_for_curl = validated.probe_url.clone();
    let (exit_code, stdout_bytes, stderr_str, timed_out) = run_curl_bounded(
        deadline,
        3.0,
        REMOTE_PROBE_MAX_BYTES,
        true,
        move |conn, max_t| build_probe_curl_args(&probe_url_for_curl, conn, max_t),
    )
    .await;

    let latency_ms = started.elapsed().as_millis().min(u32::MAX as u128) as u32;
    let headers_str = String::from_utf8_lossy(&stdout_bytes);
    let parsed = parse_last_http_header_block(&headers_str, exit_code != Some(0));

    let default_transport = configured_subtype
        .map(RemoteTransportSubtype::as_str)
        .unwrap_or_else(|| {
            if validated
                .path
                .trim_end_matches('/')
                .to_ascii_lowercase()
                .ends_with("/sse")
            {
                "sse_deprecated"
            } else {
                "http"
            }
        });

    let Some(status_code) = parsed.status_code else {
        let err_msg = if timed_out {
            "remote probe timed out after 5s".to_string()
        } else {
            sanitize_error_message(&stderr_str)
        };
        return Ok(RemoteProbeResultDto {
            client: client_slug.to_string(),
            server_name: server_name.to_string(),
            url_display: validated.url_display,
            reachable: false,
            status_code: None,
            latency_ms,
            detected_transport: default_transport.to_string(),
            deprecated_sse: default_transport == "sse_deprecated",
            oauth_required: false,
            authorization_servers: Vec::new(),
            scopes_supported: Vec::new(),
            error: Some(err_msg),
        });
    };

    let (detected_transport, deprecated_sse) =
        classify_remote_transport(&parsed, configured_subtype, &validated.path);

    let oauth_required = parsed
        .www_authenticate
        .iter()
        .any(|h| www_authenticate_indicates_oauth(h, &validated));

    let mut authorization_servers = Vec::new();
    let mut scopes_supported = Vec::new();
    if oauth_required {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining >= Duration::from_millis(100) {
            let meta_url = resolve_oauth_metadata_url(&validated, &parsed.www_authenticate);
            let (meta_code, meta_body, _, _) = run_curl_bounded(
                deadline,
                2.0,
                REMOTE_PROBE_MAX_BYTES,
                false,
                move |conn, max_t| build_meta_curl_args(&meta_url, conn, max_t),
            )
            .await;
            if meta_code == Some(0) && !meta_body.is_empty() {
                let (servers, scopes) = parse_oauth_protected_resource_json(&meta_body);
                authorization_servers = servers;
                scopes_supported = scopes;
            }
        }
    }

    Ok(RemoteProbeResultDto {
        client: client_slug.to_string(),
        server_name: server_name.to_string(),
        url_display: validated.url_display,
        reachable: true,
        status_code: Some(status_code),
        latency_ms,
        detected_transport: detected_transport.to_string(),
        deprecated_sse,
        oauth_required,
        authorization_servers,
        scopes_supported,
        error: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_and_validate_probe_url_sanitizes_secrets_and_rejects_bad_schemes() {
        let ok = parse_and_validate_probe_url(
            "HTTPS://user:secretpass@API.Example.com:8443/v1/mcp?token=topsecret#frag",
        )
        .unwrap();
        assert_eq!(ok.probe_url, "https://api.example.com:8443/v1/mcp");
        assert_eq!(ok.origin, "https://api.example.com:8443");
        assert!(!ok.probe_url.contains("secretpass"));
        assert!(!ok.probe_url.contains("topsecret"));

        for bad in [
            "",
            "ws://example.com/mcp",
            "wss://example.com/mcp",
            "file:///etc/passwd",
            "gopher://127.0.0.1:70/",
            "http://example.com/has space",
            "http://example.com/\nnewline",
            "http://",
            "http://[]/mcp",
            "http://[not-ipv6]/mcp",
            "http://[not-ipv6]:8080/mcp",
            "http://:8080/mcp",
            "http://example.com]/mcp",
        ] {
            let err = parse_and_validate_probe_url(bad).unwrap_err();
            assert_eq!(err.code, ErrorCode::ErrRemoteProbeFailed, "case: {bad:?}");
        }

        // Valid IPv6 literals (with and without ports) stay accepted.
        let ipv6_no_port = parse_and_validate_probe_url("http://[::1]/mcp").unwrap();
        assert_eq!(ipv6_no_port.probe_url, "http://[::1]/mcp");
        let ipv6_port = parse_and_validate_probe_url("https://[2001:db8::1]:8443/v1").unwrap();
        assert_eq!(ipv6_port.probe_url, "https://[2001:db8::1]:8443/v1");
    }

    #[test]
    fn test_curl_args_pass_disable_and_globoff_first() {
        let probe = build_probe_curl_args("https://example.com/mcp/{one,two}", 3.0, 5.0);
        assert_eq!(probe.first().map(String::as_str), Some("--disable"));
        assert_eq!(probe.get(1).map(String::as_str), Some("--globoff"));
        assert!(probe.contains(&"3.000".to_string()));
        assert!(probe.contains(&"5.000".to_string()));
        let meta = build_meta_curl_args(
            "https://example.com/.well-known/oauth-protected-resource",
            0.25,
            0.25,
        );
        assert_eq!(meta.first().map(String::as_str), Some("--disable"));
        assert_eq!(meta.get(1).map(String::as_str), Some("--globoff"));
        assert!(meta.contains(&"0.250".to_string()));
    }

    #[test]
    fn test_probe_url_keeps_display_redaction_separate_and_flags_redacted_paths() {
        let secret_path =
            parse_and_validate_probe_url("https://api.example.com/token/supersecret123/mcp")
                .unwrap();
        assert_eq!(
            secret_path.probe_url,
            "https://api.example.com/token/supersecret123/mcp"
        );
        assert_eq!(
            secret_path.url_display,
            "https://api.example.com/token/<redacted>/mcp"
        );
        assert!(secret_path.path_requires_redaction());
        assert!(!secret_path.probe_url.contains("<redacted>"));

        let heuristic_path =
            parse_and_validate_probe_url("https://api.example.com/workspace2026teamname/mcp")
                .unwrap();
        assert!(!heuristic_path.probe_url.contains("<redacted>"));
        assert!(heuristic_path.path_requires_redaction());
    }

    #[test]
    fn test_json_error_on_sse_endpoint_does_not_reclassify_to_streamable_http() {
        let parsed = ParsedHttpHeaders {
            status_code: Some(405),
            content_type: Some("application/json".to_string()),
            has_mcp_session_id: false,
            www_authenticate: Vec::new(),
        };
        assert_eq!(
            classify_remote_transport(
                &parsed,
                Some(RemoteTransportSubtype::SseDeprecated),
                "/events"
            ),
            ("sse_deprecated", true)
        );
        assert_eq!(
            classify_remote_transport(&parsed, Some(RemoteTransportSubtype::HttpGeneric), "/mcp"),
            ("http", false)
        );
    }

    #[test]
    fn test_informational_1xx_responses_never_reported_as_final_status() {
        // 103 Early Hints alone (followed by disconnect) yields no final status.
        let hints_only = "HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\n";
        let p = parse_last_http_header_block(hints_only, true);
        assert_eq!(p.status_code, None);
        let p_even_if_zero = parse_last_http_header_block(hints_only, false);
        assert_eq!(p_even_if_zero.status_code, None);

        // 103 Early Hints followed by 200 OK returns 200 OK.
        let hints_then_ok = "HTTP/1.1 103 Early Hints\r\nLink: </a.js>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n";
        let p2 = parse_last_http_header_block(hints_then_ok, false);
        assert_eq!(p2.status_code, Some(200));
        assert_eq!(p2.content_type.as_deref(), Some("application/json"));

        // Truncated header block when curl exited non-zero is rejected.
        let truncated = "HTTP/1.1 200 OK\r\nContent-Type: application/json";
        assert_eq!(
            parse_last_http_header_block(truncated, true).status_code,
            None
        );
    }

    #[test]
    fn test_event_stream_preserves_explicit_streamable_http_subtype() {
        let parsed = ParsedHttpHeaders {
            status_code: Some(200),
            content_type: Some("text/event-stream".to_string()),
            has_mcp_session_id: false,
            www_authenticate: Vec::new(),
        };
        assert_eq!(
            classify_remote_transport(
                &parsed,
                Some(RemoteTransportSubtype::StreamableHttp),
                "/mcp"
            ),
            ("streamable_http", false)
        );
        assert_eq!(
            classify_remote_transport(&parsed, Some(RemoteTransportSubtype::HttpGeneric), "/mcp"),
            ("http", false)
        );
        assert_eq!(
            classify_remote_transport(&parsed, Some(RemoteTransportSubtype::SseDeprecated), "/sse"),
            ("sse_deprecated", true)
        );
        assert_eq!(
            classify_remote_transport(&parsed, None, "/sse"),
            ("sse_deprecated", true)
        );
    }

    #[test]
    fn test_www_authenticate_requires_oauth_evidence() {
        let base = parse_and_validate_probe_url("https://api.example.com/mcp").unwrap();
        assert!(!www_authenticate_indicates_oauth(
            r#"Basic realm="mcp""#,
            &base
        ));
        assert!(!www_authenticate_indicates_oauth(
            r#"Basic realm="Bearer resource_metadata=/fake""#,
            &base
        ));
        assert!(www_authenticate_indicates_oauth(
            r#"Bearer realm="mcp""#,
            &base
        ));
        assert!(www_authenticate_indicates_oauth(
            r#"Basic realm="mcp", Bearer realm="api""#,
            &base
        ));
        assert!(www_authenticate_indicates_oauth(
            r#"DPoP resource_metadata="/.well-known/oauth-protected-resource""#,
            &base
        ));
        assert!(!www_authenticate_indicates_oauth(
            r#"Custom resource_metadata="not-a-valid-url""#,
            &base
        ));
    }

    #[test]
    fn test_extract_resource_metadata_and_same_origin_enforcement() {
        let base = parse_and_validate_probe_url("http://127.0.0.1:9999/mcp").unwrap();
        assert_eq!(
            resolve_oauth_metadata_url(
                &base,
                &[r#"Bearer realm="mcp", resource_metadata="http://127.0.0.1:9999/.well-known/custom""#.to_string()]
            ),
            "http://127.0.0.1:9999/.well-known/custom"
        );
        // Cross-origin resource_metadata must be ignored in favor of same-origin well-known.
        assert_eq!(
            resolve_oauth_metadata_url(
                &base,
                &[
                    r#"Bearer resource_metadata="https://evil.example/.well-known/oauth""#
                        .to_string()
                ]
            ),
            "http://127.0.0.1:9999/.well-known/oauth-protected-resource"
        );
        // When a single header advertises a cross-origin metadata URL first and a same-origin
        // URL second, the resolver must examine every candidate before falling back.
        assert_eq!(
            resolve_oauth_metadata_url(
                &base,
                &[r#"Bearer resource_metadata="https://evil.example/.well-known/oauth", Bearer resource_metadata="http://127.0.0.1:9999/.well-known/second""#.to_string()]
            ),
            "http://127.0.0.1:9999/.well-known/second"
        );
        // Metadata candidate with a redacted/credential path must be skipped rather than sent to curl.
        assert_eq!(
            resolve_oauth_metadata_url(
                &base,
                &[r#"Bearer resource_metadata="http://127.0.0.1:9999/token/secret123/meta", Bearer resource_metadata="http://127.0.0.1:9999/.well-known/clean""#.to_string()]
            ),
            "http://127.0.0.1:9999/.well-known/clean"
        );
        // Metadata candidate containing a query string must be rejected before normalization so
        // curl never fetches a query-stripped URL representing a different resource.
        assert_eq!(
            resolve_oauth_metadata_url(
                &base,
                &[r#"Bearer resource_metadata="/metadata?version=2", Bearer resource_metadata="http://127.0.0.1:9999/meta?tenant=1", Bearer resource_metadata="/.well-known/clean-after-query""#.to_string()]
            ),
            "http://127.0.0.1:9999/.well-known/clean-after-query"
        );
        assert_eq!(
            resolve_oauth_metadata_url(
                &base,
                &[r#"Bearer resource_metadata="/metadata?version=2""#.to_string()]
            ),
            "http://127.0.0.1:9999/.well-known/oauth-protected-resource"
        );
    }

    #[tokio::test]
    async fn test_run_curl_bounded_expired_deadline_never_invokes_builder_or_spawns() {
        let called = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let called_cb = std::sync::Arc::clone(&called);
        let expired = Instant::now() - Duration::from_millis(5);
        let (code, stdout, _stderr, timed_out) =
            run_curl_bounded(expired, 2.0, REMOTE_PROBE_MAX_BYTES, false, move |_, _| {
                called_cb.store(true, std::sync::atomic::Ordering::SeqCst);
                Vec::new()
            })
            .await;
        assert!(timed_out);
        assert_eq!(code, None);
        assert!(stdout.is_empty());
        assert!(
            !called.load(std::sync::atomic::Ordering::SeqCst),
            "expired deadline must bail before building args or spawning curl"
        );
    }

    #[test]
    fn test_has_complete_final_header_block_treats_terminated_non_1xx_including_3xx_as_final() {
        assert!(!has_complete_final_header_block(
            b"HTTP/1.1 103 Early Hints\r\nLink: </a.js>\r\n\r\n"
        ));
        assert!(!has_complete_final_header_block(
            b"HTTP/1.1 302 Found\r\nLocation: /next\r\n"
        ));
        assert!(!has_complete_final_header_block(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
        ));
        assert!(has_complete_final_header_block(
            b"HTTP/1.1 302 Found\r\nLocation: /next\r\n\r\n"
        ));
        assert!(has_complete_final_header_block(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n"
        ));
        assert!(has_complete_final_header_block(
            b"HTTP/1.1 302 Found\r\nLocation: /sse\r\n\r\nHTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n"
        ));
    }

    #[tokio::test]
    async fn test_probe_remote_endpoint_rejects_query_bearing_primary_url() {
        let err = probe_remote_endpoint(
            "cursor",
            "q_srv",
            "https://api.example.com/mcp?version=2",
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::ErrRemoteProbeFailed);
        assert!(err.message.contains("query"));
    }
}

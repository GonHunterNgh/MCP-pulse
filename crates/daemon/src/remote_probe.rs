use std::collections::BTreeSet;
use std::io::Read;
use std::path::PathBuf;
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
    pub probe_url: String,
    pub origin: String,
    pub normalized_origin: String,
    pub scheme: String,
    pub host_port: String,
    pub path: String,
}

/// Validates and sanitizes a remote MCP endpoint URL for on-demand probing.
/// Keeps ONLY `scheme://host[:port]/path` (strips userinfo, query string, fragment)
/// and rejects any non-`http`/`https` scheme or malformed authority.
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

    let sanitized = sanitize_remote_url_display(trimmed);
    let Some(scheme_sep) = sanitized.find("://") else {
        return Err(ApiError::new(
            ErrorCode::ErrRemoteProbeFailed,
            "remote MCP URL must include an explicit http:// or https:// scheme",
        ));
    };

    let scheme = sanitized[..scheme_sep].to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(ApiError::new(
            ErrorCode::ErrRemoteProbeFailed,
            format!(
                "unsupported remote MCP URL scheme '{scheme}' (only http and https are supported)"
            ),
        ));
    }

    let rest = &sanitized[scheme_sep + 3..];
    let (host_port_raw, path_raw) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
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

    Ok(ValidatedRemoteUrl {
        probe_url,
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

    if let Some((host, port_str)) = host_port.rsplit_once(':') {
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

fn parse_last_http_header_block(raw: &str) -> ParsedHttpHeaders {
    let mut blocks: Vec<Vec<&str>> = Vec::new();
    let mut current: Vec<&str> = Vec::new();

    for line in raw.lines() {
        let trimmed = line.trim_end_matches('\r');
        if trimmed.is_empty() {
            if !current.is_empty() {
                blocks.push(std::mem::take(&mut current));
            }
            continue;
        }
        if trimmed.starts_with("HTTP/") && !current.is_empty() {
            blocks.push(std::mem::take(&mut current));
        }
        current.push(trimmed);
    }
    if !current.is_empty() {
        blocks.push(current);
    }

    let Some(last_block) = blocks
        .into_iter()
        .rev()
        .find(|blk| blk.first().is_some_and(|l| l.starts_with("HTTP/")))
    else {
        return ParsedHttpHeaders::default();
    };

    let mut parsed = ParsedHttpHeaders::default();
    if let Some(status_line) = last_block.first() {
        let mut parts = status_line.split_whitespace();
        let _proto = parts.next();
        if let Some(code_str) = parts.next() {
            parsed.status_code = code_str.parse::<u16>().ok();
        }
    }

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

fn extract_resource_metadata_param(www_authenticate: &str) -> Option<String> {
    let lower = www_authenticate.to_ascii_lowercase();
    let needle = "resource_metadata=";
    let mut search_start = 0usize;
    while let Some(rel) = lower[search_start..].find(needle) {
        let idx = search_start + rel;
        let boundary_ok = idx == 0
            || matches!(
                www_authenticate.as_bytes()[idx - 1],
                b' ' | b'\t' | b',' | b';'
            );
        let val_start = idx + needle.len();
        if boundary_ok && val_start < www_authenticate.len() {
            let rest = &www_authenticate[val_start..];
            if let Some(after_quote) = rest.strip_prefix('"') {
                if let Some(end_quote) = after_quote.find('"') {
                    let candidate = after_quote[..end_quote].trim();
                    if !candidate.is_empty() {
                        return Some(candidate.to_string());
                    }
                }
            } else {
                let end = rest
                    .find(|c: char| c == ',' || c == ';' || c.is_whitespace())
                    .unwrap_or(rest.len());
                let candidate = rest[..end].trim();
                if !candidate.is_empty() {
                    return Some(candidate.to_string());
                }
            }
        }
        search_start = val_start;
    }
    None
}

async fn run_curl_bounded(
    args: &[String],
    timeout: Duration,
    max_stdout_bytes: usize,
) -> (Option<i32>, Vec<u8>, String, bool) {
    let args_owned = args.to_vec();
    let blocking = tokio::task::spawn_blocking(move || {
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

        let stdout_reader = std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(out) = stdout_pipe {
                let _ = out.take(max_stdout_bytes as u64).read_to_end(&mut buf);
            }
            buf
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

        let deadline = Instant::now() + timeout;
        let mut timed_out = false;
        let exit_code = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status.code(),
                Ok(None) => {
                    if Instant::now() >= deadline {
                        timed_out = true;
                        unsafe {
                            let _ = libc::kill(-(child_pid as libc::pid_t), libc::SIGKILL);
                        }
                        let _ = child.kill();
                        let _ = child.wait();
                        break None;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
            }
        };

        let stdout_bytes = stdout_reader.join().unwrap_or_default();
        let stderr_str = if timed_out {
            "probe timed out after 5s".to_string()
        } else {
            stderr_reader.join().unwrap_or_default()
        };

        (exit_code, stdout_bytes, stderr_str, timed_out)
    });

    match tokio::time::timeout(timeout + Duration::from_millis(500), blocking).await {
        Ok(Ok(res)) => res,
        _ => (
            None,
            Vec::new(),
            "probe timed out after 5s".to_string(),
            true,
        ),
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

fn resolve_oauth_metadata_url(base: &ValidatedRemoteUrl, www_authenticate: &[String]) -> String {
    for header in www_authenticate {
        if let Some(candidate) = extract_resource_metadata_param(header) {
            if candidate.starts_with('/') && !candidate.starts_with("//") {
                let joined = format!("{}{}", base.origin, candidate);
                if let Ok(parsed) = parse_and_validate_probe_url(&joined) {
                    if parsed.normalized_origin == base.normalized_origin {
                        return parsed.probe_url;
                    }
                }
            } else if let Ok(parsed) = parse_and_validate_probe_url(&candidate) {
                if parsed.normalized_origin == base.normalized_origin {
                    return parsed.probe_url;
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
                    auth_servers.insert(validated.probe_url);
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
    let validated = parse_and_validate_probe_url(raw_url)?;
    let started = Instant::now();
    let deadline = started + Duration::from_secs(REMOTE_PROBE_TIMEOUT_SECS);

    let probe_args = vec![
        "--silent".to_string(),
        "--show-error".to_string(),
        "--proto".to_string(),
        "=http,https".to_string(),
        "--proto-redir".to_string(),
        "=http,https".to_string(),
        "--max-redirs".to_string(),
        "3".to_string(),
        "--connect-timeout".to_string(),
        "3".to_string(),
        "--max-time".to_string(),
        REMOTE_PROBE_TIMEOUT_SECS.to_string(),
        "--max-filesize".to_string(),
        REMOTE_PROBE_MAX_BYTES.to_string(),
        "--header".to_string(),
        "Accept: application/json, text/event-stream".to_string(),
        "--dump-header".to_string(),
        "-".to_string(),
        "--output".to_string(),
        "/dev/null".to_string(),
        "--".to_string(),
        validated.probe_url.clone(),
    ];

    let (_exit_code, stdout_bytes, stderr_str, timed_out) = run_curl_bounded(
        &probe_args,
        Duration::from_secs(REMOTE_PROBE_TIMEOUT_SECS),
        REMOTE_PROBE_MAX_BYTES,
    )
    .await;

    let latency_ms = started.elapsed().as_millis().min(u32::MAX as u128) as u32;
    let headers_str = String::from_utf8_lossy(&stdout_bytes);
    let parsed = parse_last_http_header_block(&headers_str);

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
            url_display: validated.probe_url,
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

    let content_type_lower = parsed
        .content_type
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase();
    let path_is_sse = validated
        .path
        .trim_end_matches('/')
        .to_ascii_lowercase()
        .ends_with("/sse");

    let (detected_transport, deprecated_sse) = if parsed.has_mcp_session_id {
        ("streamable_http", false)
    } else if content_type_lower.contains("text/event-stream") {
        ("sse_deprecated", true)
    } else if content_type_lower.contains("application/json") && !path_is_sse {
        ("streamable_http", false)
    } else if default_transport == "sse_deprecated" {
        ("sse_deprecated", true)
    } else {
        (default_transport, false)
    };

    let has_bearer_or_meta = parsed.www_authenticate.iter().any(|h| {
        let l = h.to_ascii_lowercase();
        l.contains("bearer") || extract_resource_metadata_param(h).is_some()
    });
    let oauth_required = status_code == 401 || has_bearer_or_meta;

    let mut authorization_servers = Vec::new();
    let mut scopes_supported = Vec::new();
    if oauth_required {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining >= Duration::from_millis(100) {
            let meta_url = resolve_oauth_metadata_url(&validated, &parsed.www_authenticate);
            let max_time_secs = remaining.as_secs().max(1);
            let connect_secs = max_time_secs.min(2);
            let meta_args = vec![
                "--silent".to_string(),
                "--show-error".to_string(),
                "--proto".to_string(),
                "=http,https".to_string(),
                "--max-redirs".to_string(),
                "0".to_string(),
                "--connect-timeout".to_string(),
                connect_secs.to_string(),
                "--max-time".to_string(),
                max_time_secs.to_string(),
                "--max-filesize".to_string(),
                REMOTE_PROBE_MAX_BYTES.to_string(),
                "--fail".to_string(),
                "--".to_string(),
                meta_url,
            ];
            let (meta_code, meta_body, _, _) =
                run_curl_bounded(&meta_args, remaining, REMOTE_PROBE_MAX_BYTES).await;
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
        url_display: validated.probe_url,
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
        ] {
            let err = parse_and_validate_probe_url(bad).unwrap_err();
            assert_eq!(err.code, ErrorCode::ErrRemoteProbeFailed, "case: {bad:?}");
        }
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
    }
}

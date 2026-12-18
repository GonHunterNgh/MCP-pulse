pub mod flag_verifier;
pub mod jsonc_adapter;
pub mod manifest_cache;
pub mod stash;
pub mod toml_adapter;
pub mod wal;
pub mod wrap;
pub mod yaml_adapter;

use std::collections::HashSet;
use std::fmt;
use std::path::{Path, PathBuf};

use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::{CoreError, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientId {
    Antigravity,
    OpenCodeJsonc,
    OpenCodeJson,
    ClaudeDesktop,
    ClaudeCode,
    VsCode,
    Codex,
    Hermes,
    Cursor,
    Windsurf,
    GeminiCli,
    VsCodeInsiders,
    Cline,
    RooCode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigFormat {
    Json,
    Jsonc,
    Toml,
    Yaml,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DisableStrategy {
    StashAndRemove,
    ToggleFlag,
}

impl DisableStrategy {
    pub fn as_str(self) -> &'static str {
        match self {
            DisableStrategy::StashAndRemove => "stash_and_remove",
            DisableStrategy::ToggleFlag => "toggle_flag",
        }
    }

    pub fn from_str_name(s: &str) -> Option<Self> {
        match s {
            "stash_and_remove" => Some(DisableStrategy::StashAndRemove),
            "toggle_flag" => Some(DisableStrategy::ToggleFlag),
            _ => None,
        }
    }
}

impl ClientId {
    pub fn all() -> &'static [ClientId] {
        &[
            ClientId::Antigravity,
            ClientId::OpenCodeJsonc,
            ClientId::OpenCodeJson,
            ClientId::ClaudeDesktop,
            ClientId::ClaudeCode,
            ClientId::VsCode,
            ClientId::Codex,
            ClientId::Hermes,
            ClientId::Cursor,
            ClientId::Windsurf,
            ClientId::GeminiCli,
            ClientId::VsCodeInsiders,
            ClientId::Cline,
            ClientId::RooCode,
        ]
    }

    pub fn slug(self) -> &'static str {
        match self {
            ClientId::Antigravity => "antigravity",
            ClientId::OpenCodeJsonc => "opencode_jsonc",
            ClientId::OpenCodeJson => "opencode_json",
            ClientId::ClaudeDesktop => "claude_desktop",
            ClientId::ClaudeCode => "claude_code",
            ClientId::VsCode => "vscode",
            ClientId::Codex => "codex",
            ClientId::Hermes => "hermes",
            ClientId::Cursor => "cursor",
            ClientId::Windsurf => "windsurf",
            ClientId::GeminiCli => "gemini_cli",
            ClientId::VsCodeInsiders => "vscode_insiders",
            ClientId::Cline => "cline",
            ClientId::RooCode => "roo_code",
        }
    }

    pub fn from_slug(s: &str) -> Option<ClientId> {
        match s {
            "antigravity" => Some(ClientId::Antigravity),
            "opencode_jsonc" => Some(ClientId::OpenCodeJsonc),
            "opencode_json" => Some(ClientId::OpenCodeJson),
            "claude_desktop" => Some(ClientId::ClaudeDesktop),
            "claude_code" => Some(ClientId::ClaudeCode),
            "vscode" => Some(ClientId::VsCode),
            "codex" => Some(ClientId::Codex),
            "hermes" => Some(ClientId::Hermes),
            "cursor" => Some(ClientId::Cursor),
            "windsurf" => Some(ClientId::Windsurf),
            "gemini_cli" => Some(ClientId::GeminiCli),
            "vscode_insiders" => Some(ClientId::VsCodeInsiders),
            "cline" => Some(ClientId::Cline),
            "roo_code" => Some(ClientId::RooCode),
            _ => None,
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            ClientId::Antigravity => "Antigravity",
            ClientId::OpenCodeJsonc => "OpenCode (JSONC)",
            ClientId::OpenCodeJson => "OpenCode (JSON)",
            ClientId::ClaudeDesktop => "Claude Desktop",
            ClientId::ClaudeCode => "Claude Code",
            ClientId::VsCode => "VS Code",
            ClientId::Codex => "Codex",
            ClientId::Hermes => "Hermes",
            ClientId::Cursor => "Cursor",
            ClientId::Windsurf => "Windsurf",
            ClientId::GeminiCli => "Gemini CLI",
            ClientId::VsCodeInsiders => "VS Code Insiders",
            ClientId::Cline => "Cline",
            ClientId::RooCode => "Roo Code",
        }
    }

    pub fn format(self) -> ConfigFormat {
        match self {
            ClientId::OpenCodeJsonc
            | ClientId::VsCode
            | ClientId::VsCodeInsiders
            | ClientId::Cursor
            | ClientId::Windsurf => ConfigFormat::Jsonc,
            ClientId::Codex => ConfigFormat::Toml,
            ClientId::Hermes => ConfigFormat::Yaml,
            ClientId::Antigravity
            | ClientId::OpenCodeJson
            | ClientId::ClaudeDesktop
            | ClientId::ClaudeCode
            | ClientId::GeminiCli
            | ClientId::Cline
            | ClientId::RooCode => ConfigFormat::Json,
        }
    }

    pub fn default_strategy(self) -> DisableStrategy {
        match self {
            ClientId::OpenCodeJsonc
            | ClientId::OpenCodeJson
            | ClientId::Hermes
            | ClientId::Cline
            | ClientId::RooCode => DisableStrategy::ToggleFlag,
            ClientId::Antigravity
            | ClientId::ClaudeDesktop
            | ClientId::ClaudeCode
            | ClientId::VsCode
            | ClientId::VsCodeInsiders
            | ClientId::Codex
            | ClientId::Cursor
            | ClientId::Windsurf
            | ClientId::GeminiCli => DisableStrategy::StashAndRemove,
        }
    }

    pub fn default_config_path(self, home: &Path) -> PathBuf {
        match self {
            ClientId::Antigravity => home.join(".gemini/config/mcp_config.json"),
            ClientId::OpenCodeJsonc => home.join(".config/opencode/opencode.jsonc"),
            ClientId::OpenCodeJson => home.join(".config/opencode/opencode.json"),
            ClientId::ClaudeDesktop => {
                home.join("Library/Application Support/Claude/claude_desktop_config.json")
            }
            ClientId::ClaudeCode => home.join(".claude.json"),
            ClientId::VsCode => home.join("Library/Application Support/Code/User/mcp.json"),
            ClientId::Codex => home.join(".codex/config.toml"),
            ClientId::Hermes => home.join(".hermes/config.yaml"),
            ClientId::Cursor => home.join(".cursor/mcp.json"),
            ClientId::Windsurf => home.join(".codeium/windsurf/mcp_config.json"),
            ClientId::GeminiCli => home.join(".gemini/settings.json"),
            ClientId::VsCodeInsiders => {
                home.join("Library/Application Support/Code - Insiders/User/mcp.json")
            }
            ClientId::Cline => home.join(
                "Library/Application Support/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json",
            ),
            ClientId::RooCode => home.join(
                "Library/Application Support/Code/User/globalStorage/rooveterinaryinc.roo-cline/settings/mcp_settings.json",
            ),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientConfigLocation {
    pub client: ClientId,
    pub path: PathBuf,
    pub exists: bool,
    pub strategy: DisableStrategy,
}

pub fn resolve_opencode_target(
    home: &Path,
    requested_slug: &str,
    server_name: Option<&str>,
) -> Result<(ClientId, Option<String>)> {
    let slug = requested_slug.trim();
    if slug == "opencode" {
        let jsonc_path = ClientId::OpenCodeJsonc.default_config_path(home);
        let json_path = ClientId::OpenCodeJson.default_config_path(home);
        return match (jsonc_path.is_file(), json_path.is_file()) {
            (false, false) | (true, false) => Ok((ClientId::OpenCodeJsonc, None)),
            (false, true) => Ok((ClientId::OpenCodeJson, None)),
            (true, true) => Err(CoreError::ConfigConflict {
                detail: "Both opencode.jsonc and opencode.json exist — specify `opencode_jsonc` or `opencode_json` explicitly, or remove the unused file".into(),
            }),
        };
    }

    if slug == "opencode_jsonc" || slug == "opencode_json" {
        let chosen = if slug == "opencode_jsonc" {
            ClientId::OpenCodeJsonc
        } else {
            ClientId::OpenCodeJson
        };
        let sibling = if chosen == ClientId::OpenCodeJsonc {
            ClientId::OpenCodeJson
        } else {
            ClientId::OpenCodeJsonc
        };
        let warning = if let Some(srv) = server_name {
            let sib_path = sibling.default_config_path(home);
            if sib_path.is_file() {
                std::fs::read_to_string(&sib_path)
                    .ok()
                    .and_then(|raw| adapter_for(sibling).list_servers(&raw).ok())
                    .filter(|list| list.iter().any(|s| s.name == srv))
                    .map(|_| {
                        format!(
                            "sibling OpenCode config {} also defines server '{srv}'",
                            sib_path.display()
                        )
                    })
            } else {
                None
            }
        } else {
            None
        };
        return Ok((chosen, warning));
    }

    ClientId::from_slug(slug)
        .map(|client| (client, None))
        .ok_or_else(|| CoreError::InvalidState(format!("unknown client slug '{slug}'")))
}

pub fn discover_client_configs(home: &Path) -> Vec<ClientConfigLocation> {
    ClientId::all()
        .iter()
        .map(|&client| {
            let path = client.default_config_path(home);
            let exists = path.is_file();
            ClientConfigLocation {
                client,
                path,
                exists,
                strategy: client.default_strategy(),
            }
        })
        .collect()
}

#[derive(Clone, Serialize, Deserialize)]
pub struct StashedBlock {
    pub client: ClientId,
    pub server_name: String,
    pub format: ConfigFormat,
    #[serde(
        serialize_with = "serialize_secret_string",
        deserialize_with = "deserialize_secret_string"
    )]
    pub payload: SecretString,
    pub stashed_at_epoch_secs: u64,
}

impl fmt::Debug for StashedBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StashedBlock")
            .field("client", &self.client)
            .field("server_name", &self.server_name)
            .field("format", &self.format)
            .field("payload", &"[REDACTED]")
            .field("stashed_at_epoch_secs", &self.stashed_at_epoch_secs)
            .finish()
    }
}

fn serialize_secret_string<S>(s: &SecretString, ser: S) -> std::result::Result<S::Ok, S::Error>
where
    S: Serializer,
{
    ser.serialize_str(s.expose_secret())
}

fn deserialize_secret_string<'de, D>(de: D) -> std::result::Result<SecretString, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = String::deserialize(de)?;
    Ok(SecretString::from(raw))
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportKind {
    #[default]
    Stdio,
    Remote,
    InvalidOrEmpty,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemoteTransportSubtype {
    StreamableHttp,
    SseDeprecated,
    #[serde(rename = "http")]
    HttpGeneric,
    WebSocket,
}

impl RemoteTransportSubtype {
    pub fn as_str(self) -> &'static str {
        match self {
            RemoteTransportSubtype::StreamableHttp => "streamable_http",
            RemoteTransportSubtype::SseDeprecated => "sse_deprecated",
            RemoteTransportSubtype::HttpGeneric => "http",
            RemoteTransportSubtype::WebSocket => "websocket",
        }
    }
}

/// Sanitizes a remote MCP endpoint URL for secret-free display / DTOs:
/// keeps `scheme://host[:port]/safe-path`, stripping userinfo (`user:pass@`),
/// query string (`?...`), fragment (`#...`), and scrubbing credential-bearing
/// path segments (e.g., `/token/<secret>`, `/api_key=...`, high-entropy or
/// known-prefix tokens) to `<redacted>`.
pub fn sanitize_remote_url_display(url: &str) -> String {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let before_qf = trimmed.split(['?', '#']).next().unwrap_or(trimmed);
    if let Some(scheme_pos) = before_qf.find("://") {
        let scheme = &before_qf[..scheme_pos];
        let rest = &before_qf[scheme_pos + 3..];
        let (authority, path) = match rest.find('/') {
            Some(slash) => (&rest[..slash], &rest[slash..]),
            None => (rest, ""),
        };
        let host_port = match authority.rfind('@') {
            Some(at) => &authority[at + 1..],
            None => authority,
        };
        let safe_path = sanitize_url_path_segments(path);
        format!("{scheme}://{host_port}{safe_path}")
    } else {
        let (authority, path) = match before_qf.find('/') {
            Some(slash) => (&before_qf[..slash], &before_qf[slash..]),
            None => (before_qf, ""),
        };
        let host_port = match authority.rfind('@') {
            Some(at) => &authority[at + 1..],
            None => authority,
        };
        let safe_path = sanitize_url_path_segments(path);
        format!("{host_port}{safe_path}")
    }
}

fn percent_decode_ascii_lossy(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(h), Some(l)) = (hi, lo) {
                decoded.push(((h << 4) | l) as u8);
                i += 3;
                continue;
            }
        }
        decoded.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&decoded).into_owned()
}

fn sanitize_url_path_segments(path: &str) -> String {
    if path.is_empty() || path == "/" {
        return path.to_string();
    }
    let mut out = String::with_capacity(path.len());
    let mut prev_is_secret_marker = false;
    for (idx, seg) in path.split('/').enumerate() {
        if idx > 0 {
            out.push('/');
        }
        if seg.is_empty() {
            prev_is_secret_marker = false;
            continue;
        }
        let decoded = percent_decode_ascii_lossy(seg);
        if prev_is_secret_marker
            || is_credential_bearing_path_segment(seg)
            || (decoded != seg && is_credential_bearing_path_segment(&decoded))
        {
            out.push_str("<redacted>");
            prev_is_secret_marker = false;
        } else {
            out.push_str(seg);
            prev_is_secret_marker =
                is_secret_path_marker(seg) || (decoded != seg && is_secret_path_marker(&decoded));
        }
    }
    out
}

fn is_secret_path_marker(seg: &str) -> bool {
    let lower = seg.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "token"
            | "tokens"
            | "key"
            | "keys"
            | "apikey"
            | "api-key"
            | "api_key"
            | "secret"
            | "secrets"
            | "api-secret"
            | "api_secret"
            | "password"
            | "passwd"
            | "pwd"
            | "credential"
            | "credentials"
            | "bearer"
            | "access-token"
            | "access_token"
            | "auth-token"
            | "auth_token"
            | "session-token"
            | "session_token"
            | "pat"
            | "jwt"
    )
}

fn is_sensitive_url_kv_key(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "key"
            | "apikey"
            | "api_key"
            | "api-key"
            | "token"
            | "secret"
            | "password"
            | "passwd"
            | "pwd"
            | "credential"
            | "auth"
            | "authorization"
            | "bearer"
            | "jwt"
            | "pat"
            | "sig"
            | "signature"
            | "session"
            | "cookie"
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
        "_auth",
        "-auth",
    ] {
        if lower.ends_with(suffix) {
            return true;
        }
    }
    false
}

fn is_credential_bearing_path_segment(seg: &str) -> bool {
    let lower = seg.to_ascii_lowercase();

    // Known safe protocol / OAuth / MCP path literals are never redacted.
    if matches!(
        lower.as_str(),
        ".well-known"
            | "oauth-authorization-server"
            | "oauth-protected-resource"
            | "openid-configuration"
            | "openid-connect"
            | "streamable-http"
    ) {
        return false;
    }

    // 1. Key=value or key:value (including percent-encoded `=`/`%3d` or `:`/`%3a`) matching secret keywords.
    for delim in ["=", ":", "%3d", "%3a"] {
        if let Some(pos) = lower.find(delim) {
            let key = &seg[..pos];
            let val = &seg[pos + delim.len()..];
            if !val.is_empty() && is_sensitive_url_kv_key(key) {
                return true;
            }
        }
    }

    // 2. Well-known credential / token prefixes.
    const CASE_SENSITIVE_PREFIXES: &[&str] = &[
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "glpat-",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "xoxr-",
        "xoxs-",
        "AIza",
        "AKIA",
        "ASIA",
        "hf_",
        "npm_",
        "pypi-",
        "sk_live_",
        "sk_test_",
        "rk_live_",
        "rk_test_",
        "pk_live_",
        "pk_test_",
    ];
    if CASE_SENSITIVE_PREFIXES
        .iter()
        .any(|prefix| seg.starts_with(prefix) && seg.len() > prefix.len() + 3)
    {
        return true;
    }
    if lower.starts_with("sk-") && seg.len() >= 10 {
        return true;
    }
    if (lower.starts_with("bearer ")
        || lower.starts_with("bearer%20")
        || lower.starts_with("basic ")
        || lower.starts_with("basic%20"))
        && seg.len() > 8
    {
        return true;
    }
    if seg.starts_with("eyJ") && seg.len() >= 20 && seg.contains('.') {
        return true;
    }

    // 3. Long high-entropy opaque tokens:
    //    - 24+ hex digits (e.g. 32-char hex tokens, UUID webhook secrets, SHA tokens)
    let hex_digits = seg.bytes().filter(|b| b.is_ascii_hexdigit()).count();
    if hex_digits >= 24
        && seg
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || b == b'-' || b == b'_')
    {
        return true;
    }

    //    - >= 20 chars mixing ASCII letters and digits (opaque API keys/tokens)
    let has_digit = seg.bytes().any(|b| b.is_ascii_digit());
    let has_upper = seg.bytes().any(|b| b.is_ascii_uppercase());
    let has_lower = seg.bytes().any(|b| b.is_ascii_lowercase());
    let has_alpha = has_upper || has_lower;
    if seg.len() >= 20 && has_alpha && has_digit {
        return true;
    }
    //    - >= 28 chars mixing uppercase & lowercase (random base64/base64url token without digits)
    if seg.len() >= 28 && has_upper && has_lower {
        return true;
    }

    false
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UrlFieldKind {
    Url,
    ServerUrl,
    HttpUrl,
}

pub(crate) fn select_first_nonblank_url_with_field(
    url: Option<&str>,
    server_url: Option<&str>,
    http_url: Option<&str>,
) -> Option<(UrlFieldKind, String)> {
    [
        (UrlFieldKind::Url, url),
        (UrlFieldKind::ServerUrl, server_url),
        (UrlFieldKind::HttpUrl, http_url),
    ]
    .into_iter()
    .find_map(|(kind, opt)| {
        opt.map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| (kind, s.to_string()))
    })
}

pub(crate) fn select_first_nonblank_url(candidates: &[Option<&str>]) -> Option<String> {
    candidates
        .iter()
        .flatten()
        .map(|s| s.trim())
        .find(|s| !s.is_empty())
        .map(str::to_string)
}

fn has_placeholder_with_prefix(s: &str, prefix: &str) -> bool {
    let mut rest = s;
    while let Some(idx) = rest.find(prefix) {
        let after = &rest[idx + prefix.len()..];
        let Some(end) = after.find('}') else {
            return false;
        };
        if !after[..end].trim().is_empty() {
            return true;
        }
        rest = &after[end + 1..];
    }
    false
}

fn contains_unexpanded_host_var(value: &str) -> bool {
    let has_var = has_placeholder_with_prefix(value, "${")
        || has_placeholder_with_prefix(value, "{env:")
        || has_placeholder_with_prefix(value, "{file:");
    if value.trim().starts_with("keychain://") {
        // Explicit allow for keychain:// URIs unless they also contain unexpanded host placeholders.
        return has_var;
    }
    has_var
}

/// Shared fail-closed validator preventing manual `wrap` / `wrap-all` from silently breaking
/// host-expanded variables (`${...}`, `{env:...}`, `{file:...}`), JSONC `envFile`, or Codex TOML
/// `env_vars` passthrough directives. Explicitly allows `keychain://...` secret references.
pub fn detect_wrap_block_reason(
    command: Option<&str>,
    args: &[String],
    env_values: &[&str],
    has_env_file: bool,
    has_codex_env_vars: bool,
) -> Option<&'static str> {
    if command.is_some_and(contains_unexpanded_host_var)
        || args.iter().any(|a| contains_unexpanded_host_var(a))
        || env_values.iter().any(|v| contains_unexpanded_host_var(v))
    {
        return Some("unexpanded_host_vars");
    }
    if has_env_file {
        return Some("unsupported_env_file");
    }
    if has_codex_env_vars {
        return Some("unsupported_codex_env_vars");
    }
    None
}

pub fn wrap_block_reason_message(code: &str) -> &'static str {
    match code {
        "unexpanded_host_vars" => {
            "entry uses unexpanded host variable syntax (${...}, {env:...}, or {file:...}) which cannot be wrapped safely"
        }
        "unsupported_env_file" => {
            "entry uses JSONC envFile directive which cannot be wrapped safely"
        }
        "unsupported_codex_env_vars" => {
            "entry uses Codex env_vars passthrough directive which cannot be wrapped safely"
        }
        "ambiguous_env_fields" => {
            "entry defines both 'env' and 'environment'; remove one before wrapping"
        }
        "invalid_env_field" => {
            "entry environment field is not a JSON object and cannot be wrapped safely"
        }
        _ => "entry cannot be wrapped safely",
    }
}

pub(crate) fn infer_remote_subtype_from_url(url: Option<&str>) -> RemoteTransportSubtype {
    let Some(raw) = url.map(str::trim).filter(|s| !s.is_empty()) else {
        return RemoteTransportSubtype::HttpGeneric;
    };
    let lower = raw.to_ascii_lowercase();
    if lower.starts_with("ws://") || lower.starts_with("wss://") {
        return RemoteTransportSubtype::WebSocket;
    }
    let path = if let Ok(parsed) = url::Url::parse(raw) {
        parsed.path().to_ascii_lowercase()
    } else {
        let before_qf = lower.split(['?', '#']).next().unwrap_or(lower.as_str());
        let after_scheme = before_qf
            .find("://")
            .map(|pos| &before_qf[pos + 3..])
            .unwrap_or(before_qf);
        match after_scheme.find('/') {
            Some(slash) => after_scheme[slash..].to_string(),
            None => String::new(),
        }
    };
    let path_trimmed = path.trim_end_matches('/');
    if path_trimmed.ends_with("/sse") {
        return RemoteTransportSubtype::SseDeprecated;
    }
    RemoteTransportSubtype::HttpGeneric
}

fn classify_remote_subtype(
    type_norm: Option<&str>,
    transport_norm: Option<&str>,
    url: Option<&str>,
    server_url: Option<&str>,
    http_url: Option<&str>,
) -> RemoteTransportSubtype {
    for explicit in [type_norm, transport_norm].into_iter().flatten() {
        match explicit {
            "http" | "streamable-http" | "streamable_http" | "streamablehttp" => {
                return RemoteTransportSubtype::StreamableHttp;
            }
            "sse" => return RemoteTransportSubtype::SseDeprecated,
            "ws" | "websocket" => return RemoteTransportSubtype::WebSocket,
            _ => {}
        }
    }
    match select_first_nonblank_url_with_field(url, server_url, http_url) {
        Some((UrlFieldKind::HttpUrl | UrlFieldKind::ServerUrl, winning_url)) => {
            let lower = winning_url.to_ascii_lowercase();
            if lower.starts_with("ws://") || lower.starts_with("wss://") {
                RemoteTransportSubtype::WebSocket
            } else {
                RemoteTransportSubtype::StreamableHttp
            }
        }
        Some((_, winning_url)) => infer_remote_subtype_from_url(Some(&winning_url)),
        None => RemoteTransportSubtype::HttpGeneric,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportClassification {
    pub kind: TransportKind,
    pub wrappable: bool,
    pub warning: Option<String>,
    pub remote_subtype: Option<RemoteTransportSubtype>,
}

pub fn classify_transport(
    entry_type: Option<&str>,
    transport: Option<&str>,
    command: Option<&str>,
    args_is_non_array: bool,
    url: Option<&str>,
    server_url: Option<&str>,
    http_url: Option<&str>,
) -> TransportClassification {
    const REMOTE_TYPES: &[&str] = &[
        "sse",
        "http",
        "streamable-http",
        "streamable_http",
        "streamablehttp",
        "ws",
        "websocket",
        "remote",
    ];
    let norm = |opt: Option<&str>| -> Option<String> {
        opt.map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_ascii_lowercase())
    };
    let type_norm = norm(entry_type);
    let transport_norm = norm(transport);

    if type_norm
        .as_deref()
        .is_some_and(|t| REMOTE_TYPES.contains(&t))
        || transport_norm
            .as_deref()
            .is_some_and(|t| REMOTE_TYPES.contains(&t))
    {
        return TransportClassification {
            kind: TransportKind::Remote,
            wrappable: false,
            warning: None,
            remote_subtype: Some(classify_remote_subtype(
                type_norm.as_deref(),
                transport_norm.as_deref(),
                url,
                server_url,
                http_url,
            )),
        };
    }

    let has_command = command.is_some_and(|c| !c.trim().is_empty());
    let has_remote_url = [url, server_url, http_url]
        .into_iter()
        .flatten()
        .any(|u| !u.trim().is_empty());

    if !has_command && has_remote_url {
        return TransportClassification {
            kind: TransportKind::Remote,
            wrappable: false,
            warning: None,
            remote_subtype: Some(classify_remote_subtype(
                type_norm.as_deref(),
                transport_norm.as_deref(),
                url,
                server_url,
                http_url,
            )),
        };
    }

    let is_local_or_absent = |v: &Option<String>| -> bool {
        matches!(v.as_deref(), None | Some("stdio") | Some("local"))
    };

    if has_command && is_local_or_absent(&type_norm) && is_local_or_absent(&transport_norm) {
        if args_is_non_array {
            return TransportClassification {
                kind: TransportKind::Stdio,
                wrappable: false,
                warning: Some(
                    "args field is not an array; parsed as non-wrappable stdio entry".to_string(),
                ),
                remote_subtype: None,
            };
        }
        return TransportClassification {
            kind: TransportKind::Stdio,
            wrappable: true,
            warning: None,
            remote_subtype: None,
        };
    }

    TransportClassification {
        kind: TransportKind::InvalidOrEmpty,
        wrappable: false,
        warning: Some("entry has neither valid stdio command nor remote url".to_string()),
        remote_subtype: None,
    }
}

pub fn classify_json_server_object(
    obj: &serde_json::Map<String, serde_json::Value>,
) -> TransportClassification {
    let entry_type = obj.get("type").and_then(|v| v.as_str());
    let transport = obj.get("transport").and_then(|v| v.as_str());
    let cmd_str = match obj.get("command") {
        Some(serde_json::Value::String(s)) => Some(s.as_str()),
        Some(serde_json::Value::Array(arr)) => arr.first().and_then(|v| v.as_str()),
        _ => None,
    };
    let args_is_non_array = obj
        .get("args")
        .is_some_and(|v| !v.is_null() && !v.is_array());
    let url = obj.get("url").and_then(|v| v.as_str());
    let server_url = obj.get("serverUrl").and_then(|v| v.as_str());
    let http_url = obj.get("httpUrl").and_then(|v| v.as_str());
    classify_transport(
        entry_type,
        transport,
        cmd_str,
        args_is_non_array,
        url,
        server_url,
        http_url,
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedServer {
    pub name: String,
    pub enabled: bool,
    pub command: Option<String>,
    pub args: Vec<String>,
    pub url: Option<String>,
    pub has_env: bool,
    pub env_refs: Vec<String>,
    pub transport: TransportKind,
    pub wrappable: bool,
    pub warning: Option<String>,
    pub ambiguous: bool,
    pub project_scoped: bool,
    pub blocked_reason_code: Option<String>,
    pub wrap_blocked_reason: Option<String>,
    pub remote_transport: Option<RemoteTransportSubtype>,
    pub remote_url_display: Option<String>,
    pub remote_has_headers: bool,
}

#[derive(Clone)]
pub struct RemoteServerSpec {
    pub url: String,
    pub transport_subtype: RemoteTransportSubtype,
    pub headers_json: Option<SecretString>,
    pub enabled: bool,
}

impl fmt::Debug for RemoteServerSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemoteServerSpec")
            .field("url", &sanitize_remote_url_display(&self.url))
            .field("transport_subtype", &self.transport_subtype)
            .field(
                "headers_json",
                &self.headers_json.as_ref().map(|_| "[REDACTED]"),
            )
            .field("enabled", &self.enabled)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaudeProjectServer {
    pub project_path: String,
    pub name: String,
    pub enabled: bool,
    pub command: Option<String>,
    pub args: Vec<String>,
    pub url: Option<String>,
    pub has_env: bool,
    pub env_refs: Vec<String>,
    pub transport: TransportKind,
    pub project_scoped: bool,
    pub wrappable: bool,
    pub blocked_reason_code: String,
    #[serde(default)]
    pub remote_transport: Option<RemoteTransportSubtype>,
    #[serde(default)]
    pub remote_has_headers: bool,
}

impl ClaudeProjectServer {
    pub fn to_parsed_server(&self) -> ParsedServer {
        let is_remote = self.transport == TransportKind::Remote;
        let remote_url_display = if is_remote {
            self.url
                .as_deref()
                .map(sanitize_remote_url_display)
                .filter(|s| !s.is_empty())
        } else {
            None
        };
        let remote_transport = if is_remote {
            Some(
                self.remote_transport
                    .unwrap_or_else(|| infer_remote_subtype_from_url(self.url.as_deref())),
            )
        } else {
            None
        };
        ParsedServer {
            name: self.name.clone(),
            enabled: self.enabled,
            command: self.command.clone(),
            args: self.args.clone(),
            url: self.url.clone(),
            has_env: self.has_env,
            env_refs: self.env_refs.clone(),
            transport: self.transport,
            wrappable: false,
            warning: Some(format!("project-scoped in {}", self.project_path)),
            ambiguous: false,
            project_scoped: true,
            blocked_reason_code: Some(self.blocked_reason_code.clone()),
            wrap_blocked_reason: Some(self.blocked_reason_code.clone()),
            remote_transport,
            remote_url_display,
            remote_has_headers: is_remote && self.remote_has_headers,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StubRemovalOutcome {
    Removed { patched_text: String },
    NotFound,
    UserModifiedSkipped { detail: String },
}

#[derive(Clone)]
pub struct WrappedNodePatch {
    pub patched_text: String,
    pub original_raw_node: SecretString,
    pub original_command_json: String,
    pub original_args_json: String,
    pub original_env_json: SecretString,
    pub wrapped_node_sha256: String,
}

impl fmt::Debug for WrappedNodePatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WrappedNodePatch")
            .field("original_raw_node", &"[REDACTED]")
            .field("original_command_json", &self.original_command_json)
            .field("original_args_json", &"[REDACTED]")
            .field("original_env_json", &"[REDACTED]")
            .field("wrapped_node_sha256", &self.wrapped_node_sha256)
            .finish()
    }
}

pub trait ConfigAdapter: Send + Sync {
    fn client(&self) -> ClientId;
    fn list_servers(&self, raw: &str) -> Result<Vec<ParsedServer>>;
    fn patch_toggle_flag(&self, raw: &str, server: &str, enabled: bool) -> Result<String>;
    fn patch_remove_for_stash(&self, raw: &str, server: &str) -> Result<(String, StashedBlock)>;
    fn patch_restore_from_stash(
        &self,
        raw: &str,
        server: &str,
        block: &StashedBlock,
    ) -> Result<String>;
    fn patch_replace_server_node(
        &self,
        raw: &str,
        server: &str,
        server_id: &str,
        proxy_bin: &str,
        client_arg: &str,
    ) -> Result<WrappedNodePatch>;
    fn patch_restore_raw_node(
        &self,
        raw: &str,
        server: &str,
        original_raw_node: &SecretString,
    ) -> Result<String>;
    fn extract_server_node_sha256(&self, raw: &str, server: &str) -> Result<Option<String>>;
    fn validate_syntax(&self, raw: &str) -> Result<()>;

    fn inspect_server_entry(
        &self,
        _raw: &str,
        _server: &str,
    ) -> Result<Option<(Option<String>, Vec<String>)>> {
        Ok(None)
    }

    fn patch_inject_proxy_stub(
        &self,
        _raw: &str,
        _target_server_name: &str,
        _source_server_id: &str,
        _proxy_bin: &str,
        _client_flag: &str,
    ) -> Result<(String, String)> {
        Err(CoreError::UnsupportedOperation {
            client: self.client().slug().to_string(),
            detail: "cross-app sync is not supported for this client".to_string(),
        })
    }

    fn patch_remove_proxy_stub_if_canonical(
        &self,
        _raw: &str,
        _target_server_name: &str,
        _expected_source_server_id: &str,
    ) -> Result<StubRemovalOutcome> {
        Err(CoreError::UnsupportedOperation {
            client: self.client().slug().to_string(),
            detail: "cross-app unsync is not supported for this client".to_string(),
        })
    }

    fn patch_remove_proxy_stub_if_canonical_for(
        &self,
        raw: &str,
        target_server_name: &str,
        expected_source_server_id: &str,
        _expected_proxy_bin: &str,
        _expected_client_flag: &str,
    ) -> Result<StubRemovalOutcome> {
        self.patch_remove_proxy_stub_if_canonical(
            raw,
            target_server_name,
            expected_source_server_id,
        )
    }

    fn extract_remote_server_spec(
        &self,
        _raw: &str,
        _server_name: &str,
    ) -> Result<Option<RemoteServerSpec>> {
        Err(CoreError::UnsupportedOperation {
            client: self.client().slug().to_string(),
            detail: "remote MCP extraction is not supported for this client".to_string(),
        })
    }

    fn patch_inject_remote_server(
        &self,
        _raw: &str,
        _server_name: &str,
        _spec: &RemoteServerSpec,
    ) -> Result<(String, String)> {
        Err(CoreError::UnsupportedOperation {
            client: self.client().slug().to_string(),
            detail: "remote cross-app sync is not supported for this client".to_string(),
        })
    }

    fn patch_remove_node_if_sha256(
        &self,
        _raw: &str,
        _server_name: &str,
        _expected_node_sha256: &str,
    ) -> Result<StubRemovalOutcome> {
        Err(CoreError::UnsupportedOperation {
            client: self.client().slug().to_string(),
            detail: "remote cross-app unsync is not supported for this client".to_string(),
        })
    }
}

pub fn parse_original_env_json_pairs(
    raw_json: &str,
) -> std::result::Result<Vec<(String, String)>, serde_json::Error> {
    let raw_env: std::collections::HashMap<String, serde_json::Value> =
        serde_json::from_str(raw_json)?;
    let mut pairs: Vec<(String, String)> = raw_env
        .into_iter()
        .map(|(k, v)| {
            let s = match v {
                serde_json::Value::String(s) => s,
                serde_json::Value::Bool(b) => b.to_string(),
                serde_json::Value::Number(n) => n.to_string(),
                other => other.to_string(),
            };
            (k, s)
        })
        .collect();
    pairs.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(pairs)
}

pub fn is_canonical_installed_mcp_pulse_bin(cmd: &str) -> bool {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return false;
    }
    let mut allowed: Vec<&str> = vec![
        "/opt/homebrew/bin/mcp-pulse",
        "/usr/local/bin/mcp-pulse",
        "/Applications/MCP Pulse.app/Contents/MacOS/mcp-pulse",
        "/Applications/MCP Pulse.app/Contents/Helpers/mcp-pulse",
    ];
    let home_bins = std::env::var_os("HOME").map(|h| {
        let hp = PathBuf::from(h);
        vec![
            hp.join(".local/bin/mcp-pulse")
                .to_string_lossy()
                .into_owned(),
            hp.join("Applications/MCP Pulse.app/Contents/MacOS/mcp-pulse")
                .to_string_lossy()
                .into_owned(),
            hp.join("Applications/MCP Pulse.app/Contents/Helpers/mcp-pulse")
                .to_string_lossy()
                .into_owned(),
        ]
    });
    if allowed.contains(&trimmed) {
        return true;
    }
    if let Some(ref hb) = home_bins {
        return hb.iter().any(|p| trimmed == p);
    }
    let _ = &mut allowed;
    false
}

pub(crate) fn is_mcp_pulse_bin(cmd: &str) -> bool {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return false;
    }
    Path::new(trimmed)
        .file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|base| base == "mcp-pulse")
}

fn extract_server_id_arg(args: &[String]) -> Option<String> {
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--server-id" {
            if let Some(val) = args.get(i + 1) {
                return Some(val.clone());
            }
        } else if let Some(val) = arg.strip_prefix("--server-id=") {
            return Some(val.to_string());
        }
        i += 1;
    }
    None
}

pub(crate) fn detect_pulse_proxy_entry(command: Option<&str>, args: &[String]) -> Option<String> {
    let cmd = command?;
    if !is_mcp_pulse_bin(cmd) || !args.iter().any(|a| a == "proxy") {
        return None;
    }
    Some(extract_server_id_arg(args).unwrap_or_default())
}

pub(crate) fn extract_pulse_proxy_server_id(
    command: Option<&str>,
    args: &[String],
) -> Option<String> {
    let cmd = command?;
    if !is_mcp_pulse_bin(cmd) || !args.iter().any(|a| a == "proxy") {
        return None;
    }
    extract_server_id_arg(args)
}

#[derive(Debug, Default, PartialEq, Eq)]
struct ParsedProxyArgs<'a> {
    server_id: Option<&'a str>,
    client: Option<&'a str>,
    has_extra_or_invalid: bool,
}

fn parse_proxy_stub_args(args: &[String]) -> Option<ParsedProxyArgs<'_>> {
    if args.first().map(String::as_str) != Some("proxy") {
        return None;
    }
    let mut parsed = ParsedProxyArgs::default();
    let mut i = 1usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--server-id" {
            if let Some(val) = args.get(i + 1) {
                if parsed.server_id.is_some() || val.is_empty() {
                    parsed.has_extra_or_invalid = true;
                } else {
                    parsed.server_id = Some(val.as_str());
                }
                i += 2;
            } else {
                parsed.has_extra_or_invalid = true;
                i += 1;
            }
        } else if let Some(val) = arg.strip_prefix("--server-id=") {
            if parsed.server_id.is_some() || val.is_empty() {
                parsed.has_extra_or_invalid = true;
            } else {
                parsed.server_id = Some(val);
            }
            i += 1;
        } else if arg == "--client" {
            if let Some(val) = args.get(i + 1) {
                if parsed.client.is_some() || val.is_empty() {
                    parsed.has_extra_or_invalid = true;
                } else {
                    parsed.client = Some(val.as_str());
                }
                i += 2;
            } else {
                parsed.has_extra_or_invalid = true;
                i += 1;
            }
        } else if let Some(val) = arg.strip_prefix("--client=") {
            if parsed.client.is_some() || val.is_empty() {
                parsed.has_extra_or_invalid = true;
            } else {
                parsed.client = Some(val);
            }
            i += 1;
        } else {
            parsed.has_extra_or_invalid = true;
            i += 1;
        }
    }
    Some(parsed)
}

/// Recognizes equivalent `mcp-pulse proxy` invocations regardless of flag order or `--flag=value`
/// syntax (e.g. `proxy --client vscode --server-id ID`, `proxy --client=vscode --server-id=ID`).
pub(crate) fn matches_equivalent_proxy_stub(
    command: Option<&str>,
    args: &[String],
    expected_proxy_bin: &str,
    expected_source_server_id: &str,
    expected_client_flag: &str,
) -> bool {
    let Some(cmd) = command else {
        return false;
    };
    if cmd != expected_proxy_bin && !is_canonical_installed_mcp_pulse_bin(cmd) {
        return false;
    }
    let Some(parsed) = parse_proxy_stub_args(args) else {
        return false;
    };
    !parsed.has_extra_or_invalid
        && parsed.server_id == Some(expected_source_server_id)
        && parsed.client == Some(expected_client_flag)
}

/// Returns true if the command still invokes `mcp-pulse` with a `proxy` subcommand targeting
/// `expected_server_id` (in any flag position, including `--server-id=<id>` or customized flags).
pub(crate) fn proxy_args_mention_server_id(
    command: Option<&str>,
    args: &[String],
    expected_server_id: &str,
) -> bool {
    let Some(cmd) = command else {
        return false;
    };
    if !is_mcp_pulse_bin(cmd) || !args.iter().any(|a| a == "proxy") {
        return false;
    }
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--server-id" {
            if args.get(i + 1).map(String::as_str) == Some(expected_server_id) {
                return true;
            }
            i += 2;
            continue;
        }
        if arg.strip_prefix("--server-id=") == Some(expected_server_id) {
            return true;
        }
        i += 1;
    }
    false
}

pub fn matches_canonical_proxy_stub_exact(
    command: Option<&str>,
    args: &[String],
    expected_proxy_bin: &str,
    expected_source_server_id: &str,
    expected_client_flag: &str,
) -> bool {
    let Some(cmd) = command else {
        return false;
    };
    if cmd != expected_proxy_bin {
        return false;
    }
    args.len() == 5
        && args[0] == "proxy"
        && args[1] == "--server-id"
        && args[2] == expected_source_server_id
        && args[3] == "--client"
        && args[4] == expected_client_flag
}

pub fn matches_canonical_proxy_stub(
    command: Option<&str>,
    args: &[String],
    expected_source_server_id: &str,
) -> bool {
    matches_canonical_proxy_stub_with_client(command, args, expected_source_server_id, None)
}

pub fn matches_canonical_proxy_stub_with_client(
    command: Option<&str>,
    args: &[String],
    expected_source_server_id: &str,
    expected_client_flag: Option<&str>,
) -> bool {
    let Some(cmd) = command else {
        return false;
    };
    if !is_canonical_installed_mcp_pulse_bin(cmd) {
        return false;
    }
    if args.len() != 5
        || args[0] != "proxy"
        || args[1] != "--server-id"
        || args[2] != expected_source_server_id
        || args[3] != "--client"
    {
        return false;
    }
    match expected_client_flag {
        Some(slug) => args[4] == slug,
        None => !args[4].is_empty(),
    }
}

pub fn attach_config_path(err: crate::CoreError, path: &Path) -> crate::CoreError {
    match err {
        crate::CoreError::ConfigParse { client, detail } => {
            let p = path.display().to_string();
            let detail = if detail.contains(&p) {
                detail
            } else {
                format!("{p}: {detail}")
            };
            crate::CoreError::ConfigParse { client, detail }
        }
        other => other,
    }
}

pub fn adapter_for(client: ClientId) -> Box<dyn ConfigAdapter> {
    match client {
        ClientId::Codex => Box::new(toml_adapter::TomlAdapter),
        ClientId::Hermes => Box::new(yaml_adapter::YamlAdapter),
        ClientId::Antigravity
        | ClientId::OpenCodeJsonc
        | ClientId::OpenCodeJson
        | ClientId::ClaudeDesktop
        | ClientId::ClaudeCode
        | ClientId::VsCode
        | ClientId::VsCodeInsiders
        | ClientId::Cursor
        | ClientId::Windsurf
        | ClientId::GeminiCli
        | ClientId::Cline
        | ClientId::RooCode => Box::new(jsonc_adapter::JsoncAdapter::new(client)),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveMcpHint {
    pub server_name: String,
    pub cwd: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectServerSummary {
    pub name: String,
    pub enabled: bool,
    pub is_remote: bool,
    #[serde(default)]
    pub env_refs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectLevelConfigHint {
    pub path: PathBuf,
    pub kind: &'static str,
    pub read_only: bool,
    pub badge_vi: String,
    pub server_names: Vec<String>,
    #[serde(default)]
    pub parsed_servers: Vec<ProjectServerSummary>,
}

pub fn project_hint_client_for_kind(kind: &str) -> ClientId {
    match kind {
        "vscode_workspace" => ClientId::VsCode,
        "opencode_project" => ClientId::OpenCodeJson,
        "opencode_project_jsonc" => ClientId::OpenCodeJsonc,
        "cursor_project" => ClientId::Cursor,
        "codex_project" => ClientId::Codex,
        "gemini_project" => ClientId::GeminiCli,
        "agents_project" => ClientId::Antigravity,
        _ => ClientId::ClaudeCode,
    }
}

pub fn detect_project_level_configs(live_mcps: &[LiveMcpHint]) -> Vec<ProjectLevelConfigHint> {
    const PROJECT_REL_PATHS: &[(&str, &str)] = &[
        (".mcp.json", "claude_code_project"),
        (".vscode/mcp.json", "vscode_workspace"),
        (".opencode/opencode.json", "opencode_project"),
        (".opencode/opencode.jsonc", "opencode_project_jsonc"),
        (".cursor/mcp.json", "cursor_project"),
        (".codex/config.toml", "codex_project"),
        (".gemini/settings.json", "gemini_project"),
        (".agents/mcp_config.json", "agents_project"),
    ];

    let home = std::env::var_os("HOME").map(PathBuf::from);
    let mut visited_min_depth: std::collections::HashMap<&Path, usize> =
        std::collections::HashMap::new();
    let mut probed_dirs: HashSet<&Path> = HashSet::new();
    let mut seen_paths = HashSet::new();
    let mut hints = Vec::new();

    for mcp in live_mcps {
        let Some(cwd_str) = mcp.cwd.as_deref() else {
            continue;
        };
        let mut dir = Some(Path::new(cwd_str));
        let mut depth = 0usize;
        while let Some(cur) = dir {
            if depth > 12 {
                break;
            }
            if let Some(ref h) = home {
                if cur == h.as_path() {
                    break;
                }
            }
            if visited_min_depth
                .get(cur)
                .is_some_and(|&prev_depth| prev_depth <= depth)
            {
                break;
            }
            visited_min_depth.insert(cur, depth);

            if probed_dirs.insert(cur) {
                for &(rel, kind) in PROJECT_REL_PATHS {
                    let candidate = cur.join(rel);
                    if candidate.is_file() && seen_paths.insert(candidate.clone()) {
                        let parsed_servers = extract_project_server_summaries(&candidate, kind);
                        let server_names = parsed_servers.iter().map(|s| s.name.clone()).collect();
                        hints.push(ProjectLevelConfigHint {
                            path: candidate,
                            kind,
                            read_only: true,
                            badge_vi: "Cấu hình theo dự án".to_string(),
                            server_names,
                            parsed_servers,
                        });
                    }
                }
            }

            if cur.join(".git").exists() {
                break;
            }
            dir = cur.parent();
            depth += 1;
        }
    }

    hints.sort_by(|a, b| a.path.cmp(&b.path));
    hints
}

fn extract_project_server_summaries(path: &Path, kind: &str) -> Vec<ProjectServerSummary> {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    let client = project_hint_client_for_kind(kind);
    adapter_for(client)
        .list_servers(&raw)
        .map(|list| {
            list.into_iter()
                .map(|s| ProjectServerSummary {
                    name: s.name,
                    enabled: s.enabled,
                    is_remote: s.transport == TransportKind::Remote,
                    env_refs: s.env_refs,
                })
                .collect()
        })
        .unwrap_or_default()
}

pub fn discover_claude_code_project_servers(home: &Path) -> Result<Vec<ClaudeProjectServer>> {
    let cc_path = ClientId::ClaudeCode.default_config_path(home);
    if !cc_path.is_file() {
        return Ok(Vec::new());
    }
    let raw = std::fs::read_to_string(&cc_path)?;
    list_claude_code_project_servers(&raw)
}

pub fn list_claude_code_project_servers_from_str(raw: &str) -> Vec<ClaudeProjectServer> {
    list_claude_code_project_servers(raw).unwrap_or_default()
}

pub fn list_claude_code_project_servers(raw: &str) -> Result<Vec<ClaudeProjectServer>> {
    if raw.trim().is_empty() {
        return Ok(Vec::new());
    }
    let val: serde_json::Value = serde_json::from_str(raw).map_err(|e| CoreError::ConfigParse {
        client: ClientId::ClaudeCode.slug().to_string(),
        detail: format!("line {}: {e}", e.line()),
    })?;
    let Some(root_obj) = val.as_object() else {
        return Err(CoreError::ConfigParse {
            client: ClientId::ClaudeCode.slug().to_string(),
            detail: "line 1: root value must be a JSON object".to_string(),
        });
    };
    let Some(projects) = root_obj.get("projects").and_then(|v| v.as_object()) else {
        return Ok(Vec::new());
    };

    let mut out = Vec::new();
    let mut proj_entries: Vec<(&String, &serde_json::Value)> = projects.iter().collect();
    proj_entries.sort_by(|a, b| a.0.cmp(b.0));

    for (project_path, proj_val) in proj_entries {
        let Some(proj_obj) = proj_val.as_object() else {
            continue;
        };
        let disabled_set: HashSet<&str> = proj_obj
            .get("disabledMcpjsonServers")
            .and_then(|v| v.as_array())
            .map(|arr| arr.iter().filter_map(|x| x.as_str()).collect())
            .unwrap_or_default();
        let Some(mcp_servers) = proj_obj.get("mcpServers").and_then(|v| v.as_object()) else {
            continue;
        };
        let mut srv_entries: Vec<(&String, &serde_json::Value)> = mcp_servers.iter().collect();
        srv_entries.sort_by(|a, b| a.0.cmp(b.0));

        for (srv_name, srv_val) in srv_entries {
            let Some(obj) = srv_val.as_object() else {
                continue;
            };
            let classification = classify_json_server_object(obj);
            if classification.kind == TransportKind::InvalidOrEmpty {
                continue;
            }
            let enabled_val = obj.get("enabled").and_then(|v| v.as_bool());
            let disabled_val = obj.get("disabled").and_then(|v| v.as_bool());
            let mut enabled = match (enabled_val, disabled_val) {
                (Some(e), Some(d)) => e && !d,
                (Some(e), None) => e,
                (None, Some(d)) => !d,
                (None, None) => true,
            };
            if disabled_set.contains(srv_name.as_str()) {
                enabled = false;
            }
            let (command, args) = match obj.get("command") {
                Some(serde_json::Value::String(s)) => {
                    let a = obj
                        .get("args")
                        .and_then(|v| v.as_array())
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|x| x.as_str().map(str::to_string))
                                .collect()
                        })
                        .unwrap_or_default();
                    (Some(s.clone()), a)
                }
                Some(serde_json::Value::Array(arr)) => {
                    let mut items = arr.iter().filter_map(|x| x.as_str().map(str::to_string));
                    let cmd = items.next();
                    (cmd, items.collect())
                }
                _ => (None, Vec::new()),
            };
            let url = select_first_nonblank_url(&[
                obj.get("url").and_then(|v| v.as_str()),
                obj.get("serverUrl").and_then(|v| v.as_str()),
                obj.get("httpUrl").and_then(|v| v.as_str()),
            ]);
            let mut env_refs: Vec<String> = obj
                .get("env")
                .or_else(|| obj.get("environment"))
                .and_then(|v| v.as_object())
                .map(|m| m.keys().cloned().collect())
                .unwrap_or_default();
            env_refs.sort();
            let has_env = !env_refs.is_empty();
            let is_remote = classification.kind == TransportKind::Remote;
            let remote_transport = if is_remote {
                classification.remote_subtype
            } else {
                None
            };
            let remote_has_headers = is_remote
                && ["headers", "http_headers", "env_http_headers"]
                    .iter()
                    .any(|k| {
                        obj.get(*k)
                            .and_then(|v| v.as_object())
                            .is_some_and(|m| !m.is_empty())
                    });

            out.push(ClaudeProjectServer {
                project_path: project_path.clone(),
                name: srv_name.clone(),
                enabled,
                command,
                args,
                url,
                has_env,
                env_refs,
                transport: classification.kind,
                project_scoped: true,
                wrappable: false,
                blocked_reason_code: "project_scoped_read_only".to_string(),
                remote_transport,
                remote_has_headers,
            });
        }
    }

    Ok(out)
}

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
        }
    }

    pub fn format(self) -> ConfigFormat {
        match self {
            ClientId::OpenCodeJsonc | ClientId::Cursor | ClientId::Windsurf => ConfigFormat::Jsonc,
            ClientId::Codex => ConfigFormat::Toml,
            ClientId::Hermes => ConfigFormat::Yaml,
            ClientId::Antigravity
            | ClientId::OpenCodeJson
            | ClientId::ClaudeDesktop
            | ClientId::ClaudeCode
            | ClientId::VsCode => ConfigFormat::Json,
        }
    }

    pub fn default_strategy(self) -> DisableStrategy {
        match self {
            ClientId::OpenCodeJsonc | ClientId::OpenCodeJson | ClientId::Hermes => {
                DisableStrategy::ToggleFlag
            }
            ClientId::Antigravity
            | ClientId::ClaudeDesktop
            | ClientId::ClaudeCode
            | ClientId::VsCode
            | ClientId::Codex
            | ClientId::Cursor
            | ClientId::Windsurf => DisableStrategy::StashAndRemove,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TransportKind {
    #[default]
    Stdio,
    Remote,
    InvalidOrEmpty,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportClassification {
    pub kind: TransportKind,
    pub wrappable: bool,
    pub warning: Option<String>,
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
            };
        }
        return TransportClassification {
            kind: TransportKind::Stdio,
            wrappable: true,
            warning: None,
        };
    }

    TransportClassification {
        kind: TransportKind::InvalidOrEmpty,
        wrappable: false,
        warning: Some("entry has neither valid stdio command nor remote url".to_string()),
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

pub(crate) fn detect_pulse_proxy_entry(command: Option<&str>, args: &[String]) -> Option<String> {
    let cmd = command?;
    if !is_mcp_pulse_bin(cmd) || !args.iter().any(|a| a == "proxy") {
        return None;
    }
    Some(
        args.windows(2)
            .find(|w| w[0] == "--server-id")
            .map(|w| w[1].clone())
            .unwrap_or_default(),
    )
}

pub(crate) fn extract_pulse_proxy_server_id(
    command: Option<&str>,
    args: &[String],
) -> Option<String> {
    let cmd = command?;
    if !is_mcp_pulse_bin(cmd) || !args.iter().any(|a| a == "proxy") {
        return None;
    }
    args.windows(2)
        .find(|w| w[0] == "--server-id")
        .map(|w| w[1].clone())
}

pub(crate) fn matches_canonical_proxy_stub(
    command: Option<&str>,
    args: &[String],
    expected_source_server_id: &str,
) -> bool {
    extract_pulse_proxy_server_id(command, args).is_some_and(|sid| sid == expected_source_server_id)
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
        | ClientId::Cursor
        | ClientId::Windsurf => Box::new(jsonc_adapter::JsoncAdapter::new(client)),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveMcpHint {
    pub server_name: String,
    pub cwd: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectLevelConfigHint {
    pub path: PathBuf,
    pub kind: &'static str,
    pub read_only: bool,
    pub badge_vi: String,
    pub server_names: Vec<String>,
}

pub fn detect_project_level_configs(live_mcps: &[LiveMcpHint]) -> Vec<ProjectLevelConfigHint> {
    const PROJECT_REL_PATHS: &[(&str, &str)] = &[
        (".mcp.json", "claude_code_project"),
        (".vscode/mcp.json", "vscode_workspace"),
        (".opencode/opencode.json", "opencode_project"),
    ];

    let home = std::env::var_os("HOME").map(PathBuf::from);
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

            for &(rel, kind) in PROJECT_REL_PATHS {
                let candidate = cur.join(rel);
                if candidate.is_file() && seen_paths.insert(candidate.clone()) {
                    let server_names = extract_project_server_names(&candidate, kind);
                    hints.push(ProjectLevelConfigHint {
                        path: candidate,
                        kind,
                        read_only: true,
                        badge_vi: "Cấu hình theo dự án".to_string(),
                        server_names,
                    });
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

fn extract_project_server_names(path: &Path, kind: &str) -> Vec<String> {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    let client = match kind {
        "vscode_workspace" => ClientId::VsCode,
        "opencode_project" => ClientId::OpenCodeJson,
        _ => ClientId::ClaudeCode,
    };
    adapter_for(client)
        .list_servers(&raw)
        .map(|list| list.into_iter().map(|s| s.name).collect())
        .unwrap_or_default()
}

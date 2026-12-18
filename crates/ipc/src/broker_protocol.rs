use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::errors::ApiError;
use crate::protocol::ToolCallMetaDto;

/// Default TTL in milliseconds for `BrokerChallenge` nonces (30 seconds).
pub const BROKER_CHALLENGE_TTL_MS: u64 = 30_000;

fn default_drain_timeout_secs() -> u32 {
    30
}

/// Active single-consumer lock holder metadata for `browser`/`stateful` MCP servers.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockOwnerDto {
    pub owner_host_label: String,
    pub owner_stub_pid: u32,
    pub acquired_at_unix_ms: u64,
    pub last_activity_unix_ms: u64,
    #[serde(default)]
    pub in_flight_calls: usize,
}

/// Challenge sent first by `mcp-pulse-broker` upon accepting a connection on `broker.sock`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrokerChallenge {
    pub nonce: String,
    pub ttl_ms: u64,
}

/// Handshake reply sent by `mcp-pulse proxy`. Intentionally carries NO self-claimed `cwd`;
/// the broker reads real `cwd` from the kernel (`PROC_PIDVNODEPATHINFO`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrokerHello {
    pub server_id: String,
    pub client: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<Uuid>,
    pub challenge_echo: String,
}

/// Broker acknowledgment transitioning the connection into `ACTIVE_STREAM`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrokerHelloAck {
    pub session_id: Uuid,
    pub manifest_path: String,
    pub broker_epoch: String,
}

/// Control-plane commands sent from `mcp-pulsed` to `mcp-pulse-broker` over `broker-ctl.sock`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum BrokerControlCommand {
    InvalidateConfig {
        server_id: String,
        config_version: u64,
    },
    WakeServer {
        server_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cwd: Option<String>,
    },
    SleepServer {
        server_id: String,
    },
    RefreshManifest {
        server_id: String,
    },
    GetPoolStats,
    EnterDrainMode {
        #[serde(default = "default_drain_timeout_secs")]
        timeout_secs: u32,
    },
    BreakServerLock {
        server_id: String,
    },
    UpdatePathSnapshot {
        path_env: String,
    },
    SetPostWakeGrace {
        grace_until_uptime_secs: u64,
    },
    DrainServer {
        server_id: String,
        #[serde(default = "default_drain_timeout_secs")]
        timeout_secs: u32,
    },
    ReloadToolPolicies {
        server_id: String,
    },
    ReloadToolPins {
        server_id: String,
    },
    SleepAllActive,
    Shutdown,
}

/// Synchronous replies sent from `mcp-pulse-broker` back to `mcp-pulsed` over `broker-ctl.sock`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrokerControlReply {
    Ack {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        config_version: Option<u64>,
    },
    PoolStats(BrokerPoolStatsDto),
    Error(ApiError),
}

/// Asynchronous reports pushed from `mcp-pulse-broker` to `mcp-pulsed` over `broker-ctl.sock`.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrokerReport {
    ManifestCaptured {
        server_id: String,
        config_fingerprint: String,
        protocol_version: String,
        capabilities_json: String,
        tools_json: String,
        prompts_json: String,
        resources_json: String,
        captured_at: u64,
        #[serde(default)]
        cache_key_hmac: String,
        #[serde(default)]
        hmac_epoch: i64,
        #[serde(default)]
        share_profile: String,
        #[serde(default)]
        binary_sha256: String,
        #[serde(default)]
        client_caps_hash: String,
        #[serde(default)]
        cwd_hash: String,
        #[serde(default)]
        roots_hash: String,
        #[serde(default)]
        client_info_hash: String,
        #[serde(default)]
        server_info_json: Option<String>,
        #[serde(default)]
        instructions: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        supports_server_discover: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        list_meta_json: Option<String>,
    },
    PoolMetricsSnapshot(BrokerPoolStatsDto),
    DeShareNotice {
        server_id: String,
        reason: String,
    },
    ServerUnhealthy {
        server_id: String,
        crash_count: u32,
        retry_after_secs: u64,
    },
    StubConnected {
        server_id: String,
        client: String,
        #[serde(default)]
        config_version: u64,
        #[serde(default)]
        stub_started_after_wrap: bool,
        #[serde(default)]
        stub_pid: u32,
        #[serde(default)]
        stub_start_abstime: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        config_hmac: Option<String>,
        #[serde(default)]
        broker_epoch: String,
    },
    SharedIneligibleDetected {
        server_id: String,
        reason: String,
    },
    AutoSleepEligibilityProbed {
        server_id: String,
        eligible: bool,
    },
    ToolDriftDetected {
        server_id: String,
        prev_sha256: String,
        observed_sha256: String,
        #[serde(default)]
        added_tools: Vec<String>,
        #[serde(default)]
        modified_tools: Vec<String>,
        #[serde(default)]
        removed_tools: Vec<String>,
        #[serde(default)]
        risk_flags: Vec<String>,
        detected_at: u64,
    },
    ToolCallBatch(Vec<ToolCallMetaDto>),
}

/// Runtime lifecycle state of an MCP proxy target or direct instance.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProxyInstanceStateDto {
    Sleeping,
    Warming,
    Active,
    DirtyDraining,
    Unhealthy,
    #[default]
    Direct,
}

/// Secret-free metrics for a pooled/lazy MCP instance inside `mcp-pulse-broker`.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedPoolEntryDto {
    pub server_id: String,
    pub server_name: String,
    pub share_mode: String,
    #[serde(default)]
    pub state: ProxyInstanceStateDto,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attached_clients: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default)]
    pub phys_footprint_mb: u64,
    #[serde(default)]
    pub saved_mb: u64,
    #[serde(default)]
    pub in_flight_calls: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_call_unix_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_seconds_remaining: Option<u64>,
    #[serde(default)]
    pub manifest_cached: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tools_count: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unhealthy_reason: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub safety_class: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lock_owner: Option<LockOwnerDto>,
}

/// Aggregated broker pool snapshot reported to `mcp-pulsed` and UI clients.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrokerPoolStatsDto {
    pub broker_pid: u32,
    pub broker_epoch: String,
    #[serde(default)]
    pub broker_self_mb: u64,
    #[serde(default)]
    pub active_sessions: usize,
    #[serde(default)]
    pub sleeping_servers: usize,
    #[serde(default)]
    pub warming_servers: usize,
    #[serde(default)]
    pub active_servers: usize,
    #[serde(default)]
    pub estimated_saved_mb: u64,
    #[serde(default)]
    pub instances: Vec<SharedPoolEntryDto>,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub active_stub_config_versions: std::collections::BTreeMap<String, u64>,
}

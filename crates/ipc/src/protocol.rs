use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::broker_protocol::{LockOwnerDto, ProxyInstanceStateDto, SharedPoolEntryDto};
use crate::errors::{ApiError, ConflictDetail};

/// Major IPC protocol version negotiated via `Command::Handshake`.
pub const IPC_PROTOCOL_MAJOR: u16 = 2;

/// Minor IPC protocol version negotiated via `Command::Handshake`.
pub const IPC_PROTOCOL_MINOR: u16 = 5;

/// Canonical closed set of metadata-only `ToolCallMetaDto.outcome` values.
pub const VALID_TOOL_CALL_OUTCOMES: &[&str] = &[
    "ok",
    "tool_error",
    "rpc_error",
    "blocked_policy",
    "blocked_drift",
    "timeout",
    "cancelled",
    "upstream_error",
];

/// Returns `true` when `outcome` belongs to the closed v2.5 tool-call outcome set.
pub fn is_valid_tool_call_outcome(outcome: &str) -> bool {
    VALID_TOOL_CALL_OUTCOMES.contains(&outcome)
}

/// Canonical verification scope string emitted in Dev Ports responses.
pub const VERIFICATION_SCOPE_SAME_UID: &str = "same_uid_processes";

/// Validates an authoritative Dev Ports idempotency key:
/// non-empty, `<= 128` ASCII bytes, restricted to `[A-Za-z0-9._:-]`.
pub fn validate_port_idempotency_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 128
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

fn is_false(v: &bool) -> bool {
    !*v
}

fn default_review_queue_kind() -> String {
    "auto_wrap".to_string()
}

fn default_true() -> bool {
    true
}

fn default_lazy_idle_minutes() -> u32 {
    10
}

fn default_opencode_idle_minutes() -> u32 {
    15
}

fn default_conflict_policy() -> String {
    "skip".to_string()
}

/// Top-level IPC request envelope. All DTOs in this module are strictly secret-free
/// and never carry raw `env` values, tokens, or credentials.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestEnvelope {
    pub request_id: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
    pub command: Command,
}

/// Tagged IPC command variants dispatched by CLI and SwiftUI clients to `mcp-pulsed`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Command {
    Status {
        #[serde(default)]
        compact: bool,
    },
    ListMcps {
        #[serde(default)]
        compact: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fields: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        since_seq: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limit: Option<usize>,
    },
    ListApps {
        #[serde(default)]
        compact: bool,
        #[serde(default)]
        include_system: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limit: Option<usize>,
    },
    GetSnapshot,
    SubscribeEvents,
    ForegroundHeartbeat {
        bundle_id: String,
        pid: u32,
        ts_unix_ms: u64,
    },
    RequestUiConfirmNonce {
        pid: u32,
        start_abstime: u64,
        action: String,
    },
    KillProcess {
        pid: u32,
        start_abstime: u64,
        #[serde(default)]
        force: bool,
        #[serde(default)]
        dry_run: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        confirm_nonce: Option<String>,
    },
    JobStatus {
        job_id: Uuid,
    },
    Clean {
        #[serde(default)]
        orphans: bool,
        #[serde(default)]
        idle: bool,
        #[serde(default)]
        dry_run: bool,
        #[serde(default)]
        apply: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        plan_hash: Option<String>,
    },
    SetMcp {
        client: String,
        server: String,
        enabled: bool,
        #[serde(default)]
        dry_run: bool,
    },
    ListProfiles,
    ApplyProfile {
        name: String,
        #[serde(default)]
        dry_run: bool,
    },
    GetAudit {
        limit: usize,
    },
    UpdateAutoReap {
        auto_clean_orphans: bool,
        auto_idle_enabled: bool,
        idle_minutes: u32,
        protected_apps: Vec<String>,
    },
    WrapMcp {
        client: String,
        server: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        share_mode: Option<String>,
        #[serde(default)]
        dry_run: bool,
    },
    UnwrapMcp {
        client: String,
        server: String,
        #[serde(default)]
        dry_run: bool,
        #[serde(default)]
        cascade_links: bool,
    },
    UnwrapAll {
        #[serde(default)]
        dry_run: bool,
    },
    ProxyList,
    ProxyWake {
        server_id: String,
    },
    ProxySleep {
        server_id: String,
    },
    ProxyRefresh {
        server_id: String,
    },
    UpdateOpenCodeAutoSleep {
        enabled: bool,
        dry_run: bool,
        idle_minutes: u32,
    },
    UpdateLazyProxyConfig {
        idle_minutes: u32,
        kill_switch: bool,
    },
    DismissRestartBanner {
        client: String,
    },
    SaveCurrentProfile {
        name: String,
        #[serde(default)]
        description: String,
        #[serde(default)]
        overwrite: bool,
    },
    DeleteProfile {
        name: String,
    },
    WrapAllSafe {
        #[serde(default)]
        dry_run: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        targets: Option<Vec<(String, String)>>,
    },
    SyncServerToClients {
        source_client: String,
        source_server: String,
        target_clients: Vec<String>,
        #[serde(default = "default_conflict_policy")]
        conflict_policy: String,
        #[serde(default)]
        allow_stateful_sync: bool,
        #[serde(default)]
        dry_run: bool,
    },
    UnsyncServer {
        source_server_id: String,
        target_client: String,
        target_server_name: String,
        #[serde(default)]
        dry_run: bool,
    },
    BreakServerLock {
        server_id: String,
    },
    Handshake {
        client_major: u16,
        client_minor: u16,
        client_version: String,
    },
    UpdateAutoWrapPolicy {
        client: String,
        enabled: bool,
        #[serde(default, skip_serializing_if = "is_false")]
        reset_circuit_breaker: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        clear_opt_out_instance_key: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        idempotency_key: Option<String>,
    },
    PauseAutoWrap24h {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        client: Option<String>,
        #[serde(default)]
        resume: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        idempotency_key: Option<String>,
    },
    /// Approves or rejects a pending review queue item (`auto_wrap` or `tool_drift`).
    ///
    /// **IPC minor version gate:** Approving (`approve: true`) a `"tool_drift"` review item
    /// requires a negotiated IPC minor version `>= TOOL_DRIFT_APPROVAL_MIN_IPC_MINOR` (5),
    /// because pre-v2.5 peers ignore `kind` and `drift_detail` and cannot present the changed
    /// tool names or risk flags to the user. Rejecting (`approve: false`) remains available
    /// to older peers (`negotiated_minor < 5`).
    ResolveReviewItem {
        instance_key: String,
        approve: bool,
        expected_config_hmac: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        idempotency_key: Option<String>,
    },
    ReResolveWrappedBinary {
        client: String,
        server_name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        idempotency_key: Option<String>,
    },
    SetServerAutoSleepEligible {
        client: String,
        server_name: String,
        eligible: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        idempotency_key: Option<String>,
    },
    RefreshPathSnapshot {
        #[serde(default)]
        probe_shell: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        confirm_entries: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        idempotency_key: Option<String>,
    },
    ReconcileLegacyIdempotency {
        key: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_state_hash: Option<String>,
    },
    UndoAuditEntry {
        tx_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_sha256: Option<String>,
        #[serde(default)]
        dry_run: bool,
    },
    ListDevPorts {
        #[serde(default)]
        refresh: bool,
        #[serde(default)]
        include_all: bool,
    },
    PrepareKillPort {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        snapshot_id: Option<String>,
        port: u16,
        #[serde(default)]
        target_owners: Vec<PortOwnerRef>,
        #[serde(default)]
        immediate_kill: bool,
        #[serde(default)]
        dry_run: bool,
        #[serde(default)]
        replay_probe_only: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expect_risk_digest: Option<String>,
    },
    KillPort {
        plan_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        confirm_nonce: Option<String>,
    },
    ListServerTools {
        server_id: String,
    },
    SetServerToolPolicy {
        server_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mode: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        set_tools: Vec<ToolPolicyEntryDto>,
        #[serde(default)]
        reset: bool,
    },
    SetToolPinStrictBlock {
        server_id: String,
        strict_block: bool,
        #[serde(default)]
        reload_only: bool,
    },
    ProxySleepAll,
    GetToolCallStats {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        server_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limit: Option<u32>,
    },
    ProbeRemoteMcp {
        client: String,
        server_name: String,
    },
    BindKeychainEnv {
        client: String,
        server_name: String,
        env_key: String,
        keychain_ref: String,
        #[serde(default)]
        dry_run: bool,
    },
}

impl Command {
    /// Returns `true` when the command mutates live processes, config files, or reaper policy.
    /// Dry-run invocations are read-only and return `false`.
    pub fn is_mutation(&self) -> bool {
        match self {
            Self::KillProcess { dry_run, .. }
            | Self::Clean { dry_run, .. }
            | Self::SetMcp { dry_run, .. }
            | Self::ApplyProfile { dry_run, .. }
            | Self::WrapMcp { dry_run, .. }
            | Self::UnwrapMcp { dry_run, .. }
            | Self::UnwrapAll { dry_run }
            | Self::WrapAllSafe { dry_run, .. }
            | Self::SyncServerToClients { dry_run, .. }
            | Self::UnsyncServer { dry_run, .. }
            | Self::UndoAuditEntry { dry_run, .. }
            | Self::BindKeychainEnv { dry_run, .. } => !dry_run,
            Self::UpdateAutoReap { .. }
            | Self::ProxyWake { .. }
            | Self::ProxySleep { .. }
            | Self::ProxyRefresh { .. }
            | Self::UpdateOpenCodeAutoSleep { .. }
            | Self::UpdateLazyProxyConfig { .. }
            | Self::DismissRestartBanner { .. }
            | Self::SaveCurrentProfile { .. }
            | Self::DeleteProfile { .. }
            | Self::BreakServerLock { .. }
            | Self::UpdateAutoWrapPolicy { .. }
            | Self::PauseAutoWrap24h { .. }
            | Self::ResolveReviewItem { .. }
            | Self::ReResolveWrappedBinary { .. }
            | Self::SetServerAutoSleepEligible { .. }
            | Self::RefreshPathSnapshot { .. }
            | Self::ReconcileLegacyIdempotency { .. }
            | Self::KillPort { .. }
            | Self::SetServerToolPolicy { .. }
            | Self::SetToolPinStrictBlock { .. }
            | Self::ProxySleepAll => true,
            Self::Status { .. }
            | Self::ListMcps { .. }
            | Self::ListApps { .. }
            | Self::GetSnapshot
            | Self::SubscribeEvents
            | Self::ForegroundHeartbeat { .. }
            | Self::RequestUiConfirmNonce { .. }
            | Self::JobStatus { .. }
            | Self::ListProfiles
            | Self::GetAudit { .. }
            | Self::ProxyList
            | Self::Handshake { .. }
            | Self::ListDevPorts { .. }
            | Self::PrepareKillPort { .. }
            | Self::ListServerTools { .. }
            | Self::GetToolCallStats { .. }
            | Self::ProbeRemoteMcp { .. } => false,
        }
    }
}

/// Top-level IPC response envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponseEnvelope {
    pub request_id: Uuid,
    pub replayed: bool,
    pub payload: ResponsePayload,
}

impl ResponseEnvelope {
    pub fn ok(
        request_id: Uuid,
        replayed: bool,
        value: impl Serialize,
    ) -> Result<Self, serde_json::Error> {
        Ok(Self {
            request_id,
            replayed,
            payload: ResponsePayload::Ok(serde_json::to_value(value)?),
        })
    }

    pub fn err(request_id: Uuid, replayed: bool, error: ApiError) -> Self {
        Self {
            request_id,
            replayed,
            payload: ResponsePayload::Error(error),
        }
    }
}

/// IPC response body carrying either a JSON payload or a structured `ApiError`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResponsePayload {
    Ok(serde_json::Value),
    Error(ApiError),
}

/// Ultra-low-token status summary for AI agents (`mcp-pulse status --compact`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactStatus {
    pub ram: String,
    pub pressure: String,
    pub mcp_on: usize,
    pub dup: usize,
    pub dup_mb: u64,
    pub orphan: usize,
    pub can_free_mb: u64,
    pub seq: u64,
    pub summary: String,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub sleeping: usize,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub saved_mb: u64,
    #[serde(default, skip_serializing_if = "is_false")]
    pub broker_alive: bool,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub tok_total: u32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tok_grade: String,
}

/// Compact MCP item (`mcp-pulse list --compact`), omitting null fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactMcpItem {
    pub n: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mb: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tree_mb: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub st: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vi: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub en: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dup_group: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stale_cwd: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tok: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grade: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub calls: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_type: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub project: bool,
}

/// Compact `.app` group item (`mcp-pulse apps --compact`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactAppItem {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_id: Option<String>,
    pub pid: u32,
    pub procs: usize,
    pub self_mb: u64,
    pub tree_mb: u64,
    pub protected: bool,
}

/// Immediate non-blocking acknowledgment for an asynchronous kill request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KillJobAccepted {
    pub job_id: Uuid,
    pub status: String,
    pub pid: u32,
    pub start_abstime: u64,
    pub dry_run: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub target_pids: Vec<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub estimated_free_mb: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum KillJobState {
    Pending,
    Running,
    Completed,
    Failed,
    DryRun,
}

/// Terminal or in-progress result returned by `JobStatus` or `DaemonEvent::KillCompleted`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KillJobResult {
    pub job_id: Uuid,
    pub state: KillJobState,
    pub pid: u32,
    pub start_abstime: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub killed_pids: Vec<u32>,
    pub freed_mb: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ApiError>,
}

/// Single-use, target-bound confirmation nonce issued only to verified UI sessions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiConfirmNonceDto {
    pub nonce: String,
    pub pid: u32,
    pub start_abstime: u64,
    pub action: String,
    pub expires_at_unix_ms: u64,
}

/// Asynchronous events pushed over `SubscribeEvents` streams.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum DaemonEvent {
    SnapshotUpdated {
        seq: u64,
    },
    KillCompleted {
        result: KillJobResult,
    },
    ConfigChanged {
        client: String,
        server: String,
        enabled: bool,
    },
    AutoReapTriggered {
        reason: String,
        pids: Vec<u32>,
        freed_mb: u64,
    },
    FlagIgnored {
        client: String,
        server: String,
        reason: String,
    },
    ForegroundStateChanged {
        bundle_id: Option<String>,
        unknown: bool,
    },
}

/// Pending client restart notification after wrapping one or more MCP servers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingClientRestartDto {
    pub client: String,
    pub client_display_name: String,
    pub server_count: usize,
    pub host_was_running: bool,
    pub host_still_running: bool,
    pub banner_dismissed: bool,
}

/// Full Dashboard snapshot returned by `Command::GetSnapshot`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FullSnapshotDto {
    pub seq: u64,
    pub timestamp_unix_ms: u64,
    pub system_memory: SystemMemoryDto,
    pub mcps: Vec<McpEntryDto>,
    pub apps: Vec<AppGroupDto>,
    pub profiles: Vec<ProfileDto>,
    pub auto_reap_settings: AutoReapConfigDto,
    pub daemon_pid: u32,
    pub daemon_self_mb: u64,
    pub foreground_state_unknown: bool,
    #[serde(default)]
    pub shared_pool: Vec<SharedPoolEntryDto>,
    #[serde(default)]
    pub opencode_auto_sleep: OpenCodeAutoSleepConfigDto,
    #[serde(default)]
    pub v2_kill_switch_active: bool,
    #[serde(default)]
    pub broker_alive: bool,
    #[serde(default = "default_lazy_idle_minutes")]
    pub lazy_idle_minutes: u32,
    #[serde(default)]
    pub pending_restarts: Vec<PendingClientRestartDto>,
    #[serde(default)]
    pub opencode_detected: bool,
    #[serde(default)]
    pub daemon_version: String,
    #[serde(default)]
    pub review_queue: Vec<ReviewQueueItemDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_wrap: Option<AutoWrapSummaryDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_snapshot: Option<PathSnapshotDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_wake_grace_until_unix_ms: Option<i64>,
    #[serde(default)]
    pub pending_unwrap_restarts: Vec<PendingUnwrapRestartDto>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub client_token_tax: Vec<ClientTokenTaxDto>,
}

/// Reply returned by `Command::Handshake` negotiating protocol compatibility and capabilities.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HandshakeReply {
    pub daemon_major: u16,
    pub daemon_minor: u16,
    pub daemon_version: String,
    pub capabilities: Vec<String>,
}

/// Secret-free Review Queue entry awaiting explicit user approval before wrapping
/// or resolving a tool-definition rug-pull / drift event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ReviewQueueItemDto {
    pub instance_key: String,
    pub client: String,
    pub server_name: String,
    pub config_path: String,
    pub config_hmac: String,
    pub reason_codes: Vec<String>,
    pub redacted_env_keys: Vec<String>,
    pub redacted_args_preview: Vec<String>,
    pub redacted_command_preview: String,
    pub created_at: i64,
    pub updated_at: i64,
    /// Review item kind (`"auto_wrap"` or `"tool_drift"`).
    /// Approving a `"tool_drift"` item via `Command::ResolveReviewItem` requires IPC minor >= 5
    /// (`TOOL_DRIFT_APPROVAL_MIN_IPC_MINOR`) so pre-v2.5 UIs cannot approve drift blindly.
    #[serde(default = "default_review_queue_kind")]
    pub kind: String,
    /// Structured secret-free drift metadata present when `kind == "tool_drift"`.
    /// Requires IPC minor >= 5 (`TOOL_DRIFT_APPROVAL_MIN_IPC_MINOR`) to approve.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drift_detail: Option<ToolDriftDetailDto>,
}

impl Default for ReviewQueueItemDto {
    fn default() -> Self {
        Self {
            instance_key: String::new(),
            client: String::new(),
            server_name: String::new(),
            config_path: String::new(),
            config_hmac: String::new(),
            reason_codes: Vec::new(),
            redacted_env_keys: Vec::new(),
            redacted_args_preview: Vec::new(),
            redacted_command_preview: String::new(),
            created_at: 0,
            updated_at: 0,
            kind: default_review_queue_kind(),
            drift_detail: None,
        }
    }
}

/// Per-client Auto-Wrap policy and circuit breaker summary.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AutoWrapClientPolicyDto {
    pub client: String,
    pub enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub paused_until_wall_unix: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub circuit_broken_reason: Option<String>,
    pub consecutive_failures: u32,
}

/// Persisted Auto-Wrap decision entry for rejected or opted-out instances.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AutoWrapDecisionDto {
    pub instance_key: String,
    pub client: String,
    pub server_name: String,
    pub decision: String,
    pub updated_at: i64,
}

/// Aggregate Auto-Wrap status exposed in `FullSnapshotDto`.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AutoWrapSummaryDto {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub global_paused_until_wall_unix: Option<i64>,
    pub clients: Vec<AutoWrapClientPolicyDto>,
    pub rejected_decisions: Vec<AutoWrapDecisionDto>,
}

/// Live sanitized `PATH` snapshot stored in `daemon_meta` and pushed to `mcp-pulse-broker`.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PathSnapshotDto {
    pub entries: Vec<String>,
    pub source: String,
    pub captured_at: i64,
    pub path_sha256: String,
}

/// Structured dry-run plan or execution summary returned by `Command::Clean`.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CleanPlanDto {
    pub dry_run: bool,
    pub pids: Vec<u32>,
    pub freed_mb: u64,
    pub count: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub accepted_jobs: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plan_hash: Option<String>,
}

/// Post-unwrap restart reminder tracked after `wrapped_servers` row deletion.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PendingUnwrapRestartDto {
    pub client: String,
    pub server_name: String,
    pub unwrapped_wall_unix: i64,
    pub dismissed: bool,
}

/// Guarded Auto-Sleep configuration & last outcome for `opencode-cli serve`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenCodeAutoSleepConfigDto {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub dry_run: bool,
    #[serde(default = "default_opencode_idle_minutes")]
    pub idle_minutes: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_dry_run_note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_sleep_freed_mb: Option<u64>,
}

impl Default for OpenCodeAutoSleepConfigDto {
    fn default() -> Self {
        Self {
            enabled: false,
            dry_run: true,
            idle_minutes: 15,
            last_dry_run_note: None,
            last_sleep_freed_mb: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryPressureDto {
    Normal,
    Warn,
    Critical,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemMemoryDto {
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub wired_bytes: u64,
    pub compressed_bytes: u64,
    pub active_bytes: u64,
    pub inactive_bytes: u64,
    pub free_bytes: u64,
    pub swap_total_bytes: u64,
    pub swap_used_bytes: u64,
    pub pressure: MemoryPressureDto,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pressure_raw: Option<u32>,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum McpStatusDto {
    Active,
    Idle,
    Duplicate,
    Orphan,
    SuspectedOrphan,
    Indexing,
    Protected,
    HostManaged,
    #[default]
    Stopped,
}

/// Secret-free cross-app sync link metadata connecting a wrapped source server to a target client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncedLinkDto {
    pub link_id: String,
    pub source_server_id: String,
    pub target_client: String,
    pub target_server_name: String,
    pub created_at: i64,
}

/// Result returned by `Command::ApplyProfile`, including missing-server skips and warnings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyProfileResult {
    pub profile: String,
    pub applied_count: usize,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped_missing: Vec<(String, String)>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Candidate or excluded entry returned in `WrapAllSafeResult` previews.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WrapAllSafeCandidateDto {
    pub client: String,
    pub server_name: String,
    pub safety_class: String,
    #[serde(default)]
    pub has_env: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub excluded_reason: Option<String>,
}

/// Per-target failure reported by `Command::WrapAllSafe` for partial-failure recovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WrapAllSafeFailureDto {
    pub client: String,
    pub server_name: String,
    pub error: String,
}

/// Result returned by `Command::WrapAllSafe`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WrapAllSafeResult {
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub wrapped: Vec<(String, String)>,
    #[serde(default)]
    pub skipped: Vec<(String, String)>,
    #[serde(default)]
    pub failed: Vec<WrapAllSafeFailureDto>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub candidates: Vec<WrapAllSafeCandidateDto>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub excluded: Vec<WrapAllSafeCandidateDto>,
}

/// Result returned by `Command::SyncServerToClients`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncServerResult {
    #[serde(default)]
    pub dry_run: bool,
    pub source_server_id: String,
    pub safety_class: String,
    #[serde(default)]
    pub synced: Vec<SyncedLinkDto>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped_conflicts: Vec<ConflictDetail>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpEntryDto {
    pub name: String,
    pub client: String,
    pub description_vi: String,
    pub status: McpStatusDto,
    pub configured_enabled: bool,
    pub project_scoped: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_config_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_abstime: Option<u64>,
    pub self_phys_footprint_mb: u64,
    pub tree_upper_bound_mb: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub child_pids: Vec<u32>,
    pub protected: bool,
    pub can_toggle: bool,
    pub can_kill: bool,
    #[serde(default)]
    pub real_host: String,
    #[serde(default)]
    pub logical_fingerprint: String,
    #[serde(default)]
    pub logical_duplicate_count: usize,
    #[serde(default)]
    pub stale_cwd: bool,
    #[serde(default)]
    pub proxy_state: ProxyInstanceStateDto,
    #[serde(default)]
    pub share_mode: String,
    #[serde(default)]
    pub can_wrap: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wrap_blocked_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_id: Option<String>,
    #[serde(default)]
    pub description_en: String,
    #[serde(default)]
    pub is_remote: bool,
    #[serde(default)]
    pub tools_count: Option<u32>,
    #[serde(default)]
    pub tools_cached: bool,
    #[serde(default)]
    pub restart_required: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env_refs: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub safety_class: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub synced_links: Vec<SyncedLinkDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lock_owner: Option<LockOwnerDto>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub pending_first_launch: bool,
    #[serde(default)]
    pub logical_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cross_client_group: Option<String>,
    #[serde(default)]
    pub correlation_status: String,
    #[serde(default)]
    pub can_lock: bool,
    #[serde(default)]
    pub can_quit: bool,
    #[serde(default)]
    pub restart_action_kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restart_target_bundle_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked_reason_code: Option<String>,
    #[serde(default)]
    pub binary_health: String,
    #[serde(default)]
    pub restart_state: String,
    #[serde(default)]
    pub active_stub_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_sleep_deadline_unix_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub legacy_direct_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_sleep_eligible: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub estimated_tokens: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_grade: Option<String>,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub disabled_tools_count: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub saved_tokens: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_tool_call_unix_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub tool_calls_24h: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drift_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_path: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keychain_env_keys: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_transport: Option<String>,
    /// Secret-free display URL (`scheme://host[:port]/safe-path`): userinfo, query string,
    /// fragment, and credential-bearing path segments are always stripped/redacted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_url_display: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub remote_has_headers: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppChildProcDto {
    pub pid: u32,
    pub start_abstime: u64,
    pub name: String,
    pub self_phys_footprint_mb: u64,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppGroupDto {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_path: Option<String>,
    pub root_pid: u32,
    pub root_start_abstime: u64,
    pub process_count: usize,
    pub self_phys_footprint_mb: u64,
    pub tree_upper_bound_mb: u64,
    pub is_system: bool,
    pub is_ai_host: bool,
    pub protected: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub children: Vec<AppChildProcDto>,
    #[serde(default)]
    pub can_lock: bool,
    #[serde(default)]
    pub can_quit: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system_group_kind: Option<String>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileDto {
    pub name: String,
    pub display_name_vi: String,
    pub description_vi: String,
    #[serde(default)]
    pub display_name_en: String,
    #[serde(default)]
    pub description_en: String,
    pub builtin: bool,
    pub active: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub enabled_servers: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disabled_servers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at_unix: Option<i64>,
    #[serde(default)]
    pub entry_count: usize,
    #[serde(default, skip_serializing_if = "is_false")]
    pub is_user_snapshot: bool,
    #[serde(default)]
    pub match_state: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoReapConfigDto {
    pub auto_clean_orphans: bool,
    pub auto_idle_enabled: bool,
    pub idle_minutes: u32,
    pub protected_apps: Vec<String>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRecordDto {
    pub tx_id: String,
    pub timestamp_unix_ms: u64,
    pub caller: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caller_exe: Option<String>,
    pub action: String,
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    pub freed_mb: u64,
    pub dry_run: bool,
    pub undoable: bool,
    pub summary: String,
    #[serde(default)]
    pub caller_kind: String,
    #[serde(default)]
    pub can_undo: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub undo_target_sha256: Option<String>,
}

// =============================================================================
// IPC v2.4 — Dev Ports Manager (Strictly Zero-Secret DTOs)
// =============================================================================

/// Pure process-instance identity used for Dev Ports owner selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PortOwnerRef {
    pub pid: u32,
    pub start_abstime: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpFamilyDto {
    Ipv4,
    Ipv6,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BindExposureDto {
    Loopback,
    AllInterfaces,
    SpecificInterface,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationCompletenessDto {
    SameUidComplete,
    SameUidPartial,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PartialScanReasonDto {
    SameUidEperm,
    FdCapExceeded,
    ListenerCapExceeded,
    ScanTimeout,
    ProcessExitedDuringScan,
}

/// Severity-ordered protection tier (`Unprotected < ProtectedOverrideableByUi < AbsoluteHardDeny`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionTierDto {
    AbsoluteHardDeny,
    ProtectedOverrideableByUi,
    Unprotected,
}

impl ProtectionTierDto {
    pub const fn severity(self) -> u8 {
        match self {
            Self::Unprotected => 0,
            Self::ProtectedOverrideableByUi => 1,
            Self::AbsoluteHardDeny => 2,
        }
    }
}

impl PartialOrd for ProtectionTierDto {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ProtectionTierDto {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.severity().cmp(&other.severity())
    }
}

/// Severity-ordered protection completeness (`Complete < CollateralUnknown < IdentityOrRegistryUnknown`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionCompletenessDto {
    Complete,
    CollateralUnknown,
    IdentityOrRegistryUnknown,
}

impl ProtectionCompletenessDto {
    pub const fn severity(self) -> u8 {
        match self {
            Self::Complete => 0,
            Self::CollateralUnknown => 1,
            Self::IdentityOrRegistryUnknown => 2,
        }
    }
}

impl PartialOrd for ProtectionCompletenessDto {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ProtectionCompletenessDto {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.severity().cmp(&other.severity())
    }
}

/// Severity-ordered `ppid == 1` supervisor tier (`Normal < OrphanDevCandidate < SuspectedSupervisor < ConfirmedSupervisor`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SupervisorTierDto {
    ConfirmedSupervisor,
    SuspectedSupervisor,
    OrphanDevCandidate,
    Normal,
}

impl SupervisorTierDto {
    pub const fn severity(self) -> u8 {
        match self {
            Self::Normal => 0,
            Self::OrphanDevCandidate => 1,
            Self::SuspectedSupervisor => 2,
            Self::ConfirmedSupervisor => 3,
        }
    }
}

impl PartialOrd for SupervisorTierDto {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for SupervisorTierDto {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.severity().cmp(&other.severity())
    }
}

/// Closed static allowlist for process runtime hint (arbitrary script basenames are NEVER emitted).
#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeHintDto {
    Node,
    Bun,
    Deno,
    Python,
    Ruby,
    Java,
    Go,
    Php,
    Vite,
    Next,
    Nuxt,
    Webpack,
    Esbuild,
    Tsx,
    Uvicorn,
    Gunicorn,
    Django,
    Flask,
    Fastapi,
    Rails,
    Cargo,
    Spring,
    Postgres,
    Mysql,
    Redis,
    Mongo,
    Docker,
    Chrome,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PortEndpointDto {
    pub bind_addr: String,
    pub family: IpFamilyDto,
    pub exposure: BindExposureDto,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevPortOwnerDto {
    pub pid: u32,
    pub start_abstime: u64,
    pub ppid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_in_same_port_group: Option<u32>,
    pub exe_basename: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_app_name: Option<String>,
    pub rss_mb: u64,
    pub uptime_secs: u64,
    pub runtime_hint: RuntimeHintDto,
    pub protection: ProtectionTierDto,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protection_reason_code: Option<String>,
    pub protection_completeness: ProtectionCompletenessDto,
    pub supervisor_tier: SupervisorTierDto,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supervisor_hint_code: Option<String>,
    pub collateral_ports_count: usize,
    #[serde(default)]
    pub other_listening_ports: Vec<u16>,
    #[serde(default)]
    pub other_listening_ports_truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd_snippet: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevPortSocketDto {
    pub bind_addr: String,
    pub family: IpFamilyDto,
    pub exposure: BindExposureDto,
    #[serde(default)]
    pub owners: Vec<DevPortOwnerDto>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevPortGroupDto {
    pub port: u16,
    #[serde(default)]
    pub sockets: Vec<DevPortSocketDto>,
    pub total_rss_mb: u64,
    pub any_lan_exposed: bool,
    pub is_known_dev_port_hint: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListDevPortsResponse {
    pub snapshot_id: String,
    pub scanned_at_unix_ms: u64,
    pub expires_at_unix_ms: u64,
    pub verification_scope: String,
    pub verification_completeness: VerificationCompletenessDto,
    #[serde(default)]
    pub partial_reasons: Vec<PartialScanReasonDto>,
    pub other_uid_pids_skipped: usize,
    #[serde(default)]
    pub groups: Vec<DevPortGroupDto>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedPortOwnerDto {
    pub pid: u32,
    pub start_abstime: u64,
    pub exe_basename: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_app_name: Option<String>,
    pub runtime_hint: RuntimeHintDto,
    pub rss_mb: u64,
    #[serde(default)]
    pub target_endpoints: Vec<PortEndpointDto>,
    pub protection: ProtectionTierDto,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protection_reason_code: Option<String>,
    pub protection_completeness: ProtectionCompletenessDto,
    pub supervisor_tier: SupervisorTierDto,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supervisor_hint_code: Option<String>,
    pub collateral_ports_count: usize,
    #[serde(default)]
    pub other_listening_ports: Vec<u16>,
    #[serde(default)]
    pub other_listening_ports_truncated: bool,
    #[serde(default)]
    pub protected_collateral_ports: Vec<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KillPortPlanDto {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirm_nonce: Option<String>,
    pub port: u16,
    pub immediate_kill: bool,
    #[serde(default)]
    pub verified_owners: Vec<VerifiedPortOwnerDto>,
    pub aggregate_protection: ProtectionTierDto,
    pub protection_completeness: ProtectionCompletenessDto,
    pub subset_leaves_remaining_owners: bool,
    pub risk_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supervisor_hint_code: Option<String>,
    pub target_rss_mb: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_unix_ms: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OwnerSignalResultDto {
    SignaledTerm,
    SignaledKill,
    AlreadyExited,
    PermissionDenied,
    SkippedAfterAbort,
    SocketClosedBeforeKill,
    UnknownBeforeKill,
    IdentityChangedBeforeKill,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerKillOutcomeDto {
    pub pid: u32,
    pub start_abstime: u64,
    pub exe_basename: String,
    pub result: OwnerSignalResultDto,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KillPortOutcomeDto {
    FreedObserved,
    StillListeningSameOwner,
    InheritedSocketOwner,
    PartiallyFreed,
    NewOwnerListening,
    UnverifiedPartial,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KillPortResponse {
    pub port: u16,
    pub outcome: KillPortOutcomeDto,
    pub verification_scope: String,
    pub verification_completeness: VerificationCompletenessDto,
    #[serde(default)]
    pub partial_reasons: Vec<PartialScanReasonDto>,
    pub other_uid_pids_skipped: usize,
    pub respawn_suspected: bool,
    #[serde(default)]
    pub per_owner_results: Vec<OwnerKillOutcomeDto>,
    pub target_rss_mb: u64,
    #[serde(default)]
    pub remaining_sockets: Vec<DevPortSocketDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub persistence_warning: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_warning: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum PrepareKillPortResponse {
    Replayed { response: KillPortResponse },
    ReplayedError { error: ApiError },
    NotFoundProceed,
    Preview { plan: KillPortPlanDto },
    Prepared { plan: KillPortPlanDto },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum IdempotentKillPortResult {
    Ok { response: KillPortResponse },
    Err { error: ApiError },
}

// =============================================================================
// IPC v2.5 — Tool Governance, Token Tax, Drift Guard, Activity & Remote Probes
// (Strictly Zero-Secret DTOs — NEVER secret values or tool call arguments)
// =============================================================================

/// Minimum negotiated IPC minor version required to approve (`approve: true`) a
/// `"tool_drift"` review queue item via `Command::ResolveReviewItem`.
pub const TOOL_DRIFT_APPROVAL_MIN_IPC_MINOR: u32 = 5;

/// Maximum character length for secret-free display descriptions returned in
/// `ServerToolInfoDto::description` so large tool catalogs never exceed `MAX_FRAME_SIZE`.
pub const MAX_TOOL_DESCRIPTION_CHARS: usize = 240;

/// Maximum number of `ServerToolInfoDto` entries returned in a single
/// `ServerToolsResponseDto::tools` payload so responses stay safely below `MAX_FRAME_SIZE`.
pub const MAX_SERVER_TOOLS_IPC_ITEMS: usize = 512;

/// Maximum character length for canonical activity tool keys stored in `tool_call_activity`
/// and `ToolCallMetaDto::tool_name`.
pub const MAX_ACTIVITY_TOOL_KEY_CHARS: usize = 128;

/// Computes an injective, collision-free `<= 128`-character canonical activity key for a tool name.
///
/// - Ordinary short names (`<= 128` Unicode scalar values and not starting with `'~'`) are returned
///   unchanged.
/// - Names longer than `128` chars OR starting with `'~'` are encoded as
///   `~<first-110-chars>#<16-hex-sha256>` (at most `1 + 110 + 1 + 16 = 128` chars), guaranteeing
///   that no short name (even one crafted to look like `~<prefix>#<hash>`) can ever collide with
///   a truncated long tool name or another escaped name.
pub fn canonical_activity_tool_key(raw: &str) -> String {
    if raw.chars().count() <= MAX_ACTIVITY_TOOL_KEY_CHARS && !raw.starts_with('~') {
        raw.to_string()
    } else {
        let prefix: String = raw.chars().take(110).collect();
        let digest = sha256_hex_compact(raw.as_bytes());
        format!("~{prefix}#{}", &digest[..16])
    }
}

/// Compact FIPS 180-4 SHA-256 hex digest (zero extra crate dependencies in `mcp-pulse-ipc`).
fn sha256_hex_compact(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for block_start in (0..padded.len()).step_by(64) {
        let chunk = &padded[block_start..block_start + 64];
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        for (slot, delta) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot = slot.wrapping_add(delta);
        }
    }

    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for word in h {
        for byte in word.to_be_bytes() {
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0f) as usize] as char);
        }
    }
    out
}

/// Per-tool enable/disable entry sent in `Command::SetServerToolPolicy`.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolPolicyEntryDto {
    pub tool_name: String,
    pub enabled: bool,
}

/// Secret-free per-tool inspection item returned by `Command::ListServerTools`.
///
/// `description` MUST be scrubbed of plaintext credentials/tokens and bounded to at most
/// `MAX_TOOL_DESCRIPTION_CHARS` characters before serialization (keep raw descriptions
/// internal for token estimation and JCS drift pinning).
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerToolInfoDto {
    pub name: String,
    /// Secret-free, redacted display summary bounded to `MAX_TOOL_DESCRIPTION_CHARS` chars.
    pub description: String,
    pub estimated_tokens: u32,
    pub enabled: bool,
    pub pin_status: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub risk_flags: Vec<String>,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub calls_24h: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_called_unix_ms: Option<u64>,
}

/// Bounded, secret-free response returned by `Command::ListServerTools`.
///
/// `tools` is bounded to at most `MAX_SERVER_TOOLS_IPC_ITEMS` items with each `description`
/// redacted and bounded to `MAX_TOOL_DESCRIPTION_CHARS` chars so replies stay well below
/// `MAX_FRAME_SIZE`.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerToolsResponseDto {
    pub server_id: String,
    pub mode: String,
    pub strict_block: bool,
    pub drift_state: String,
    pub raw_tokens: u32,
    pub enabled_tokens: u32,
    pub saved_tokens: u32,
    pub token_grade: String,
    #[serde(default)]
    pub tools: Vec<ServerToolInfoDto>,
    /// Whether the live broker confirmed reloading updated policy state (`Some(true)` on
    /// confirmed ACK, `Some(false)` when persisted to `state.db` while broker was offline or
    /// unconfirmed, `None` on read-only `ListServerTools` replies).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub broker_applied: Option<bool>,
}

/// Aggregate context token tax summary per AI client host (`FullSnapshotDto.client_token_tax`).
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ClientTokenTaxDto {
    pub client: String,
    pub enabled_servers: u32,
    pub total_tools: u32,
    pub disabled_tools: u32,
    pub estimated_tokens: u32,
    pub saved_tokens: u32,
    pub grade: String,
}

/// Secret-free rug-pull / tool-definition drift detail embedded in `ReviewQueueItemDto`.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ToolDriftDetailDto {
    pub server_id: String,
    pub prev_sha256: String,
    pub observed_sha256: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub added_tools: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub modified_tools: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub removed_tools: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub risk_flags: Vec<String>,
    #[serde(default)]
    pub strict_block: bool,
}

/// Strictly metadata-only tool call activity record (ZERO arguments, ZERO payloads).
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ToolCallMetaDto {
    pub ts_unix_ms: u64,
    pub client: String,
    pub server_id: String,
    pub tool_name: String,
    pub duration_ms: u32,
    pub outcome: String,
}

/// Aggregated 24h tool call statistics per wrapped server.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerCallSummaryDto {
    pub server_id: String,
    pub calls_24h: u32,
    pub error_calls_24h: u32,
    pub blocked_calls_24h: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_call_unix_ms: Option<u64>,
    pub avg_duration_ms: u32,
}

/// Response returned by `Command::GetToolCallStats`.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ToolCallStatsResponseDto {
    pub total_calls_24h: u32,
    #[serde(default)]
    pub by_server: Vec<ServerCallSummaryDto>,
    #[serde(default)]
    pub recent: Vec<ToolCallMetaDto>,
}

/// Secret-free on-demand remote MCP endpoint probe result (`Command::ProbeRemoteMcp`).
///
/// Both `url_display` and every entry in `authorization_servers` MUST be sanitized via
/// `sanitize_remote_url_display` so userinfo, query strings, fragments, and credential-bearing
/// path segments are never exposed over IPC.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RemoteProbeResultDto {
    pub client: String,
    pub server_name: String,
    /// Secret-free display URL (userinfo, query, fragment, and credential-bearing path segments scrubbed).
    pub url_display: String,
    pub reachable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_code: Option<u16>,
    pub latency_ms: u32,
    pub detected_transport: String,
    #[serde(default)]
    pub deprecated_sse: bool,
    #[serde(default)]
    pub oauth_required: bool,
    /// Secret-free display URLs of discovered OAuth authorization servers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub authorization_servers: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes_supported: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

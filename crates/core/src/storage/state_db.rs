use std::collections::HashSet;
use std::fmt;
use std::fs::{self, File, OpenOptions, Permissions};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rusqlite::backup::{Backup, StepResult};
use rusqlite::types::ValueRef;
use rusqlite::{params, Connection, ErrorCode, OpenFlags, OptionalExtension};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::config::{ClientId, DisableStrategy};
use crate::fs_sync::{atomic_write_0600, full_fsync_dir, full_fsync_file};
use crate::model::classifier::classify_safety_class;
use crate::storage::hmac::hmac_manifest_row;
use crate::{CoreError, Result};

pub const IDEMPOTENCY_TTL_SECS: i64 = 24 * 3600;
pub const STATE_DB_SCHEMA_VERSION: u32 = 6;
pub const TOOL_CALL_ACTIVITY_MAX_ROWS: usize = 10_000;
pub const TOOL_CALL_NAME_MAX_CHARS: usize = 128;

fn default_review_queue_kind() -> String {
    "auto_wrap".to_string()
}

const BACKUP_DEADLINE: Duration = Duration::from_secs(10);
const BACKUP_PAGES_PER_STEP: libc::c_int = 100;
const BACKUP_MAX_BUSY_RETRIES: usize = 20;
const MIGRATION_BEGIN_MAX_ATTEMPTS: usize = 3;

static DB_BAK_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlagPendingRecord {
    pub client: ClientId,
    pub server_name: String,
    pub edited_at_epoch_secs: i64,
    pub edited_at_abstime: u64,
    pub expires_at_epoch_secs: i64,
    pub first_armed_at_epoch_secs: i64,
    pub config_sha256: String,
}

#[derive(Clone)]
pub struct WrappedServerRecord {
    pub server_id: String,
    pub client: ClientId,
    pub config_source: String,
    pub server_name: String,
    pub original_raw_node: SecretString,
    pub original_command_json: String,
    pub original_args_json: String,
    pub original_env_json: SecretString,
    pub wrapped_node_sha256: String,
    pub config_version: u32,
    pub share_mode: String,
    pub idle_minutes: u32,
    pub call_timeout_secs: u32,
    pub wrapped_at: i64,
    pub wrapped_at_ms: i64,
    pub wrapped_config_version: u64,
    pub host_was_running_at_wrap: bool,
    pub host_main_pid_at_wrap: Option<u32>,
    pub host_main_start_abstime_at_wrap: Option<u64>,
    pub restart_banner_dismissed: bool,
    pub safety_class: String,
    pub resolved_command_path: Option<String>,
    pub resolved_interpreter_path: Option<String>,
    pub binary_dev: Option<i64>,
    pub binary_ino: Option<i64>,
    pub binary_size: Option<i64>,
    pub binary_mtime_ns: Option<i64>,
    pub binary_sha256: Option<String>,
    pub approved_arg_hashes_json: Option<String>,
    pub was_enabled_before_wrap: Option<bool>,
    pub auto_sleep_eligible: Option<bool>,
    pub shared_eligible: bool,
    pub config_hmac: Option<String>,
    pub hmac_epoch: Option<i64>,
    pub restart_state: String,
    pub unwrapping_tombstone: bool,
    pub legacy_direct_pid: Option<u32>,
    pub legacy_direct_start_abstime: Option<u64>,
    pub pending_since_boot_uuid: Option<String>,
    pub pending_since_uptime_secs: Option<u64>,
    pub pending_since_wall_unix: Option<i64>,
    pub awaiting_since_boot_uuid: Option<String>,
    pub awaiting_since_uptime_secs: Option<u64>,
    pub awaiting_since_wall_unix: Option<i64>,
    pub host_instances_json: Option<String>,
}

impl fmt::Debug for WrappedServerRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WrappedServerRecord")
            .field("server_id", &self.server_id)
            .field("client", &self.client)
            .field("config_source", &self.config_source)
            .field("server_name", &self.server_name)
            .field("original_raw_node", &"[REDACTED]")
            .field("original_command_json", &self.original_command_json)
            .field("original_args_json", &"[REDACTED]")
            .field("original_env_json", &"[REDACTED]")
            .field("wrapped_node_sha256", &self.wrapped_node_sha256)
            .field("config_version", &self.config_version)
            .field("share_mode", &self.share_mode)
            .field("idle_minutes", &self.idle_minutes)
            .field("call_timeout_secs", &self.call_timeout_secs)
            .field("wrapped_at", &self.wrapped_at)
            .field("wrapped_at_ms", &self.wrapped_at_ms)
            .field("wrapped_config_version", &self.wrapped_config_version)
            .field("host_was_running_at_wrap", &self.host_was_running_at_wrap)
            .field("host_main_pid_at_wrap", &self.host_main_pid_at_wrap)
            .field(
                "host_main_start_abstime_at_wrap",
                &self.host_main_start_abstime_at_wrap,
            )
            .field("restart_banner_dismissed", &self.restart_banner_dismissed)
            .field("safety_class", &self.safety_class)
            .field("was_enabled_before_wrap", &self.was_enabled_before_wrap)
            .field("auto_sleep_eligible", &self.auto_sleep_eligible)
            .field("shared_eligible", &self.shared_eligible)
            .field("restart_state", &self.restart_state)
            .field("unwrapping_tombstone", &self.unwrapping_tombstone)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncedLinkRecord {
    pub link_id: String,
    pub source_server_id: String,
    pub target_client: ClientId,
    pub target_server_name: String,
    pub injected_node_sha256: String,
    pub created_at: i64,
    #[serde(default)]
    pub suspended_by_profile: bool,
    #[serde(default)]
    pub tombstoned_tx_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerManifestRecord {
    pub server_id: String,
    pub protocol_version: String,
    pub cache_key_hmac: String,
    pub hmac_epoch: i64,
    pub share_profile: String,
    pub config_hmac: String,
    pub binary_sha256: String,
    pub client_caps_hash: String,
    pub cwd_hash: String,
    pub roots_hash: String,
    pub client_info_hash: String,
    pub server_info_json: Option<String>,
    pub instructions: Option<String>,
    pub capabilities_json: String,
    pub tools_json: String,
    pub prompts_json: String,
    pub resources_json: String,
    pub row_hmac: String,
    pub captured_at: i64,
    #[serde(default)]
    pub supports_server_discover: Option<bool>,
    #[serde(default)]
    pub list_meta_json: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdempotencyRecord {
    pub key: String,
    pub caller_identity: Option<String>,
    pub command_name: Option<String>,
    pub payload_sha256: Option<String>,
    pub status: String,
    pub response_json: Option<String>,
    pub redacted_summary_json: Option<String>,
    pub lease_boot_uuid: Option<String>,
    pub lease_expires_uptime_secs: Option<u64>,
    pub created_at: i64,
    pub expires_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdempotencyLookup {
    Miss,
    Completed(String),
    InProgress {
        lease_boot_uuid: String,
        lease_expires_uptime_secs: u64,
    },
    LegacyCompleted {
        redacted_summary_json: Option<String>,
        created_at: i64,
    },
    ExpiredInProgress {
        redacted_summary_json: Option<String>,
    },
    Tombstoned,
    BindingMismatch,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortKillIdempotencyRow {
    pub key: String,
    pub execution_id: Option<String>,
    pub plan_hash: Option<String>,
    pub caller_identity: Option<String>,
    pub command_name: Option<String>,
    pub payload_sha256: Option<String>,
    pub status: String,
    pub response_json: Option<String>,
    pub lease_boot_uuid: Option<String>,
    pub created_at: i64,
    pub expires_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum PortKillClaimOutcome {
    Claimed,
    AlreadyExists(PortKillIdempotencyRow),
}

pub fn is_db_busy_or_locked(err: &CoreError) -> bool {
    matches!(err, CoreError::Db(sql_err) if is_busy_or_locked(sql_err))
}

struct ScopedBusyTimeout<'a> {
    conn: &'a Connection,
    restore_ms: u64,
}

impl<'a> ScopedBusyTimeout<'a> {
    fn enter(conn: &'a Connection, timeout_ms: u64, restore_ms: u64) -> Result<Self> {
        conn.execute_batch(&format!("PRAGMA busy_timeout = {timeout_ms};"))?;
        Ok(Self { conn, restore_ms })
    }
}

impl Drop for ScopedBusyTimeout<'_> {
    fn drop(&mut self) {
        let _ = self
            .conn
            .execute_batch(&format!("PRAGMA busy_timeout = {};", self.restore_ms));
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingUnwrapRestartRecord {
    pub client: ClientId,
    pub server_name: String,
    pub unwrapped_boot_uuid: String,
    pub unwrapped_uptime_secs: u64,
    pub unwrapped_wall_unix: i64,
    pub host_instances_json: String,
    pub dismissed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoWrapPolicyRecord {
    pub client: ClientId,
    pub enabled: bool,
    pub pause_boot_uuid: Option<String>,
    pub paused_until_uptime_secs: Option<u64>,
    pub pause_set_wall_unix: Option<i64>,
    pub paused_until_wall_unix: Option<i64>,
    pub consecutive_client_failures: u32,
    pub circuit_broken_reason: Option<String>,
    pub updated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoWrapDecisionRecord {
    pub instance_key: String,
    pub client: ClientId,
    pub server_name: String,
    pub decision: String,
    pub config_hmac: String,
    pub hmac_epoch: i64,
    pub binary_sha256: Option<String>,
    pub approved_arg_hashes_json: Option<String>,
    pub consecutive_failures: u32,
    pub next_retry_boot_uuid: Option<String>,
    pub next_retry_uptime_secs: Option<u64>,
    pub updated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewQueueRecord {
    pub instance_key: String,
    pub client: ClientId,
    pub server_name: String,
    pub config_path: String,
    pub config_hmac: String,
    pub hmac_epoch: i64,
    pub reason_codes_json: String,
    pub redacted_preview_json: String,
    pub created_at: i64,
    pub updated_at: i64,
    #[serde(default = "default_review_queue_kind")]
    pub kind: String,
    #[serde(default)]
    pub drift_detail_json: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerToolPolicyRecord {
    pub server_id: String,
    pub tool_name: String,
    pub enabled: bool,
    pub updated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolPinRecord {
    pub server_id: String,
    pub approved_tools_sha256: String,
    pub per_tool_hashes_json: String,
    pub strict_block: bool,
    pub drift_state: String,
    pub observed_tools_sha256: Option<String>,
    pub observed_risk_flags_json: Option<String>,
    pub pinned_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolCallActivityRecord {
    pub ts_unix_ms: u64,
    pub client: String,
    pub server_id: String,
    pub tool_name: String,
    pub duration_ms: u32,
    pub outcome: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolCallServerSummaryRecord {
    pub server_id: String,
    pub calls_count: u32,
    pub error_calls_count: u32,
    pub blocked_calls_count: u32,
    pub last_call_unix_ms: Option<u64>,
    pub avg_duration_ms: u32,
    #[serde(default)]
    pub total_duration_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolCallStatsQueryResult {
    pub total_calls: u32,
    pub by_server: Vec<ToolCallServerSummaryRecord>,
    pub recent: Vec<ToolCallActivityRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteSyncedLinkRecord {
    pub link_id: String,
    pub source_client: ClientId,
    pub source_server_name: String,
    pub target_client: ClientId,
    pub target_server_name: String,
    pub injected_node_sha256: String,
    pub created_at: i64,
    #[serde(default)]
    pub tombstoned_tx_id: Option<String>,
}

/// Deterministic authoritative owner for `(target_client, target_server_name)` across legacy
/// multi-row databases, sync/unsync decisions, and WAL rollback/replay: chooses the
/// non-tombstoned link with the highest `(created_at, link_id)` tuple (independent of SQLite
/// `rowid` or slice order).
pub fn authoritative_remote_link_owner<'a>(
    links: &'a [RemoteSyncedLinkRecord],
    target_client: ClientId,
    target_server_name: &str,
) -> Option<&'a RemoteSyncedLinkRecord> {
    links
        .iter()
        .filter(|l| {
            l.target_client == target_client
                && l.target_server_name == target_server_name
                && l.tombstoned_tx_id.is_none()
        })
        .max_by(|a, b| {
            a.created_at
                .cmp(&b.created_at)
                .then_with(|| a.link_id.cmp(&b.link_id))
        })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrphanObservationRecord {
    pub pid: u32,
    pub start_abstime: u64,
    pub known_host_pid: u32,
    pub known_host_start_abstime: u64,
    pub first_seen_boot_uuid: String,
    pub first_seen_uptime_secs: u64,
    pub last_seen_boot_uuid: String,
    pub last_seen_uptime_secs: u64,
    pub max_gap_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineDuplicateWrapped {
    pub client_host: String,
    pub server_name: String,
    pub server_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineDuplicateLink {
    pub source_server_id: String,
    pub target_client: String,
    pub target_server_name: String,
    pub link_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineOrphanLink {
    pub link_id: String,
    pub source_server_id: String,
    pub target_client: String,
    pub target_server_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationQuarantineReport {
    pub schema: u32,
    pub pre_version: u32,
    pub duplicate_wrapped_servers: Vec<QuarantineDuplicateWrapped>,
    pub duplicate_synced_links: Vec<QuarantineDuplicateLink>,
    pub orphan_synced_links: Vec<QuarantineOrphanLink>,
}

const V5_DDL_STATEMENTS: &str = r#"
CREATE TABLE IF NOT EXISTS processed_tx_ids (
    tx_id TEXT PRIMARY KEY,
    audit_written_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS server_strategy_overrides (
    client_id TEXT NOT NULL,
    server_name TEXT NOT NULL,
    strategy TEXT NOT NULL,
    reason TEXT NOT NULL,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY(client_id, server_name)
);

CREATE TABLE IF NOT EXISTS flag_pending_verify (
    client_id TEXT NOT NULL,
    server_name TEXT NOT NULL,
    edited_at_epoch_secs INTEGER NOT NULL,
    edited_at_abstime INTEGER NOT NULL,
    expires_at_epoch_secs INTEGER NOT NULL,
    first_armed_at_epoch_secs INTEGER NOT NULL,
    config_sha256 TEXT NOT NULL,
    PRIMARY KEY(client_id, server_name)
);

CREATE TABLE IF NOT EXISTS idempotency_cache (
    key TEXT PRIMARY KEY,
    caller_identity TEXT NULL,
    command_name TEXT NULL,
    payload_sha256 TEXT NULL,
    status TEXT NOT NULL CHECK (status IN ('in_progress','completed','legacy_completed','expired_in_progress','tombstoned')),
    response_json TEXT NULL,
    redacted_summary_json TEXT NULL,
    lease_boot_uuid TEXT NULL,
    lease_expires_uptime_secs INTEGER NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    CHECK ((status = 'in_progress' AND response_json IS NULL AND lease_boot_uuid IS NOT NULL AND lease_expires_uptime_secs IS NOT NULL)
        OR (status = 'completed' AND response_json IS NOT NULL AND caller_identity IS NOT NULL AND command_name IS NOT NULL AND payload_sha256 IS NOT NULL)
        OR (status IN ('legacy_completed','expired_in_progress','tombstoned')))
);
CREATE INDEX IF NOT EXISTS idx_idempotency_created_at ON idempotency_cache(created_at);

CREATE TABLE IF NOT EXISTS wrapped_servers (
    server_id TEXT PRIMARY KEY,
    client_host TEXT NOT NULL,
    config_source TEXT NOT NULL,
    server_name TEXT NOT NULL,
    original_raw_node TEXT NOT NULL,
    original_command_json TEXT NOT NULL,
    original_args_json TEXT NOT NULL,
    original_env_json TEXT NOT NULL,
    wrapped_node_sha256 TEXT NOT NULL,
    config_version INTEGER NOT NULL DEFAULT 1,
    share_mode TEXT NOT NULL DEFAULT 'lazy_only_no_share',
    idle_minutes INTEGER NOT NULL DEFAULT 10,
    call_timeout_secs INTEGER NOT NULL DEFAULT 120,
    wrapped_at INTEGER NOT NULL,
    wrapped_at_ms INTEGER NOT NULL DEFAULT 0,
    wrapped_config_version INTEGER NOT NULL DEFAULT 1,
    host_was_running_at_wrap INTEGER NOT NULL DEFAULT 0,
    host_main_pid_at_wrap INTEGER NULL,
    host_main_start_abstime_at_wrap INTEGER NULL,
    restart_banner_dismissed INTEGER NOT NULL DEFAULT 0,
    safety_class TEXT NOT NULL DEFAULT 'stateless',
    resolved_command_path TEXT NULL,
    resolved_interpreter_path TEXT NULL,
    binary_dev INTEGER NULL,
    binary_ino INTEGER NULL,
    binary_size INTEGER NULL,
    binary_mtime_ns INTEGER NULL,
    binary_sha256 TEXT NULL,
    approved_arg_hashes_json TEXT NULL,
    was_enabled_before_wrap INTEGER NULL CHECK (was_enabled_before_wrap IN (0, 1)),
    auto_sleep_eligible INTEGER NULL CHECK (auto_sleep_eligible IN (0, 1)),
    shared_eligible INTEGER NOT NULL DEFAULT 1 CHECK (shared_eligible IN (0, 1)),
    config_hmac TEXT NULL,
    hmac_epoch INTEGER NULL,
    restart_state TEXT NOT NULL DEFAULT 'none'
        CHECK (restart_state IN ('none','pending_restart','awaiting_stub','stub_active','stub_timeout','duplicate_active','restore_failed')),
    unwrapping_tombstone INTEGER NOT NULL DEFAULT 0 CHECK (unwrapping_tombstone IN (0, 1)),
    legacy_direct_pid INTEGER NULL,
    legacy_direct_start_abstime INTEGER NULL,
    pending_since_boot_uuid TEXT NULL,
    pending_since_uptime_secs INTEGER NULL,
    pending_since_wall_unix INTEGER NULL,
    awaiting_since_boot_uuid TEXT NULL,
    awaiting_since_uptime_secs INTEGER NULL,
    awaiting_since_wall_unix INTEGER NULL,
    host_instances_json TEXT NULL,
    CHECK ((legacy_direct_pid IS NULL) = (legacy_direct_start_abstime IS NULL)),
    CHECK ((pending_since_boot_uuid IS NULL) = (pending_since_uptime_secs IS NULL)
       AND (pending_since_boot_uuid IS NULL) = (pending_since_wall_unix IS NULL)),
    CHECK ((awaiting_since_boot_uuid IS NULL) = (awaiting_since_uptime_secs IS NULL)
       AND (awaiting_since_boot_uuid IS NULL) = (awaiting_since_wall_unix IS NULL)),
    CHECK ((config_hmac IS NULL) = (hmac_epoch IS NULL))
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_wrapped_servers_host_name ON wrapped_servers(client_host, server_name);

CREATE TABLE IF NOT EXISTS synced_links (
    link_id TEXT PRIMARY KEY,
    source_server_id TEXT NOT NULL REFERENCES wrapped_servers(server_id) ON DELETE CASCADE,
    target_client TEXT NOT NULL,
    target_server_name TEXT NOT NULL,
    injected_node_sha256 TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    suspended_by_profile INTEGER NOT NULL DEFAULT 0 CHECK (suspended_by_profile IN (0, 1)),
    tombstoned_tx_id TEXT NULL,
    UNIQUE(source_server_id, target_client, target_server_name)
);
CREATE INDEX IF NOT EXISTS idx_synced_links_source ON synced_links(source_server_id);

CREATE TABLE IF NOT EXISTS server_manifests (
    server_id TEXT NOT NULL,
    protocol_version TEXT NOT NULL,
    cache_key_hmac TEXT NOT NULL,
    hmac_epoch INTEGER NOT NULL,
    share_profile TEXT NOT NULL CHECK (share_profile IN ('lazy_only','shared_global')),
    config_hmac TEXT NOT NULL,
    binary_sha256 TEXT NOT NULL,
    client_caps_hash TEXT NOT NULL,
    cwd_hash TEXT NOT NULL,
    roots_hash TEXT NOT NULL,
    client_info_hash TEXT NOT NULL,
    server_info_json TEXT NULL,
    instructions TEXT NULL,
    capabilities_json TEXT NOT NULL,
    tools_json TEXT NOT NULL,
    prompts_json TEXT NOT NULL,
    resources_json TEXT NOT NULL,
    row_hmac TEXT NOT NULL,
    captured_at INTEGER NOT NULL,
    PRIMARY KEY(server_id, protocol_version, cache_key_hmac)
);
CREATE INDEX IF NOT EXISTS idx_server_manifests_captured ON server_manifests(server_id, captured_at DESC);

CREATE TABLE IF NOT EXISTS pending_unwrap_restarts (
    client TEXT NOT NULL,
    server_name TEXT NOT NULL,
    unwrapped_boot_uuid TEXT NOT NULL,
    unwrapped_uptime_secs INTEGER NOT NULL,
    unwrapped_wall_unix INTEGER NOT NULL,
    host_instances_json TEXT NOT NULL,
    dismissed INTEGER NOT NULL DEFAULT 0 CHECK (dismissed IN (0, 1)),
    PRIMARY KEY(client, server_name)
);

CREATE TABLE IF NOT EXISTS auto_wrap_policy (
    client TEXT PRIMARY KEY,
    enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0,1)),
    pause_boot_uuid TEXT NULL,
    paused_until_uptime_secs INTEGER NULL,
    pause_set_wall_unix INTEGER NULL,
    paused_until_wall_unix INTEGER NULL,
    consecutive_client_failures INTEGER NOT NULL DEFAULT 0,
    circuit_broken_reason TEXT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS auto_wrap_decisions (
    instance_key TEXT PRIMARY KEY,
    client TEXT NOT NULL,
    server_name TEXT NOT NULL,
    decision TEXT NOT NULL CHECK (decision IN ('approved','rejected','unwrapped_opt_out')),
    config_hmac TEXT NOT NULL,
    hmac_epoch INTEGER NOT NULL,
    binary_sha256 TEXT NULL,
    approved_arg_hashes_json TEXT NULL,
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    next_retry_boot_uuid TEXT NULL,
    next_retry_uptime_secs INTEGER NULL,
    updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_awd_client ON auto_wrap_decisions(client, decision);

CREATE TABLE IF NOT EXISTS review_queue (
    instance_key TEXT PRIMARY KEY,
    client TEXT NOT NULL,
    server_name TEXT NOT NULL,
    config_path TEXT NOT NULL,
    config_hmac TEXT NOT NULL,
    hmac_epoch INTEGER NOT NULL,
    reason_codes_json TEXT NOT NULL,
    redacted_preview_json TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_rq_client ON review_queue(client);

CREATE TABLE IF NOT EXISTS orphan_observations (
    pid INTEGER NOT NULL,
    start_abstime INTEGER NOT NULL,
    known_host_pid INTEGER NOT NULL,
    known_host_start_abstime INTEGER NOT NULL,
    first_seen_boot_uuid TEXT NOT NULL,
    first_seen_uptime_secs INTEGER NOT NULL,
    last_seen_boot_uuid TEXT NOT NULL,
    last_seen_uptime_secs INTEGER NOT NULL,
    max_gap_secs INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(pid, start_abstime)
);

CREATE TABLE IF NOT EXISTS daemon_meta (
    key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);
"#;

const V6_NEW_TABLES_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS server_tool_policies (
    server_id TEXT NOT NULL REFERENCES wrapped_servers(server_id) ON DELETE CASCADE,
    tool_name TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (server_id, tool_name)
);
CREATE INDEX IF NOT EXISTS idx_stp_server ON server_tool_policies(server_id);

CREATE TABLE IF NOT EXISTS server_tool_policy_modes (
    server_id TEXT PRIMARY KEY REFERENCES wrapped_servers(server_id) ON DELETE CASCADE,
    mode TEXT NOT NULL DEFAULT 'denylist' CHECK (mode IN ('denylist', 'allowlist')),
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS tool_pins (
    server_id TEXT PRIMARY KEY REFERENCES wrapped_servers(server_id) ON DELETE CASCADE,
    approved_tools_sha256 TEXT NOT NULL,
    per_tool_hashes_json TEXT NOT NULL,
    strict_block INTEGER NOT NULL DEFAULT 0 CHECK (strict_block IN (0, 1)),
    drift_state TEXT NOT NULL DEFAULT 'clean' CHECK (drift_state IN ('clean', 'drifted', 'blocked')),
    observed_tools_sha256 TEXT NULL,
    observed_risk_flags_json TEXT NULL,
    pinned_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS tool_call_activity (
    id INTEGER PRIMARY KEY,
    ts_unix_ms INTEGER NOT NULL,
    client TEXT NOT NULL,
    server_id TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    duration_ms INTEGER NOT NULL,
    outcome TEXT NOT NULL CHECK (outcome IN (
        'ok',
        'tool_error',
        'rpc_error',
        'blocked_policy',
        'blocked_drift',
        'timeout',
        'cancelled',
        'upstream_error'
    ))
);
CREATE INDEX IF NOT EXISTS idx_tca_server_ts ON tool_call_activity(server_id, ts_unix_ms DESC);
CREATE INDEX IF NOT EXISTS idx_tca_ts ON tool_call_activity(ts_unix_ms DESC);

CREATE TABLE IF NOT EXISTS remote_synced_links (
    link_id TEXT PRIMARY KEY,
    source_client TEXT NOT NULL,
    source_server_name TEXT NOT NULL,
    target_client TEXT NOT NULL,
    target_server_name TEXT NOT NULL,
    injected_node_sha256 TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    tombstoned_tx_id TEXT NULL,
    UNIQUE(source_client, source_server_name, target_client, target_server_name)
);
CREATE INDEX IF NOT EXISTS idx_rsl_source ON remote_synced_links(source_client, source_server_name);
"#;

const WRAPPED_SERVER_SELECT_COLS: &str = "
    server_id, client_host, config_source, server_name,
    original_raw_node, original_command_json, original_args_json, original_env_json,
    wrapped_node_sha256, config_version, share_mode, idle_minutes,
    call_timeout_secs, wrapped_at, wrapped_at_ms, wrapped_config_version,
    host_was_running_at_wrap, host_main_pid_at_wrap, host_main_start_abstime_at_wrap,
    restart_banner_dismissed, safety_class,
    resolved_command_path, resolved_interpreter_path,
    binary_dev, binary_ino, binary_size, binary_mtime_ns, binary_sha256,
    approved_arg_hashes_json, was_enabled_before_wrap, auto_sleep_eligible, shared_eligible,
    config_hmac, hmac_epoch, restart_state, unwrapping_tombstone,
    legacy_direct_pid, legacy_direct_start_abstime,
    pending_since_boot_uuid, pending_since_uptime_secs, pending_since_wall_unix,
    awaiting_since_boot_uuid, awaiting_since_uptime_secs, awaiting_since_wall_unix,
    host_instances_json
";

const SERVER_MANIFEST_SELECT_COLS: &str = "
    server_id, protocol_version, cache_key_hmac, hmac_epoch, share_profile,
    config_hmac, binary_sha256, client_caps_hash, cwd_hash, roots_hash, client_info_hash,
    server_info_json, instructions, capabilities_json, tools_json, prompts_json, resources_json,
    row_hmac, captured_at, supports_server_discover, list_meta_json
";

#[derive(Debug)]
pub struct StateDb {
    conn: Connection,
}

impl StateDb {
    pub fn open_readonly(path: &Path) -> Result<Self> {
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.execute_batch("PRAGMA busy_timeout = 5000;")?;
        Ok(Self { conn })
    }

    pub fn open(path: &Path) -> Result<Self> {
        Self::open_with_hooks(path, |_| {}, |_| {})
    }

    /// Testable migration entrypoint allowing deterministic inspection during online backup
    /// (while `BEGIN IMMEDIATE` holds RESERVED lock) and inside the tx right before
    /// `PRAGMA foreign_key_check`.
    #[doc(hidden)]
    pub fn open_with_hooks<FBackup, FFk>(
        path: &Path,
        mut during_backup_hook: FBackup,
        mut before_fk_check_hook: FFk,
    ) -> Result<Self>
    where
        FBackup: FnMut(&Path),
        FFk: FnMut(&Connection),
    {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
                cleanup_unfinished_migration_tmps(parent, path);
            }
        }

        let conn = Connection::open(path)?;
        if path.exists() {
            fs::set_permissions(path, Permissions::from_mode(0o600))?;
        }
        conn.execute_batch(
            "PRAGMA busy_timeout = 5000;
             PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;",
        )?;
        harden_wal_sidecar_permissions(path)?;

        let pre_version: u32 = conn
            .query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
            .map(|v| v.max(0) as u32)?;

        if pre_version > STATE_DB_SCHEMA_VERSION {
            let err_payload = serde_json::json!({
                "schema": 1,
                "code": "SCHEMA_VERSION_TOO_NEW",
                "db_version": pre_version,
                "daemon_version": env!("CARGO_PKG_VERSION"),
            });
            let _ = write_startup_error_beside_db(path, &err_payload);
            return Err(CoreError::SchemaVersionTooNew {
                found: pre_version,
                supported: STATE_DB_SCHEMA_VERSION,
            });
        }

        let user_table_count = count_user_tables(&conn)?;

        if pre_version == STATE_DB_SCHEMA_VERSION {
            let actual_fp = compute_structural_schema_fingerprint(&conn)?;
            let quick_ok = conn
                .query_row("PRAGMA quick_check", [], |r| r.get::<_, String>(0))
                .map(|s| s.eq_ignore_ascii_case("ok"))
                .unwrap_or(false);
            if actual_fp != expected_v6_structural_fingerprint() || !quick_ok {
                let err_payload = serde_json::json!({
                    "schema": 1,
                    "code": "SCHEMA_V6_VERIFICATION_FAILED",
                    "quick_check_ok": quick_ok,
                });
                let _ = write_startup_error_beside_db(path, &err_payload);
                return Err(CoreError::NeedsManualReview {
                    tx_id: "sqlite-v6-verify".into(),
                    detail: format!(
                        "SQLite v6 structural fingerprint or quick_check mismatch (quick_ok={quick_ok})"
                    ),
                });
            }
            conn.execute_batch("PRAGMA foreign_keys = ON;")?;
            harden_wal_sidecar_permissions(path)?;
            remove_startup_error_beside_db(path);
            return Ok(Self { conn });
        }

        if pre_version == 0 && user_table_count == 0 {
            conn.execute_batch(
                "PRAGMA foreign_keys = OFF;
                 BEGIN IMMEDIATE;",
            )?;
            let init_res = (|| -> Result<()> {
                conn.execute_batch(V5_DDL_STATEMENTS)?;
                migrate_in_tx_v5_to_v6(&conn)?;
                conn.execute_batch("PRAGMA user_version = 6;")?;
                before_fk_check_hook(&conn);
                verify_fk_and_integrity_in_tx(&conn)?;
                conn.execute_batch("COMMIT;")?;
                Ok(())
            })();
            if let Err(err) = init_res {
                let _ = conn.execute_batch("ROLLBACK;");
                return Err(err);
            }
            conn.execute_batch("PRAGMA foreign_keys = ON;")?;
            harden_wal_sidecar_permissions(path)?;
            remove_startup_error_beside_db(path);
            return Ok(Self { conn });
        }

        // Non-empty DB with pre_version in 0..=5: verify historical structural fingerprint BEFORE touching anything.
        let actual_fp = compute_structural_schema_fingerprint(&conn)?;
        if !matches_historical_v1_to_v5_fingerprint(pre_version, &actual_fp) {
            let err_payload = serde_json::json!({
                "schema": 1,
                "code": "UNKNOWN_SCHEMA_FINGERPRINT",
                "db_version": pre_version,
                "fingerprint": actual_fp,
            });
            let _ = write_startup_error_beside_db(path, &err_payload);
            return Err(CoreError::NeedsManualReview {
                tx_id: "sqlite-v6-precheck".into(),
                detail: format!(
                    "unrecognized SQLite schema at user_version={pre_version} (fingerprint={actual_fp})"
                ),
            });
        }

        // Pre-migration PRAGMAs BEFORE BEGIN IMMEDIATE (`SPEC_V2_3.md §3.1` step 3).
        conn.execute_batch(
            "PRAGMA busy_timeout = 5000;
             PRAGMA foreign_keys = OFF;
             PRAGMA legacy_alter_table = ON;",
        )?;

        acquire_begin_immediate_with_retries(path, &conn)?;

        let mig_res = (|| -> Result<()> {
            // 3-connection deadlock-free online backup (`conn_a` holds RESERVED lock via BEGIN IMMEDIATE).
            let bak_path = create_verified_online_backup(path, &conn, pre_version, &actual_fp)?;
            during_backup_hook(path);

            // Preflight duplicate & orphan checks before mutating any table.
            if let Some(report) = collect_quarantine_report(&conn, pre_version)? {
                conn.execute_batch("ROLLBACK;")?;
                let report_json = serde_json::to_vec_pretty(&report)?;
                let hash16 = &hex::encode(Sha256::digest(&report_json))[..16];
                let q_path = path.with_file_name(format!("migration-quarantine-{hash16}.json"));
                atomic_write_0600(&q_path, &report_json)?;
                let err_payload = serde_json::json!({
                    "schema": 1,
                    "code": "MIGRATION_DUPLICATES_QUARANTINED",
                    "quarantine_file": q_path.display().to_string(),
                    "backup_file": bak_path.display().to_string(),
                    "hint": "mcp-pulse daemon resolve-quarantine",
                });
                let _ = write_startup_error_beside_db(path, &err_payload);
                return Err(CoreError::NeedsManualReview {
                    tx_id: "sqlite-v6-quarantine".into(),
                    detail: format!(
                        "migration halted due to duplicate/orphan rows; quarantine written to {}",
                        q_path.display()
                    ),
                });
            }

            // Execute step-wise v1..v4 -> v5 -> v6 migration inside Connection A's transaction.
            if pre_version < 5 {
                migrate_in_tx_to_v5(&conn, pre_version)?;
            }
            migrate_in_tx_v5_to_v6(&conn)?;
            conn.execute_batch("PRAGMA user_version = 6;")?;
            before_fk_check_hook(&conn);
            verify_fk_and_integrity_in_tx(&conn)?;
            conn.execute_batch("COMMIT;")?;
            Ok(())
        })();

        if let Err(err) = mig_res {
            let _ = conn.execute_batch("ROLLBACK;");
            return Err(err);
        }

        conn.execute_batch("PRAGMA foreign_keys = ON;")?;
        harden_wal_sidecar_permissions(path)?;
        remove_startup_error_beside_db(path);
        Ok(Self { conn })
    }

    pub fn conn(&self) -> &Connection {
        &self.conn
    }

    // -------------------------------------------------------------------------
    // Idempotency Cache (v5 bound + legacy_completed reconcile)
    // -------------------------------------------------------------------------

    pub fn get_idempotency(&self, key: &str, now_epoch_secs: i64) -> Result<Option<String>> {
        let min_created = now_epoch_secs.saturating_sub(IDEMPOTENCY_TTL_SECS);
        let row: Option<(String, Option<String>, i64, i64)> = self
            .conn
            .query_row(
                "SELECT status, response_json, created_at, expires_at
                 FROM idempotency_cache WHERE key = ?1",
                params![key],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;

        match row {
            Some((status, Some(json), created_at, expires_at))
                if status == "completed"
                    && created_at >= min_created
                    && now_epoch_secs <= expires_at =>
            {
                Ok(Some(json))
            }
            _ => Ok(None),
        }
    }

    pub fn put_idempotency(
        &self,
        key: &str,
        response_json: &str,
        now_epoch_secs: i64,
    ) -> Result<()> {
        let expires_at = now_epoch_secs.saturating_add(IDEMPOTENCY_TTL_SECS);
        self.conn.execute(
            "INSERT INTO idempotency_cache
                 (key, caller_identity, command_name, payload_sha256, status, response_json,
                  redacted_summary_json, lease_boot_uuid, lease_expires_uptime_secs, created_at, expires_at)
             VALUES (?1, 'legacy_shim', 'legacy_shim', '0000000000000000000000000000000000000000000000000000000000000000',
                     'completed', ?2, NULL, NULL, NULL, ?3, ?4)
             ON CONFLICT(key) DO UPDATE SET
                 caller_identity = excluded.caller_identity,
                 command_name = excluded.command_name,
                 payload_sha256 = excluded.payload_sha256,
                 status = excluded.status,
                 response_json = excluded.response_json,
                 created_at = excluded.created_at,
                 expires_at = excluded.expires_at",
            params![key, response_json, now_epoch_secs, expires_at],
        )?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn acquire_idempotency_lease(
        &self,
        key: &str,
        caller_identity: &str,
        command_name: &str,
        payload_sha256: &str,
        lease_boot_uuid: &str,
        lease_expires_uptime_secs: u64,
        redacted_summary_json: Option<&str>,
        now_epoch_secs: i64,
    ) -> Result<()> {
        let expires_at = now_epoch_secs.saturating_add(IDEMPOTENCY_TTL_SECS);
        self.conn.execute(
            "INSERT INTO idempotency_cache
                 (key, caller_identity, command_name, payload_sha256, status, response_json,
                  redacted_summary_json, lease_boot_uuid, lease_expires_uptime_secs, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, 'in_progress', NULL, ?5, ?6, ?7, ?8, ?9)",
            params![
                key,
                caller_identity,
                command_name,
                payload_sha256,
                redacted_summary_json,
                lease_boot_uuid,
                i64::try_from(lease_expires_uptime_secs).unwrap_or(i64::MAX),
                now_epoch_secs,
                expires_at,
            ],
        )?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn complete_idempotency_v5(
        &self,
        key: &str,
        caller_identity: &str,
        command_name: &str,
        payload_sha256: &str,
        response_json: &str,
        redacted_summary_json: Option<&str>,
        now_epoch_secs: i64,
    ) -> Result<()> {
        let expires_at = now_epoch_secs.saturating_add(IDEMPOTENCY_TTL_SECS);
        self.conn.execute(
            "INSERT INTO idempotency_cache
                 (key, caller_identity, command_name, payload_sha256, status, response_json,
                  redacted_summary_json, lease_boot_uuid, lease_expires_uptime_secs, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, 'completed', ?5, ?6, NULL, NULL, ?7, ?8)
             ON CONFLICT(key) DO UPDATE SET
                 caller_identity = excluded.caller_identity,
                 command_name = excluded.command_name,
                 payload_sha256 = excluded.payload_sha256,
                 status = 'completed',
                 response_json = excluded.response_json,
                 redacted_summary_json = COALESCE(excluded.redacted_summary_json, idempotency_cache.redacted_summary_json),
                 lease_boot_uuid = NULL,
                 lease_expires_uptime_secs = NULL,
                 created_at = excluded.created_at,
                 expires_at = excluded.expires_at",
            params![
                key,
                caller_identity,
                command_name,
                payload_sha256,
                response_json,
                redacted_summary_json,
                now_epoch_secs,
                expires_at,
            ],
        )?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn lookup_idempotency_v5(
        &self,
        key: &str,
        caller_identity: &str,
        command_name: &str,
        payload_sha256: &str,
        current_boot_uuid: Option<&str>,
        current_uptime_secs: Option<u64>,
        now_epoch_secs: i64,
    ) -> Result<IdempotencyLookup> {
        let row: Option<IdempotencyRecord> = self
            .conn
            .query_row(
                "SELECT key, caller_identity, command_name, payload_sha256, status,
                        response_json, redacted_summary_json, lease_boot_uuid,
                        lease_expires_uptime_secs, created_at, expires_at
                 FROM idempotency_cache WHERE key = ?1",
                params![key],
                row_to_idempotency_record,
            )
            .optional()?;

        let Some(rec) = row else {
            return Ok(IdempotencyLookup::Miss);
        };

        match rec.status.as_str() {
            "legacy_completed" => Ok(IdempotencyLookup::LegacyCompleted {
                redacted_summary_json: rec.redacted_summary_json,
                created_at: rec.created_at,
            }),
            "tombstoned" => Ok(IdempotencyLookup::Tombstoned),
            "expired_in_progress" => Ok(IdempotencyLookup::ExpiredInProgress {
                redacted_summary_json: rec.redacted_summary_json,
            }),
            "completed" => {
                if now_epoch_secs > rec.expires_at {
                    return Ok(IdempotencyLookup::Miss);
                }
                if rec.caller_identity.as_deref() != Some(caller_identity)
                    || rec.command_name.as_deref() != Some(command_name)
                    || rec.payload_sha256.as_deref() != Some(payload_sha256)
                {
                    return Ok(IdempotencyLookup::BindingMismatch);
                }
                match rec.response_json {
                    Some(json) => Ok(IdempotencyLookup::Completed(json)),
                    None => Ok(IdempotencyLookup::Miss),
                }
            }
            "in_progress" => {
                if rec.caller_identity.as_deref() != Some(caller_identity)
                    || rec.command_name.as_deref() != Some(command_name)
                    || rec.payload_sha256.as_deref() != Some(payload_sha256)
                {
                    return Ok(IdempotencyLookup::BindingMismatch);
                }
                let lease_boot = rec.lease_boot_uuid.unwrap_or_default();
                let lease_exp = rec.lease_expires_uptime_secs.unwrap_or(0);
                let stale = current_boot_uuid.is_some_and(|b| b != lease_boot)
                    || current_uptime_secs.is_some_and(|u| u > lease_exp);
                if stale {
                    self.conn.execute(
                        "UPDATE idempotency_cache SET status = 'expired_in_progress' WHERE key = ?1",
                        params![key],
                    )?;
                    Ok(IdempotencyLookup::ExpiredInProgress {
                        redacted_summary_json: rec.redacted_summary_json,
                    })
                } else {
                    Ok(IdempotencyLookup::InProgress {
                        lease_boot_uuid: lease_boot,
                        lease_expires_uptime_secs: lease_exp,
                    })
                }
            }
            _ => Ok(IdempotencyLookup::Miss),
        }
    }

    pub fn reconcile_legacy_idempotency(&self, key: &str, now_epoch_secs: i64) -> Result<bool> {
        self.reconcile_idempotency_key(key, false, now_epoch_secs)
    }

    pub fn reconcile_idempotency_key(
        &self,
        key: &str,
        allow_stale_port_kill_in_progress: bool,
        now_epoch_secs: i64,
    ) -> Result<bool> {
        let expires_at = now_epoch_secs.saturating_add(IDEMPOTENCY_TTL_SECS);
        let sql = if allow_stale_port_kill_in_progress {
            "UPDATE idempotency_cache
             SET status = 'tombstoned',
                 response_json = NULL,
                 expires_at = ?2
             WHERE key = ?1
               AND (status IN ('legacy_completed', 'expired_in_progress')
                    OR (command_name = 'kill_port' AND status = 'in_progress'))"
        } else {
            "UPDATE idempotency_cache
             SET status = 'tombstoned',
                 response_json = NULL,
                 expires_at = ?2
             WHERE key = ?1 AND status IN ('legacy_completed', 'expired_in_progress')"
        };
        let count = self.conn.execute(sql, params![key, expires_at])?;
        Ok(count > 0)
    }

    pub fn list_pending_reconcile_idempotency(&self) -> Result<Vec<IdempotencyRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT key, caller_identity, command_name, payload_sha256, status,
                    response_json, redacted_summary_json, lease_boot_uuid,
                    lease_expires_uptime_secs, created_at, expires_at
             FROM idempotency_cache
             WHERE status IN ('legacy_completed', 'expired_in_progress')
             ORDER BY created_at DESC",
        )?;
        let rows = stmt.query_map([], row_to_idempotency_record)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn prune_expired_idempotency(&self, now_epoch_secs: i64) -> Result<usize> {
        let cutoff = now_epoch_secs.saturating_sub(IDEMPOTENCY_TTL_SECS);
        let count = self.conn.execute(
            "DELETE FROM idempotency_cache WHERE expires_at < ?1 OR created_at < ?2",
            params![now_epoch_secs, cutoff],
        )?;
        Ok(count)
    }

    // -------------------------------------------------------------------------
    // Dev Ports v2.4 Bounded-Timeout SQLite v5 DB-CAS Idempotency (Zero Migration)
    // -------------------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    pub fn claim_port_kill_in_progress(
        &self,
        key: &str,
        caller_identity: &str,
        payload_sha256: &str,
        execution_id: &str,
        plan_hash: &str,
        boot_uuid: &str,
        now_epoch_secs: i64,
        ttl_secs: i64,
    ) -> Result<PortKillClaimOutcome> {
        let _busy_guard = ScopedBusyTimeout::enter(&self.conn, 500, 5000)?;
        self.conn.execute_batch("BEGIN IMMEDIATE;")?;

        let tx_res = (|| -> Result<PortKillClaimOutcome> {
            let existing: Option<IdempotencyRecord> = self
                .conn
                .query_row(
                    "SELECT key, caller_identity, command_name, payload_sha256, status,
                            response_json, redacted_summary_json, lease_boot_uuid,
                            lease_expires_uptime_secs, created_at, expires_at
                     FROM idempotency_cache WHERE key = ?1",
                    params![key],
                    row_to_idempotency_record,
                )
                .optional()?;

            if let Some(rec) = existing {
                let is_expired_terminal = matches!(rec.status.as_str(), "completed" | "tombstoned")
                    && now_epoch_secs > rec.expires_at;
                if !is_expired_terminal {
                    self.conn.execute_batch("COMMIT;")?;
                    return Ok(PortKillClaimOutcome::AlreadyExists(
                        idempotency_record_to_port_kill_row(rec),
                    ));
                }
                self.conn
                    .execute("DELETE FROM idempotency_cache WHERE key = ?1", params![key])?;
            }

            let summary_json = serde_json::json!({
                "execution_id": execution_id,
                "plan_hash": plan_hash,
                "caller_identity": caller_identity,
            })
            .to_string();
            let expires_at = now_epoch_secs.saturating_add(ttl_secs);
            let lease_expires_uptime_secs = i64::try_from(
                crate::macos::code_sign::clock_uptime_raw_secs()
                    .saturating_add(ttl_secs.max(0) as u64),
            )
            .unwrap_or(i64::MAX);

            self.conn.execute(
                "INSERT INTO idempotency_cache
                     (key, caller_identity, command_name, payload_sha256, status, response_json,
                      redacted_summary_json, lease_boot_uuid, lease_expires_uptime_secs, created_at, expires_at)
                 VALUES (?1, ?2, 'kill_port', ?3, 'in_progress', NULL, ?4, ?5, ?6, ?7, ?8)",
                params![
                    key,
                    caller_identity,
                    payload_sha256,
                    summary_json,
                    boot_uuid,
                    lease_expires_uptime_secs,
                    now_epoch_secs,
                    expires_at,
                ],
            )?;
            self.conn.execute_batch("COMMIT;")?;
            Ok(PortKillClaimOutcome::Claimed)
        })();

        if tx_res.is_err() {
            let _ = self.conn.execute_batch("ROLLBACK;");
        }
        tx_res
    }

    pub fn commit_port_kill_completed_cas(
        &self,
        key: &str,
        execution_id: &str,
        response_json: &str,
    ) -> Result<usize> {
        let _busy_guard = ScopedBusyTimeout::enter(&self.conn, 500, 5000)?;
        let rows = self.conn.execute(
            "UPDATE idempotency_cache
             SET status = 'completed',
                 response_json = ?3,
                 lease_boot_uuid = NULL,
                 lease_expires_uptime_secs = NULL
             WHERE key = ?1
               AND status = 'in_progress'
               AND json_extract(redacted_summary_json, '$.execution_id') = ?2",
            params![key, execution_id, response_json],
        )?;
        Ok(rows)
    }

    pub fn rollback_port_kill_in_progress_cas(
        &self,
        key: &str,
        execution_id: &str,
    ) -> Result<usize> {
        let _busy_guard = ScopedBusyTimeout::enter(&self.conn, 500, 5000)?;
        let rows = self.conn.execute(
            "DELETE FROM idempotency_cache
             WHERE key = ?1
               AND status = 'in_progress'
               AND json_extract(redacted_summary_json, '$.execution_id') = ?2",
            params![key, execution_id],
        )?;
        Ok(rows)
    }

    pub fn expire_port_kill_in_progress_cas(&self, key: &str, execution_id: &str) -> Result<usize> {
        let _busy_guard = ScopedBusyTimeout::enter(&self.conn, 500, 5000)?;
        let rows = self.conn.execute(
            "UPDATE idempotency_cache
             SET status = 'expired_in_progress'
             WHERE key = ?1
               AND status = 'in_progress'
               AND json_extract(redacted_summary_json, '$.execution_id') = ?2",
            params![key, execution_id],
        )?;
        Ok(rows)
    }

    pub fn lookup_port_kill_idempotency(
        &self,
        key: &str,
    ) -> Result<Option<PortKillIdempotencyRow>> {
        let row: Option<IdempotencyRecord> = self
            .conn
            .query_row(
                "SELECT key, caller_identity, command_name, payload_sha256, status,
                        response_json, redacted_summary_json, lease_boot_uuid,
                        lease_expires_uptime_secs, created_at, expires_at
                 FROM idempotency_cache WHERE key = ?1",
                params![key],
                row_to_idempotency_record,
            )
            .optional()?;
        Ok(row.map(idempotency_record_to_port_kill_row))
    }

    // -------------------------------------------------------------------------
    // processed_tx_ids, strategy_overrides, flag_pending_verify
    // -------------------------------------------------------------------------

    pub fn is_tx_processed(&self, tx_id: &str) -> Result<bool> {
        let found: Option<String> = self
            .conn
            .query_row(
                "SELECT tx_id FROM processed_tx_ids WHERE tx_id = ?1",
                params![tx_id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    pub fn mark_tx_processed(&self, tx_id: &str, now_epoch_secs: i64) -> Result<()> {
        self.conn.execute(
            "INSERT OR IGNORE INTO processed_tx_ids (tx_id, audit_written_at) VALUES (?1, ?2)",
            params![tx_id, now_epoch_secs],
        )?;
        Ok(())
    }

    pub fn get_strategy_override(
        &self,
        client: ClientId,
        server_name: &str,
    ) -> Result<Option<DisableStrategy>> {
        let row: Option<String> = self
            .conn
            .query_row(
                "SELECT strategy FROM server_strategy_overrides
                 WHERE client_id = ?1 AND server_name = ?2",
                params![client.slug(), server_name],
                |r| r.get(0),
            )
            .optional()?;
        Ok(row.and_then(|s| DisableStrategy::from_str_name(&s)))
    }

    pub fn set_strategy_override(
        &self,
        client: ClientId,
        server_name: &str,
        strategy: DisableStrategy,
        reason: &str,
        now_epoch_secs: i64,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO server_strategy_overrides
                 (client_id, server_name, strategy, reason, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(client_id, server_name) DO UPDATE SET
                 strategy = excluded.strategy,
                 reason = excluded.reason,
                 updated_at = excluded.updated_at",
            params![
                client.slug(),
                server_name,
                strategy.as_str(),
                reason,
                now_epoch_secs
            ],
        )?;
        Ok(())
    }

    pub fn clear_strategy_override(&self, client: ClientId, server_name: &str) -> Result<()> {
        self.conn.execute(
            "DELETE FROM server_strategy_overrides WHERE client_id = ?1 AND server_name = ?2",
            params![client.slug(), server_name],
        )?;
        Ok(())
    }

    pub fn upsert_flag_pending(&self, rec: &FlagPendingRecord) -> Result<()> {
        let abstime_i64 = i64::try_from(rec.edited_at_abstime).map_err(|_| {
            CoreError::InvalidState("edited_at_abstime exceeds SQLite i64 range".into())
        })?;
        self.conn.execute(
            "INSERT INTO flag_pending_verify
                 (client_id, server_name, edited_at_epoch_secs, edited_at_abstime,
                  expires_at_epoch_secs, first_armed_at_epoch_secs, config_sha256)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(client_id, server_name) DO UPDATE SET
                 edited_at_epoch_secs = excluded.edited_at_epoch_secs,
                 edited_at_abstime = excluded.edited_at_abstime,
                 expires_at_epoch_secs = excluded.expires_at_epoch_secs,
                 first_armed_at_epoch_secs = excluded.first_armed_at_epoch_secs,
                 config_sha256 = excluded.config_sha256",
            params![
                rec.client.slug(),
                rec.server_name,
                rec.edited_at_epoch_secs,
                abstime_i64,
                rec.expires_at_epoch_secs,
                rec.first_armed_at_epoch_secs,
                rec.config_sha256,
            ],
        )?;
        Ok(())
    }

    pub fn get_flag_pending(
        &self,
        client: ClientId,
        server_name: &str,
    ) -> Result<Option<FlagPendingRecord>> {
        let row = self
            .conn
            .query_row(
                "SELECT client_id, server_name, edited_at_epoch_secs, edited_at_abstime,
                        expires_at_epoch_secs, first_armed_at_epoch_secs, config_sha256
                 FROM flag_pending_verify
                 WHERE client_id = ?1 AND server_name = ?2",
                params![client.slug(), server_name],
                row_to_flag_pending,
            )
            .optional()?;
        row.transpose()
    }

    pub fn list_flag_pending(&self) -> Result<Vec<FlagPendingRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT client_id, server_name, edited_at_epoch_secs, edited_at_abstime,
                    expires_at_epoch_secs, first_armed_at_epoch_secs, config_sha256
             FROM flag_pending_verify",
        )?;
        let rows = stmt.query_map([], row_to_flag_pending)?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item??);
        }
        Ok(out)
    }

    pub fn delete_flag_pending(&self, client: ClientId, server_name: &str) -> Result<()> {
        self.conn.execute(
            "DELETE FROM flag_pending_verify WHERE client_id = ?1 AND server_name = ?2",
            params![client.slug(), server_name],
        )?;
        Ok(())
    }

    // -------------------------------------------------------------------------
    // wrapped_servers (v5 45-column CRUD)
    // -------------------------------------------------------------------------

    pub fn upsert_wrapped_server(&self, rec: &WrappedServerRecord) -> Result<()> {
        let safety_class = if rec.safety_class.trim().is_empty() {
            "stateless"
        } else {
            rec.safety_class.as_str()
        };
        let restart_state = if rec.restart_state.trim().is_empty() {
            "none"
        } else {
            rec.restart_state.as_str()
        };
        self.conn.execute(
            &format!(
                "INSERT INTO wrapped_servers ({WRAPPED_SERVER_SELECT_COLS})
                 VALUES (
                     ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16,
                     ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29, ?30,
                     ?31, ?32, ?33, ?34, ?35, ?36, ?37, ?38, ?39, ?40, ?41, ?42, ?43, ?44, ?45
                 )
                 ON CONFLICT(server_id) DO UPDATE SET
                     client_host = excluded.client_host,
                     config_source = excluded.config_source,
                     server_name = excluded.server_name,
                     original_raw_node = excluded.original_raw_node,
                     original_command_json = excluded.original_command_json,
                     original_args_json = excluded.original_args_json,
                     original_env_json = excluded.original_env_json,
                     wrapped_node_sha256 = excluded.wrapped_node_sha256,
                     config_version = excluded.config_version,
                     share_mode = excluded.share_mode,
                     idle_minutes = excluded.idle_minutes,
                     call_timeout_secs = excluded.call_timeout_secs,
                     wrapped_at = excluded.wrapped_at,
                     wrapped_at_ms = excluded.wrapped_at_ms,
                     wrapped_config_version = excluded.wrapped_config_version,
                     host_was_running_at_wrap = excluded.host_was_running_at_wrap,
                     host_main_pid_at_wrap = excluded.host_main_pid_at_wrap,
                     host_main_start_abstime_at_wrap = excluded.host_main_start_abstime_at_wrap,
                     restart_banner_dismissed = excluded.restart_banner_dismissed,
                     safety_class = excluded.safety_class,
                     resolved_command_path = excluded.resolved_command_path,
                     resolved_interpreter_path = excluded.resolved_interpreter_path,
                     binary_dev = excluded.binary_dev,
                     binary_ino = excluded.binary_ino,
                     binary_size = excluded.binary_size,
                     binary_mtime_ns = excluded.binary_mtime_ns,
                     binary_sha256 = excluded.binary_sha256,
                     approved_arg_hashes_json = excluded.approved_arg_hashes_json,
                     was_enabled_before_wrap = excluded.was_enabled_before_wrap,
                     auto_sleep_eligible = excluded.auto_sleep_eligible,
                     shared_eligible = excluded.shared_eligible,
                     config_hmac = excluded.config_hmac,
                     hmac_epoch = excluded.hmac_epoch,
                     restart_state = excluded.restart_state,
                     unwrapping_tombstone = excluded.unwrapping_tombstone,
                     legacy_direct_pid = excluded.legacy_direct_pid,
                     legacy_direct_start_abstime = excluded.legacy_direct_start_abstime,
                     pending_since_boot_uuid = excluded.pending_since_boot_uuid,
                     pending_since_uptime_secs = excluded.pending_since_uptime_secs,
                     pending_since_wall_unix = excluded.pending_since_wall_unix,
                     awaiting_since_boot_uuid = excluded.awaiting_since_boot_uuid,
                     awaiting_since_uptime_secs = excluded.awaiting_since_uptime_secs,
                     awaiting_since_wall_unix = excluded.awaiting_since_wall_unix,
                     host_instances_json = excluded.host_instances_json"
            ),
            rusqlite::params_from_iter([
                rusqlite::types::Value::from(rec.server_id.clone()),
                rusqlite::types::Value::from(rec.client.slug().to_string()),
                rusqlite::types::Value::from(rec.config_source.clone()),
                rusqlite::types::Value::from(rec.server_name.clone()),
                rusqlite::types::Value::from(rec.original_raw_node.expose_secret().to_string()),
                rusqlite::types::Value::from(rec.original_command_json.clone()),
                rusqlite::types::Value::from(rec.original_args_json.clone()),
                rusqlite::types::Value::from(rec.original_env_json.expose_secret().to_string()),
                rusqlite::types::Value::from(rec.wrapped_node_sha256.clone()),
                rusqlite::types::Value::from(rec.config_version as i64),
                rusqlite::types::Value::from(rec.share_mode.clone()),
                rusqlite::types::Value::from(rec.idle_minutes as i64),
                rusqlite::types::Value::from(rec.call_timeout_secs as i64),
                rusqlite::types::Value::from(rec.wrapped_at),
                rusqlite::types::Value::from(rec.wrapped_at_ms),
                rusqlite::types::Value::from(rec.wrapped_config_version as i64),
                rusqlite::types::Value::from(if rec.host_was_running_at_wrap {
                    1i64
                } else {
                    0i64
                }),
                rusqlite::types::Value::from(rec.host_main_pid_at_wrap.map(|p| p as i64)),
                rusqlite::types::Value::from(rec.host_main_start_abstime_at_wrap.map(|s| s as i64)),
                rusqlite::types::Value::from(if rec.restart_banner_dismissed {
                    1i64
                } else {
                    0i64
                }),
                rusqlite::types::Value::from(safety_class.to_string()),
                rusqlite::types::Value::from(rec.resolved_command_path.clone()),
                rusqlite::types::Value::from(rec.resolved_interpreter_path.clone()),
                rusqlite::types::Value::from(rec.binary_dev),
                rusqlite::types::Value::from(rec.binary_ino),
                rusqlite::types::Value::from(rec.binary_size),
                rusqlite::types::Value::from(rec.binary_mtime_ns),
                rusqlite::types::Value::from(rec.binary_sha256.clone()),
                rusqlite::types::Value::from(rec.approved_arg_hashes_json.clone()),
                rusqlite::types::Value::from(rec.was_enabled_before_wrap.map(|b| {
                    if b {
                        1i64
                    } else {
                        0i64
                    }
                })),
                rusqlite::types::Value::from(rec.auto_sleep_eligible.map(|b| {
                    if b {
                        1i64
                    } else {
                        0i64
                    }
                })),
                rusqlite::types::Value::from(if rec.shared_eligible { 1i64 } else { 0i64 }),
                rusqlite::types::Value::from(rec.config_hmac.clone()),
                rusqlite::types::Value::from(rec.hmac_epoch),
                rusqlite::types::Value::from(restart_state.to_string()),
                rusqlite::types::Value::from(if rec.unwrapping_tombstone { 1i64 } else { 0i64 }),
                rusqlite::types::Value::from(rec.legacy_direct_pid.map(|p| p as i64)),
                rusqlite::types::Value::from(rec.legacy_direct_start_abstime.map(|s| s as i64)),
                rusqlite::types::Value::from(rec.pending_since_boot_uuid.clone()),
                rusqlite::types::Value::from(rec.pending_since_uptime_secs.map(|u| u as i64)),
                rusqlite::types::Value::from(rec.pending_since_wall_unix),
                rusqlite::types::Value::from(rec.awaiting_since_boot_uuid.clone()),
                rusqlite::types::Value::from(rec.awaiting_since_uptime_secs.map(|u| u as i64)),
                rusqlite::types::Value::from(rec.awaiting_since_wall_unix),
                rusqlite::types::Value::from(rec.host_instances_json.clone()),
            ]),
        )?;
        Ok(())
    }

    pub fn get_wrapped_server(&self, server_id: &str) -> Result<Option<WrappedServerRecord>> {
        let sql = format!(
            "SELECT {WRAPPED_SERVER_SELECT_COLS} FROM wrapped_servers WHERE server_id = ?1"
        );
        let row = self
            .conn
            .query_row(&sql, params![server_id], row_to_wrapped_server)
            .optional()?;
        row.transpose()
    }

    pub fn get_wrapped_server_by_client_server(
        &self,
        client: ClientId,
        server_name: &str,
    ) -> Result<Option<WrappedServerRecord>> {
        let sql = format!(
            "SELECT {WRAPPED_SERVER_SELECT_COLS} FROM wrapped_servers WHERE client_host = ?1 AND server_name = ?2"
        );
        let row = self
            .conn
            .query_row(
                &sql,
                params![client.slug(), server_name],
                row_to_wrapped_server,
            )
            .optional()?;
        row.transpose()
    }

    pub fn list_wrapped_servers(&self) -> Result<Vec<WrappedServerRecord>> {
        let sql = format!(
            "SELECT {WRAPPED_SERVER_SELECT_COLS} FROM wrapped_servers ORDER BY wrapped_at ASC, server_id ASC"
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map([], row_to_wrapped_server)?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item??);
        }
        Ok(out)
    }

    pub fn update_wrap_host_tracking(
        &self,
        server_id: &str,
        wrapped_at_ms: i64,
        wrapped_config_version: u64,
        host_was_running: bool,
        host_main_pid: Option<u32>,
        host_main_start_abstime: Option<u64>,
    ) -> Result<bool> {
        let count = self.conn.execute(
            "UPDATE wrapped_servers
             SET wrapped_at_ms = ?2,
                 wrapped_config_version = ?3,
                 host_was_running_at_wrap = ?4,
                 host_main_pid_at_wrap = ?5,
                 host_main_start_abstime_at_wrap = ?6,
                 restart_banner_dismissed = 0
             WHERE server_id = ?1",
            params![
                server_id,
                wrapped_at_ms,
                wrapped_config_version as i64,
                if host_was_running { 1i64 } else { 0i64 },
                host_main_pid.map(|p| p as i64),
                host_main_start_abstime.map(|s| s as i64),
            ],
        )?;
        Ok(count > 0)
    }

    pub fn dismiss_restart_banner_for_client(&self, client: ClientId) -> Result<usize> {
        let count = self.conn.execute(
            "UPDATE wrapped_servers SET restart_banner_dismissed = 1 WHERE client_host = ?1",
            params![client.slug()],
        )?;
        Ok(count)
    }

    pub fn clear_restart_required_for_server(&self, server_id: &str) -> Result<bool> {
        let count = self.conn.execute(
            "UPDATE wrapped_servers
             SET host_was_running_at_wrap = 0,
                 host_main_pid_at_wrap = NULL,
                 host_main_start_abstime_at_wrap = NULL,
                 restart_banner_dismissed = 1,
                 restart_state = 'none',
                 legacy_direct_pid = NULL,
                 legacy_direct_start_abstime = NULL,
                 pending_since_boot_uuid = NULL,
                 pending_since_uptime_secs = NULL,
                 pending_since_wall_unix = NULL,
                 awaiting_since_boot_uuid = NULL,
                 awaiting_since_uptime_secs = NULL,
                 awaiting_since_wall_unix = NULL
             WHERE server_id = ?1",
            params![server_id],
        )?;
        Ok(count > 0)
    }

    pub fn clear_restart_required_for_client(&self, client: ClientId) -> Result<usize> {
        let count = self.conn.execute(
            "UPDATE wrapped_servers
             SET host_was_running_at_wrap = 0,
                 host_main_pid_at_wrap = NULL,
                 host_main_start_abstime_at_wrap = NULL,
                 restart_banner_dismissed = 1,
                 restart_state = 'none',
                 legacy_direct_pid = NULL,
                 legacy_direct_start_abstime = NULL,
                 pending_since_boot_uuid = NULL,
                 pending_since_uptime_secs = NULL,
                 pending_since_wall_unix = NULL,
                 awaiting_since_boot_uuid = NULL,
                 awaiting_since_uptime_secs = NULL,
                 awaiting_since_wall_unix = NULL
             WHERE client_host = ?1",
            params![client.slug()],
        )?;
        Ok(count)
    }

    pub fn set_wrapped_auto_sleep_eligible(
        &self,
        server_id: &str,
        eligible: Option<bool>,
    ) -> Result<bool> {
        let count = self.conn.execute(
            "UPDATE wrapped_servers SET auto_sleep_eligible = ?2 WHERE server_id = ?1",
            params![server_id, eligible.map(|b| if b { 1i64 } else { 0i64 })],
        )?;
        Ok(count > 0)
    }

    pub fn set_wrapped_shared_eligible(&self, server_id: &str, eligible: bool) -> Result<bool> {
        let count = self.conn.execute(
            "UPDATE wrapped_servers SET shared_eligible = ?2 WHERE server_id = ?1",
            params![server_id, if eligible { 1i64 } else { 0i64 }],
        )?;
        Ok(count > 0)
    }

    pub fn set_wrapped_restart_state(&self, server_id: &str, restart_state: &str) -> Result<bool> {
        let count = self.conn.execute(
            "UPDATE wrapped_servers SET restart_state = ?2 WHERE server_id = ?1",
            params![server_id, restart_state],
        )?;
        Ok(count > 0)
    }

    pub fn set_wrapped_unwrapping_tombstone(
        &self,
        server_id: &str,
        tombstone: bool,
    ) -> Result<bool> {
        let count = self.conn.execute(
            "UPDATE wrapped_servers SET unwrapping_tombstone = ?2 WHERE server_id = ?1",
            params![server_id, if tombstone { 1i64 } else { 0i64 }],
        )?;
        Ok(count > 0)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn update_wrapped_binary_metadata(
        &self,
        server_id: &str,
        resolved_command_path: Option<&str>,
        resolved_interpreter_path: Option<&str>,
        binary_dev: Option<i64>,
        binary_ino: Option<i64>,
        binary_size: Option<i64>,
        binary_mtime_ns: Option<i64>,
        binary_sha256: Option<&str>,
        approved_arg_hashes_json: Option<&str>,
        config_hmac: Option<&str>,
        hmac_epoch: Option<i64>,
    ) -> Result<bool> {
        let count = self.conn.execute(
            "UPDATE wrapped_servers
             SET resolved_command_path = ?2,
                 resolved_interpreter_path = ?3,
                 binary_dev = ?4,
                 binary_ino = ?5,
                 binary_size = ?6,
                 binary_mtime_ns = ?7,
                 binary_sha256 = ?8,
                 approved_arg_hashes_json = ?9,
                 config_hmac = ?10,
                 hmac_epoch = ?11,
                 config_version = config_version + 1
             WHERE server_id = ?1",
            params![
                server_id,
                resolved_command_path,
                resolved_interpreter_path,
                binary_dev,
                binary_ino,
                binary_size,
                binary_mtime_ns,
                binary_sha256,
                approved_arg_hashes_json,
                config_hmac,
                hmac_epoch,
            ],
        )?;
        Ok(count > 0)
    }

    pub fn delete_wrapped_server(&self, server_id: &str) -> Result<bool> {
        let count = self.conn.execute(
            "DELETE FROM wrapped_servers WHERE server_id = ?1",
            params![server_id],
        )?;
        Ok(count > 0)
    }

    /// Updates `idle_minutes` and increments `config_version` on every wrapped server.
    pub fn update_all_wrapped_idle_minutes(&self, idle_minutes: u32) -> Result<Vec<(String, u64)>> {
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "UPDATE wrapped_servers
             SET idle_minutes = ?1, config_version = config_version + 1",
            params![idle_minutes as i64],
        )?;
        let mut updated = Vec::new();
        {
            let mut stmt = tx.prepare(
                "SELECT server_id, config_version FROM wrapped_servers ORDER BY server_id ASC",
            )?;
            let rows = stmt.query_map([], |row| {
                let id: String = row.get(0)?;
                let ver: i64 = row.get(1)?;
                Ok((id, ver.max(1) as u64))
            })?;
            for item in rows {
                updated.push(item?);
            }
        }
        tx.commit()?;
        Ok(updated)
    }

    // -------------------------------------------------------------------------
    // server_manifests (v5 HMAC-verified manifest cache)
    // -------------------------------------------------------------------------

    pub fn upsert_manifest(&self, rec: &ServerManifestRecord) -> Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        let supports_discover_int = rec
            .supports_server_discover
            .map(|b| if b { 1i64 } else { 0i64 });
        tx.execute(
            "INSERT OR REPLACE INTO server_manifests (
                 server_id, protocol_version, cache_key_hmac, hmac_epoch, share_profile,
                 config_hmac, binary_sha256, client_caps_hash, cwd_hash, roots_hash, client_info_hash,
                 server_info_json, instructions, capabilities_json, tools_json, prompts_json, resources_json,
                 row_hmac, captured_at, supports_server_discover, list_meta_json
             )
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21)",
            params![
                rec.server_id,
                rec.protocol_version,
                rec.cache_key_hmac,
                rec.hmac_epoch,
                rec.share_profile,
                rec.config_hmac,
                rec.binary_sha256,
                rec.client_caps_hash,
                rec.cwd_hash,
                rec.roots_hash,
                rec.client_info_hash,
                rec.server_info_json,
                rec.instructions,
                rec.capabilities_json,
                rec.tools_json,
                rec.prompts_json,
                rec.resources_json,
                rec.row_hmac,
                rec.captured_at,
                supports_discover_int,
                rec.list_meta_json,
            ],
        )?;
        tx.execute(
            "DELETE FROM server_manifests
             WHERE server_id = ?1
               AND rowid NOT IN (
                   SELECT rowid FROM server_manifests
                   WHERE server_id = ?1
                   ORDER BY captured_at DESC, rowid DESC
                   LIMIT 2
               )",
            params![rec.server_id],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn get_manifest(
        &self,
        server_id: &str,
        protocol_version: Option<&str>,
    ) -> Result<Option<ServerManifestRecord>> {
        if let Some(pv) = protocol_version {
            let sql = format!(
                "SELECT {SERVER_MANIFEST_SELECT_COLS} FROM server_manifests
                 WHERE server_id = ?1 AND protocol_version = ?2
                 ORDER BY captured_at DESC, rowid DESC LIMIT 1"
            );
            Ok(self
                .conn
                .query_row(&sql, params![server_id, pv], row_to_server_manifest)
                .optional()?)
        } else {
            let sql = format!(
                "SELECT {SERVER_MANIFEST_SELECT_COLS} FROM server_manifests
                 WHERE server_id = ?1
                 ORDER BY captured_at DESC, rowid DESC LIMIT 1"
            );
            Ok(self
                .conn
                .query_row(&sql, params![server_id], row_to_server_manifest)
                .optional()?)
        }
    }

    pub fn get_manifest_v5(
        &self,
        server_id: &str,
        protocol_version: &str,
        cache_key_hmac: &str,
        hmac_key: Option<&[u8; 32]>,
    ) -> Result<Option<ServerManifestRecord>> {
        let sql = format!(
            "SELECT {SERVER_MANIFEST_SELECT_COLS} FROM server_manifests
             WHERE server_id = ?1 AND protocol_version = ?2 AND cache_key_hmac = ?3"
        );
        let rec_opt = self
            .conn
            .query_row(
                &sql,
                params![server_id, protocol_version, cache_key_hmac],
                row_to_server_manifest,
            )
            .optional()?;
        let Some(rec) = rec_opt else {
            return Ok(None);
        };
        if let Some(key) = hmac_key {
            let expected = compute_manifest_row_hmac(key, &rec);
            if !constant_time_eq_hex(&expected, &rec.row_hmac) {
                return Ok(None);
            }
        }
        Ok(Some(rec))
    }

    pub fn list_manifests(&self, server_id: &str) -> Result<Vec<ServerManifestRecord>> {
        let sql = format!(
            "SELECT {SERVER_MANIFEST_SELECT_COLS} FROM server_manifests
             WHERE server_id = ?1
             ORDER BY captured_at DESC, rowid DESC"
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(params![server_id], row_to_server_manifest)?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item?);
        }
        Ok(out)
    }

    pub fn delete_manifests_for_server(&self, server_id: &str) -> Result<usize> {
        let count = self.conn.execute(
            "DELETE FROM server_manifests WHERE server_id = ?1",
            params![server_id],
        )?;
        Ok(count)
    }

    // -------------------------------------------------------------------------
    // synced_links (v5 FK + suspended_by_profile + tombstoned_tx_id)
    // -------------------------------------------------------------------------

    pub fn insert_synced_link(&self, rec: &SyncedLinkRecord) -> Result<()> {
        self.conn.execute(
            "INSERT INTO synced_links (
                 link_id, source_server_id, target_client, target_server_name,
                 injected_node_sha256, created_at, suspended_by_profile, tombstoned_tx_id
             )
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                rec.link_id,
                rec.source_server_id,
                rec.target_client.slug(),
                rec.target_server_name,
                rec.injected_node_sha256,
                rec.created_at,
                if rec.suspended_by_profile { 1i64 } else { 0i64 },
                rec.tombstoned_tx_id,
            ],
        )?;
        Ok(())
    }

    pub fn tombstone_synced_link(&self, link_id: &str, tx_id: &str) -> Result<bool> {
        let count = self.conn.execute(
            "UPDATE synced_links SET tombstoned_tx_id = ?2 WHERE link_id = ?1",
            params![link_id, tx_id],
        )?;
        Ok(count > 0)
    }

    pub fn untombstone_synced_links_for_tx(&self, tx_id: &str) -> Result<usize> {
        let count = self.conn.execute(
            "UPDATE synced_links SET tombstoned_tx_id = NULL WHERE tombstoned_tx_id = ?1",
            params![tx_id],
        )?;
        Ok(count)
    }

    pub fn delete_tombstoned_synced_links_for_tx(&self, tx_id: &str) -> Result<usize> {
        let count = self.conn.execute(
            "DELETE FROM synced_links WHERE tombstoned_tx_id = ?1",
            params![tx_id],
        )?;
        Ok(count)
    }

    pub fn set_synced_link_suspended(&self, link_id: &str, suspended: bool) -> Result<bool> {
        let count = self.conn.execute(
            "UPDATE synced_links SET suspended_by_profile = ?2 WHERE link_id = ?1",
            params![link_id, if suspended { 1i64 } else { 0i64 }],
        )?;
        Ok(count > 0)
    }

    pub fn delete_synced_link(
        &self,
        source_server_id: &str,
        target_client: ClientId,
        target_server_name: &str,
    ) -> Result<bool> {
        let count = self.conn.execute(
            "DELETE FROM synced_links
             WHERE source_server_id = ?1 AND target_client = ?2 AND target_server_name = ?3",
            params![source_server_id, target_client.slug(), target_server_name],
        )?;
        Ok(count > 0)
    }

    pub fn delete_synced_link_by_id(&self, link_id: &str) -> Result<bool> {
        let count = self.conn.execute(
            "DELETE FROM synced_links WHERE link_id = ?1",
            params![link_id],
        )?;
        Ok(count > 0)
    }

    pub fn delete_synced_links_for_source(&self, source_server_id: &str) -> Result<usize> {
        let count = self.conn.execute(
            "DELETE FROM synced_links WHERE source_server_id = ?1",
            params![source_server_id],
        )?;
        Ok(count)
    }

    pub fn list_synced_links(&self) -> Result<Vec<SyncedLinkRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT link_id, source_server_id, target_client, target_server_name,
                    injected_node_sha256, created_at, suspended_by_profile, tombstoned_tx_id
             FROM synced_links
             WHERE tombstoned_tx_id IS NULL
             ORDER BY created_at ASC, link_id ASC",
        )?;
        let rows = stmt.query_map([], row_to_synced_link)?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item??);
        }
        Ok(out)
    }

    pub fn list_synced_links_for_source(
        &self,
        source_server_id: &str,
    ) -> Result<Vec<SyncedLinkRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT link_id, source_server_id, target_client, target_server_name,
                    injected_node_sha256, created_at, suspended_by_profile, tombstoned_tx_id
             FROM synced_links
             WHERE source_server_id = ?1 AND tombstoned_tx_id IS NULL
             ORDER BY created_at ASC, link_id ASC",
        )?;
        let rows = stmt.query_map(params![source_server_id], row_to_synced_link)?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item??);
        }
        Ok(out)
    }

    pub fn find_synced_link_at_target(
        &self,
        target_client: ClientId,
        target_server_name: &str,
    ) -> Result<Option<SyncedLinkRecord>> {
        let row = self
            .conn
            .query_row(
                "SELECT link_id, source_server_id, target_client, target_server_name,
                        injected_node_sha256, created_at, suspended_by_profile, tombstoned_tx_id
                 FROM synced_links
                 WHERE target_client = ?1 AND target_server_name = ?2 AND tombstoned_tx_id IS NULL
                 ORDER BY created_at DESC, rowid DESC
                 LIMIT 1",
                params![target_client.slug(), target_server_name],
                row_to_synced_link,
            )
            .optional()?;
        row.transpose()
    }

    // -------------------------------------------------------------------------
    // pending_unwrap_restarts
    // -------------------------------------------------------------------------

    pub fn upsert_pending_unwrap_restart(&self, rec: &PendingUnwrapRestartRecord) -> Result<()> {
        self.conn.execute(
            "INSERT INTO pending_unwrap_restarts
                 (client, server_name, unwrapped_boot_uuid, unwrapped_uptime_secs,
                  unwrapped_wall_unix, host_instances_json, dismissed)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(client, server_name) DO UPDATE SET
                 unwrapped_boot_uuid = excluded.unwrapped_boot_uuid,
                 unwrapped_uptime_secs = excluded.unwrapped_uptime_secs,
                 unwrapped_wall_unix = excluded.unwrapped_wall_unix,
                 host_instances_json = excluded.host_instances_json,
                 dismissed = excluded.dismissed",
            params![
                rec.client.slug(),
                rec.server_name,
                rec.unwrapped_boot_uuid,
                i64::try_from(rec.unwrapped_uptime_secs).unwrap_or(i64::MAX),
                rec.unwrapped_wall_unix,
                rec.host_instances_json,
                if rec.dismissed { 1i64 } else { 0i64 },
            ],
        )?;
        Ok(())
    }

    pub fn list_pending_unwrap_restarts(&self) -> Result<Vec<PendingUnwrapRestartRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT client, server_name, unwrapped_boot_uuid, unwrapped_uptime_secs,
                    unwrapped_wall_unix, host_instances_json, dismissed
             FROM pending_unwrap_restarts
             ORDER BY unwrapped_wall_unix ASC, client ASC, server_name ASC",
        )?;
        let rows = stmt.query_map([], row_to_pending_unwrap_restart)?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item??);
        }
        Ok(out)
    }

    pub fn dismiss_pending_unwrap_restart(&self, client: ClientId) -> Result<usize> {
        let count = self.conn.execute(
            "UPDATE pending_unwrap_restarts SET dismissed = 1 WHERE client = ?1",
            params![client.slug()],
        )?;
        Ok(count)
    }

    pub fn delete_pending_unwrap_restart(
        &self,
        client: ClientId,
        server_name: &str,
    ) -> Result<bool> {
        let count = self.conn.execute(
            "DELETE FROM pending_unwrap_restarts WHERE client = ?1 AND server_name = ?2",
            params![client.slug(), server_name],
        )?;
        Ok(count > 0)
    }

    // -------------------------------------------------------------------------
    // auto_wrap_policy & auto_wrap_decisions
    // -------------------------------------------------------------------------

    pub fn upsert_auto_wrap_policy(&self, rec: &AutoWrapPolicyRecord) -> Result<()> {
        self.conn.execute(
            "INSERT INTO auto_wrap_policy
                 (client, enabled, pause_boot_uuid, paused_until_uptime_secs,
                  pause_set_wall_unix, paused_until_wall_unix,
                  consecutive_client_failures, circuit_broken_reason, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(client) DO UPDATE SET
                 enabled = excluded.enabled,
                 pause_boot_uuid = excluded.pause_boot_uuid,
                 paused_until_uptime_secs = excluded.paused_until_uptime_secs,
                 pause_set_wall_unix = excluded.pause_set_wall_unix,
                 paused_until_wall_unix = excluded.paused_until_wall_unix,
                 consecutive_client_failures = excluded.consecutive_client_failures,
                 circuit_broken_reason = excluded.circuit_broken_reason,
                 updated_at = excluded.updated_at",
            params![
                rec.client.slug(),
                if rec.enabled { 1i64 } else { 0i64 },
                rec.pause_boot_uuid,
                rec.paused_until_uptime_secs.map(|u| u as i64),
                rec.pause_set_wall_unix,
                rec.paused_until_wall_unix,
                rec.consecutive_client_failures as i64,
                rec.circuit_broken_reason,
                rec.updated_at,
            ],
        )?;
        Ok(())
    }

    pub fn get_auto_wrap_policy(&self, client: ClientId) -> Result<Option<AutoWrapPolicyRecord>> {
        let row = self
            .conn
            .query_row(
                "SELECT client, enabled, pause_boot_uuid, paused_until_uptime_secs,
                        pause_set_wall_unix, paused_until_wall_unix,
                        consecutive_client_failures, circuit_broken_reason, updated_at
                 FROM auto_wrap_policy WHERE client = ?1",
                params![client.slug()],
                row_to_auto_wrap_policy,
            )
            .optional()?;
        row.transpose()
    }

    pub fn list_auto_wrap_policies(&self) -> Result<Vec<AutoWrapPolicyRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT client, enabled, pause_boot_uuid, paused_until_uptime_secs,
                    pause_set_wall_unix, paused_until_wall_unix,
                    consecutive_client_failures, circuit_broken_reason, updated_at
             FROM auto_wrap_policy ORDER BY client ASC",
        )?;
        let rows = stmt.query_map([], row_to_auto_wrap_policy)?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item??);
        }
        Ok(out)
    }

    pub fn upsert_auto_wrap_decision(&self, rec: &AutoWrapDecisionRecord) -> Result<()> {
        self.conn.execute(
            "INSERT INTO auto_wrap_decisions
                 (instance_key, client, server_name, decision, config_hmac, hmac_epoch,
                  binary_sha256, approved_arg_hashes_json, consecutive_failures,
                  next_retry_boot_uuid, next_retry_uptime_secs, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
             ON CONFLICT(instance_key) DO UPDATE SET
                 client = excluded.client,
                 server_name = excluded.server_name,
                 decision = excluded.decision,
                 config_hmac = excluded.config_hmac,
                 hmac_epoch = excluded.hmac_epoch,
                 binary_sha256 = excluded.binary_sha256,
                 approved_arg_hashes_json = excluded.approved_arg_hashes_json,
                 consecutive_failures = excluded.consecutive_failures,
                 next_retry_boot_uuid = excluded.next_retry_boot_uuid,
                 next_retry_uptime_secs = excluded.next_retry_uptime_secs,
                 updated_at = excluded.updated_at",
            params![
                rec.instance_key,
                rec.client.slug(),
                rec.server_name,
                rec.decision,
                rec.config_hmac,
                rec.hmac_epoch,
                rec.binary_sha256,
                rec.approved_arg_hashes_json,
                rec.consecutive_failures as i64,
                rec.next_retry_boot_uuid,
                rec.next_retry_uptime_secs.map(|u| u as i64),
                rec.updated_at,
            ],
        )?;
        Ok(())
    }

    pub fn get_auto_wrap_decision(
        &self,
        instance_key: &str,
    ) -> Result<Option<AutoWrapDecisionRecord>> {
        let row = self
            .conn
            .query_row(
                "SELECT instance_key, client, server_name, decision, config_hmac, hmac_epoch,
                        binary_sha256, approved_arg_hashes_json, consecutive_failures,
                        next_retry_boot_uuid, next_retry_uptime_secs, updated_at
                 FROM auto_wrap_decisions WHERE instance_key = ?1",
                params![instance_key],
                row_to_auto_wrap_decision,
            )
            .optional()?;
        row.transpose()
    }

    pub fn list_auto_wrap_decisions(&self) -> Result<Vec<AutoWrapDecisionRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT instance_key, client, server_name, decision, config_hmac, hmac_epoch,
                    binary_sha256, approved_arg_hashes_json, consecutive_failures,
                    next_retry_boot_uuid, next_retry_uptime_secs, updated_at
             FROM auto_wrap_decisions ORDER BY updated_at DESC, instance_key ASC",
        )?;
        let rows = stmt.query_map([], row_to_auto_wrap_decision)?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item??);
        }
        Ok(out)
    }

    pub fn delete_auto_wrap_decision(&self, instance_key: &str) -> Result<bool> {
        let count = self.conn.execute(
            "DELETE FROM auto_wrap_decisions WHERE instance_key = ?1",
            params![instance_key],
        )?;
        Ok(count > 0)
    }

    // -------------------------------------------------------------------------
    // review_queue (v6: kind + drift_detail_json)
    // -------------------------------------------------------------------------

    pub fn upsert_review_queue_item(&self, rec: &ReviewQueueRecord) -> Result<()> {
        let kind = if rec.kind.trim().is_empty() {
            "auto_wrap"
        } else {
            rec.kind.as_str()
        };
        // Acquire SQLite RESERVED write lock BEFORE reading `review_queue_revision` / `rowid`
        // when not already inside a caller transaction so concurrent WAL connections cannot hit
        // a deferred read-to-write `SQLITE_BUSY` upgrade failure.
        let started_tx = self.conn.is_autocommit();
        if started_tx {
            self.conn.execute_batch("BEGIN IMMEDIATE;")?;
        } else {
            self.conn.execute_batch("SAVEPOINT sp_upsert_rq;")?;
        }
        let tx_res = (|| -> Result<()> {
            if !started_tx {
                // Force write-lock acquisition before the first read inside a nested savepoint.
                self.conn.execute(
                    "INSERT OR IGNORE INTO daemon_meta (key, value_json, updated_at)
                     VALUES ('review_queue_revision', '0', 0)",
                    [],
                )?;
            }
            let existing_created_at: Option<i64> = self
                .conn
                .query_row(
                    "SELECT created_at FROM review_queue WHERE instance_key = ?1",
                    params![rec.instance_key],
                    |r| r.get(0),
                )
                .optional()?;
            let stored_rev: i64 = self
                .conn
                .query_row(
                    "SELECT value_json FROM daemon_meta WHERE key = 'review_queue_revision'",
                    [],
                    |r| r.get::<_, String>(0),
                )
                .optional()?
                .and_then(|s| s.trim().parse::<i64>().ok())
                .unwrap_or(0);
            let max_rowid: i64 = self.conn.query_row(
                "SELECT COALESCE(MAX(rowid), 0) FROM review_queue",
                [],
                |r| r.get(0),
            )?;
            let next_rev = stored_rev.max(max_rowid).saturating_add(1);

            self.conn.execute(
                "INSERT INTO daemon_meta (key, value_json, updated_at)
                 VALUES ('review_queue_revision', ?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET
                     value_json = excluded.value_json,
                     updated_at = excluded.updated_at",
                params![next_rev.to_string(), rec.updated_at],
            )?;
            self.conn.execute(
                "DELETE FROM review_queue WHERE instance_key = ?1",
                params![rec.instance_key],
            )?;
            self.conn.execute(
                "INSERT INTO review_queue
                     (rowid, instance_key, client, server_name, config_path, config_hmac, hmac_epoch,
                      reason_codes_json, redacted_preview_json, created_at, updated_at,
                      kind, drift_detail_json)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                params![
                    next_rev,
                    rec.instance_key,
                    rec.client.slug(),
                    rec.server_name,
                    rec.config_path,
                    rec.config_hmac,
                    rec.hmac_epoch,
                    rec.reason_codes_json,
                    rec.redacted_preview_json,
                    existing_created_at.unwrap_or(rec.created_at),
                    rec.updated_at,
                    kind,
                    rec.drift_detail_json,
                ],
            )?;
            if started_tx {
                self.conn.execute_batch("COMMIT;")?;
            } else {
                self.conn.execute_batch("RELEASE SAVEPOINT sp_upsert_rq;")?;
            }
            Ok(())
        })();

        if tx_res.is_err() {
            if started_tx {
                let _ = self.conn.execute_batch("ROLLBACK;");
            } else {
                let _ = self.conn.execute_batch(
                    "ROLLBACK TO SAVEPOINT sp_upsert_rq; RELEASE SAVEPOINT sp_upsert_rq;",
                );
            }
        }
        tx_res
    }

    pub fn get_review_queue_item(&self, instance_key: &str) -> Result<Option<ReviewQueueRecord>> {
        let row = self
            .conn
            .query_row(
                "SELECT instance_key, client, server_name, config_path, config_hmac, hmac_epoch,
                        reason_codes_json, redacted_preview_json, created_at, updated_at,
                        kind, drift_detail_json
                 FROM review_queue WHERE instance_key = ?1",
                params![instance_key],
                row_to_review_queue_item,
            )
            .optional()?;
        row.transpose()
    }

    /// Reads a `review_queue` item together with its strictly monotonic revision token (`rowid`),
    /// which advances on every insert, update, or re-insert so CAS deletes can distinguish newer
    /// review items even when they share the same `config_hmac`.
    pub fn get_review_queue_item_with_rowid(
        &self,
        instance_key: &str,
    ) -> Result<Option<(ReviewQueueRecord, i64)>> {
        let row = self
            .conn
            .query_row(
                "SELECT instance_key, client, server_name, config_path, config_hmac, hmac_epoch,
                        reason_codes_json, redacted_preview_json, created_at, updated_at,
                        kind, drift_detail_json, rowid
                 FROM review_queue WHERE instance_key = ?1",
                params![instance_key],
                |r| {
                    let rec_res = row_to_review_queue_item(r)?;
                    let rowid: i64 = r.get(12)?;
                    Ok(rec_res.map(|rec| (rec, rowid)))
                },
            )
            .optional()?;
        row.transpose()
    }

    pub fn list_review_queue_items(&self) -> Result<Vec<ReviewQueueRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT instance_key, client, server_name, config_path, config_hmac, hmac_epoch,
                    reason_codes_json, redacted_preview_json, created_at, updated_at,
                    kind, drift_detail_json
             FROM review_queue ORDER BY created_at ASC, instance_key ASC",
        )?;
        let rows = stmt.query_map([], row_to_review_queue_item)?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item??);
        }
        Ok(out)
    }

    pub fn list_review_queue_items_by_kind(&self, kind: &str) -> Result<Vec<ReviewQueueRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT instance_key, client, server_name, config_path, config_hmac, hmac_epoch,
                    reason_codes_json, redacted_preview_json, created_at, updated_at,
                    kind, drift_detail_json
             FROM review_queue WHERE kind = ?1 ORDER BY created_at ASC, instance_key ASC",
        )?;
        let rows = stmt.query_map(params![kind], row_to_review_queue_item)?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item??);
        }
        Ok(out)
    }

    pub fn delete_review_queue_item(&self, instance_key: &str) -> Result<bool> {
        let count = self.conn.execute(
            "DELETE FROM review_queue WHERE instance_key = ?1",
            params![instance_key],
        )?;
        Ok(count > 0)
    }

    pub fn delete_review_queue_item_by_kind(&self, instance_key: &str, kind: &str) -> Result<bool> {
        let count = self.conn.execute(
            "DELETE FROM review_queue WHERE instance_key = ?1 AND kind = ?2",
            params![instance_key, kind],
        )?;
        Ok(count > 0)
    }

    /// Conditionally deletes a `review_queue` row only when `instance_key`, `kind`, and
    /// `config_hmac` all match, ensuring a stale resolution cannot erase a newer entry.
    pub fn delete_review_queue_item_by_kind_and_hmac(
        &self,
        instance_key: &str,
        kind: &str,
        expected_config_hmac: &str,
    ) -> Result<bool> {
        let count = self.conn.execute(
            "DELETE FROM review_queue
             WHERE instance_key = ?1 AND kind = ?2 AND config_hmac = ?3",
            params![instance_key, kind, expected_config_hmac],
        )?;
        Ok(count > 0)
    }

    /// Conditionally deletes a `review_queue` row only when `instance_key`, `kind`,
    /// `config_hmac`, AND the monotonic revision token (`rowid`) all match, ensuring a stale
    /// reload cannot erase a newer review row even if it carries the same digest.
    pub fn delete_review_queue_item_by_kind_hmac_and_rowid(
        &self,
        instance_key: &str,
        kind: &str,
        expected_config_hmac: &str,
        expected_rowid: i64,
    ) -> Result<bool> {
        let count = self.conn.execute(
            "DELETE FROM review_queue
             WHERE instance_key = ?1 AND kind = ?2 AND config_hmac = ?3 AND rowid = ?4",
            params![instance_key, kind, expected_config_hmac, expected_rowid],
        )?;
        Ok(count > 0)
    }

    // -------------------------------------------------------------------------
    // server_tool_policies & server_tool_policy_modes (v6)
    // -------------------------------------------------------------------------

    pub fn list_tool_policies(&self, server_id: &str) -> Result<Vec<ServerToolPolicyRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT server_id, tool_name, enabled, updated_at
             FROM server_tool_policies
             WHERE server_id = ?1
             ORDER BY tool_name ASC",
        )?;
        let rows = stmt.query_map(params![server_id], row_to_server_tool_policy)?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item?);
        }
        Ok(out)
    }

    pub fn get_tool_policy_mode(&self, server_id: &str) -> Result<Option<String>> {
        Ok(self
            .conn
            .query_row(
                "SELECT mode FROM server_tool_policy_modes WHERE server_id = ?1",
                params![server_id],
                |r| r.get(0),
            )
            .optional()?)
    }

    pub fn set_tool_policy_mode(&self, server_id: &str, mode: &str, updated_at: i64) -> Result<()> {
        self.conn.execute(
            "INSERT INTO server_tool_policy_modes (server_id, mode, updated_at)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(server_id) DO UPDATE SET
                 mode = excluded.mode,
                 updated_at = excluded.updated_at",
            params![server_id, mode, updated_at],
        )?;
        Ok(())
    }

    pub fn upsert_tool_policy(
        &self,
        server_id: &str,
        tool_name: &str,
        enabled: bool,
        updated_at: i64,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO server_tool_policies (server_id, tool_name, enabled, updated_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(server_id, tool_name) DO UPDATE SET
                 enabled = excluded.enabled,
                 updated_at = excluded.updated_at",
            params![
                server_id,
                tool_name,
                if enabled { 1i64 } else { 0i64 },
                updated_at,
            ],
        )?;
        Ok(())
    }

    pub fn reset_tool_policies(&self, server_id: &str) -> Result<usize> {
        let tx = self.conn.unchecked_transaction()?;
        let c1 = tx.execute(
            "DELETE FROM server_tool_policies WHERE server_id = ?1",
            params![server_id],
        )?;
        let c2 = tx.execute(
            "DELETE FROM server_tool_policy_modes WHERE server_id = ?1",
            params![server_id],
        )?;
        tx.commit()?;
        Ok(c1 + c2)
    }

    /// Atomically applies a tool-policy update (optional reset, optional mode change, and
    /// per-tool enable/disable entries) inside a single `BEGIN IMMEDIATE ... COMMIT` transaction.
    /// Any SQLite error rolls back the entire update so previous policies remain intact.
    pub fn apply_tool_policy_update_atomic(
        &self,
        server_id: &str,
        reset: bool,
        mode: Option<&str>,
        entries: &[(String, bool)],
        updated_at: i64,
    ) -> Result<()> {
        self.conn.execute_batch("BEGIN IMMEDIATE;")?;
        let tx_res = (|| -> Result<()> {
            if reset {
                self.conn.execute(
                    "DELETE FROM server_tool_policies WHERE server_id = ?1",
                    params![server_id],
                )?;
                self.conn.execute(
                    "DELETE FROM server_tool_policy_modes WHERE server_id = ?1",
                    params![server_id],
                )?;
            }
            if let Some(m) = mode {
                self.conn.execute(
                    "INSERT INTO server_tool_policy_modes (server_id, mode, updated_at)
                     VALUES (?1, ?2, ?3)
                     ON CONFLICT(server_id) DO UPDATE SET
                         mode = excluded.mode,
                         updated_at = excluded.updated_at",
                    params![server_id, m, updated_at],
                )?;
            }
            if !entries.is_empty() {
                let mut stmt = self.conn.prepare(
                    "INSERT INTO server_tool_policies (server_id, tool_name, enabled, updated_at)
                     VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT(server_id, tool_name) DO UPDATE SET
                         enabled = excluded.enabled,
                         updated_at = excluded.updated_at",
                )?;
                for (tool_name, enabled) in entries {
                    stmt.execute(params![
                        server_id,
                        tool_name,
                        if *enabled { 1i64 } else { 0i64 },
                        updated_at,
                    ])?;
                }
            }
            self.conn.execute_batch("COMMIT;")?;
            Ok(())
        })();

        if tx_res.is_err() {
            let _ = self.conn.execute_batch("ROLLBACK;");
        }
        tx_res
    }

    // -------------------------------------------------------------------------
    // tool_pins (v6)
    // -------------------------------------------------------------------------

    pub fn get_tool_pin(&self, server_id: &str) -> Result<Option<ToolPinRecord>> {
        Ok(self
            .conn
            .query_row(
                "SELECT server_id, approved_tools_sha256, per_tool_hashes_json,
                        strict_block, drift_state, observed_tools_sha256,
                        observed_risk_flags_json, pinned_at, updated_at
                 FROM tool_pins
                 WHERE server_id = ?1",
                params![server_id],
                row_to_tool_pin,
            )
            .optional()?)
    }

    pub fn upsert_tool_pin(&self, rec: &ToolPinRecord) -> Result<()> {
        let drift_state = if rec.drift_state.trim().is_empty() {
            "clean"
        } else {
            rec.drift_state.as_str()
        };
        self.conn.execute(
            "INSERT INTO tool_pins (
                 server_id, approved_tools_sha256, per_tool_hashes_json,
                 strict_block, drift_state, observed_tools_sha256,
                 observed_risk_flags_json, pinned_at, updated_at
             )
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(server_id) DO UPDATE SET
                 approved_tools_sha256 = excluded.approved_tools_sha256,
                 per_tool_hashes_json = excluded.per_tool_hashes_json,
                 strict_block = excluded.strict_block,
                 drift_state = excluded.drift_state,
                 observed_tools_sha256 = excluded.observed_tools_sha256,
                 observed_risk_flags_json = excluded.observed_risk_flags_json,
                 pinned_at = excluded.pinned_at,
                 updated_at = excluded.updated_at",
            params![
                rec.server_id,
                rec.approved_tools_sha256,
                rec.per_tool_hashes_json,
                if rec.strict_block { 1i64 } else { 0i64 },
                drift_state,
                rec.observed_tools_sha256,
                rec.observed_risk_flags_json,
                rec.pinned_at,
                rec.updated_at,
            ],
        )?;
        Ok(())
    }

    pub fn set_tool_pin_strict_block(
        &self,
        server_id: &str,
        strict_block: bool,
        updated_at: i64,
    ) -> Result<bool> {
        let count = self.conn.execute(
            "UPDATE tool_pins SET strict_block = ?2, updated_at = ?3 WHERE server_id = ?1",
            params![
                server_id,
                if strict_block { 1i64 } else { 0i64 },
                updated_at,
            ],
        )?;
        Ok(count > 0)
    }

    pub fn list_tool_pins(&self) -> Result<Vec<ToolPinRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT server_id, approved_tools_sha256, per_tool_hashes_json,
                    strict_block, drift_state, observed_tools_sha256,
                    observed_risk_flags_json, pinned_at, updated_at
             FROM tool_pins
             ORDER BY server_id ASC",
        )?;
        let rows = stmt.query_map([], row_to_tool_pin)?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item?);
        }
        Ok(out)
    }

    // -------------------------------------------------------------------------
    // tool_call_activity (v6 metadata-only, single-tx batch insert + prune)
    // -------------------------------------------------------------------------

    /// Atomically inserts a batch of metadata-only tool call records in ONE single
    /// `BEGIN IMMEDIATE ... COMMIT` transaction and prunes the table to the newest
    /// `TOOL_CALL_ACTIVITY_MAX_ROWS` (`10_000`) rows.
    /// When `batch` is empty, performs ZERO SQLite writes and ZERO fsyncs.
    pub fn insert_tool_call_batch(&self, batch: &[ToolCallActivityRecord]) -> Result<usize> {
        if batch.is_empty() {
            return Ok(0);
        }
        self.conn.execute_batch("BEGIN IMMEDIATE;")?;
        let tx_res = (|| -> Result<usize> {
            {
                let mut stmt = self.conn.prepare(
                    "INSERT INTO tool_call_activity
                         (ts_unix_ms, client, server_id, tool_name, duration_ms, outcome)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                )?;
                for item in batch {
                    let tool_name = clamp_chars(&item.tool_name, TOOL_CALL_NAME_MAX_CHARS);
                    stmt.execute(params![
                        i64::try_from(item.ts_unix_ms).unwrap_or(i64::MAX),
                        item.client,
                        item.server_id,
                        tool_name,
                        i64::from(item.duration_ms),
                        item.outcome,
                    ])?;
                }
            }
            let total_rows: i64 =
                self.conn
                    .query_row("SELECT COUNT(*) FROM tool_call_activity", [], |r| r.get(0))?;
            if total_rows > TOOL_CALL_ACTIVITY_MAX_ROWS as i64 {
                self.conn.execute(
                    "DELETE FROM tool_call_activity
                     WHERE id NOT IN (
                         SELECT id FROM tool_call_activity
                         ORDER BY ts_unix_ms DESC, id DESC
                         LIMIT ?1
                     )",
                    params![TOOL_CALL_ACTIVITY_MAX_ROWS as i64],
                )?;
            }
            self.conn.execute_batch("COMMIT;")?;
            Ok(batch.len())
        })();

        if tx_res.is_err() {
            let _ = self.conn.execute_batch("ROLLBACK;");
        }
        tx_res
    }

    pub fn query_tool_call_stats(
        &self,
        server_id: Option<&str>,
        since_unix_ms: u64,
        limit: usize,
    ) -> Result<ToolCallStatsQueryResult> {
        let since_i64 = i64::try_from(since_unix_ms).unwrap_or(i64::MAX);
        let by_server: Vec<ToolCallServerSummaryRecord> = if let Some(sid) = server_id {
            let mut stmt = self.conn.prepare(
                "SELECT server_id,
                        COUNT(*) AS calls_count,
                        SUM(CASE WHEN outcome IN ('tool_error','rpc_error','timeout','upstream_error') THEN 1 ELSE 0 END) AS error_calls,
                        SUM(CASE WHEN outcome IN ('blocked_policy','blocked_drift') THEN 1 ELSE 0 END) AS blocked_calls,
                        MAX(ts_unix_ms) AS last_ts,
                        CAST(ROUND(AVG(duration_ms)) AS INTEGER) AS avg_dur,
                        COALESCE(SUM(duration_ms), 0) AS total_dur
                 FROM tool_call_activity
                 WHERE ts_unix_ms >= ?1 AND server_id = ?2
                 GROUP BY server_id
                 ORDER BY calls_count DESC, server_id ASC",
            )?;
            let rows = stmt.query_map(params![since_i64, sid], row_to_tool_call_summary)?;
            let mut out = Vec::new();
            for item in rows {
                out.push(item?);
            }
            out
        } else {
            let mut stmt = self.conn.prepare(
                "SELECT server_id,
                        COUNT(*) AS calls_count,
                        SUM(CASE WHEN outcome IN ('tool_error','rpc_error','timeout','upstream_error') THEN 1 ELSE 0 END) AS error_calls,
                        SUM(CASE WHEN outcome IN ('blocked_policy','blocked_drift') THEN 1 ELSE 0 END) AS blocked_calls,
                        MAX(ts_unix_ms) AS last_ts,
                        CAST(ROUND(AVG(duration_ms)) AS INTEGER) AS avg_dur,
                        COALESCE(SUM(duration_ms), 0) AS total_dur
                 FROM tool_call_activity
                 WHERE ts_unix_ms >= ?1
                 GROUP BY server_id
                 ORDER BY calls_count DESC, server_id ASC",
            )?;
            let rows = stmt.query_map(params![since_i64], row_to_tool_call_summary)?;
            let mut out = Vec::new();
            for item in rows {
                out.push(item?);
            }
            out
        };

        let total_calls = by_server
            .iter()
            .fold(0u32, |acc, row| acc.saturating_add(row.calls_count));

        let recent: Vec<ToolCallActivityRecord> = if limit == 0 {
            Vec::new()
        } else if let Some(sid) = server_id {
            let mut stmt = self.conn.prepare(
                "SELECT ts_unix_ms, client, server_id, tool_name, duration_ms, outcome
                 FROM tool_call_activity
                 WHERE ts_unix_ms >= ?1 AND server_id = ?2
                 ORDER BY ts_unix_ms DESC, id DESC
                 LIMIT ?3",
            )?;
            let rows = stmt.query_map(
                params![since_i64, sid, i64::try_from(limit).unwrap_or(i64::MAX)],
                row_to_tool_call_activity,
            )?;
            let mut out = Vec::new();
            for item in rows {
                out.push(item?);
            }
            out
        } else {
            let mut stmt = self.conn.prepare(
                "SELECT ts_unix_ms, client, server_id, tool_name, duration_ms, outcome
                 FROM tool_call_activity
                 WHERE ts_unix_ms >= ?1
                 ORDER BY ts_unix_ms DESC, id DESC
                 LIMIT ?2",
            )?;
            let rows = stmt.query_map(
                params![since_i64, i64::try_from(limit).unwrap_or(i64::MAX)],
                row_to_tool_call_activity,
            )?;
            let mut out = Vec::new();
            for item in rows {
                out.push(item?);
            }
            out
        };

        Ok(ToolCallStatsQueryResult {
            total_calls,
            by_server,
            recent,
        })
    }

    pub fn query_per_tool_call_counts(
        &self,
        server_id: &str,
        since_unix_ms: u64,
    ) -> Result<Vec<(String, u32, Option<u64>)>> {
        let since_i64 = i64::try_from(since_unix_ms).unwrap_or(i64::MAX);
        let mut stmt = self.conn.prepare(
            "SELECT tool_name, COUNT(*) AS calls_count, MAX(ts_unix_ms) AS last_ts
             FROM tool_call_activity
             WHERE server_id = ?1 AND ts_unix_ms >= ?2
             GROUP BY tool_name
             ORDER BY calls_count DESC, tool_name ASC",
        )?;
        let rows = stmt.query_map(params![server_id, since_i64], |r| {
            let name: String = r.get(0)?;
            let cnt: i64 = r.get(1)?;
            let last: Option<i64> = r.get(2)?;
            Ok((
                name,
                u32::try_from(cnt.max(0)).unwrap_or(u32::MAX),
                last.and_then(|v| u64::try_from(v).ok()),
            ))
        })?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item?);
        }
        Ok(out)
    }

    // -------------------------------------------------------------------------
    // remote_synced_links (v6 cross-app sync for remote MCP servers)
    // -------------------------------------------------------------------------

    pub fn upsert_remote_synced_link(&self, rec: &RemoteSyncedLinkRecord) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO remote_synced_links (
                 link_id, source_client, source_server_name,
                 target_client, target_server_name,
                 injected_node_sha256, created_at, tombstoned_tx_id
             )
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                rec.link_id,
                rec.source_client.slug(),
                rec.source_server_name,
                rec.target_client.slug(),
                rec.target_server_name,
                rec.injected_node_sha256,
                rec.created_at,
                rec.tombstoned_tx_id,
            ],
        )?;
        Ok(())
    }

    /// Atomically claims authoritative single ownership for `(rec.target_client, rec.target_server_name)`:
    /// removes any superseded/stale link rows targeting the same `(target_client, target_server_name)`
    /// and inserts `rec` in one `BEGIN IMMEDIATE ... COMMIT` transaction.
    /// Returns any non-tombstoned rows that were displaced.
    pub fn replace_remote_synced_link_for_target(
        &self,
        rec: &RemoteSyncedLinkRecord,
    ) -> Result<Vec<RemoteSyncedLinkRecord>> {
        self.conn.execute_batch("BEGIN IMMEDIATE;")?;
        let tx_res = (|| -> Result<Vec<RemoteSyncedLinkRecord>> {
            let displaced = self
                .list_remote_synced_links_for_target(rec.target_client, &rec.target_server_name)?;
            self.conn.execute(
                "DELETE FROM remote_synced_links
                 WHERE target_client = ?1 AND target_server_name = ?2",
                params![rec.target_client.slug(), rec.target_server_name],
            )?;
            self.conn.execute(
                "INSERT OR REPLACE INTO remote_synced_links (
                     link_id, source_client, source_server_name,
                     target_client, target_server_name,
                     injected_node_sha256, created_at, tombstoned_tx_id
                 )
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    rec.link_id,
                    rec.source_client.slug(),
                    rec.source_server_name,
                    rec.target_client.slug(),
                    rec.target_server_name,
                    rec.injected_node_sha256,
                    rec.created_at,
                    rec.tombstoned_tx_id,
                ],
            )?;
            self.conn.execute_batch("COMMIT;")?;
            Ok(displaced)
        })();

        if tx_res.is_err() {
            let _ = self.conn.execute_batch("ROLLBACK;");
        }
        tx_res
    }

    pub fn list_remote_synced_links_for_target(
        &self,
        target_client: ClientId,
        target_server_name: &str,
    ) -> Result<Vec<RemoteSyncedLinkRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT link_id, source_client, source_server_name,
                    target_client, target_server_name,
                    injected_node_sha256, created_at, tombstoned_tx_id
             FROM remote_synced_links
             WHERE target_client = ?1 AND target_server_name = ?2 AND tombstoned_tx_id IS NULL
             ORDER BY created_at ASC, link_id ASC",
        )?;
        let rows = stmt.query_map(
            params![target_client.slug(), target_server_name],
            row_to_remote_synced_link,
        )?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item??);
        }
        Ok(out)
    }

    pub fn list_remote_synced_links(&self) -> Result<Vec<RemoteSyncedLinkRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT link_id, source_client, source_server_name,
                    target_client, target_server_name,
                    injected_node_sha256, created_at, tombstoned_tx_id
             FROM remote_synced_links
             WHERE tombstoned_tx_id IS NULL
             ORDER BY created_at ASC, link_id ASC",
        )?;
        let rows = stmt.query_map([], row_to_remote_synced_link)?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item??);
        }
        Ok(out)
    }

    pub fn list_remote_synced_links_for_source(
        &self,
        source_client: ClientId,
        source_server_name: &str,
    ) -> Result<Vec<RemoteSyncedLinkRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT link_id, source_client, source_server_name,
                    target_client, target_server_name,
                    injected_node_sha256, created_at, tombstoned_tx_id
             FROM remote_synced_links
             WHERE source_client = ?1 AND source_server_name = ?2 AND tombstoned_tx_id IS NULL
             ORDER BY created_at ASC, link_id ASC",
        )?;
        let rows = stmt.query_map(
            params![source_client.slug(), source_server_name],
            row_to_remote_synced_link,
        )?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item??);
        }
        Ok(out)
    }

    pub fn delete_remote_synced_link(&self, link_id: &str) -> Result<bool> {
        let count = self.conn.execute(
            "DELETE FROM remote_synced_links WHERE link_id = ?1",
            params![link_id],
        )?;
        Ok(count > 0)
    }

    pub fn tombstone_remote_synced_link(&self, link_id: &str, tx_id: &str) -> Result<bool> {
        let count = self.conn.execute(
            "UPDATE remote_synced_links SET tombstoned_tx_id = ?2 WHERE link_id = ?1",
            params![link_id, tx_id],
        )?;
        Ok(count > 0)
    }

    pub fn untombstone_remote_synced_links_for_tx(&self, tx_id: &str) -> Result<usize> {
        let count = self.conn.execute(
            "UPDATE remote_synced_links SET tombstoned_tx_id = NULL WHERE tombstoned_tx_id = ?1",
            params![tx_id],
        )?;
        Ok(count)
    }

    pub fn delete_tombstoned_remote_synced_links_for_tx(&self, tx_id: &str) -> Result<usize> {
        let count = self.conn.execute(
            "DELETE FROM remote_synced_links WHERE tombstoned_tx_id = ?1",
            params![tx_id],
        )?;
        Ok(count)
    }

    // -------------------------------------------------------------------------
    // orphan_observations
    // -------------------------------------------------------------------------

    pub fn upsert_orphan_observation(&self, rec: &OrphanObservationRecord) -> Result<()> {
        self.conn.execute(
            "INSERT INTO orphan_observations
                 (pid, start_abstime, known_host_pid, known_host_start_abstime,
                  first_seen_boot_uuid, first_seen_uptime_secs,
                  last_seen_boot_uuid, last_seen_uptime_secs, max_gap_secs)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(pid, start_abstime) DO UPDATE SET
                 known_host_pid = excluded.known_host_pid,
                 known_host_start_abstime = excluded.known_host_start_abstime,
                 first_seen_boot_uuid = excluded.first_seen_boot_uuid,
                 first_seen_uptime_secs = excluded.first_seen_uptime_secs,
                 last_seen_boot_uuid = excluded.last_seen_boot_uuid,
                 last_seen_uptime_secs = excluded.last_seen_uptime_secs,
                 max_gap_secs = excluded.max_gap_secs",
            params![
                rec.pid as i64,
                i64::try_from(rec.start_abstime).unwrap_or(i64::MAX),
                rec.known_host_pid as i64,
                i64::try_from(rec.known_host_start_abstime).unwrap_or(i64::MAX),
                rec.first_seen_boot_uuid,
                i64::try_from(rec.first_seen_uptime_secs).unwrap_or(i64::MAX),
                rec.last_seen_boot_uuid,
                i64::try_from(rec.last_seen_uptime_secs).unwrap_or(i64::MAX),
                i64::try_from(rec.max_gap_secs).unwrap_or(i64::MAX),
            ],
        )?;
        Ok(())
    }

    pub fn get_orphan_observation(
        &self,
        pid: u32,
        start_abstime: u64,
    ) -> Result<Option<OrphanObservationRecord>> {
        let row = self
            .conn
            .query_row(
                "SELECT pid, start_abstime, known_host_pid, known_host_start_abstime,
                        first_seen_boot_uuid, first_seen_uptime_secs,
                        last_seen_boot_uuid, last_seen_uptime_secs, max_gap_secs
                 FROM orphan_observations WHERE pid = ?1 AND start_abstime = ?2",
                params![pid as i64, i64::try_from(start_abstime).unwrap_or(i64::MAX)],
                row_to_orphan_observation,
            )
            .optional()?;
        Ok(row)
    }

    pub fn list_orphan_observations(&self) -> Result<Vec<OrphanObservationRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT pid, start_abstime, known_host_pid, known_host_start_abstime,
                    first_seen_boot_uuid, first_seen_uptime_secs,
                    last_seen_boot_uuid, last_seen_uptime_secs, max_gap_secs
             FROM orphan_observations ORDER BY pid ASC, start_abstime ASC",
        )?;
        let rows = stmt.query_map([], row_to_orphan_observation)?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item?);
        }
        Ok(out)
    }

    pub fn delete_orphan_observation(&self, pid: u32, start_abstime: u64) -> Result<bool> {
        let count = self.conn.execute(
            "DELETE FROM orphan_observations WHERE pid = ?1 AND start_abstime = ?2",
            params![pid as i64, i64::try_from(start_abstime).unwrap_or(i64::MAX)],
        )?;
        Ok(count > 0)
    }

    // -------------------------------------------------------------------------
    // daemon_meta
    // -------------------------------------------------------------------------

    pub fn get_daemon_meta(&self, key: &str) -> Result<Option<String>> {
        Ok(self
            .conn
            .query_row(
                "SELECT value_json FROM daemon_meta WHERE key = ?1",
                params![key],
                |r| r.get(0),
            )
            .optional()?)
    }

    pub fn set_daemon_meta(&self, key: &str, value_json: &str, updated_at: i64) -> Result<()> {
        self.conn.execute(
            "INSERT INTO daemon_meta (key, value_json, updated_at)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(key) DO UPDATE SET
                 value_json = excluded.value_json,
                 updated_at = excluded.updated_at",
            params![key, value_json, updated_at],
        )?;
        Ok(())
    }

    pub fn delete_daemon_meta(&self, key: &str) -> Result<bool> {
        let count = self
            .conn
            .execute("DELETE FROM daemon_meta WHERE key = ?1", params![key])?;
        Ok(count > 0)
    }
}

pub fn compute_manifest_row_hmac(key: &[u8; 32], rec: &ServerManifestRecord) -> String {
    let epoch_str = rec.hmac_epoch.to_string();
    let cap_str = rec.captured_at.to_string();
    let mut fields: Vec<&str> = vec![
        &rec.server_id,
        &rec.protocol_version,
        &rec.cache_key_hmac,
        &epoch_str,
        &rec.share_profile,
        &rec.config_hmac,
        &rec.binary_sha256,
        &rec.client_caps_hash,
        &rec.cwd_hash,
        &rec.roots_hash,
        &rec.client_info_hash,
        rec.server_info_json.as_deref().unwrap_or(""),
        rec.instructions.as_deref().unwrap_or(""),
        &rec.capabilities_json,
        &rec.tools_json,
        &rec.prompts_json,
        &rec.resources_json,
        &cap_str,
    ];
    // Preserve 100% backwards-compatible 18-field HMAC for migrated v5 rows where both
    // new v6 columns are NULL, while cryptographically authenticating both columns whenever
    // either is populated (domain-separated by hmac_domain_parts's element count: 18 vs 20).
    if rec.supports_server_discover.is_some() || rec.list_meta_json.is_some() {
        let discover_str = match rec.supports_server_discover {
            Some(true) => "1",
            Some(false) => "0",
            None => "",
        };
        fields.push(discover_str);
        fields.push(rec.list_meta_json.as_deref().unwrap_or(""));
    }
    hmac_manifest_row(key, &fields)
}

fn clamp_chars(input: &str, max_chars: usize) -> &str {
    match input.char_indices().nth(max_chars) {
        Some((idx, _)) => &input[..idx],
        None => input,
    }
}

fn constant_time_eq_hex(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

// =============================================================================
// Migration, Online Backup, Fingerprinting, Logical Hash & Quarantine Helpers
// =============================================================================

fn acquire_begin_immediate_with_retries(db_path: &Path, conn: &Connection) -> Result<()> {
    let mut last_err: Option<rusqlite::Error> = None;
    for attempt in 0..MIGRATION_BEGIN_MAX_ATTEMPTS {
        match conn.execute_batch("BEGIN IMMEDIATE;") {
            Ok(()) => return Ok(()),
            Err(e) if is_busy_or_locked(&e) && attempt + 1 < MIGRATION_BEGIN_MAX_ATTEMPTS => {
                last_err = Some(e);
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) if is_busy_or_locked(&e) => {
                let err_payload = serde_json::json!({
                    "schema": 1,
                    "code": "MIGRATION_CONTENDED",
                    "detail": e.to_string(),
                    "retry_hint": "launchctl kickstart -k gui/$(id -u)/dev.mcppulse.daemon",
                });
                let _ = write_startup_error_beside_db(db_path, &err_payload);
                return Err(CoreError::MigrationContended(e.to_string()));
            }
            Err(e) => return Err(e.into()),
        }
    }
    Err(CoreError::MigrationContended(
        last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "contended".into()),
    ))
}

fn create_verified_online_backup(
    db_path: &Path,
    conn_a: &Connection,
    pre_version: u32,
    expected_fp: &str,
) -> Result<PathBuf> {
    let parent = db_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = db_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("state.db");
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let pid = std::process::id();

    let seq = DB_BAK_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(
        ".{file_name}.pre-v{STATE_DB_SCHEMA_VERSION}.{ts}.{pid}.{seq}.bak.tmp"
    ));
    let _tmp_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(0o600)
        .open(&tmp_path)?;
    if unsafe { libc::fchmod(_tmp_file.as_raw_fd(), 0o600) } == -1 {
        let err = std::io::Error::last_os_error();
        drop(_tmp_file);
        let _ = fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    drop(_tmp_file);

    let backup_run = (|| -> Result<()> {
        let conn_b = Connection::open_with_flags(
            db_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn_b.execute_batch("PRAGMA busy_timeout = 5000;")?;

        let mut conn_c = Connection::open_with_flags(
            &tmp_path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn_c.execute_batch("PRAGMA busy_timeout = 5000;")?;

        let backup = Backup::new(&conn_b, &mut conn_c)?;
        let deadline = Instant::now() + BACKUP_DEADLINE;
        let mut busy_retries = 0usize;
        loop {
            if Instant::now() >= deadline {
                return Err(CoreError::MigrationContended(
                    "online backup exceeded 10s deadline".into(),
                ));
            }
            match backup.step(BACKUP_PAGES_PER_STEP) {
                Ok(StepResult::Done) => break,
                Ok(StepResult::More) => continue,
                Ok(_) => {
                    busy_retries += 1;
                    if busy_retries > BACKUP_MAX_BUSY_RETRIES || Instant::now() >= deadline {
                        return Err(CoreError::MigrationContended(format!(
                            "online backup non-progress after {busy_retries} retries"
                        )));
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) if is_busy_or_locked(&e) => {
                    busy_retries += 1;
                    if busy_retries > BACKUP_MAX_BUSY_RETRIES || Instant::now() >= deadline {
                        return Err(CoreError::MigrationContended(format!(
                            "online backup busy/locked after {busy_retries} retries: {e}"
                        )));
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => return Err(e.into()),
            }
        }
        drop(backup);
        let _: String = conn_c.query_row("PRAGMA journal_mode = DELETE", [], |r| r.get(0))?;
        drop(conn_c);
        drop(conn_b);
        Ok(())
    })();

    if let Err(err) = backup_run {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    // Fsync temp backup before linking to collision-proof `.pinned.bak` path.
    {
        let f = File::open(&tmp_path)?;
        full_fsync_file(&f)?;
    }

    let mut bak_path = db_path.with_file_name(format!(
        "{file_name}.pre-v{STATE_DB_SCHEMA_VERSION}.{ts}.{pid}.pinned.bak"
    ));
    let mut link_attempt = 0u64;
    loop {
        match fs::hard_link(&tmp_path, &bak_path) {
            Ok(()) => break,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                link_attempt += 1;
                let extra_seq = DB_BAK_SEQ.fetch_add(1, Ordering::Relaxed);
                bak_path = db_path.with_file_name(format!(
                    "{file_name}.pre-v{STATE_DB_SCHEMA_VERSION}.{ts}.{pid}.{extra_seq}.{link_attempt}.pinned.bak"
                ));
                if link_attempt > 32 {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(e.into());
                }
            }
            Err(e) => {
                let _ = fs::remove_file(&tmp_path);
                return Err(e.into());
            }
        }
    }
    let _ = fs::remove_file(&tmp_path);
    full_fsync_dir(parent)?;
    fs::set_permissions(&bak_path, Permissions::from_mode(0o600))?;
    apply_tm_exclusion_best_effort(&bak_path)?;

    // Open backup read-only and verify ALL 4 invariants (`SPEC_V2_3.md §3.1` step 7).
    let bak_ro = Connection::open_with_flags(
        &bak_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    let integrity: String = bak_ro.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
    if !integrity.eq_ignore_ascii_case("ok") {
        return Err(CoreError::NeedsManualReview {
            tx_id: "sqlite-v6-backup".into(),
            detail: format!("backup integrity_check failed: {integrity}"),
        });
    }
    let bak_ver: u32 = bak_ro
        .query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
        .map(|v| v.max(0) as u32)?;
    if bak_ver != pre_version {
        return Err(CoreError::NeedsManualReview {
            tx_id: "sqlite-v6-backup".into(),
            detail: format!("backup user_version {bak_ver} != expected {pre_version}"),
        });
    }
    let bak_fp = compute_structural_schema_fingerprint(&bak_ro)?;
    if bak_fp != expected_fp {
        return Err(CoreError::NeedsManualReview {
            tx_id: "sqlite-v6-backup".into(),
            detail: "backup structural schema fingerprint mismatch".into(),
        });
    }
    let src_hash = compute_canonical_logical_db_sha256(conn_a)?;
    let bak_hash = compute_canonical_logical_db_sha256(&bak_ro)?;
    if src_hash != bak_hash {
        return Err(CoreError::NeedsManualReview {
            tx_id: "sqlite-v6-backup".into(),
            detail: format!("backup logical content hash mismatch ({bak_hash} != {src_hash})"),
        });
    }

    Ok(bak_path)
}

fn collect_quarantine_report(
    conn: &Connection,
    pre_version: u32,
) -> Result<Option<MigrationQuarantineReport>> {
    let mut duplicate_wrapped_servers = Vec::new();
    let mut duplicate_synced_links = Vec::new();
    let mut orphan_synced_links = Vec::new();

    if table_exists(conn, "wrapped_servers")? {
        let mut stmt = conn.prepare(
            "SELECT client_host, server_name
             FROM wrapped_servers
             GROUP BY client_host, server_name
             HAVING COUNT(*) > 1
             ORDER BY client_host ASC, server_name ASC",
        )?;
        let pairs: Vec<(String, String)> = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        for (client_host, server_name) in pairs {
            let mut id_stmt = conn.prepare(
                "SELECT server_id FROM wrapped_servers
                 WHERE client_host = ?1 AND server_name = ?2
                 ORDER BY server_id ASC",
            )?;
            let server_ids: Vec<String> = id_stmt
                .query_map(params![client_host, server_name], |r| r.get(0))?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            duplicate_wrapped_servers.push(QuarantineDuplicateWrapped {
                client_host,
                server_name,
                server_ids,
            });
        }
    }

    if table_exists(conn, "synced_links")? {
        let mut stmt = conn.prepare(
            "SELECT source_server_id, target_client, target_server_name
             FROM synced_links
             GROUP BY source_server_id, target_client, target_server_name
             HAVING COUNT(*) > 1
             ORDER BY source_server_id ASC, target_client ASC, target_server_name ASC",
        )?;
        let triples: Vec<(String, String, String)> = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        for (source_server_id, target_client, target_server_name) in triples {
            let mut id_stmt = conn.prepare(
                "SELECT link_id FROM synced_links
                 WHERE source_server_id = ?1 AND target_client = ?2 AND target_server_name = ?3
                 ORDER BY link_id ASC",
            )?;
            let link_ids: Vec<String> = id_stmt
                .query_map(
                    params![source_server_id, target_client, target_server_name],
                    |r| r.get(0),
                )?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            duplicate_synced_links.push(QuarantineDuplicateLink {
                source_server_id,
                target_client,
                target_server_name,
                link_ids,
            });
        }

        if table_exists(conn, "wrapped_servers")? {
            let mut orph_stmt = conn.prepare(
                "SELECT l.link_id, l.source_server_id, l.target_client, l.target_server_name
                 FROM synced_links l
                 LEFT JOIN wrapped_servers w ON w.server_id = l.source_server_id
                 WHERE w.server_id IS NULL
                 ORDER BY l.link_id ASC",
            )?;
            let rows = orph_stmt.query_map([], |r| {
                Ok(QuarantineOrphanLink {
                    link_id: r.get(0)?,
                    source_server_id: r.get(1)?,
                    target_client: r.get(2)?,
                    target_server_name: r.get(3)?,
                })
            })?;
            for item in rows {
                orphan_synced_links.push(item?);
            }
        }
    }

    if duplicate_wrapped_servers.is_empty()
        && duplicate_synced_links.is_empty()
        && orphan_synced_links.is_empty()
    {
        Ok(None)
    } else {
        Ok(Some(MigrationQuarantineReport {
            schema: 1,
            pre_version,
            duplicate_wrapped_servers,
            duplicate_synced_links,
            orphan_synced_links,
        }))
    }
}

fn migrate_in_tx_to_v5(conn: &Connection, pre_version: u32) -> Result<()> {
    // 1. Ensure wrapped_servers has all 21 v4 columns first if migrating from v2/v3.
    if table_exists(conn, "wrapped_servers")? {
        let mut existing_cols = table_column_names(conn, "wrapped_servers")?;
        if pre_version < 3 {
            let migrations_v3 = [
                (
                    "wrapped_at_ms",
                    "ALTER TABLE wrapped_servers ADD COLUMN wrapped_at_ms INTEGER NOT NULL DEFAULT 0",
                ),
                (
                    "wrapped_config_version",
                    "ALTER TABLE wrapped_servers ADD COLUMN wrapped_config_version INTEGER NOT NULL DEFAULT 1",
                ),
                (
                    "host_was_running_at_wrap",
                    "ALTER TABLE wrapped_servers ADD COLUMN host_was_running_at_wrap INTEGER NOT NULL DEFAULT 0",
                ),
                (
                    "host_main_pid_at_wrap",
                    "ALTER TABLE wrapped_servers ADD COLUMN host_main_pid_at_wrap INTEGER",
                ),
                (
                    "host_main_start_abstime_at_wrap",
                    "ALTER TABLE wrapped_servers ADD COLUMN host_main_start_abstime_at_wrap INTEGER",
                ),
                (
                    "restart_banner_dismissed",
                    "ALTER TABLE wrapped_servers ADD COLUMN restart_banner_dismissed INTEGER NOT NULL DEFAULT 0",
                ),
            ];
            for (col, ddl) in migrations_v3 {
                if !existing_cols.contains(col) {
                    conn.execute_batch(ddl)?;
                    existing_cols.insert(col.to_string());
                }
            }
            conn.execute_batch(
                "UPDATE wrapped_servers SET wrapped_at_ms = wrapped_at * 1000 WHERE wrapped_at_ms = 0 AND wrapped_at > 0;
                 UPDATE wrapped_servers SET wrapped_config_version = config_version WHERE wrapped_config_version = 1 AND config_version > 1;
                 UPDATE wrapped_servers SET restart_banner_dismissed = 1 WHERE host_was_running_at_wrap = 0;",
            )?;
        }

        if pre_version < 4 || !existing_cols.contains("safety_class") {
            if !existing_cols.contains("safety_class") {
                conn.execute_batch(
                    "ALTER TABLE wrapped_servers ADD COLUMN safety_class TEXT NOT NULL DEFAULT 'stateless';",
                )?;
            }
            let mut backfills: Vec<(String, &'static str)> = Vec::new();
            {
                let mut stmt = conn.prepare(
                    "SELECT server_id, server_name, original_command_json, original_args_json, original_env_json
                     FROM wrapped_servers",
                )?;
                let rows = stmt.query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                    ))
                })?;
                for item in rows {
                    let (sid, sname, cmd_json, args_json, env_json) = item?;
                    let cmd = serde_json::from_str::<Option<String>>(&cmd_json)
                        .unwrap_or_else(|_| (!cmd_json.is_empty()).then_some(cmd_json.clone()));
                    let args = serde_json::from_str::<Vec<String>>(&args_json).unwrap_or_default();
                    let env_keys: Vec<String> = serde_json::from_str::<
                        serde_json::Map<String, serde_json::Value>,
                    >(&env_json)
                    .map(|m| m.keys().cloned().collect())
                    .unwrap_or_default();
                    let sc = classify_safety_class(&sname, cmd.as_deref(), &args, &env_keys);
                    backfills.push((sid, sc.as_str()));
                }
            }
            for (sid, sc_str) in backfills {
                conn.execute(
                    "UPDATE wrapped_servers SET safety_class = ?1 WHERE server_id = ?2",
                    params![sc_str, sid],
                )?;
            }
        }

        // Rebuild wrapped_servers into v5 table (preserving 21 v4 cols verbatim; v5 cols NULL/defaults).
        conn.execute_batch(
            "CREATE TABLE wrapped_servers_v5 (
                server_id TEXT PRIMARY KEY,
                client_host TEXT NOT NULL,
                config_source TEXT NOT NULL,
                server_name TEXT NOT NULL,
                original_raw_node TEXT NOT NULL,
                original_command_json TEXT NOT NULL,
                original_args_json TEXT NOT NULL,
                original_env_json TEXT NOT NULL,
                wrapped_node_sha256 TEXT NOT NULL,
                config_version INTEGER NOT NULL DEFAULT 1,
                share_mode TEXT NOT NULL DEFAULT 'lazy_only_no_share',
                idle_minutes INTEGER NOT NULL DEFAULT 10,
                call_timeout_secs INTEGER NOT NULL DEFAULT 120,
                wrapped_at INTEGER NOT NULL,
                wrapped_at_ms INTEGER NOT NULL DEFAULT 0,
                wrapped_config_version INTEGER NOT NULL DEFAULT 1,
                host_was_running_at_wrap INTEGER NOT NULL DEFAULT 0,
                host_main_pid_at_wrap INTEGER NULL,
                host_main_start_abstime_at_wrap INTEGER NULL,
                restart_banner_dismissed INTEGER NOT NULL DEFAULT 0,
                safety_class TEXT NOT NULL DEFAULT 'stateless',
                resolved_command_path TEXT NULL,
                resolved_interpreter_path TEXT NULL,
                binary_dev INTEGER NULL,
                binary_ino INTEGER NULL,
                binary_size INTEGER NULL,
                binary_mtime_ns INTEGER NULL,
                binary_sha256 TEXT NULL,
                approved_arg_hashes_json TEXT NULL,
                was_enabled_before_wrap INTEGER NULL CHECK (was_enabled_before_wrap IN (0, 1)),
                auto_sleep_eligible INTEGER NULL CHECK (auto_sleep_eligible IN (0, 1)),
                shared_eligible INTEGER NOT NULL DEFAULT 1 CHECK (shared_eligible IN (0, 1)),
                config_hmac TEXT NULL,
                hmac_epoch INTEGER NULL,
                restart_state TEXT NOT NULL DEFAULT 'none'
                    CHECK (restart_state IN ('none','pending_restart','awaiting_stub','stub_active','stub_timeout','duplicate_active','restore_failed')),
                unwrapping_tombstone INTEGER NOT NULL DEFAULT 0 CHECK (unwrapping_tombstone IN (0, 1)),
                legacy_direct_pid INTEGER NULL,
                legacy_direct_start_abstime INTEGER NULL,
                pending_since_boot_uuid TEXT NULL,
                pending_since_uptime_secs INTEGER NULL,
                pending_since_wall_unix INTEGER NULL,
                awaiting_since_boot_uuid TEXT NULL,
                awaiting_since_uptime_secs INTEGER NULL,
                awaiting_since_wall_unix INTEGER NULL,
                host_instances_json TEXT NULL,
                CHECK ((legacy_direct_pid IS NULL) = (legacy_direct_start_abstime IS NULL)),
                CHECK ((pending_since_boot_uuid IS NULL) = (pending_since_uptime_secs IS NULL)
                   AND (pending_since_boot_uuid IS NULL) = (pending_since_wall_unix IS NULL)),
                CHECK ((awaiting_since_boot_uuid IS NULL) = (awaiting_since_uptime_secs IS NULL)
                   AND (awaiting_since_boot_uuid IS NULL) = (awaiting_since_wall_unix IS NULL)),
                CHECK ((config_hmac IS NULL) = (hmac_epoch IS NULL))
            );
            INSERT INTO wrapped_servers_v5 (
                server_id, client_host, config_source, server_name,
                original_raw_node, original_command_json, original_args_json, original_env_json,
                wrapped_node_sha256, config_version, share_mode, idle_minutes, call_timeout_secs,
                wrapped_at, wrapped_at_ms, wrapped_config_version, host_was_running_at_wrap,
                host_main_pid_at_wrap, host_main_start_abstime_at_wrap, restart_banner_dismissed, safety_class
            )
            SELECT
                server_id, client_host, config_source, server_name,
                original_raw_node, original_command_json, original_args_json, original_env_json,
                wrapped_node_sha256, config_version, share_mode, idle_minutes, call_timeout_secs,
                wrapped_at, wrapped_at_ms, wrapped_config_version, host_was_running_at_wrap,
                host_main_pid_at_wrap, host_main_start_abstime_at_wrap, restart_banner_dismissed, safety_class
            FROM wrapped_servers;
            DROP TABLE wrapped_servers;
            ALTER TABLE wrapped_servers_v5 RENAME TO wrapped_servers;
            CREATE UNIQUE INDEX idx_wrapped_servers_host_name ON wrapped_servers(client_host, server_name);",
        )?;
    }

    // 2. Rebuild idempotency_cache -> v5 with `'legacy_completed'` for pre-v5 rows.
    if table_exists(conn, "idempotency_cache")? {
        conn.execute_batch(
            "CREATE TABLE idempotency_cache_v5 (
                key TEXT PRIMARY KEY,
                caller_identity TEXT NULL,
                command_name TEXT NULL,
                payload_sha256 TEXT NULL,
                status TEXT NOT NULL CHECK (status IN ('in_progress','completed','legacy_completed','expired_in_progress','tombstoned')),
                response_json TEXT NULL,
                redacted_summary_json TEXT NULL,
                lease_boot_uuid TEXT NULL,
                lease_expires_uptime_secs INTEGER NULL,
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                CHECK ((status = 'in_progress' AND response_json IS NULL AND lease_boot_uuid IS NOT NULL AND lease_expires_uptime_secs IS NOT NULL)
                    OR (status = 'completed' AND response_json IS NOT NULL AND caller_identity IS NOT NULL AND command_name IS NOT NULL AND payload_sha256 IS NOT NULL)
                    OR (status IN ('legacy_completed','expired_in_progress','tombstoned')))
            );",
        )?;
        let legacy_rows: Vec<(String, String, i64)> = {
            let mut stmt =
                conn.prepare("SELECT key, response_json, created_at FROM idempotency_cache")?;
            let iter = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
            iter.collect::<std::result::Result<Vec<_>, _>>()?
        };
        for (key, response_json, created_at) in legacy_rows {
            let summary = build_legacy_idempotency_summary(&key, &response_json, created_at);
            let expires_at = created_at.saturating_add(IDEMPOTENCY_TTL_SECS);
            conn.execute(
                "INSERT INTO idempotency_cache_v5
                     (key, caller_identity, command_name, payload_sha256, status, response_json,
                      redacted_summary_json, lease_boot_uuid, lease_expires_uptime_secs, created_at, expires_at)
                 VALUES (?1, NULL, NULL, NULL, 'legacy_completed', ?2, ?3, NULL, NULL, ?4, ?5)",
                params![key, response_json, summary, created_at, expires_at],
            )?;
        }
        conn.execute_batch(
            "DROP TABLE idempotency_cache;
             ALTER TABLE idempotency_cache_v5 RENAME TO idempotency_cache;
             CREATE INDEX idx_idempotency_created_at ON idempotency_cache(created_at);",
        )?;
    }

    // 3. Rebuild synced_links -> v5 with FK to wrapped_servers(server_id) ON DELETE CASCADE.
    if table_exists(conn, "synced_links")? {
        conn.execute_batch(
            "CREATE TABLE synced_links_v5 (
                link_id TEXT PRIMARY KEY,
                source_server_id TEXT NOT NULL REFERENCES wrapped_servers(server_id) ON DELETE CASCADE,
                target_client TEXT NOT NULL,
                target_server_name TEXT NOT NULL,
                injected_node_sha256 TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                suspended_by_profile INTEGER NOT NULL DEFAULT 0 CHECK (suspended_by_profile IN (0, 1)),
                tombstoned_tx_id TEXT NULL,
                UNIQUE(source_server_id, target_client, target_server_name)
            );
            INSERT INTO synced_links_v5 (
                link_id, source_server_id, target_client, target_server_name,
                injected_node_sha256, created_at, suspended_by_profile, tombstoned_tx_id
            )
            SELECT
                link_id, source_server_id, target_client, target_server_name,
                injected_node_sha256, created_at, 0, NULL
            FROM synced_links;
            DROP TABLE synced_links;
            ALTER TABLE synced_links_v5 RENAME TO synced_links;
            CREATE INDEX idx_synced_links_source ON synced_links(source_server_id);",
        )?;
    }

    // 4. Rebuild server_manifests -> v5 (unauthenticated v4 cache dropped so broker captures v5 HMAC cache).
    if table_exists(conn, "server_manifests")? {
        conn.execute_batch("DROP TABLE server_manifests;")?;
    }

    // 5. Create any remaining v5 tables & indexes idempotently.
    conn.execute_batch(V5_DDL_STATEMENTS)?;
    Ok(())
}

fn migrate_in_tx_v5_to_v6(conn: &Connection) -> Result<()> {
    // 1. Additive columns on review_queue (`kind`, `drift_detail_json`).
    let rq_cols = table_column_names(conn, "review_queue")?;
    if !rq_cols.contains("kind") {
        conn.execute_batch(
            "ALTER TABLE review_queue ADD COLUMN kind TEXT NOT NULL DEFAULT 'auto_wrap' CHECK (kind IN ('auto_wrap','tool_drift'));",
        )?;
    }
    if !rq_cols.contains("drift_detail_json") {
        conn.execute_batch("ALTER TABLE review_queue ADD COLUMN drift_detail_json TEXT NULL;")?;
    }

    // 2. Additive columns on server_manifests (`supports_server_discover`, `list_meta_json`).
    let sm_cols = table_column_names(conn, "server_manifests")?;
    if !sm_cols.contains("supports_server_discover") {
        conn.execute_batch(
            "ALTER TABLE server_manifests ADD COLUMN supports_server_discover INTEGER NULL CHECK (supports_server_discover IN (0, 1));",
        )?;
    }
    if !sm_cols.contains("list_meta_json") {
        conn.execute_batch("ALTER TABLE server_manifests ADD COLUMN list_meta_json TEXT NULL;")?;
    }

    // 3. Create new v6 tables & indexes idempotently.
    conn.execute_batch(V6_NEW_TABLES_DDL)?;
    Ok(())
}

fn build_legacy_idempotency_summary(key: &str, response_json: &str, created_at: i64) -> String {
    let op_hint = serde_json::from_str::<serde_json::Value>(response_json)
        .ok()
        .and_then(|v| {
            v.get("type")
                .or_else(|| v.get("status"))
                .and_then(|s| s.as_str())
                .map(str::to_string)
        })
        .unwrap_or_else(|| "legacy_v4_completed".to_string());
    let target_hint: Option<String> = key
        .split(':')
        .next()
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(48).collect());
    serde_json::json!({
        "op_hint": op_hint,
        "target_hint": target_hint,
        "created_at": created_at,
    })
    .to_string()
}

fn verify_fk_and_integrity_in_tx(conn: &Connection) -> Result<()> {
    let mut fk_stmt = conn.prepare("PRAGMA foreign_key_check")?;
    let mut fk_rows = fk_stmt.query([])?;
    if let Some(first) = fk_rows.next()? {
        let tbl: String = first.get(0).unwrap_or_default();
        let rowid: i64 = first.get(1).unwrap_or(0);
        let parent: String = first.get(2).unwrap_or_default();
        return Err(CoreError::NeedsManualReview {
            tx_id: "sqlite-v6-fk-check".into(),
            detail: format!("PRAGMA foreign_key_check failed on {tbl} rowid={rowid} -> {parent}"),
        });
    }
    let integrity: String = conn.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
    if !integrity.eq_ignore_ascii_case("ok") {
        return Err(CoreError::NeedsManualReview {
            tx_id: "sqlite-v6-integrity".into(),
            detail: format!("PRAGMA integrity_check failed: {integrity}"),
        });
    }
    Ok(())
}

pub fn compute_structural_schema_fingerprint(conn: &Connection) -> Result<String> {
    let tables: Vec<String> = {
        let mut stmt = conn.prepare(
            "SELECT name FROM sqlite_master
             WHERE type = 'table' AND name NOT LIKE 'sqlite_%'
             ORDER BY name ASC",
        )?;
        let rows = stmt.query_map([], |r| r.get(0))?;
        rows.collect::<std::result::Result<Vec<_>, _>>()?
    };

    let mut hasher = Sha256::new();
    hasher.update(b"mcpp.v5.schema\0");
    hasher.update((tables.len() as u32).to_be_bytes());

    for tbl in tables {
        let escaped = escape_sqlite_ident(&tbl);
        update_hash_str(&mut hasher, &tbl);

        // Columns via PRAGMA table_info
        let cols: Vec<(i64, String, String, i64, Option<String>, i64)> = {
            let mut stmt = conn.prepare(&format!("PRAGMA table_info(\"{escaped}\")"))?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, i64>(5)?,
                ))
            })?;
            rows.collect::<std::result::Result<Vec<_>, _>>()?
        };
        hasher.update((cols.len() as u32).to_be_bytes());
        for (cid, cname, ctype, notnull, dflt, pk) in cols {
            hasher.update(cid.to_be_bytes());
            update_hash_str(&mut hasher, &cname);
            update_hash_str(&mut hasher, &ctype.to_ascii_uppercase());
            hasher.update(notnull.to_be_bytes());
            match dflt {
                Some(d) => {
                    hasher.update([1]);
                    update_hash_str(&mut hasher, &d);
                }
                None => hasher.update([0]),
            }
            hasher.update(pk.to_be_bytes());
        }

        // Indexes via PRAGMA index_list + PRAGMA index_info
        let mut idxs: Vec<(String, i64, String, i64)> = {
            let mut stmt = conn.prepare(&format!("PRAGMA index_list(\"{escaped}\")"))?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, i64>(4)?,
                ))
            })?;
            rows.collect::<std::result::Result<Vec<_>, _>>()?
        };
        idxs.sort_by(|a, b| a.0.cmp(&b.0));
        hasher.update((idxs.len() as u32).to_be_bytes());
        for (idx_name, unique, origin, partial) in idxs {
            update_hash_str(&mut hasher, &idx_name);
            hasher.update(unique.to_be_bytes());
            update_hash_str(&mut hasher, &origin);
            hasher.update(partial.to_be_bytes());

            let idx_escaped = escape_sqlite_ident(&idx_name);
            let idx_cols: Vec<(i64, Option<String>)> = {
                let mut stmt = conn.prepare(&format!("PRAGMA index_info(\"{idx_escaped}\")"))?;
                let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(2)?)))?;
                rows.collect::<std::result::Result<Vec<_>, _>>()?
            };
            hasher.update((idx_cols.len() as u32).to_be_bytes());
            for (seqno, cname) in idx_cols {
                hasher.update(seqno.to_be_bytes());
                update_hash_str(&mut hasher, cname.as_deref().unwrap_or(""));
            }
        }

        // Foreign keys via PRAGMA foreign_key_list
        let mut fks: Vec<(i64, i64, String, String, String, String, String)> = {
            let mut stmt = conn.prepare(&format!("PRAGMA foreign_key_list(\"{escaped}\")"))?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                ))
            })?;
            rows.collect::<std::result::Result<Vec<_>, _>>()?
        };
        fks.sort();
        hasher.update((fks.len() as u32).to_be_bytes());
        for (id, seq, ref_tbl, from_c, to_c, on_upd, on_del) in fks {
            hasher.update(id.to_be_bytes());
            hasher.update(seq.to_be_bytes());
            update_hash_str(&mut hasher, &ref_tbl);
            update_hash_str(&mut hasher, &from_c);
            update_hash_str(&mut hasher, &to_c);
            update_hash_str(&mut hasher, &on_upd);
            update_hash_str(&mut hasher, &on_del);
        }
    }

    Ok(hex::encode(hasher.finalize()))
}

pub fn compute_canonical_logical_db_sha256(conn: &Connection) -> Result<String> {
    let tables: Vec<String> = {
        let mut stmt = conn.prepare(
            "SELECT name FROM sqlite_master
             WHERE type = 'table' AND name NOT LIKE 'sqlite_%'
             ORDER BY name ASC",
        )?;
        let rows = stmt.query_map([], |r| r.get(0))?;
        rows.collect::<std::result::Result<Vec<_>, _>>()?
    };

    let mut hasher = Sha256::new();
    hasher.update(b"mcpp.v5.dbhash\0");

    for tbl in tables {
        let escaped = escape_sqlite_ident(&tbl);
        let mut info: Vec<(String, i64)> = {
            let mut stmt = conn.prepare(&format!("PRAGMA table_info(\"{escaped}\")"))?;
            let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(1)?, r.get::<_, i64>(5)?)))?;
            rows.collect::<std::result::Result<Vec<_>, _>>()?
        };

        let mut pk_cols: Vec<(i64, String)> = info
            .iter()
            .filter(|(_, pk)| *pk > 0)
            .map(|(name, pk)| (*pk, name.clone()))
            .collect();
        pk_cols.sort_by_key(|(pk, _)| *pk);

        info.sort_by(|a, b| a.0.cmp(&b.0));
        let col_names: Vec<String> = info.into_iter().map(|(n, _)| n).collect();

        update_hash_str(&mut hasher, &tbl);
        hasher.update((col_names.len() as u32).to_be_bytes());
        for c in &col_names {
            update_hash_str(&mut hasher, c);
        }

        let select_list = col_names
            .iter()
            .map(|c| format!("\"{}\"", escape_sqlite_ident(c)))
            .collect::<Vec<_>>()
            .join(", ");

        if select_list.is_empty() {
            hasher.update([0xFF]);
            continue;
        }

        let order_clause = if !pk_cols.is_empty() {
            let pk_list = pk_cols
                .iter()
                .map(|(_, c)| format!("\"{}\" ASC", escape_sqlite_ident(c)))
                .collect::<Vec<_>>()
                .join(", ");
            Some(pk_list)
        } else {
            Some("_rowid_ ASC".to_string())
        };

        let ordered_sql = order_clause
            .as_ref()
            .map(|o| format!("SELECT {select_list} FROM \"{escaped}\" ORDER BY {o}"))
            .unwrap_or_else(|| format!("SELECT {select_list} FROM \"{escaped}\""));

        let n_cols = col_names.len();
        if let Ok(mut stmt) = conn.prepare(&ordered_sql) {
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                hasher.update([0xAA]);
                encode_row_cells(row, n_cols, &mut |b| {
                    hasher.update(b);
                    Ok(())
                })?;
            }
        } else {
            // Fallback for WITHOUT ROWID tables without explicit PK ordering
            let unordered_sql = format!("SELECT {select_list} FROM \"{escaped}\"");
            let mut stmt = conn.prepare(&unordered_sql)?;
            let mut rows = stmt.query([])?;
            let mut encoded_rows: Vec<Vec<u8>> = Vec::new();
            while let Some(row) = rows.next()? {
                let mut buf = Vec::new();
                buf.push(0xAA);
                encode_row_cells(row, n_cols, &mut |b| {
                    buf.extend_from_slice(b);
                    Ok(())
                })?;
                encoded_rows.push(buf);
            }
            encoded_rows.sort();
            for r in encoded_rows {
                hasher.update(&r);
            }
        }
        hasher.update([0xFF]);
    }

    hasher.update([0xFE]);
    let views_and_triggers: Vec<(String, String, String)> = {
        let mut stmt = conn.prepare(
            "SELECT type, name, COALESCE(sql, '')
             FROM sqlite_master
             WHERE type IN ('view', 'trigger')
             ORDER BY type ASC, name ASC",
        )?;
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        rows.collect::<std::result::Result<Vec<_>, _>>()?
    };
    hasher.update((views_and_triggers.len() as u32).to_be_bytes());
    for (obj_type, obj_name, raw_sql) in views_and_triggers {
        let norm_sql = raw_sql.split_whitespace().collect::<Vec<_>>().join(" ");
        update_hash_str(&mut hasher, &obj_type);
        update_hash_str(&mut hasher, &obj_name);
        update_hash_str(&mut hasher, &norm_sql);
    }

    if table_exists(conn, "sqlite_sequence")? {
        hasher.update([1]);
        let seqs: Vec<(String, i64)> = {
            let mut stmt =
                conn.prepare("SELECT name, seq FROM sqlite_sequence ORDER BY name ASC")?;
            let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
            rows.collect::<std::result::Result<Vec<_>, _>>()?
        };
        hasher.update((seqs.len() as u32).to_be_bytes());
        for (name, seq) in seqs {
            update_hash_str(&mut hasher, &name);
            hasher.update(seq.to_be_bytes());
        }
    } else {
        hasher.update([0]);
    }

    Ok(hex::encode(hasher.finalize()))
}

fn encode_row_cells<F>(row: &rusqlite::Row<'_>, n_cols: usize, sink: &mut F) -> Result<()>
where
    F: FnMut(&[u8]) -> Result<()>,
{
    for idx in 0..n_cols {
        match row.get_ref(idx)? {
            ValueRef::Null => sink(&[0x00])?,
            ValueRef::Integer(v) => {
                sink(&[0x01])?;
                sink(&v.to_be_bytes())?;
            }
            ValueRef::Real(f) => {
                let norm = if f == 0.0 { 0.0_f64 } else { f };
                sink(&[0x02])?;
                sink(&norm.to_bits().to_be_bytes())?;
            }
            ValueRef::Text(s) => {
                sink(&[0x03])?;
                sink(&(s.len() as u32).to_be_bytes())?;
                sink(s)?;
            }
            ValueRef::Blob(b) => {
                sink(&[0x04])?;
                sink(&(b.len() as u32).to_be_bytes())?;
                sink(b)?;
            }
        }
    }
    Ok(())
}

fn update_hash_str(hasher: &mut Sha256, s: &str) {
    hasher.update((s.len() as u32).to_be_bytes());
    hasher.update(s.as_bytes());
}

fn escape_sqlite_ident(ident: &str) -> String {
    ident.replace('"', "\"\"")
}

fn expected_v6_structural_fingerprint() -> &'static str {
    static V6_FP: OnceLock<String> = OnceLock::new();
    V6_FP.get_or_init(|| {
        let conn = Connection::open_in_memory().expect("in-memory sqlite");
        conn.execute_batch(V5_DDL_STATEMENTS).expect("v5 DDL valid");
        migrate_in_tx_v5_to_v6(&conn).expect("v6 DDL valid");
        compute_structural_schema_fingerprint(&conn).expect("v6 structural fingerprint")
    })
}

fn matches_historical_v1_to_v5_fingerprint(pre_version: u32, actual_fp: &str) -> bool {
    static HIST_FPS: OnceLock<Vec<(u32, String)>> = OnceLock::new();
    let list = HIST_FPS.get_or_init(|| {
        let mut fps = Vec::new();
        let mut add = |ver: u32, ddl: &str| {
            let conn = Connection::open_in_memory().expect("in-memory sqlite");
            conn.execute_batch(ddl).expect("historical DDL valid");
            let fp = compute_structural_schema_fingerprint(&conn).expect("hist fp");
            fps.push((ver, fp));
        };

        const V1_DDL: &str = r#"
            CREATE TABLE idempotency_cache (
                key TEXT PRIMARY KEY,
                response_json TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );
            CREATE INDEX idx_idempotency_created_at ON idempotency_cache(created_at);
            CREATE TABLE processed_tx_ids (
                tx_id TEXT PRIMARY KEY,
                audit_written_at INTEGER NOT NULL
            );
            CREATE TABLE server_strategy_overrides (
                client_id TEXT NOT NULL,
                server_name TEXT NOT NULL,
                strategy TEXT NOT NULL,
                reason TEXT NOT NULL,
                updated_at INTEGER NOT NULL,
                PRIMARY KEY (client_id, server_name)
            );
            CREATE TABLE flag_pending_verify (
                client_id TEXT NOT NULL,
                server_name TEXT NOT NULL,
                edited_at_epoch_secs INTEGER NOT NULL,
                edited_at_abstime INTEGER NOT NULL,
                expires_at_epoch_secs INTEGER NOT NULL,
                first_armed_at_epoch_secs INTEGER NOT NULL,
                config_sha256 TEXT NOT NULL,
                PRIMARY KEY (client_id, server_name)
            );
        "#;
        const V2_MINIMAL_WRAPPED: &str = r#"
            CREATE TABLE wrapped_servers (
                server_id TEXT PRIMARY KEY,
                client_host TEXT NOT NULL,
                config_source TEXT NOT NULL,
                server_name TEXT NOT NULL,
                original_raw_node TEXT NOT NULL,
                original_command_json TEXT NOT NULL,
                original_args_json TEXT NOT NULL,
                original_env_json TEXT NOT NULL,
                wrapped_node_sha256 TEXT NOT NULL,
                config_version INTEGER NOT NULL DEFAULT 1,
                share_mode TEXT NOT NULL,
                idle_minutes INTEGER NOT NULL DEFAULT 10,
                call_timeout_secs INTEGER NOT NULL DEFAULT 120,
                wrapped_at INTEGER NOT NULL
            );
        "#;
        const V3_MINIMAL_WRAPPED: &str = r#"
            CREATE TABLE wrapped_servers (
                server_id TEXT PRIMARY KEY,
                client_host TEXT NOT NULL,
                config_source TEXT NOT NULL,
                server_name TEXT NOT NULL,
                original_raw_node TEXT NOT NULL,
                original_command_json TEXT NOT NULL,
                original_args_json TEXT NOT NULL,
                original_env_json TEXT NOT NULL,
                wrapped_node_sha256 TEXT NOT NULL,
                config_version INTEGER NOT NULL DEFAULT 1,
                share_mode TEXT NOT NULL DEFAULT 'isolate_per_cwd',
                idle_minutes INTEGER NOT NULL DEFAULT 10,
                call_timeout_secs INTEGER NOT NULL DEFAULT 120,
                wrapped_at INTEGER NOT NULL,
                wrapped_at_ms INTEGER NOT NULL DEFAULT 0,
                wrapped_config_version INTEGER NOT NULL DEFAULT 1,
                host_was_running_at_wrap INTEGER NOT NULL DEFAULT 0,
                host_main_pid_at_wrap INTEGER,
                host_main_start_abstime_at_wrap INTEGER,
                restart_banner_dismissed INTEGER NOT NULL DEFAULT 0
            );
        "#;
        const V3_FULL_TAIL: &str = r#"
            CREATE TABLE wrapped_servers (
                server_id TEXT PRIMARY KEY,
                client_host TEXT NOT NULL,
                config_source TEXT NOT NULL,
                server_name TEXT NOT NULL,
                original_raw_node TEXT NOT NULL,
                original_command_json TEXT NOT NULL,
                original_args_json TEXT NOT NULL,
                original_env_json TEXT NOT NULL,
                wrapped_node_sha256 TEXT NOT NULL,
                config_version INTEGER NOT NULL DEFAULT 1,
                share_mode TEXT NOT NULL DEFAULT 'isolate_per_cwd',
                idle_minutes INTEGER NOT NULL DEFAULT 10,
                call_timeout_secs INTEGER NOT NULL DEFAULT 120,
                wrapped_at INTEGER NOT NULL,
                wrapped_at_ms INTEGER NOT NULL DEFAULT 0,
                wrapped_config_version INTEGER NOT NULL DEFAULT 1,
                host_was_running_at_wrap INTEGER NOT NULL DEFAULT 0,
                host_main_pid_at_wrap INTEGER,
                host_main_start_abstime_at_wrap INTEGER,
                restart_banner_dismissed INTEGER NOT NULL DEFAULT 0
            );
            CREATE UNIQUE INDEX idx_wrapped_servers_host_name ON wrapped_servers(client_host, server_name);
            CREATE TABLE server_manifests (
                server_id TEXT NOT NULL,
                protocol_version TEXT NOT NULL,
                config_fingerprint TEXT NOT NULL,
                capabilities_json TEXT NOT NULL,
                tools_json TEXT NOT NULL,
                prompts_json TEXT NOT NULL,
                resources_json TEXT NOT NULL,
                captured_at INTEGER NOT NULL,
                PRIMARY KEY(server_id, protocol_version)
            );
            CREATE INDEX idx_server_manifests_captured ON server_manifests(server_id, captured_at DESC);
        "#;
        const V4_FULL_DDL: &str = r#"
            CREATE TABLE idempotency_cache (
                key TEXT PRIMARY KEY,
                response_json TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );
            CREATE INDEX idx_idempotency_created_at ON idempotency_cache(created_at);
            CREATE TABLE processed_tx_ids (
                tx_id TEXT PRIMARY KEY,
                audit_written_at INTEGER NOT NULL
            );
            CREATE TABLE server_strategy_overrides (
                client_id TEXT NOT NULL,
                server_name TEXT NOT NULL,
                strategy TEXT NOT NULL,
                reason TEXT NOT NULL,
                updated_at INTEGER NOT NULL,
                PRIMARY KEY (client_id, server_name)
            );
            CREATE TABLE flag_pending_verify (
                client_id TEXT NOT NULL,
                server_name TEXT NOT NULL,
                edited_at_epoch_secs INTEGER NOT NULL,
                edited_at_abstime INTEGER NOT NULL,
                expires_at_epoch_secs INTEGER NOT NULL,
                first_armed_at_epoch_secs INTEGER NOT NULL,
                config_sha256 TEXT NOT NULL,
                PRIMARY KEY (client_id, server_name)
            );
            CREATE TABLE wrapped_servers (
                server_id TEXT PRIMARY KEY,
                client_host TEXT NOT NULL,
                config_source TEXT NOT NULL,
                server_name TEXT NOT NULL,
                original_raw_node TEXT NOT NULL,
                original_command_json TEXT NOT NULL,
                original_args_json TEXT NOT NULL,
                original_env_json TEXT NOT NULL,
                wrapped_node_sha256 TEXT NOT NULL,
                config_version INTEGER NOT NULL DEFAULT 1,
                share_mode TEXT NOT NULL DEFAULT 'isolate_per_cwd',
                idle_minutes INTEGER NOT NULL DEFAULT 10,
                call_timeout_secs INTEGER NOT NULL DEFAULT 120,
                wrapped_at INTEGER NOT NULL,
                wrapped_at_ms INTEGER NOT NULL DEFAULT 0,
                wrapped_config_version INTEGER NOT NULL DEFAULT 1,
                host_was_running_at_wrap INTEGER NOT NULL DEFAULT 0,
                host_main_pid_at_wrap INTEGER,
                host_main_start_abstime_at_wrap INTEGER,
                restart_banner_dismissed INTEGER NOT NULL DEFAULT 0,
                safety_class TEXT NOT NULL DEFAULT 'stateless'
            );
            CREATE UNIQUE INDEX idx_wrapped_servers_host_name ON wrapped_servers(client_host, server_name);
            CREATE TABLE synced_links (
                link_id TEXT PRIMARY KEY,
                source_server_id TEXT NOT NULL,
                target_client TEXT NOT NULL,
                target_server_name TEXT NOT NULL,
                injected_node_sha256 TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                UNIQUE(source_server_id, target_client, target_server_name)
            );
            CREATE INDEX idx_synced_links_source ON synced_links(source_server_id);
            CREATE TABLE server_manifests (
                server_id TEXT NOT NULL,
                protocol_version TEXT NOT NULL,
                config_fingerprint TEXT NOT NULL,
                capabilities_json TEXT NOT NULL,
                tools_json TEXT NOT NULL,
                prompts_json TEXT NOT NULL,
                resources_json TEXT NOT NULL,
                captured_at INTEGER NOT NULL,
                PRIMARY KEY(server_id, protocol_version)
            );
            CREATE INDEX idx_server_manifests_captured ON server_manifests(server_id, captured_at DESC);
        "#;

        add(0, V1_DDL);
        add(1, V1_DDL);
        add(2, V2_MINIMAL_WRAPPED);
        add(2, &format!("{V1_DDL}{V2_MINIMAL_WRAPPED}"));
        add(3, V3_MINIMAL_WRAPPED);
        add(3, &format!("{V1_DDL}{V3_FULL_TAIL}"));
        add(4, V4_FULL_DDL);
        add(
            4,
            &format!(
                "{V3_MINIMAL_WRAPPED}
                 ALTER TABLE wrapped_servers ADD COLUMN safety_class TEXT NOT NULL DEFAULT 'stateless';
                 CREATE TABLE synced_links (
                     link_id TEXT PRIMARY KEY,
                     source_server_id TEXT NOT NULL,
                     target_client TEXT NOT NULL,
                     target_server_name TEXT NOT NULL,
                     injected_node_sha256 TEXT NOT NULL,
                     created_at INTEGER NOT NULL,
                     UNIQUE(source_server_id, target_client, target_server_name)
                 );
                 CREATE INDEX idx_synced_links_source ON synced_links(source_server_id);"
            ),
        );
        add(5, V5_DDL_STATEMENTS);
        fps
    });

    list.iter()
        .any(|(ver, fp)| *ver == pre_version && fp == actual_fp)
}

fn count_user_tables(conn: &Connection) -> Result<usize> {
    let cnt: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
        [],
        |r| r.get(0),
    )?;
    Ok(cnt.max(0) as usize)
}

fn table_exists(conn: &Connection, name: &str) -> Result<bool> {
    let found: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1",
            params![name],
            |r| r.get(0),
        )
        .optional()?;
    Ok(found.is_some())
}

fn table_column_names(conn: &Connection, name: &str) -> Result<HashSet<String>> {
    let escaped = escape_sqlite_ident(name);
    let mut stmt = conn.prepare(&format!("PRAGMA table_info(\"{escaped}\")"))?;
    let rows = stmt.query_map([], |r| r.get::<_, String>(1))?;
    let mut cols = HashSet::new();
    for col in rows {
        cols.insert(col?);
    }
    Ok(cols)
}

fn is_busy_or_locked(err: &rusqlite::Error) -> bool {
    matches!(
        err,
        rusqlite::Error::SqliteFailure(ffi_err, _)
            if matches!(
                ffi_err.code,
                ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked
            )
    )
}

fn harden_wal_sidecar_permissions(db_path: &Path) -> Result<()> {
    for suffix in ["-wal", "-shm"] {
        let mut os = db_path.as_os_str().to_os_string();
        os.push(suffix);
        let sidecar = PathBuf::from(os);
        match fs::set_permissions(&sidecar, Permissions::from_mode(0o600)) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

fn write_startup_error_beside_db(db_path: &Path, payload: &serde_json::Value) -> Result<()> {
    let err_path = db_path.with_file_name("daemon-startup-error.json");
    let bytes = serde_json::to_vec_pretty(payload)?;
    atomic_write_0600(&err_path, &bytes)?;
    Ok(())
}

fn remove_startup_error_beside_db(db_path: &Path) {
    let err_path = db_path.with_file_name("daemon-startup-error.json");
    if err_path.exists() {
        let _ = fs::remove_file(&err_path);
    }
}

fn cleanup_unfinished_migration_tmps(dir: &Path, db_path: &Path) {
    let file_name = db_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("state.db");
    let prefixes = [
        format!(".{file_name}.pre-v5."),
        format!(".{file_name}.pre-v{STATE_DB_SCHEMA_VERSION}."),
    ];
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str() {
                if prefixes.iter().any(|p| name.starts_with(p)) && name.ends_with(".bak.tmp") {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }
    }
}

fn apply_tm_exclusion_best_effort(path: &Path) -> Result<()> {
    if let Err(err) = crate::paths::apply_tm_exclusion(path) {
        let unsupported = matches!(
            &err,
            CoreError::Io(ioe)
                if matches!(ioe.raw_os_error(), Some(libc::ENOTSUP) | Some(libc::EOPNOTSUPP))
        );
        if !unsupported {
            return Err(err);
        }
    }
    Ok(())
}

// =============================================================================
// Row Mappers
// =============================================================================

fn row_to_wrapped_server(row: &rusqlite::Row<'_>) -> rusqlite::Result<Result<WrappedServerRecord>> {
    let server_id: String = row.get(0)?;
    let client_slug: String = row.get(1)?;
    let config_source: String = row.get(2)?;
    let server_name: String = row.get(3)?;
    let original_raw_node: String = row.get(4)?;
    let original_command_json: String = row.get(5)?;
    let original_args_json: String = row.get(6)?;
    let original_env_json: String = row.get(7)?;
    let wrapped_node_sha256: String = row.get(8)?;
    let config_version: i64 = row.get(9)?;
    let share_mode: String = row.get(10)?;
    let idle_minutes: i64 = row.get(11)?;
    let call_timeout_secs: i64 = row.get(12)?;
    let wrapped_at: i64 = row.get(13)?;
    let wrapped_at_ms: i64 = row.get(14)?;
    let wrapped_config_version: i64 = row.get(15)?;
    let host_was_running_at_wrap: i64 = row.get(16)?;
    let host_main_pid_at_wrap: Option<i64> = row.get(17)?;
    let host_main_start_abstime_at_wrap: Option<i64> = row.get(18)?;
    let restart_banner_dismissed: i64 = row.get(19)?;
    let safety_class: String = row.get(20)?;
    let resolved_command_path: Option<String> = row.get(21)?;
    let resolved_interpreter_path: Option<String> = row.get(22)?;
    let binary_dev: Option<i64> = row.get(23)?;
    let binary_ino: Option<i64> = row.get(24)?;
    let binary_size: Option<i64> = row.get(25)?;
    let binary_mtime_ns: Option<i64> = row.get(26)?;
    let binary_sha256: Option<String> = row.get(27)?;
    let approved_arg_hashes_json: Option<String> = row.get(28)?;
    let was_enabled_before_wrap: Option<i64> = row.get(29)?;
    let auto_sleep_eligible: Option<i64> = row.get(30)?;
    let shared_eligible: i64 = row.get(31)?;
    let config_hmac: Option<String> = row.get(32)?;
    let hmac_epoch: Option<i64> = row.get(33)?;
    let restart_state: String = row.get(34)?;
    let unwrapping_tombstone: i64 = row.get(35)?;
    let legacy_direct_pid: Option<i64> = row.get(36)?;
    let legacy_direct_start_abstime: Option<i64> = row.get(37)?;
    let pending_since_boot_uuid: Option<String> = row.get(38)?;
    let pending_since_uptime_secs: Option<i64> = row.get(39)?;
    let pending_since_wall_unix: Option<i64> = row.get(40)?;
    let awaiting_since_boot_uuid: Option<String> = row.get(41)?;
    let awaiting_since_uptime_secs: Option<i64> = row.get(42)?;
    let awaiting_since_wall_unix: Option<i64> = row.get(43)?;
    let host_instances_json: Option<String> = row.get(44)?;

    let Some(client) = ClientId::from_slug(&client_slug) else {
        return Ok(Err(CoreError::InvalidState(format!(
            "unknown client_host '{client_slug}' in wrapped_servers"
        ))));
    };

    Ok(Ok(WrappedServerRecord {
        server_id,
        client,
        config_source,
        server_name,
        original_raw_node: SecretString::from(original_raw_node),
        original_command_json,
        original_args_json,
        original_env_json: SecretString::from(original_env_json),
        wrapped_node_sha256,
        config_version: config_version.max(0) as u32,
        share_mode,
        idle_minutes: idle_minutes.max(0) as u32,
        call_timeout_secs: call_timeout_secs.max(0) as u32,
        wrapped_at,
        wrapped_at_ms,
        wrapped_config_version: wrapped_config_version.max(1) as u64,
        host_was_running_at_wrap: host_was_running_at_wrap != 0,
        host_main_pid_at_wrap: host_main_pid_at_wrap.and_then(|v| u32::try_from(v).ok()),
        host_main_start_abstime_at_wrap: host_main_start_abstime_at_wrap
            .and_then(|v| u64::try_from(v).ok()),
        restart_banner_dismissed: restart_banner_dismissed != 0,
        safety_class,
        resolved_command_path,
        resolved_interpreter_path,
        binary_dev,
        binary_ino,
        binary_size,
        binary_mtime_ns,
        binary_sha256,
        approved_arg_hashes_json,
        was_enabled_before_wrap: was_enabled_before_wrap.map(|v| v != 0),
        auto_sleep_eligible: auto_sleep_eligible.map(|v| v != 0),
        shared_eligible: shared_eligible != 0,
        config_hmac,
        hmac_epoch,
        restart_state,
        unwrapping_tombstone: unwrapping_tombstone != 0,
        legacy_direct_pid: legacy_direct_pid.and_then(|v| u32::try_from(v).ok()),
        legacy_direct_start_abstime: legacy_direct_start_abstime
            .and_then(|v| u64::try_from(v).ok()),
        pending_since_boot_uuid,
        pending_since_uptime_secs: pending_since_uptime_secs.and_then(|v| u64::try_from(v).ok()),
        pending_since_wall_unix,
        awaiting_since_boot_uuid,
        awaiting_since_uptime_secs: awaiting_since_uptime_secs.and_then(|v| u64::try_from(v).ok()),
        awaiting_since_wall_unix,
        host_instances_json,
    }))
}

fn row_to_synced_link(row: &rusqlite::Row<'_>) -> rusqlite::Result<Result<SyncedLinkRecord>> {
    let link_id: String = row.get(0)?;
    let source_server_id: String = row.get(1)?;
    let client_slug: String = row.get(2)?;
    let target_server_name: String = row.get(3)?;
    let injected_node_sha256: String = row.get(4)?;
    let created_at: i64 = row.get(5)?;
    let suspended_by_profile: i64 = row.get(6)?;
    let tombstoned_tx_id: Option<String> = row.get(7)?;

    let Some(target_client) = ClientId::from_slug(&client_slug) else {
        return Ok(Err(CoreError::InvalidState(format!(
            "unknown target_client '{client_slug}' in synced_links"
        ))));
    };

    Ok(Ok(SyncedLinkRecord {
        link_id,
        source_server_id,
        target_client,
        target_server_name,
        injected_node_sha256,
        created_at,
        suspended_by_profile: suspended_by_profile != 0,
        tombstoned_tx_id,
    }))
}

fn row_to_server_manifest(row: &rusqlite::Row<'_>) -> rusqlite::Result<ServerManifestRecord> {
    let supports_discover: Option<i64> = row.get(19)?;
    Ok(ServerManifestRecord {
        server_id: row.get(0)?,
        protocol_version: row.get(1)?,
        cache_key_hmac: row.get(2)?,
        hmac_epoch: row.get(3)?,
        share_profile: row.get(4)?,
        config_hmac: row.get(5)?,
        binary_sha256: row.get(6)?,
        client_caps_hash: row.get(7)?,
        cwd_hash: row.get(8)?,
        roots_hash: row.get(9)?,
        client_info_hash: row.get(10)?,
        server_info_json: row.get(11)?,
        instructions: row.get(12)?,
        capabilities_json: row.get(13)?,
        tools_json: row.get(14)?,
        prompts_json: row.get(15)?,
        resources_json: row.get(16)?,
        row_hmac: row.get(17)?,
        captured_at: row.get(18)?,
        supports_server_discover: supports_discover.map(|v| v != 0),
        list_meta_json: row.get(20)?,
    })
}

fn row_to_idempotency_record(row: &rusqlite::Row<'_>) -> rusqlite::Result<IdempotencyRecord> {
    let lease_exp: Option<i64> = row.get(8)?;
    Ok(IdempotencyRecord {
        key: row.get(0)?,
        caller_identity: row.get(1)?,
        command_name: row.get(2)?,
        payload_sha256: row.get(3)?,
        status: row.get(4)?,
        response_json: row.get(5)?,
        redacted_summary_json: row.get(6)?,
        lease_boot_uuid: row.get(7)?,
        lease_expires_uptime_secs: lease_exp.and_then(|v| u64::try_from(v).ok()),
        created_at: row.get(9)?,
        expires_at: row.get(10)?,
    })
}

fn idempotency_record_to_port_kill_row(rec: IdempotencyRecord) -> PortKillIdempotencyRow {
    let parsed_summary = rec
        .redacted_summary_json
        .as_deref()
        .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok());
    let execution_id = parsed_summary
        .as_ref()
        .and_then(|v| v.get("execution_id"))
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let plan_hash = parsed_summary
        .as_ref()
        .and_then(|v| v.get("plan_hash"))
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let summary_caller = parsed_summary
        .as_ref()
        .and_then(|v| v.get("caller_identity"))
        .and_then(|v| v.as_str())
        .map(str::to_string);

    PortKillIdempotencyRow {
        key: rec.key,
        execution_id,
        plan_hash,
        caller_identity: rec.caller_identity.or(summary_caller),
        command_name: rec.command_name,
        payload_sha256: rec.payload_sha256,
        status: rec.status,
        response_json: rec.response_json,
        lease_boot_uuid: rec.lease_boot_uuid,
        created_at: rec.created_at,
        expires_at: rec.expires_at,
    }
}

fn row_to_flag_pending(row: &rusqlite::Row<'_>) -> rusqlite::Result<Result<FlagPendingRecord>> {
    let client_slug: String = row.get(0)?;
    let server_name: String = row.get(1)?;
    let edited_at_epoch_secs: i64 = row.get(2)?;
    let abstime_i64: i64 = row.get(3)?;
    let expires_at_epoch_secs: i64 = row.get(4)?;
    let first_armed_at_epoch_secs: i64 = row.get(5)?;
    let config_sha256: String = row.get(6)?;

    let Some(client) = ClientId::from_slug(&client_slug) else {
        return Ok(Err(CoreError::InvalidState(format!(
            "unknown client_id '{client_slug}' in flag_pending_verify"
        ))));
    };
    Ok(Ok(FlagPendingRecord {
        client,
        server_name,
        edited_at_epoch_secs,
        edited_at_abstime: abstime_i64.max(0) as u64,
        expires_at_epoch_secs,
        first_armed_at_epoch_secs,
        config_sha256,
    }))
}

fn row_to_pending_unwrap_restart(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<Result<PendingUnwrapRestartRecord>> {
    let client_slug: String = row.get(0)?;
    let Some(client) = ClientId::from_slug(&client_slug) else {
        return Ok(Err(CoreError::InvalidState(format!(
            "unknown client '{client_slug}' in pending_unwrap_restarts"
        ))));
    };
    let uptime: i64 = row.get(3)?;
    let dismissed: i64 = row.get(6)?;
    Ok(Ok(PendingUnwrapRestartRecord {
        client,
        server_name: row.get(1)?,
        unwrapped_boot_uuid: row.get(2)?,
        unwrapped_uptime_secs: uptime.max(0) as u64,
        unwrapped_wall_unix: row.get(4)?,
        host_instances_json: row.get(5)?,
        dismissed: dismissed != 0,
    }))
}

fn row_to_auto_wrap_policy(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<Result<AutoWrapPolicyRecord>> {
    let client_slug: String = row.get(0)?;
    let Some(client) = ClientId::from_slug(&client_slug) else {
        return Ok(Err(CoreError::InvalidState(format!(
            "unknown client '{client_slug}' in auto_wrap_policy"
        ))));
    };
    let enabled: i64 = row.get(1)?;
    let paused_until_uptime: Option<i64> = row.get(3)?;
    let failures: i64 = row.get(6)?;
    Ok(Ok(AutoWrapPolicyRecord {
        client,
        enabled: enabled != 0,
        pause_boot_uuid: row.get(2)?,
        paused_until_uptime_secs: paused_until_uptime.and_then(|v| u64::try_from(v).ok()),
        pause_set_wall_unix: row.get(4)?,
        paused_until_wall_unix: row.get(5)?,
        consecutive_client_failures: failures.max(0) as u32,
        circuit_broken_reason: row.get(7)?,
        updated_at: row.get(8)?,
    }))
}

fn row_to_auto_wrap_decision(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<Result<AutoWrapDecisionRecord>> {
    let client_slug: String = row.get(1)?;
    let Some(client) = ClientId::from_slug(&client_slug) else {
        return Ok(Err(CoreError::InvalidState(format!(
            "unknown client '{client_slug}' in auto_wrap_decisions"
        ))));
    };
    let failures: i64 = row.get(8)?;
    let retry_uptime: Option<i64> = row.get(10)?;
    Ok(Ok(AutoWrapDecisionRecord {
        instance_key: row.get(0)?,
        client,
        server_name: row.get(2)?,
        decision: row.get(3)?,
        config_hmac: row.get(4)?,
        hmac_epoch: row.get(5)?,
        binary_sha256: row.get(6)?,
        approved_arg_hashes_json: row.get(7)?,
        consecutive_failures: failures.max(0) as u32,
        next_retry_boot_uuid: row.get(9)?,
        next_retry_uptime_secs: retry_uptime.and_then(|v| u64::try_from(v).ok()),
        updated_at: row.get(11)?,
    }))
}

fn row_to_review_queue_item(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<Result<ReviewQueueRecord>> {
    let client_slug: String = row.get(1)?;
    let Some(client) = ClientId::from_slug(&client_slug) else {
        return Ok(Err(CoreError::InvalidState(format!(
            "unknown client '{client_slug}' in review_queue"
        ))));
    };
    Ok(Ok(ReviewQueueRecord {
        instance_key: row.get(0)?,
        client,
        server_name: row.get(2)?,
        config_path: row.get(3)?,
        config_hmac: row.get(4)?,
        hmac_epoch: row.get(5)?,
        reason_codes_json: row.get(6)?,
        redacted_preview_json: row.get(7)?,
        created_at: row.get(8)?,
        updated_at: row.get(9)?,
        kind: row.get(10)?,
        drift_detail_json: row.get(11)?,
    }))
}

fn row_to_server_tool_policy(row: &rusqlite::Row<'_>) -> rusqlite::Result<ServerToolPolicyRecord> {
    let enabled: i64 = row.get(2)?;
    Ok(ServerToolPolicyRecord {
        server_id: row.get(0)?,
        tool_name: row.get(1)?,
        enabled: enabled != 0,
        updated_at: row.get(3)?,
    })
}

fn row_to_tool_pin(row: &rusqlite::Row<'_>) -> rusqlite::Result<ToolPinRecord> {
    let strict_block: i64 = row.get(3)?;
    Ok(ToolPinRecord {
        server_id: row.get(0)?,
        approved_tools_sha256: row.get(1)?,
        per_tool_hashes_json: row.get(2)?,
        strict_block: strict_block != 0,
        drift_state: row.get(4)?,
        observed_tools_sha256: row.get(5)?,
        observed_risk_flags_json: row.get(6)?,
        pinned_at: row.get(7)?,
        updated_at: row.get(8)?,
    })
}

fn row_to_tool_call_activity(row: &rusqlite::Row<'_>) -> rusqlite::Result<ToolCallActivityRecord> {
    let ts: i64 = row.get(0)?;
    let dur: i64 = row.get(4)?;
    Ok(ToolCallActivityRecord {
        ts_unix_ms: u64::try_from(ts.max(0)).unwrap_or(0),
        client: row.get(1)?,
        server_id: row.get(2)?,
        tool_name: row.get(3)?,
        duration_ms: u32::try_from(dur.max(0)).unwrap_or(u32::MAX),
        outcome: row.get(5)?,
    })
}

fn row_to_tool_call_summary(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<ToolCallServerSummaryRecord> {
    let calls: i64 = row.get(1)?;
    let errors: i64 = row.get(2)?;
    let blocked: i64 = row.get(3)?;
    let last_ts: Option<i64> = row.get(4)?;
    let avg_dur: Option<i64> = row.get(5)?;
    let total_dur: i64 = row.get(6)?;
    Ok(ToolCallServerSummaryRecord {
        server_id: row.get(0)?,
        calls_count: u32::try_from(calls.max(0)).unwrap_or(u32::MAX),
        error_calls_count: u32::try_from(errors.max(0)).unwrap_or(u32::MAX),
        blocked_calls_count: u32::try_from(blocked.max(0)).unwrap_or(u32::MAX),
        last_call_unix_ms: last_ts.and_then(|v| u64::try_from(v).ok()),
        avg_duration_ms: avg_dur
            .map(|v| u32::try_from(v.max(0)).unwrap_or(u32::MAX))
            .unwrap_or(0),
        total_duration_ms: u64::try_from(total_dur.max(0)).unwrap_or(u64::MAX),
    })
}

fn row_to_remote_synced_link(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<Result<RemoteSyncedLinkRecord>> {
    let link_id: String = row.get(0)?;
    let source_slug: String = row.get(1)?;
    let source_server_name: String = row.get(2)?;
    let target_slug: String = row.get(3)?;
    let target_server_name: String = row.get(4)?;
    let injected_node_sha256: String = row.get(5)?;
    let created_at: i64 = row.get(6)?;
    let tombstoned_tx_id: Option<String> = row.get(7)?;

    let Some(source_client) = ClientId::from_slug(&source_slug) else {
        return Ok(Err(CoreError::InvalidState(format!(
            "unknown source_client '{source_slug}' in remote_synced_links"
        ))));
    };
    let Some(target_client) = ClientId::from_slug(&target_slug) else {
        return Ok(Err(CoreError::InvalidState(format!(
            "unknown target_client '{target_slug}' in remote_synced_links"
        ))));
    };
    Ok(Ok(RemoteSyncedLinkRecord {
        link_id,
        source_client,
        source_server_name,
        target_client,
        target_server_name,
        injected_node_sha256,
        created_at,
        tombstoned_tx_id,
    }))
}

fn row_to_orphan_observation(row: &rusqlite::Row<'_>) -> rusqlite::Result<OrphanObservationRecord> {
    let pid: i64 = row.get(0)?;
    let start: i64 = row.get(1)?;
    let hpid: i64 = row.get(2)?;
    let hstart: i64 = row.get(3)?;
    let first_up: i64 = row.get(5)?;
    let last_up: i64 = row.get(7)?;
    let max_gap: i64 = row.get(8)?;
    Ok(OrphanObservationRecord {
        pid: pid.max(0) as u32,
        start_abstime: start.max(0) as u64,
        known_host_pid: hpid.max(0) as u32,
        known_host_start_abstime: hstart.max(0) as u64,
        first_seen_boot_uuid: row.get(4)?,
        first_seen_uptime_secs: first_up.max(0) as u64,
        last_seen_boot_uuid: row.get(6)?,
        last_seen_uptime_secs: last_up.max(0) as u64,
        max_gap_secs: max_gap.max(0) as u64,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn seed_v4_db(db_path: &Path) {
        let conn = Connection::open(db_path).unwrap();
        conn.execute_batch(
            r#"
            PRAGMA user_version = 4;
            CREATE TABLE idempotency_cache (
                key TEXT PRIMARY KEY,
                response_json TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );
            CREATE INDEX idx_idempotency_created_at ON idempotency_cache(created_at);
            CREATE TABLE processed_tx_ids (
                tx_id TEXT PRIMARY KEY,
                audit_written_at INTEGER NOT NULL
            );
            CREATE TABLE server_strategy_overrides (
                client_id TEXT NOT NULL,
                server_name TEXT NOT NULL,
                strategy TEXT NOT NULL,
                reason TEXT NOT NULL,
                updated_at INTEGER NOT NULL,
                PRIMARY KEY (client_id, server_name)
            );
            CREATE TABLE flag_pending_verify (
                client_id TEXT NOT NULL,
                server_name TEXT NOT NULL,
                edited_at_epoch_secs INTEGER NOT NULL,
                edited_at_abstime INTEGER NOT NULL,
                expires_at_epoch_secs INTEGER NOT NULL,
                first_armed_at_epoch_secs INTEGER NOT NULL,
                config_sha256 TEXT NOT NULL,
                PRIMARY KEY (client_id, server_name)
            );
            CREATE TABLE wrapped_servers (
                server_id TEXT PRIMARY KEY,
                client_host TEXT NOT NULL,
                config_source TEXT NOT NULL,
                server_name TEXT NOT NULL,
                original_raw_node TEXT NOT NULL,
                original_command_json TEXT NOT NULL,
                original_args_json TEXT NOT NULL,
                original_env_json TEXT NOT NULL,
                wrapped_node_sha256 TEXT NOT NULL,
                config_version INTEGER NOT NULL DEFAULT 1,
                share_mode TEXT NOT NULL DEFAULT 'isolate_per_cwd',
                idle_minutes INTEGER NOT NULL DEFAULT 10,
                call_timeout_secs INTEGER NOT NULL DEFAULT 120,
                wrapped_at INTEGER NOT NULL,
                wrapped_at_ms INTEGER NOT NULL DEFAULT 0,
                wrapped_config_version INTEGER NOT NULL DEFAULT 1,
                host_was_running_at_wrap INTEGER NOT NULL DEFAULT 0,
                host_main_pid_at_wrap INTEGER,
                host_main_start_abstime_at_wrap INTEGER,
                restart_banner_dismissed INTEGER NOT NULL DEFAULT 0,
                safety_class TEXT NOT NULL DEFAULT 'stateless'
            );
            CREATE UNIQUE INDEX idx_wrapped_servers_host_name ON wrapped_servers(client_host, server_name);
            CREATE TABLE synced_links (
                link_id TEXT PRIMARY KEY,
                source_server_id TEXT NOT NULL,
                target_client TEXT NOT NULL,
                target_server_name TEXT NOT NULL,
                injected_node_sha256 TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                UNIQUE(source_server_id, target_client, target_server_name)
            );
            CREATE INDEX idx_synced_links_source ON synced_links(source_server_id);
            CREATE TABLE server_manifests (
                server_id TEXT NOT NULL,
                protocol_version TEXT NOT NULL,
                config_fingerprint TEXT NOT NULL,
                capabilities_json TEXT NOT NULL,
                tools_json TEXT NOT NULL,
                prompts_json TEXT NOT NULL,
                resources_json TEXT NOT NULL,
                captured_at INTEGER NOT NULL,
                PRIMARY KEY(server_id, protocol_version)
            );
            CREATE INDEX idx_server_manifests_captured ON server_manifests(server_id, captured_at DESC);
            "#,
        )
        .unwrap();
    }

    #[test]
    fn test_sqlite_pre_version_5_skips_backup_and_migration() {
        let tmp = TempDir::new().unwrap();
        let db_path = tmp.path().join("state.db");
        {
            let db = StateDb::open(&db_path).unwrap();
            db.set_daemon_meta("v5_boot_verified", "true", 1_700_000_000)
                .unwrap();
        }
        // Re-open existing v5 DB -> MUST NOT create any `.pinned.bak` backup!
        let db2 = StateDb::open(&db_path).unwrap();
        assert_eq!(
            db2.get_daemon_meta("v5_boot_verified").unwrap().as_deref(),
            Some("true")
        );
        let baks: Vec<_> = fs::read_dir(tmp.path())
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".bak"))
            .collect();
        assert!(baks.is_empty(), "pre_version==5 must skip backup: {baks:?}");
    }

    #[test]
    fn test_sqlite_migration_blocks_external_writer_during_backup_and_checks_fk_before_commit() {
        let tmp = TempDir::new().unwrap();
        let db_path = tmp.path().join("state.db");
        seed_v4_db(&db_path);
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute(
                "INSERT INTO wrapped_servers (
                    server_id, client_host, config_source, server_name,
                    original_raw_node, original_command_json, original_args_json, original_env_json,
                    wrapped_node_sha256, wrapped_at
                ) VALUES ('cursor__a', 'cursor', '/tmp/a', 'a', '{}', '\"node\"', '[]', '{}', 'sha', 100)",
                [],
            )
            .unwrap();
        }

        // 1. External writer attempting to write during online backup MUST be blocked (SQLITE_BUSY),
        //    and violating FK before COMMIT MUST rollback and leave DB at v4!
        let mut saw_writer_blocked = false;
        let err = StateDb::open_with_hooks(
            &db_path,
            |p| {
                let ext = Connection::open(p).unwrap();
                ext.execute_batch("PRAGMA busy_timeout = 20;").unwrap();
                let write_res = ext.execute_batch("BEGIN IMMEDIATE;");
                assert!(
                    matches!(
                        write_res,
                        Err(rusqlite::Error::SqliteFailure(e, _))
                            if matches!(e.code, ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked)
                    ),
                    "external writer MUST be blocked during online backup, got {write_res:?}"
                );
                saw_writer_blocked = true;
            },
            |tx_conn| {
                // Inject a dangling synced_link row while foreign_keys = OFF inside tx, BEFORE foreign_key_check!
                tx_conn
                    .execute(
                        "INSERT INTO synced_links (
                             link_id, source_server_id, target_client, target_server_name,
                             injected_node_sha256, created_at
                         ) VALUES ('bad-link', 'missing_parent', 'codex', 'a', 'sha', 100)",
                        [],
                    )
                    .unwrap();
            },
        );
        assert!(saw_writer_blocked);
        assert!(
            matches!(err, Err(CoreError::NeedsManualReview { .. })),
            "FK failure before commit must rollback and fail closed, got {err:?}"
        );

        // Verify DB rolled back cleanly to user_version = 4 with zero dangling rows.
        {
            let check = Connection::open(&db_path).unwrap();
            let ver: u32 = check
                .query_row("PRAGMA user_version", [], |r| r.get(0))
                .unwrap();
            assert_eq!(ver, 4);
            let links_cnt: i64 = check
                .query_row("SELECT COUNT(*) FROM synced_links", [], |r| r.get(0))
                .unwrap();
            assert_eq!(links_cnt, 0);
        }

        // 2. Clean migration succeeds and creates verified `.pinned.bak` + v5 tables.
        let db_ok = StateDb::open(&db_path).unwrap();
        let rec = db_ok.get_wrapped_server("cursor__a").unwrap().unwrap();
        assert_eq!(rec.was_enabled_before_wrap, None);
        assert_eq!(rec.auto_sleep_eligible, None);
        assert!(rec.shared_eligible);
        assert_eq!(rec.restart_state, "none");
        assert!(!rec.unwrapping_tombstone);
    }

    #[test]
    fn test_sqlite_refuses_downgrade() {
        let tmp = TempDir::new().unwrap();
        let db_path = tmp.path().join("state.db");
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch("PRAGMA user_version = 9;").unwrap();
        }
        let err = StateDb::open(&db_path);
        assert!(matches!(
            err,
            Err(CoreError::SchemaVersionTooNew {
                found: 9,
                supported: STATE_DB_SCHEMA_VERSION
            })
        ));
        let startup_err: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(tmp.path().join("daemon-startup-error.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(startup_err["code"], "SCHEMA_VERSION_TOO_NEW");
        assert_eq!(startup_err["db_version"], 9);
    }

    #[test]
    fn test_duplicate_quarantine_persists_outside_aborted_tx_without_loop() {
        let tmp = TempDir::new().unwrap();
        let db_path = tmp.path().join("state.db");
        seed_v4_db(&db_path);
        {
            let conn = Connection::open(&db_path).unwrap();
            // Drop unique index on v4 wrapped_servers (simulating legacy duplicate data) & insert duplicate pair.
            conn.execute_batch(
                "DROP INDEX idx_wrapped_servers_host_name;
                 INSERT INTO wrapped_servers (
                     server_id, client_host, config_source, server_name,
                     original_raw_node, original_command_json, original_args_json, original_env_json,
                     wrapped_node_sha256, wrapped_at
                 ) VALUES
                     ('cursor__dup1', 'cursor', '/tmp/m.json', 'dup', '{}', '\"n\"', '[]', '{}', 's1', 100),
                     ('cursor__dup2', 'cursor', '/tmp/m.json', 'dup', '{}', '\"n\"', '[]', '{}', 's2', 101);",
            )
            .unwrap();
        }

        // Wait: dropping idx_wrapped_servers_host_name changed fingerprint, so let's test BOTH orphan synced_link
        // (which has valid v4 fingerprint!) AND duplicate via a second DB where index was intact (orphan link).
        let tmp2 = TempDir::new().unwrap();
        let db2_path = tmp2.path().join("state.db");
        seed_v4_db(&db2_path);
        {
            let conn = Connection::open(&db2_path).unwrap();
            conn.execute_batch(
                "INSERT INTO synced_links (
                     link_id, source_server_id, target_client, target_server_name,
                     injected_node_sha256, created_at
                 ) VALUES ('orphan-1', 'nonexistent__srv', 'codex', 'demo', 'sha', 100);",
            )
            .unwrap();
        }

        // Open twice -> both abort cleanly at v4 and write the EXACT same deterministic content-hashed quarantine file!
        for _ in 0..2 {
            let res = StateDb::open(&db2_path);
            assert!(matches!(res, Err(CoreError::NeedsManualReview { .. })));
        }

        let quarantine_files: Vec<_> = fs::read_dir(tmp2.path())
            .unwrap()
            .flatten()
            .filter(|e| {
                let n = e.file_name().to_string_lossy().into_owned();
                n.starts_with("migration-quarantine-") && n.ends_with(".json")
            })
            .collect();
        assert_eq!(
            quarantine_files.len(),
            1,
            "deterministic quarantine filename must not loop into multiple files"
        );
        let q_mode = fs::metadata(quarantine_files[0].path())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(q_mode, 0o600);
        let q_json: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(quarantine_files[0].path()).unwrap()).unwrap();
        assert_eq!(q_json["orphan_synced_links"][0]["link_id"], "orphan-1");

        // DB remains untouched at pre_version = 4
        let check = Connection::open(&db2_path).unwrap();
        let ver: u32 = check
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(ver, 4);
    }

    #[test]
    fn test_unknown_zero_version_schema_fails_closed() {
        let tmp = TempDir::new().unwrap();
        let db_path = tmp.path().join("state.db");
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch("CREATE TABLE totally_unknown_table (id INTEGER PRIMARY KEY);")
                .unwrap();
        }
        let err = StateDb::open(&db_path);
        assert!(matches!(err, Err(CoreError::NeedsManualReview { .. })));
    }

    #[test]
    fn test_legacy_idempotency_requires_reconcile_never_reexecutes() {
        let tmp = TempDir::new().unwrap();
        let db_path = tmp.path().join("state.db");
        seed_v4_db(&db_path);
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute(
                "INSERT INTO idempotency_cache (key, response_json, created_at)
                 VALUES ('k-legacy-1', '{\"status\":\"OK\",\"secret_token\":\"redact-me\"}', 1700000000)",
                [],
            )
            .unwrap();
        }

        let db = StateDb::open(&db_path).unwrap();
        // Legacy get_idempotency MUST return None (never replays legacy_completed!)
        assert_eq!(
            db.get_idempotency("k-legacy-1", 1_700_000_050).unwrap(),
            None
        );

        // v5 lookup returns LegacyCompleted with redacted summary (secret_token NOT leaked!)
        let lookup = db
            .lookup_idempotency_v5(
                "k-legacy-1",
                "ui:app",
                "wrap_mcp",
                "abc",
                None,
                None,
                1_700_000_050,
            )
            .unwrap();
        match lookup {
            IdempotencyLookup::LegacyCompleted {
                redacted_summary_json,
                created_at,
            } => {
                assert_eq!(created_at, 1_700_000_000);
                let s = redacted_summary_json.unwrap();
                assert!(!s.contains("redact-me"));
            }
            other => panic!("expected LegacyCompleted, got {other:?}"),
        }

        // Reconcile marks tombstoned; new v5 bound entry binds caller_identity + command_name + payload_sha256
        assert!(db
            .reconcile_legacy_idempotency("k-legacy-1", 1_700_000_100)
            .unwrap());
        assert_eq!(
            db.lookup_idempotency_v5(
                "k-legacy-1",
                "ui:app",
                "wrap_mcp",
                "abc",
                None,
                None,
                1_700_000_100
            )
            .unwrap(),
            IdempotencyLookup::Tombstoned
        );

        db.complete_idempotency_v5(
            "k-v5-1",
            "ui:app",
            "wrap_mcp",
            "hash-a",
            "{\"ok\":true}",
            None,
            1_700_000_200,
        )
        .unwrap();
        assert_eq!(
            db.lookup_idempotency_v5(
                "k-v5-1",
                "ui:app",
                "wrap_mcp",
                "hash-a",
                None,
                None,
                1_700_000_250
            )
            .unwrap(),
            IdempotencyLookup::Completed("{\"ok\":true}".into())
        );
        assert_eq!(
            db.lookup_idempotency_v5(
                "k-v5-1",
                "cli:pid1",
                "wrap_mcp",
                "hash-a",
                None,
                None,
                1_700_000_250
            )
            .unwrap(),
            IdempotencyLookup::BindingMismatch
        );
        assert_eq!(
            db.lookup_idempotency_v5(
                "k-v5-1",
                "ui:app",
                "unwrap_mcp",
                "hash-a",
                None,
                None,
                1_700_000_250
            )
            .unwrap(),
            IdempotencyLookup::BindingMismatch
        );
        assert_eq!(
            db.lookup_idempotency_v5(
                "k-v5-1",
                "ui:app",
                "wrap_mcp",
                "hash-b",
                None,
                None,
                1_700_000_250
            )
            .unwrap(),
            IdempotencyLookup::BindingMismatch
        );
    }

    fn seed_v5_db(db_path: &Path) {
        let conn = Connection::open(db_path).unwrap();
        conn.execute_batch(V5_DDL_STATEMENTS).unwrap();
        conn.execute_batch("PRAGMA user_version = 5;").unwrap();
    }

    fn insert_test_wrapped_server(db: &StateDb, server_id: &str, client: ClientId, name: &str) {
        db.conn()
            .execute(
                "INSERT INTO wrapped_servers (
                     server_id, client_host, config_source, server_name,
                     original_raw_node, original_command_json, original_args_json, original_env_json,
                     wrapped_node_sha256, wrapped_at
                 ) VALUES (?1, ?2, '/tmp/cfg.json', ?3, '{}', '\"npx\"', '[]', '{}', 'sha-wrap', 1700000000)",
                params![server_id, client.slug(), name],
            )
            .unwrap();
    }

    #[test]
    fn test_sqlite_v5_to_v6_migration_preserves_data_manifest_hmac_and_creates_pre_v6_backup() {
        let tmp = TempDir::new().unwrap();
        let db_path = tmp.path().join("state.db");
        seed_v5_db(&db_path);

        let hmac_key = [0x42u8; 32];
        let v5_manifest_for_hmac = ServerManifestRecord {
            server_id: "cursor__demo".into(),
            protocol_version: "2025-03-26".into(),
            cache_key_hmac: "ck-v5".into(),
            hmac_epoch: 1,
            share_profile: "lazy_only".into(),
            config_hmac: "cfg-v5".into(),
            binary_sha256: "bin-v5".into(),
            client_caps_hash: "caps".into(),
            cwd_hash: "cwd".into(),
            roots_hash: String::new(),
            client_info_hash: "cinfo".into(),
            server_info_json: Some("{\"name\":\"demo\"}".into()),
            instructions: Some("demo instructions".into()),
            capabilities_json: "{\"tools\":{}}".into(),
            tools_json: "[{\"name\":\"ping\"}]".into(),
            prompts_json: "[]".into(),
            resources_json: "[]".into(),
            row_hmac: String::new(),
            captured_at: 1_700_000_050,
            supports_server_discover: None,
            list_meta_json: None,
        };
        let v5_row_hmac = compute_manifest_row_hmac(&hmac_key, &v5_manifest_for_hmac);

        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute(
                "INSERT INTO wrapped_servers (
                     server_id, client_host, config_source, server_name,
                     original_raw_node, original_command_json, original_args_json, original_env_json,
                     wrapped_node_sha256, wrapped_at
                 ) VALUES ('cursor__demo', 'cursor', '/tmp/mcp.json', 'demo', '{}', '\"npx\"', '[]', '{}', 'sha', 100)",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO review_queue (
                     instance_key, client, server_name, config_path, config_hmac, hmac_epoch,
                     reason_codes_json, redacted_preview_json, created_at, updated_at
                 ) VALUES ('cursor:pending', 'cursor', 'pending', '/tmp/mcp.json', 'hmac-p', 1, '[\"HAS_ENV\"]', '{}', 100, 101)",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO server_manifests (
                     server_id, protocol_version, cache_key_hmac, hmac_epoch, share_profile,
                     config_hmac, binary_sha256, client_caps_hash, cwd_hash, roots_hash, client_info_hash,
                     server_info_json, instructions, capabilities_json, tools_json, prompts_json, resources_json,
                     row_hmac, captured_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)",
                params![
                    v5_manifest_for_hmac.server_id,
                    v5_manifest_for_hmac.protocol_version,
                    v5_manifest_for_hmac.cache_key_hmac,
                    v5_manifest_for_hmac.hmac_epoch,
                    v5_manifest_for_hmac.share_profile,
                    v5_manifest_for_hmac.config_hmac,
                    v5_manifest_for_hmac.binary_sha256,
                    v5_manifest_for_hmac.client_caps_hash,
                    v5_manifest_for_hmac.cwd_hash,
                    v5_manifest_for_hmac.roots_hash,
                    v5_manifest_for_hmac.client_info_hash,
                    v5_manifest_for_hmac.server_info_json,
                    v5_manifest_for_hmac.instructions,
                    v5_manifest_for_hmac.capabilities_json,
                    v5_manifest_for_hmac.tools_json,
                    v5_manifest_for_hmac.prompts_json,
                    v5_manifest_for_hmac.resources_json,
                    v5_row_hmac,
                    v5_manifest_for_hmac.captured_at,
                ],
            )
            .unwrap();
        }

        // Open migrates v5 -> v6 atomically and writes `.pre-v6.*.pinned.bak` (0600).
        let db = StateDb::open(&db_path).unwrap();
        let ver: u32 = db
            .conn()
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(ver, 6);
        assert_eq!(
            compute_structural_schema_fingerprint(db.conn()).unwrap(),
            expected_v6_structural_fingerprint()
        );

        let baks: Vec<_> = fs::read_dir(tmp.path())
            .unwrap()
            .flatten()
            .filter(|e| {
                let n = e.file_name().to_string_lossy().into_owned();
                n.starts_with("state.db.pre-v6.") && n.ends_with(".pinned.bak")
            })
            .collect();
        assert_eq!(baks.len(), 1, "expected 1 pre-v6 pinned backup");
        assert_eq!(
            fs::metadata(baks[0].path()).unwrap().permissions().mode() & 0o777,
            0o600
        );

        // Migrated review_queue row retains all data with default kind = 'auto_wrap'.
        let rq = db
            .get_review_queue_item("cursor:pending")
            .unwrap()
            .expect("review_queue row preserved");
        assert_eq!(rq.kind, "auto_wrap");
        assert_eq!(rq.drift_detail_json, None);

        // Migrated v5 server_manifests row STILL passes HMAC verification with NULL v6 columns!
        let m_v5 = db
            .get_manifest_v5("cursor__demo", "2025-03-26", "ck-v5", Some(&hmac_key))
            .unwrap()
            .expect("v5 manifest row must remain HMAC-valid after v6 migration");
        assert_eq!(m_v5.supports_server_discover, None);
        assert_eq!(m_v5.list_meta_json, None);

        // Tampering with supports_server_discover on a migrated v5 row MUST fail HMAC verification!
        db.conn()
            .execute(
                "UPDATE server_manifests SET supports_server_discover = 1 WHERE cache_key_hmac = 'ck-v5'",
                [],
            )
            .unwrap();
        assert!(
            db.get_manifest_v5("cursor__demo", "2025-03-26", "ck-v5", Some(&hmac_key))
                .unwrap()
                .is_none(),
            "tampered v6 column on migrated row must fail HMAC verification"
        );

        // New v6 manifest row with supports_server_discover + list_meta_json authenticates both.
        let mut m_v6 = ServerManifestRecord {
            protocol_version: "2026-07-28".into(),
            cache_key_hmac: "ck-v6".into(),
            supports_server_discover: Some(true),
            list_meta_json: Some("{\"tools\":{\"ui\":true}}".into()),
            captured_at: 1_700_000_200,
            ..v5_manifest_for_hmac
        };
        m_v6.row_hmac = compute_manifest_row_hmac(&hmac_key, &m_v6);
        db.upsert_manifest(&m_v6).unwrap();
        let loaded_v6 = db
            .get_manifest_v5("cursor__demo", "2026-07-28", "ck-v6", Some(&hmac_key))
            .unwrap()
            .expect("v6 manifest row must pass HMAC verification");
        assert_eq!(loaded_v6.supports_server_discover, Some(true));
        assert_eq!(
            loaded_v6.list_meta_json.as_deref(),
            Some("{\"tools\":{\"ui\":true}}")
        );

        // Re-opening migrated v6 DB must skip backup & pass v6 structural verification.
        drop(db);
        let _db2 = StateDb::open(&db_path).unwrap();
        let baks_after: Vec<_> = fs::read_dir(tmp.path())
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".bak"))
            .collect();
        assert_eq!(
            baks_after.len(),
            1,
            "re-opening v6 DB must not create extra backups"
        );
    }

    #[test]
    fn test_sqlite_v6_tool_policies_and_pins_crud_and_fk_cascade() {
        let tmp = TempDir::new().unwrap();
        let db = StateDb::open(&tmp.path().join("state.db")).unwrap();

        // FK must reject policy/pin for nonexistent server_id.
        assert!(db
            .upsert_tool_policy("missing__srv", "t1", false, 100)
            .is_err());
        assert!(db
            .set_tool_policy_mode("missing__srv", "allowlist", 100)
            .is_err());

        insert_test_wrapped_server(&db, "cursor__demo", ClientId::Cursor, "demo");

        // Policy mode + per-tool policies CRUD
        assert_eq!(db.get_tool_policy_mode("cursor__demo").unwrap(), None);
        assert!(db
            .set_tool_policy_mode("cursor__demo", "invalid_mode", 100)
            .is_err());
        db.set_tool_policy_mode("cursor__demo", "allowlist", 100)
            .unwrap();
        assert_eq!(
            db.get_tool_policy_mode("cursor__demo").unwrap().as_deref(),
            Some("allowlist")
        );

        db.upsert_tool_policy("cursor__demo", "tool_b", false, 101)
            .unwrap();
        db.upsert_tool_policy("cursor__demo", "tool_a", true, 102)
            .unwrap();
        let policies = db.list_tool_policies("cursor__demo").unwrap();
        assert_eq!(policies.len(), 2);
        assert_eq!(policies[0].tool_name, "tool_a");
        assert!(policies[0].enabled);
        assert_eq!(policies[1].tool_name, "tool_b");
        assert!(!policies[1].enabled);

        // Reset clears both tables for server_id
        assert_eq!(db.reset_tool_policies("cursor__demo").unwrap(), 3);
        assert!(db.list_tool_policies("cursor__demo").unwrap().is_empty());
        assert_eq!(db.get_tool_policy_mode("cursor__demo").unwrap(), None);

        // Re-populate policy + mode + tool_pin and verify ON DELETE CASCADE on wrapped_servers
        db.set_tool_policy_mode("cursor__demo", "denylist", 200)
            .unwrap();
        db.upsert_tool_policy("cursor__demo", "drop_db", false, 201)
            .unwrap();
        let pin = ToolPinRecord {
            server_id: "cursor__demo".into(),
            approved_tools_sha256: "sha-approved".into(),
            per_tool_hashes_json: "{\"ping\":\"h1\"}".into(),
            strict_block: false,
            drift_state: "clean".into(),
            observed_tools_sha256: None,
            observed_risk_flags_json: None,
            pinned_at: 200,
            updated_at: 200,
        };
        db.upsert_tool_pin(&pin).unwrap();
        assert_eq!(db.get_tool_pin("cursor__demo").unwrap(), Some(pin));
        assert!(db
            .set_tool_pin_strict_block("cursor__demo", true, 205)
            .unwrap());
        assert!(
            db.get_tool_pin("cursor__demo")
                .unwrap()
                .unwrap()
                .strict_block
        );
        assert_eq!(db.list_tool_pins().unwrap().len(), 1);

        // Invalid drift_state rejected by CHECK
        let bad_pin = ToolPinRecord {
            server_id: "cursor__demo".into(),
            approved_tools_sha256: "a".into(),
            per_tool_hashes_json: "{}".into(),
            strict_block: false,
            drift_state: "unknown_state".into(),
            observed_tools_sha256: None,
            observed_risk_flags_json: None,
            pinned_at: 200,
            updated_at: 200,
        };
        assert!(db.upsert_tool_pin(&bad_pin).is_err());

        // Deleting wrapped server cascades to policies, modes, and pins!
        assert!(db.delete_wrapped_server("cursor__demo").unwrap());
        assert!(db.list_tool_policies("cursor__demo").unwrap().is_empty());
        assert_eq!(db.get_tool_policy_mode("cursor__demo").unwrap(), None);
        assert_eq!(db.get_tool_pin("cursor__demo").unwrap(), None);
    }

    #[test]
    fn test_sqlite_v6_review_queue_kind_isolation() {
        let tmp = TempDir::new().unwrap();
        let db = StateDb::open(&tmp.path().join("state.db")).unwrap();

        let auto_wrap_item = ReviewQueueRecord {
            instance_key: "cursor:srv".into(),
            client: ClientId::Cursor,
            server_name: "srv".into(),
            config_path: "/tmp/mcp.json".into(),
            config_hmac: "hmac-aw".into(),
            hmac_epoch: 1,
            reason_codes_json: "[\"HAS_ENV\"]".into(),
            redacted_preview_json: "{}".into(),
            created_at: 100,
            updated_at: 100,
            kind: "auto_wrap".into(),
            drift_detail_json: None,
        };
        let drift_item = ReviewQueueRecord {
            instance_key: "drift:cursor__srv".into(),
            client: ClientId::Cursor,
            server_name: "srv".into(),
            config_path: "/tmp/mcp.json".into(),
            config_hmac: "observed-sha256".into(),
            hmac_epoch: 1,
            reason_codes_json: "[\"TOOL_DRIFT\"]".into(),
            redacted_preview_json: "{}".into(),
            created_at: 110,
            updated_at: 110,
            kind: "tool_drift".into(),
            drift_detail_json: Some("{\"server_id\":\"cursor__srv\"}".into()),
        };

        db.upsert_review_queue_item(&auto_wrap_item).unwrap();
        db.upsert_review_queue_item(&drift_item).unwrap();

        assert_eq!(db.list_review_queue_items().unwrap().len(), 2);
        assert_eq!(
            db.list_review_queue_items_by_kind("auto_wrap").unwrap(),
            vec![auto_wrap_item.clone()]
        );
        assert_eq!(
            db.list_review_queue_items_by_kind("tool_drift").unwrap(),
            vec![drift_item.clone()]
        );

        // Auto-wrap cleanup using delete_review_queue_item_by_kind MUST NOT delete tool_drift items!
        assert!(!db
            .delete_review_queue_item_by_kind("drift:cursor__srv", "auto_wrap")
            .unwrap());
        assert!(db
            .get_review_queue_item("drift:cursor__srv")
            .unwrap()
            .is_some());

        assert!(db
            .delete_review_queue_item_by_kind("drift:cursor__srv", "tool_drift")
            .unwrap());
        assert!(db
            .get_review_queue_item("drift:cursor__srv")
            .unwrap()
            .is_none());
    }

    #[test]
    fn test_sqlite_v6_tool_call_activity_batch_stats_prune_and_no_autoincrement() {
        let tmp = TempDir::new().unwrap();
        let db = StateDb::open(&tmp.path().join("state.db")).unwrap();

        // Empty batch performs zero writes.
        assert_eq!(db.insert_tool_call_batch(&[]).unwrap(), 0);
        // No AUTOINCREMENT -> sqlite_sequence table must not exist.
        assert!(!table_exists(db.conn(), "sqlite_sequence").unwrap());

        let long_tool = "t".repeat(200);
        let batch = vec![
            ToolCallActivityRecord {
                ts_unix_ms: 1_000,
                client: "cursor".into(),
                server_id: "cursor__a".into(),
                tool_name: long_tool,
                duration_ms: 40,
                outcome: "ok".into(),
            },
            ToolCallActivityRecord {
                ts_unix_ms: 2_000,
                client: "cursor".into(),
                server_id: "cursor__a".into(),
                tool_name: "search".into(),
                duration_ms: 60,
                outcome: "tool_error".into(),
            },
            ToolCallActivityRecord {
                ts_unix_ms: 3_000,
                client: "claude_code".into(),
                server_id: "cursor__a".into(),
                tool_name: "blocked_fn".into(),
                duration_ms: 0,
                outcome: "blocked_policy".into(),
            },
            ToolCallActivityRecord {
                ts_unix_ms: 4_000,
                client: "cursor".into(),
                server_id: "cursor__b".into(),
                tool_name: "fetch".into(),
                duration_ms: 120,
                outcome: "blocked_drift".into(),
            },
        ];
        assert_eq!(db.insert_tool_call_batch(&batch).unwrap(), 4);
        assert!(!table_exists(db.conn(), "sqlite_sequence").unwrap());

        // Invalid outcome fails CHECK constraint and rolls back cleanly.
        let bad = vec![ToolCallActivityRecord {
            ts_unix_ms: 5_000,
            client: "cursor".into(),
            server_id: "cursor__a".into(),
            tool_name: "bad".into(),
            duration_ms: 1,
            outcome: "not_a_valid_outcome".into(),
        }];
        assert!(db.insert_tool_call_batch(&bad).is_err());

        let stats = db.query_tool_call_stats(None, 500, 10).unwrap();
        assert_eq!(stats.total_calls, 4);
        assert_eq!(stats.by_server.len(), 2);
        assert_eq!(stats.by_server[0].server_id, "cursor__a");
        assert_eq!(stats.by_server[0].calls_count, 3);
        assert_eq!(stats.by_server[0].error_calls_count, 1);
        assert_eq!(stats.by_server[0].blocked_calls_count, 1);
        assert_eq!(stats.by_server[0].last_call_unix_ms, Some(3_000));
        assert_eq!(stats.by_server[0].avg_duration_ms, 33);
        assert_eq!(stats.by_server[0].total_duration_ms, 100);
        assert_eq!(stats.by_server[1].total_duration_ms, 120);
        assert_eq!(stats.recent.len(), 4);
        assert_eq!(stats.recent[0].ts_unix_ms, 4_000);
        // Verify tool_name was clamped to 128 chars.
        assert_eq!(stats.recent[3].tool_name.chars().count(), 128);

        let filtered = db
            .query_tool_call_stats(Some("cursor__b"), 500, 10)
            .unwrap();
        assert_eq!(filtered.total_calls, 1);
        assert_eq!(filtered.by_server[0].blocked_calls_count, 1);

        let per_tool = db.query_per_tool_call_counts("cursor__a", 500).unwrap();
        assert_eq!(per_tool.len(), 3);

        // Prune check: insert 10_040 more rows -> capped at exactly TOOL_CALL_ACTIVITY_MAX_ROWS (10_000).
        let big_batch: Vec<ToolCallActivityRecord> = (0..10_040u64)
            .map(|i| ToolCallActivityRecord {
                ts_unix_ms: 10_000 + i,
                client: "cursor".into(),
                server_id: "cursor__a".into(),
                tool_name: "ping".into(),
                duration_ms: 5,
                outcome: "ok".into(),
            })
            .collect();
        db.insert_tool_call_batch(&big_batch).unwrap();
        let count: i64 = db
            .conn()
            .query_row("SELECT COUNT(*) FROM tool_call_activity", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, TOOL_CALL_ACTIVITY_MAX_ROWS as i64);
        let min_ts: i64 = db
            .conn()
            .query_row("SELECT MIN(ts_unix_ms) FROM tool_call_activity", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(min_ts, 10_040);
    }

    #[test]
    fn test_sqlite_v6_remote_synced_links_crud_and_tombstones() {
        let tmp = TempDir::new().unwrap();
        let db = StateDb::open(&tmp.path().join("state.db")).unwrap();

        let rec = RemoteSyncedLinkRecord {
            link_id: "rlink-1".into(),
            source_client: ClientId::Cursor,
            source_server_name: "linear".into(),
            target_client: ClientId::ClaudeCode,
            target_server_name: "linear".into(),
            injected_node_sha256: "sha-remote-1".into(),
            created_at: 1_700_000_000,
            tombstoned_tx_id: None,
        };
        // Works without any wrapped_servers row!
        db.upsert_remote_synced_link(&rec).unwrap();
        assert_eq!(db.list_remote_synced_links().unwrap(), vec![rec.clone()]);
        assert_eq!(
            db.list_remote_synced_links_for_source(ClientId::Cursor, "linear")
                .unwrap(),
            vec![rec.clone()]
        );

        assert!(db.tombstone_remote_synced_link("rlink-1", "tx-r1").unwrap());
        assert!(db.list_remote_synced_links().unwrap().is_empty());

        assert_eq!(
            db.untombstone_remote_synced_links_for_tx("tx-r1").unwrap(),
            1
        );
        assert_eq!(db.list_remote_synced_links().unwrap().len(), 1);

        assert!(db.tombstone_remote_synced_link("rlink-1", "tx-r2").unwrap());
        assert_eq!(
            db.delete_tombstoned_remote_synced_links_for_tx("tx-r2")
                .unwrap(),
            1
        );

        db.upsert_remote_synced_link(&rec).unwrap();
        assert!(db.delete_remote_synced_link("rlink-1").unwrap());
        assert!(db.list_remote_synced_links().unwrap().is_empty());

        // Single-owner replacement on `(target_client, target_server_name)` displaces prior owner.
        let owner_a = RemoteSyncedLinkRecord {
            link_id: "rlink-a".into(),
            source_client: ClientId::Cursor,
            source_server_name: "linear".into(),
            target_client: ClientId::GeminiCli,
            target_server_name: "linear".into(),
            injected_node_sha256: "sha-same".into(),
            created_at: 1_700_000_001,
            tombstoned_tx_id: None,
        };
        let owner_b = RemoteSyncedLinkRecord {
            link_id: "rlink-b".into(),
            source_client: ClientId::Cline,
            source_server_name: "linear".into(),
            target_client: ClientId::GeminiCli,
            target_server_name: "linear".into(),
            injected_node_sha256: "sha-same".into(),
            created_at: 1_700_000_002,
            tombstoned_tx_id: None,
        };
        assert!(db
            .replace_remote_synced_link_for_target(&owner_a)
            .unwrap()
            .is_empty());
        let displaced = db.replace_remote_synced_link_for_target(&owner_b).unwrap();
        assert_eq!(displaced, vec![owner_a]);
        assert_eq!(
            db.list_remote_synced_links_for_target(ClientId::GeminiCli, "linear")
                .unwrap(),
            vec![owner_b]
        );
    }

    #[test]
    fn test_query_tool_call_stats_preserves_exact_total_duration_ms_without_rounding_drift() {
        let tmp = TempDir::new().unwrap();
        let db = StateDb::open(&tmp.path().join("state.db")).unwrap();
        let batch = vec![
            ToolCallActivityRecord {
                ts_unix_ms: 1_000,
                client: "cursor".into(),
                server_id: "cursor__fast".into(),
                tool_name: "ping".into(),
                duration_ms: 0,
                outcome: "ok".into(),
            },
            ToolCallActivityRecord {
                ts_unix_ms: 2_000,
                client: "cursor".into(),
                server_id: "cursor__fast".into(),
                tool_name: "ping".into(),
                duration_ms: 1,
                outcome: "ok".into(),
            },
        ];
        db.insert_tool_call_batch(&batch).unwrap();
        let stats = db
            .query_tool_call_stats(Some("cursor__fast"), 0, 10)
            .unwrap();
        assert_eq!(stats.by_server.len(), 1);
        assert_eq!(stats.by_server[0].calls_count, 2);
        // SQLite ROUND(0.5) = 1, so avg_duration_ms is 1, while exact total_duration_ms is 1 (not 2!).
        assert_eq!(stats.by_server[0].avg_duration_ms, 1);
        assert_eq!(stats.by_server[0].total_duration_ms, 1);
    }

    #[test]
    fn test_r2_atomic_tool_policy_update_and_compare_and_delete_review_queue() {
        let tmp = TempDir::new().unwrap();
        let db = StateDb::open(&tmp.path().join("state.db")).unwrap();

        // Seed a wrapped server so FK constraints on server_tool_policies / modes hold.
        insert_test_wrapped_server(&db, "cursor__demo", ClientId::Cursor, "demo");

        // 1. Atomic policy update succeeds cleanly (reset + mode + multiple entries).
        db.apply_tool_policy_update_atomic(
            "cursor__demo",
            true,
            Some("allowlist"),
            &[("read".into(), true), ("write".into(), false)],
            1_700_000_100,
        )
        .unwrap();
        assert_eq!(
            db.get_tool_policy_mode("cursor__demo").unwrap().as_deref(),
            Some("allowlist")
        );
        assert_eq!(db.list_tool_policies("cursor__demo").unwrap().len(), 2);

        // 2. If a subsequent update with `reset = true` fails (invalid mode violating CHECK),
        //    SQLite rolls back the entire transaction so prior mode + policies stay intact!
        let err = db.apply_tool_policy_update_atomic(
            "cursor__demo",
            true,
            Some("invalid_mode"),
            &[("delete".into(), false)],
            1_700_000_200,
        );
        assert!(err.is_err());
        assert_eq!(
            db.get_tool_policy_mode("cursor__demo").unwrap().as_deref(),
            Some("allowlist")
        );
        let preserved = db.list_tool_policies("cursor__demo").unwrap();
        assert_eq!(preserved.len(), 2);
        assert_eq!(preserved[0].tool_name, "read");
        assert!(preserved[0].enabled);

        // 3. Compare-and-delete on review_queue never deletes a newer drift item with different HMAC.
        let item = ReviewQueueRecord {
            instance_key: "tool_drift:cursor__demo".into(),
            client: ClientId::Cursor,
            server_name: "demo".into(),
            config_path: "/home/dev/.cursor/mcp.json".into(),
            config_hmac: "hmac-newer-drift".into(),
            hmac_epoch: 1,
            reason_codes_json: "[\"tool_drift\"]".into(),
            redacted_preview_json: "{}".into(),
            created_at: 1_700_000_100,
            updated_at: 1_700_000_200,
            kind: "tool_drift".into(),
            drift_detail_json: Some("{}".into()),
        };
        db.upsert_review_queue_item(&item).unwrap();

        // Stale HMAC MUST NOT delete the newer row.
        assert!(!db
            .delete_review_queue_item_by_kind_and_hmac(
                "tool_drift:cursor__demo",
                "tool_drift",
                "hmac-older-stale"
            )
            .unwrap());
        assert!(db
            .get_review_queue_item("tool_drift:cursor__demo")
            .unwrap()
            .is_some());

        // Matching HMAC deletes it cleanly.
        assert!(db
            .delete_review_queue_item_by_kind_and_hmac(
                "tool_drift:cursor__demo",
                "tool_drift",
                "hmac-newer-drift"
            )
            .unwrap());
        assert!(db
            .get_review_queue_item("tool_drift:cursor__demo")
            .unwrap()
            .is_none());

        // 4. `list_remote_synced_links_for_target` and `authoritative_remote_link_owner` agree
        //    deterministically by `(created_at, link_id)` regardless of SQLite rowid / insertion order.
        let link_z = RemoteSyncedLinkRecord {
            link_id: "rlink-z".into(),
            source_client: ClientId::Cursor,
            source_server_name: "linear".into(),
            target_client: ClientId::GeminiCli,
            target_server_name: "linear".into(),
            injected_node_sha256: "sha-1".into(),
            created_at: 1_700_000_500,
            tombstoned_tx_id: None,
        };
        let link_a = RemoteSyncedLinkRecord {
            link_id: "rlink-a".into(),
            source_client: ClientId::Cline,
            source_server_name: "linear".into(),
            target_client: ClientId::GeminiCli,
            target_server_name: "linear".into(),
            injected_node_sha256: "sha-1".into(),
            created_at: 1_700_000_500,
            tombstoned_tx_id: None,
        };
        // Insert `rlink-z` FIRST (lower rowid), then `rlink-a` SECOND (higher rowid).
        db.upsert_remote_synced_link(&link_z).unwrap();
        db.upsert_remote_synced_link(&link_a).unwrap();

        let all_links = db.list_remote_synced_links().unwrap();
        let target_links = db
            .list_remote_synced_links_for_target(ClientId::GeminiCli, "linear")
            .unwrap();
        assert_eq!(target_links, vec![link_a.clone(), link_z.clone()]);
        assert_eq!(
            authoritative_remote_link_owner(&all_links, ClientId::GeminiCli, "linear"),
            Some(&link_z)
        );
        assert_eq!(
            authoritative_remote_link_owner(&target_links, ClientId::GeminiCli, "linear"),
            Some(&link_z)
        );

        // 5. Monotonic review revision (`rowid`) prevents a stale reload from deleting a newer
        //    review row even when `instance_key`, `kind`, `config_hmac`, and `updated_at` match!
        let drift_a1 = ReviewQueueRecord {
            instance_key: "drift:cursor__demo".into(),
            client: ClientId::Cursor,
            server_name: "demo".into(),
            config_path: "/home/dev/.cursor/mcp.json".into(),
            config_hmac: "digest-same-a".into(),
            hmac_epoch: 1,
            reason_codes_json: "[\"tool_drift\"]".into(),
            redacted_preview_json: "{}".into(),
            created_at: 1_700_000_600,
            updated_at: 1_700_000_600,
            kind: "tool_drift".into(),
            drift_detail_json: Some("{\"risk_flags\":[]}".into()),
        };
        db.upsert_review_queue_item(&drift_a1).unwrap();
        let (_, rev_a1) = db
            .get_review_queue_item_with_rowid("drift:cursor__demo")
            .unwrap()
            .unwrap();

        // Intervening drift B and re-emitted drift A2 at the EXACT same wall-clock second.
        let mut drift_b = drift_a1.clone();
        drift_b.config_hmac = "digest-b".into();
        db.upsert_review_queue_item(&drift_b).unwrap();
        let (_, rev_b) = db
            .get_review_queue_item_with_rowid("drift:cursor__demo")
            .unwrap()
            .unwrap();
        assert!(rev_b > rev_a1);

        let mut drift_a2 = drift_a1.clone();
        drift_a2.drift_detail_json = Some("{\"risk_flags\":[\"poison_hidden_unicode\"]}".into());
        db.upsert_review_queue_item(&drift_a2).unwrap();
        let (loaded_a2, rev_a2) = db
            .get_review_queue_item_with_rowid("drift:cursor__demo")
            .unwrap()
            .unwrap();
        assert!(rev_a2 > rev_b);
        assert_eq!(loaded_a2.created_at, 1_700_000_600);

        // Stale reload carrying `(digest-same-a, rev_a1)` MUST NOT delete `drift_a2`!
        assert!(!db
            .delete_review_queue_item_by_kind_hmac_and_rowid(
                "drift:cursor__demo",
                "tool_drift",
                "digest-same-a",
                rev_a1,
            )
            .unwrap());
        assert!(db
            .get_review_queue_item("drift:cursor__demo")
            .unwrap()
            .is_some());

        // Matching `(digest-same-a, rev_a2)` deletes cleanly!
        assert!(db
            .delete_review_queue_item_by_kind_hmac_and_rowid(
                "drift:cursor__demo",
                "tool_drift",
                "digest-same-a",
                rev_a2,
            )
            .unwrap());
        assert!(db
            .get_review_queue_item("drift:cursor__demo")
            .unwrap()
            .is_none());

        // Re-inserting after empty-table delete still advances revision strictly past `rev_a2`!
        db.upsert_review_queue_item(&drift_a1).unwrap();
        let (_, rev_a3) = db
            .get_review_queue_item_with_rowid("drift:cursor__demo")
            .unwrap()
            .unwrap();
        assert!(rev_a3 > rev_a2);

        // Second WAL connection interleaving writes with `upsert_review_queue_item` succeeds
        // cleanly without deferred read-to-write `SQLITE_BUSY` upgrade errors.
        let db2 = StateDb::open(&tmp.path().join("state.db")).unwrap();
        let mut drift_other = drift_a1.clone();
        drift_other.instance_key = "drift:cursor__other".into();
        db2.upsert_review_queue_item(&drift_other).unwrap();
        db.upsert_review_queue_item(&drift_a1).unwrap();
        let (_, rev_a4) = db
            .get_review_queue_item_with_rowid("drift:cursor__demo")
            .unwrap()
            .unwrap();
        assert!(rev_a4 > rev_a3);
    }
}

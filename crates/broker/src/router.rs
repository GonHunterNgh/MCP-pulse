use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mcp_pulse_core::config::manifest_cache::{
    read_manifest_validated, write_manifest_atomic, DiskManifest, MANIFEST_CACHE_SCHEMA_VERSION,
};
use mcp_pulse_core::config::wrap::check_kill_switch_file;
use mcp_pulse_core::fs_sync::RotatingLogWriter;
use mcp_pulse_core::macos::code_sign::{
    clock_uptime_raw_secs, read_proc_start_abstime, verify_peer_audit_token_strict, PeerAuditToken,
};
use mcp_pulse_core::macos::proc_collect::{is_pid_alive_non_zombie, kill_pgid_and_descendants};
use mcp_pulse_core::model::classifier::SafetyClass;
use mcp_pulse_core::model::fingerprint::load_or_create_salt;
use mcp_pulse_core::model::tool_guard::{
    compute_tool_set_hashes, diff_tool_pins, scan_tools_poisoning,
};
use mcp_pulse_core::paths::AppPaths;
use mcp_pulse_core::policy::path_probe::{build_deterministic_macos_path, validate_path_entries};
use mcp_pulse_core::storage::hmac::{canonicalize_json_jcs, hmac_manifest};
use mcp_pulse_core::storage::state_db::{compute_manifest_row_hmac, StateDb};
use mcp_pulse_ipc::broker_protocol::{BrokerPoolStatsDto, BrokerReport, ProxyInstanceStateDto};
use mcp_pulse_ipc::errors::{ApiError, ErrorCode};
use mcp_pulse_ipc::framing_v2::{
    read_chunked_message, write_chunked_message, GlobalByteBudget, DEFAULT_MAX_MESSAGE_SIZE,
    FLAG_JSONRPC, GLOBAL_BROKER_BUDGET_BYTES, STREAM_FIN_TIMEOUT_SECS,
};
use mcp_pulse_ipc::protocol::{
    canonical_activity_tool_key, is_valid_tool_call_outcome, ToolCallMetaDto,
};
use serde_json::{json, Value};
use tokio::net::UnixStream;
use tokio::sync::{mpsc, oneshot, watch, Notify};
use tokio::task::JoinSet;
use uuid::Uuid;

use crate::auth::AuthSession;
use crate::child::{
    spawn_upstream_child_with_resolver, UpstreamChildHandle, UpstreamLaunchSpec,
    UpstreamStdoutEvent,
};
use crate::control::CtlToken;
use crate::epoch::BrokerEpochFile;
use crate::pool::{
    check_6_share_gates, probe_process_tree_idle_rusage, ClientSessionInfo, InFlightCall,
    InternalWaiter, NotificationReplayQueue, PendingUpstreamRequest, PoolInstance, PoolKey,
    PoolState, QueuedCall, ReportQueue, ServerLock, ShareMode, TrackedDiscoverRequest,
    UpstreamInitState, MAX_IN_FLIGHT_PER_INSTANCE,
};
use crate::{constant_time_eq, sha256_hex, BrokerConfig};

static NEXT_BROKER_EPOCH_U64: AtomicU64 = AtomicU64::new(1);

pub const DEFAULT_MCP_PROTOCOL_VERSION: &str = "2025-03-26";
pub const ACTIVITY_BUFFER_CAP: usize = 512;
pub const ACTIVITY_FLUSH_THRESHOLD: usize = 64;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ToolPolicyMode {
    #[default]
    Denylist,
    Allowlist,
}

#[derive(Debug, Clone, Default)]
pub struct ToolPolicyState {
    pub mode: ToolPolicyMode,
    pub entries: HashMap<String, bool>,
}

impl ToolPolicyState {
    pub fn is_tool_enabled(&self, tool_name: &str) -> bool {
        match self.mode {
            ToolPolicyMode::Denylist => self.entries.get(tool_name).copied().unwrap_or(true),
            ToolPolicyMode::Allowlist => self.entries.get(tool_name).copied().unwrap_or(false),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ToolPinRuntimeState {
    pub approved_tools_sha256: Option<String>,
    pub per_tool_hashes: BTreeMap<String, String>,
    pub strict_block: bool,
    pub drift_state: String,
    pub blocked_tools: HashSet<String>,
    pub updated_at: Option<i64>,
}

impl Default for ToolPinRuntimeState {
    fn default() -> Self {
        Self {
            approved_tools_sha256: None,
            per_tool_hashes: BTreeMap::new(),
            strict_block: false,
            drift_state: "clean".to_string(),
            blocked_tools: HashSet::new(),
            updated_at: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ToolGovernanceRecheck {
    Allowed,
    PolicyDisabled,
    DriftBlocked,
    MissingCache,
}

enum DispatchOutcome {
    Sent,
    Deferred(DeferredDispatchEffect),
    NeedsGovernanceReload(QueuedCall),
}

struct DeferredDispatchEffect {
    session_id: Uuid,
    stream_id: u32,
    payload: Value,
    activity: Option<PendingActivityRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ManifestContextIdentity {
    pub server_id: String,
    pub share_profile: String,
    pub config_hmac: String,
    pub binary_sha256: String,
    pub client_caps_hash: String,
    pub cwd_hash: String,
    pub roots_hash: String,
    pub client_info_hash: String,
}

fn is_tool_drift_blocked_in_state(state: &ToolPinRuntimeState, tool_name: &str) -> bool {
    if state.blocked_tools.contains(tool_name) {
        return true;
    }
    if state.drift_state == "blocked"
        && !state.per_tool_hashes.is_empty()
        && !state.per_tool_hashes.contains_key(tool_name)
    {
        return true;
    }
    false
}

#[derive(Debug, Clone)]
struct PendingActivityRecord {
    client: String,
    server_id: String,
    tool_name: String,
    duration_ms: u32,
    outcome: &'static str,
}

impl PendingActivityRecord {
    fn from_in_flight(server_id: &str, slot: &InFlightCall, outcome: &'static str) -> Option<Self> {
        if slot.method != "tools/call" {
            return None;
        }
        let tool_name = slot.tool_name.as_deref()?;
        Some(Self {
            client: slot.client.clone(),
            server_id: server_id.to_string(),
            tool_name: tool_name.to_string(),
            duration_ms: elapsed_ms_u32(slot.started_at),
            outcome,
        })
    }

    fn from_queued(server_id: &str, call: &QueuedCall, outcome: &'static str) -> Option<Self> {
        if call.method != "tools/call" {
            return None;
        }
        let tool_name = call.tool_name.as_deref()?;
        Some(Self {
            client: call.client.clone(),
            server_id: server_id.to_string(),
            tool_name: tool_name.to_string(),
            duration_ms: elapsed_ms_u32(call.queued_at),
            outcome,
        })
    }
}

/// Returns the injective, collision-free `<= 128`-char activity grouping key shared with the
/// daemon (`mcp_pulse_ipc::protocol::canonical_activity_tool_key`).
pub fn activity_tool_label(raw: &str) -> String {
    canonical_activity_tool_key(raw)
}

fn elapsed_ms_u32(started: Instant) -> u32 {
    started.elapsed().as_millis().min(u32::MAX as u128) as u32
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ManifestCacheKey {
    pub server_id: String,
    pub protocol_version: String,
    pub cache_key_hmac: String,
}

#[derive(Debug, Clone)]
pub struct CachedManifestEntry {
    pub key: ManifestCacheKey,
    pub share_profile: String,
    pub config_hmac: String,
    pub binary_sha256: String,
    pub client_caps_hash: String,
    pub cwd_hash: String,
    pub roots_hash: String,
    pub client_info_hash: String,
    pub server_info: Option<Value>,
    pub instructions: Option<String>,
    pub capabilities: Value,
    pub tools: Value,
    pub prompts: Value,
    pub resources: Value,
    pub supports_server_discover: Option<bool>,
    pub list_meta: Option<Value>,
}

pub struct StubSessionWriter {
    pub info: ClientSessionInfo,
    pub server_id: String,
    pub stub_pid: u32,
    pub stub_start_abstime: u64,
    pub audit_token: PeerAuditToken,
    pub strict_peer_auth: bool,
    pub config_version: u64,
    pub manifest_path: PathBuf,
    pub writer_tx: mpsc::UnboundedSender<(u32, u8, Vec<u8>)>,
    pub replay_buffering: bool,
    pub notification_replay: NotificationReplayQueue,
}

pub struct BrokerCore {
    pub config: BrokerConfig,
    pub paths: AppPaths,
    pub salt: [u8; 32],
    pub epoch: String,
    pub broker_epoch: AtomicU64,
    pub post_wake_grace_until_mono_secs: AtomicU64,
    pub path_snapshot: Mutex<Vec<String>>,
    pub ctl_token: Option<CtlToken>,
    pub broker_pid: u32,
    pub epoch_file: BrokerEpochFile,
    pub budget: GlobalByteBudget,
    pub stderr_logger: RotatingLogWriter,
    pub reports: ReportQueue,
    pub sessions: Mutex<HashMap<Uuid, StubSessionWriter>>,
    pub pool: Mutex<PoolState>,
    pub manifest_mem_cache: Mutex<HashMap<ManifestCacheKey, CachedManifestEntry>>,
    pub manifest_invalidation_gen: Mutex<HashMap<String, u64>>,
    pub manifest_sqlite_cutoffs: Mutex<HashMap<String, Option<i64>>>,
    pub last_manifest_captured_at: Mutex<HashMap<String, i64>>,
    pub stale_sqlite_manifests: Mutex<HashSet<String>>,
    pub stale_manifest_discards: AtomicU64,
    pub negative_discover_contexts: Mutex<HashSet<ManifestContextIdentity>>,
    pub tool_policies: Mutex<HashMap<String, ToolPolicyState>>,
    pub tool_pins: Mutex<HashMap<String, ToolPinRuntimeState>>,
    pub wrapped_at_ms_seen: Mutex<HashMap<String, i64>>,
    pub activity_buffer: Mutex<VecDeque<ToolCallMetaDto>>,
    pub draining_servers: Mutex<HashSet<String>>,
    pub probed_auto_sleep_servers: Mutex<HashSet<String>>,
    pub next_progress_seq: AtomicU64,
    pub drain_mode: AtomicBool,
    pub fast_tick_wake: Notify,
    pub shutdown_tx: watch::Sender<bool>,
}

impl BrokerCore {
    pub fn new(
        config: BrokerConfig,
        paths: AppPaths,
        epoch: String,
        broker_pid: u32,
        epoch_file: BrokerEpochFile,
        stderr_logger: RotatingLogWriter,
        shutdown_tx: watch::Sender<bool>,
    ) -> Self {
        let salt = load_or_create_salt(&paths.salt_path).unwrap_or([0u8; 32]);
        let initial_path_entries =
            build_initial_path_entries(config.path_snapshot.as_deref(), &config.home);
        let ctl_token = config.ctl_token.clone();
        Self {
            config,
            paths,
            salt,
            epoch,
            broker_epoch: AtomicU64::new(NEXT_BROKER_EPOCH_U64.fetch_add(1, Ordering::SeqCst)),
            post_wake_grace_until_mono_secs: AtomicU64::new(0),
            path_snapshot: Mutex::new(initial_path_entries),
            ctl_token,
            broker_pid,
            epoch_file,
            budget: GlobalByteBudget::new(GLOBAL_BROKER_BUDGET_BYTES),
            stderr_logger,
            reports: ReportQueue::new(),
            sessions: Mutex::new(HashMap::new()),
            pool: Mutex::new(PoolState::new()),
            manifest_mem_cache: Mutex::new(HashMap::new()),
            manifest_invalidation_gen: Mutex::new(HashMap::new()),
            manifest_sqlite_cutoffs: Mutex::new(HashMap::new()),
            last_manifest_captured_at: Mutex::new(HashMap::new()),
            stale_sqlite_manifests: Mutex::new(HashSet::new()),
            stale_manifest_discards: AtomicU64::new(0),
            negative_discover_contexts: Mutex::new(HashSet::new()),
            tool_policies: Mutex::new(HashMap::new()),
            tool_pins: Mutex::new(HashMap::new()),
            wrapped_at_ms_seen: Mutex::new(HashMap::new()),
            activity_buffer: Mutex::new(VecDeque::with_capacity(ACTIVITY_FLUSH_THRESHOLD)),
            draining_servers: Mutex::new(HashSet::new()),
            probed_auto_sleep_servers: Mutex::new(HashSet::new()),
            next_progress_seq: AtomicU64::new(1),
            drain_mode: AtomicBool::new(false),
            fast_tick_wake: Notify::new(),
            shutdown_tx,
        }
    }

    pub fn get_or_load_tool_policy(&self, server_id: &str) -> Result<ToolPolicyState, String> {
        {
            let policies = self.tool_policies.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = policies.get(server_id) {
                return Ok(existing.clone());
            }
        }
        let loaded = load_tool_policy_from_db(&self.paths.state_db_path, server_id)?;
        let mut policies = self.tool_policies.lock().unwrap_or_else(|e| e.into_inner());
        Ok(policies
            .entry(server_id.to_string())
            .or_insert_with(|| loaded)
            .clone())
    }

    pub fn reload_tool_policies(&self, server_id: &str) -> Result<(), String> {
        let loaded = load_tool_policy_from_db(&self.paths.state_db_path, server_id)?;
        {
            let mut policies = self.tool_policies.lock().unwrap_or_else(|e| e.into_inner());
            policies.insert(server_id.to_string(), loaded);
        }
        let target_sessions: Vec<Uuid> = {
            let sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            sessions
                .iter()
                .filter(|(_, s)| s.server_id == server_id)
                .map(|(&sid, _)| sid)
                .collect()
        };
        let notif = json!({
            "jsonrpc": "2.0",
            "method": "notifications/tools/list_changed"
        });
        for sid in target_sessions {
            self.deliver_or_queue_session_notification(sid, &notif);
        }
        Ok(())
    }

    pub fn get_or_load_tool_pin(&self, server_id: &str) -> Result<ToolPinRuntimeState, String> {
        {
            let pins = self.tool_pins.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = pins.get(server_id) {
                return Ok(existing.clone());
            }
        }
        let loaded = load_tool_pin_from_db(&self.paths, server_id)?;
        let mut pins = self.tool_pins.lock().unwrap_or_else(|e| e.into_inner());
        Ok(pins
            .entry(server_id.to_string())
            .or_insert_with(|| loaded)
            .clone())
    }

    pub fn reload_tool_pins(&self, server_id: &str) -> Result<Option<u64>, String> {
        let mut loaded = load_tool_pin_from_db(&self.paths, server_id)?;
        let pin_revision = loaded.updated_at.map(|ts| ts.max(0) as u64);
        let mut pins = self.tool_pins.lock().unwrap_or_else(|e| e.into_inner());
        if loaded.drift_state != "clean" && loaded.blocked_tools.is_empty() {
            if let Some(prev) = pins.get(server_id) {
                if prev.approved_tools_sha256 == loaded.approved_tools_sha256
                    && (loaded.strict_block || loaded.drift_state == "blocked")
                {
                    loaded.blocked_tools = prev.blocked_tools.clone();
                }
            }
        }
        pins.insert(server_id.to_string(), loaded);
        Ok(pin_revision)
    }

    pub fn is_tool_drift_blocked(&self, server_id: &str, tool_name: &str) -> Result<bool, String> {
        let state = self.get_or_load_tool_pin(server_id)?;
        Ok(is_tool_drift_blocked_in_state(&state, tool_name))
    }

    /// Pure in-memory governance check safe to call while holding `self.pool` (zero SQLite I/O;
    /// lock order `pool -> tool_policies -> tool_pins` is strictly acyclic). Returns
    /// `MissingCache` if either map lacks an entry so callers fail closed or reload from DB.
    fn check_tool_governance_in_memory(
        &self,
        server_id: &str,
        tool_name: &str,
    ) -> ToolGovernanceRecheck {
        {
            let policies = self.tool_policies.lock().unwrap_or_else(|e| e.into_inner());
            let Some(policy) = policies.get(server_id) else {
                return ToolGovernanceRecheck::MissingCache;
            };
            if !policy.is_tool_enabled(tool_name) {
                return ToolGovernanceRecheck::PolicyDisabled;
            }
        }
        {
            let pins = self.tool_pins.lock().unwrap_or_else(|e| e.into_inner());
            let Some(state) = pins.get(server_id) else {
                return ToolGovernanceRecheck::MissingCache;
            };
            if is_tool_drift_blocked_in_state(state, tool_name) {
                return ToolGovernanceRecheck::DriftBlocked;
            }
        }
        ToolGovernanceRecheck::Allowed
    }

    /// Evicts cached tool policies and tool pins for `server_id` (e.g. on unwrap, drain, or
    /// re-wrap) so a subsequent wrap under the same ID never inherits stale governance.
    pub fn invalidate_governance_for_server(&self, server_id: &str) {
        self.tool_policies
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(server_id);
        self.tool_pins
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(server_id);
        self.wrapped_at_ms_seen
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(server_id);
    }

    fn observe_wrap_lifetime(&self, server_id: &str, wrapped_at_ms: i64) {
        let changed = {
            let mut seen = self
                .wrapped_at_ms_seen
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            match seen.get(server_id).copied() {
                Some(prev) if prev != wrapped_at_ms => {
                    seen.insert(server_id.to_string(), wrapped_at_ms);
                    true
                }
                Some(_) => false,
                None => {
                    seen.insert(server_id.to_string(), wrapped_at_ms);
                    false
                }
            }
        };
        if changed {
            self.tool_policies
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(server_id);
            self.tool_pins
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(server_id);
        }
    }

    pub fn record_tool_call_activity(
        &self,
        client: &str,
        server_id: &str,
        tool_name: &str,
        duration_ms: u32,
        outcome: &str,
    ) {
        let valid_outcome = if is_valid_tool_call_outcome(outcome) {
            outcome
        } else {
            "upstream_error"
        };
        let dto = ToolCallMetaDto {
            ts_unix_ms: now_unix_ms(),
            client: client.to_string(),
            server_id: server_id.to_string(),
            tool_name: activity_tool_label(tool_name),
            duration_ms,
            outcome: valid_outcome.to_string(),
        };
        let flush_batch = {
            let mut buf = self
                .activity_buffer
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            while buf.len() >= ACTIVITY_BUFFER_CAP {
                buf.pop_front();
            }
            buf.push_back(dto);
            if buf.len() >= ACTIVITY_FLUSH_THRESHOLD {
                Some(buf.drain(..).collect::<Vec<_>>())
            } else {
                None
            }
        };
        if let Some(batch) = flush_batch {
            self.reports.push(BrokerReport::ToolCallBatch(batch));
        }
    }

    fn record_pending_activities(&self, records: Vec<PendingActivityRecord>) {
        for rec in records {
            self.record_tool_call_activity(
                &rec.client,
                &rec.server_id,
                &rec.tool_name,
                rec.duration_ms,
                rec.outcome,
            );
        }
    }

    fn apply_deferred_dispatch_effects(&self, effects: Vec<DeferredDispatchEffect>) {
        let mut activities = Vec::new();
        for eff in effects {
            if let Some(rec) = eff.activity {
                activities.push(rec);
            }
            self.send_jsonrpc_to_session(eff.session_id, eff.stream_id, &eff.payload);
        }
        if !activities.is_empty() {
            self.record_pending_activities(activities);
        }
    }

    pub fn manifest_generation(&self, server_id: &str) -> u64 {
        self.manifest_invalidation_gen
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(server_id)
            .copied()
            .unwrap_or(0)
    }

    /// Atomically verifies `manifest_invalidation_gen[server_id] == capture_gen` before recording
    /// negative `server/discover` support into `negative_discover_contexts` and any matching
    /// `manifest_mem_cache` entries. Returns `false` if a newer config/manifest invalidation
    /// superseded this probe so a draining upstream can never poison its replacement.
    fn record_negative_discover_if_current(
        &self,
        server_id: &str,
        capture_gen: u64,
        ctx: &ManifestCacheContext,
    ) -> bool {
        let gens = self
            .manifest_invalidation_gen
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let current_gen = gens.get(server_id).copied().unwrap_or(0);
        if current_gen != capture_gen {
            return false;
        }
        {
            let mut cache = self
                .manifest_mem_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for entry in cache.values_mut() {
                if manifest_context_matches_entry(entry, ctx) {
                    entry.supports_server_discover = Some(false);
                    if let Some(obj) = entry.list_meta.as_mut().and_then(|v| v.as_object_mut()) {
                        obj.remove("discover");
                    }
                }
            }
        }
        {
            let mut neg = self
                .negative_discover_contexts
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            neg.insert(manifest_context_identity(ctx));
        }
        true
    }

    fn has_negative_discover_context(&self, ctx: &ManifestCacheContext) -> bool {
        self.negative_discover_contexts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&manifest_context_identity(ctx))
    }

    fn clear_negative_discover_for_server(&self, server_id: &str) {
        // Lock `manifest_invalidation_gen` first (bumping generation) so a concurrent probe
        // returning `-32601` from a draining upstream cannot re-insert after we clear.
        let mut gens = self
            .manifest_invalidation_gen
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let entry = gens.entry(server_id.to_string()).or_insert(0);
        *entry = entry.wrapping_add(1);
        self.negative_discover_contexts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|k| k.server_id != server_id);
    }

    fn is_sqlite_manifest_stale(&self, server_id: &str) -> bool {
        self.stale_sqlite_manifests
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(server_id)
    }

    fn manifest_invalidation_cutoff(&self, server_id: &str) -> Option<i64> {
        {
            let guard = self
                .manifest_sqlite_cutoffs
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(&cached) = guard.get(server_id) {
                return cached;
            }
        }
        let disk_cutoff = self
            .paths
            .manifest_cache_path(server_id)
            .ok()
            .and_then(|p| read_manifest_invalidation_cutoff(&p.with_extension("invalidated")));
        let mut guard = self
            .manifest_sqlite_cutoffs
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *guard.entry(server_id.to_string()).or_insert(disk_cutoff)
    }

    fn is_sqlite_manifest_fresh_for_cutoff(&self, server_id: &str, captured_at: i64) -> bool {
        match self.manifest_invalidation_cutoff(server_id) {
            Some(cutoff) => captured_at > cutoff,
            None => true,
        }
    }

    pub fn drain_activity_buffer(&self) -> Vec<ToolCallMetaDto> {
        let mut buf = self
            .activity_buffer
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        buf.drain(..).collect()
    }

    pub fn broker_epoch_u64(&self) -> u64 {
        self.broker_epoch.load(Ordering::Acquire)
    }

    pub fn set_post_wake_grace(&self, grace_until_uptime_secs: u64) {
        self.post_wake_grace_until_mono_secs
            .store(grace_until_uptime_secs, Ordering::Release);
    }

    pub fn is_in_post_wake_grace(&self) -> bool {
        let grace_until = self.post_wake_grace_until_mono_secs.load(Ordering::Acquire);
        grace_until > 0 && clock_uptime_raw_secs() <= grace_until
    }

    pub fn update_path_snapshot(&self, raw_path_env: &str) {
        let entries = build_initial_path_entries(Some(raw_path_env), &self.config.home);
        let mut guard = self.path_snapshot.lock().unwrap_or_else(|e| e.into_inner());
        *guard = entries;
    }

    pub fn effective_path_entries(&self) -> Vec<String> {
        self.path_snapshot
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn alloc_progress_token(&self) -> String {
        let seq = self.next_progress_seq.fetch_add(1, Ordering::Relaxed);
        format!("mcpp-{seq}")
    }

    pub fn pool_stats(&self) -> BrokerPoolStatsDto {
        let active_stub_config_versions = {
            let sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            let mut map = std::collections::BTreeMap::<String, u64>::new();
            for s in sessions.values() {
                map.entry(s.server_id.clone())
                    .and_modify(|v| *v = (*v).max(s.config_version))
                    .or_insert(s.config_version);
            }
            map
        };
        let pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
        let mut stats = pool.build_stats(self.broker_pid, &self.epoch);
        stats.active_stub_config_versions = active_stub_config_versions;
        stats
    }

    pub fn register_session(
        &self,
        auth: &AuthSession,
        config_version: u64,
        writer_tx: mpsc::UnboundedSender<(u32, u8, Vec<u8>)>,
    ) {
        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        sessions.insert(
            auth.session_id,
            StubSessionWriter {
                info: ClientSessionInfo {
                    session_id: auth.session_id,
                    client: auth.client.clone(),
                    kernel_cwd: auth.kernel_cwd.clone(),
                    capabilities: json!({}),
                    protocol_version: None,
                    client_info: None,
                },
                server_id: auth.server_id.clone(),
                stub_pid: auth.stub_pid,
                stub_start_abstime: auth.stub_start_abstime,
                audit_token: auth.audit_token,
                strict_peer_auth: auth.strict_peer_auth,
                config_version,
                manifest_path: auth.manifest_path.clone(),
                writer_tx,
                replay_buffering: false,
                notification_replay: NotificationReplayQueue::new(),
            },
        );
    }

    /// Cleans up session state, removes `PoolKey::LazyOnly` entries owned by `session_id`
    /// (`NEW-06`), stops their upstream children, and refreshes `attached_clients`.
    pub fn unregister_session(&self, session_id: Uuid) {
        let session_clients: HashMap<Uuid, String> = {
            let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            sessions.remove(&session_id);
            sessions
                .iter()
                .map(|(&sid, s)| (sid, s.info.client.clone()))
                .collect()
        };

        let mut children_to_stop = Vec::new();
        {
            let mut pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
            let lazy_keys_to_remove: Vec<PoolKey> = pool
                .instances
                .keys()
                .filter(|k| matches!(k, PoolKey::LazyOnly { session_id: sid, .. } if *sid == session_id))
                .cloned()
                .collect();

            for k in lazy_keys_to_remove {
                if let Some(mut inst) = pool.instances.remove(&k) {
                    inst.dirty_draining = true;
                    inst.state = ProxyInstanceStateDto::DirtyDraining;
                    inst.warming_waiters.clear();
                    inst.fifo_queue.clear();
                    inst.internal_waiters.clear();
                    for mut req in inst.active_discover_requests.drain(..) {
                        if let Some(tx) = req.cancel_tx.take() {
                            let _ = tx.send(());
                        }
                    }
                    inst.pending_upstream_reqs.clear();
                    inst.progress_token_to_up_id.clear();
                    if let Some(child) = inst.child.take() {
                        children_to_stop.push(child);
                    }
                }
            }

            let PoolState {
                instances,
                draining,
                server_locks,
                displaced_sessions,
                ..
            } = &mut *pool;

            for inst in instances.values_mut().chain(draining.values_mut()) {
                inst.attached_sessions.remove(&session_id);
                inst.warming_waiters.retain(|w| w.session_id != session_id);
                inst.fifo_queue.retain(|q| q.session_id != session_id);
                let mut kept_discovers = Vec::with_capacity(inst.active_discover_requests.len());
                let mut touched_up_ids = HashSet::new();
                let mut orphan_cancel_txs: Vec<(u64, oneshot::Sender<()>)> = Vec::new();
                for mut req in inst.active_discover_requests.drain(..) {
                    if req.session_id == session_id {
                        touched_up_ids.insert(req.upstream_id);
                        if let Some(tx) = req.cancel_tx.take() {
                            orphan_cancel_txs.push((req.upstream_id, tx));
                        }
                    } else {
                        kept_discovers.push(req);
                    }
                }
                for up_id in touched_up_ids {
                    let any_live = kept_discovers
                        .iter()
                        .any(|r| r.upstream_id == up_id && !r.cancelled);
                    if !any_live {
                        inst.internal_waiters.remove(&up_id);
                        for req in kept_discovers.iter_mut() {
                            if req.upstream_id == up_id {
                                if let Some(tx) = req.cancel_tx.take() {
                                    let _ = tx.send(());
                                }
                            }
                        }
                    }
                }
                for (up_id, tx) in orphan_cancel_txs {
                    if let Some(donor) = kept_discovers
                        .iter_mut()
                        .find(|r| r.upstream_id == up_id && !r.cancelled && r.cancel_tx.is_none())
                    {
                        donor.cancel_tx = Some(tx);
                    } else if !kept_discovers
                        .iter()
                        .any(|r| r.upstream_id == up_id && !r.cancelled)
                    {
                        let _ = tx.send(());
                    }
                }
                inst.active_discover_requests = kept_discovers;
                inst.pending_upstream_reqs
                    .retain(|_, req| req.session_id != session_id);
                recompute_attached_clients(inst, &session_clients);
            }

            server_locks.retain(|_, lock| lock.owner_session_id != session_id);
            displaced_sessions.retain(|(_, sid), _| *sid != session_id);
        }

        for child in children_to_stop {
            tokio::spawn(async move {
                child.terminate_gracefully().await;
            });
        }
    }

    pub fn send_jsonrpc_to_session(&self, session_id: Uuid, stream_id: u32, val: &Value) {
        let Ok(bytes) = serde_json::to_vec(val) else {
            return;
        };
        let tx = {
            let sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            sessions.get(&session_id).map(|s| s.writer_tx.clone())
        };
        if let Some(tx) = tx {
            let _ = tx.send((stream_id, FLAG_JSONRPC, bytes));
        }
    }

    pub fn deliver_or_queue_session_notification(&self, session_id: Uuid, val: &Value) {
        let Ok(bytes) = serde_json::to_vec(val) else {
            return;
        };
        let mut overflow_server: Option<String> = None;
        let direct_tx = {
            let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            let Some(sess) = sessions.get_mut(&session_id) else {
                return;
            };
            if sess.replay_buffering {
                if !sess.notification_replay.push(bytes.clone()) {
                    overflow_server = Some(sess.server_id.clone());
                }
                None
            } else {
                Some(sess.writer_tx.clone())
            }
        };
        if let Some(sid) = overflow_server {
            self.invalidate_manifest_cache_for_server(&sid);
        }
        if let Some(tx) = direct_tx {
            let _ = tx.send((0, FLAG_JSONRPC, bytes));
        }
    }

    pub fn set_session_replay_buffering(&self, session_id: Uuid, enabled: bool) {
        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(sess) = sessions.get_mut(&session_id) {
            sess.replay_buffering = enabled;
        }
    }

    pub fn flush_session_replay(&self, session_id: Uuid) -> (bool, bool) {
        let (tx, server_id, items, needs_roots, needs_manifest) = {
            let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            let Some(sess) = sessions.get_mut(&session_id) else {
                return (false, false);
            };
            sess.replay_buffering = false;
            let (items, roots, manifest) = sess.notification_replay.drain_with_flags();
            (
                sess.writer_tx.clone(),
                sess.server_id.clone(),
                items,
                roots,
                manifest,
            )
        };
        if needs_manifest {
            self.invalidate_manifest_cache_for_server(&server_id);
        }
        for payload in items {
            let _ = tx.send((0, FLAG_JSONRPC, payload));
        }
        if needs_manifest {
            if let Ok(bytes) = serde_json::to_vec(&json!({
                "jsonrpc": "2.0",
                "method": "notifications/tools/list_changed"
            })) {
                let _ = tx.send((0, FLAG_JSONRPC, bytes));
            }
        }
        (needs_roots, needs_manifest)
    }

    pub fn invalidate_manifest_cache_for_server(&self, server_id: &str) {
        // Sample the highest existing `captured_at` in read-only SQLite outside the lock so the
        // persisted invalidation cutoff excludes every pre-existing row even across clock skew or
        // broker restarts (and without opening `state.db` read-write).
        let max_db_captured_at = StateDb::open_readonly(&self.paths.state_db_path)
            .ok()
            .and_then(|db| db.list_manifests(server_id).ok())
            .and_then(|rows| rows.into_iter().map(|r| r.captured_at).max());

        // Atomically bump invalidation generation, advance & persist the restart-safe cutoff
        // marker (`<manifest_cache_dir>/<server_id>.invalidated`), evict in-memory manifests,
        // mark SQLite stale for this broker lifetime, remove the disk manifest, and purge queued
        // (and invalidate in-flight) `ManifestCaptured` reports under `manifest_invalidation_gen`.
        {
            let mut gens = self
                .manifest_invalidation_gen
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let entry = gens.entry(server_id.to_string()).or_insert(0);
            *entry = entry.wrapping_add(1);

            let prev_cutoff = {
                let mut cutoffs = self
                    .manifest_sqlite_cutoffs
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                let cached = match cutoffs.get(server_id).copied() {
                    Some(v) => v,
                    None => self
                        .paths
                        .manifest_cache_path(server_id)
                        .ok()
                        .and_then(|p| {
                            read_manifest_invalidation_cutoff(&p.with_extension("invalidated"))
                        }),
                };
                let last_captured = self
                    .last_manifest_captured_at
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(server_id)
                    .copied();
                let next_cutoff = now_epoch_secs()
                    .max(cached.unwrap_or(i64::MIN))
                    .max(last_captured.unwrap_or(i64::MIN))
                    .max(max_db_captured_at.unwrap_or(i64::MIN));
                cutoffs.insert(server_id.to_string(), Some(next_cutoff));
                next_cutoff
            };
            if let Ok(path) = self.paths.manifest_cache_path(server_id) {
                let _ = write_manifest_invalidation_cutoff_atomic(
                    &path.with_extension("invalidated"),
                    prev_cutoff,
                );
                let _ = fs::remove_file(path);
            }
            {
                let mut cache = self
                    .manifest_mem_cache
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                cache.retain(|k, _| k.server_id != server_id);
            }
            {
                let mut stale = self
                    .stale_sqlite_manifests
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                stale.insert(server_id.to_string());
            }
            self.reports.discard_manifest_captured_for_server(server_id);
        }
        let mut pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
        for inst in pool.instances.values_mut() {
            if inst.server_id == server_id {
                inst.manifest_cached = false;
            }
        }
    }

    /// Marks warm/active instances for `server_id` as `dirty_draining = true` immediately
    /// without blocking on JSON-RPC I/O, so `control.rs` replies `Ack` in `< 100ms`.
    pub fn invalidate_config(self: &Arc<Self>, server_id: &str, config_version: u64) {
        let mut to_terminate_now = Vec::new();
        let mut to_drain = Vec::new();
        let mut reroute_waiters = Vec::new();

        {
            let mut pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
            let keys: Vec<PoolKey> = pool
                .instances
                .keys()
                .filter(|k| pool_key_server_id(k) == server_id)
                .cloned()
                .collect();

            for k in keys {
                if let Some(mut inst) = pool.instances.remove(&k) {
                    inst.dirty_draining = true;
                    inst.state = ProxyInstanceStateDto::DirtyDraining;
                    inst.dirty_marked_at = Some(Instant::now());
                    inst.config_version = config_version;

                    // Evict any warming/queued waiters so they NEVER attach to the dying child (`NEW-04`).
                    reroute_waiters.append(&mut inst.warming_waiters);
                    reroute_waiters.extend(inst.fifo_queue.drain(..));

                    if inst.in_flight.is_empty() && inst.active_discover_requests.is_empty() {
                        if let Some(child) = inst.child.take() {
                            to_terminate_now.push(child);
                        }
                    } else {
                        let iid = inst.instance_id;
                        pool.draining.insert(iid, inst);
                        to_drain.push(iid);
                    }
                }
            }
        }

        self.invalidate_manifest_cache_for_server(server_id);
        self.clear_negative_discover_for_server(server_id);
        self.invalidate_governance_for_server(server_id);

        for child in to_terminate_now {
            tokio::spawn(async move {
                child.terminate_gracefully().await;
            });
        }

        for iid in to_drain {
            let core = Arc::clone(self);
            tokio::spawn(async move {
                drain_dirty_instance(core, iid).await;
            });
        }

        for w in reroute_waiters {
            let core = Arc::clone(self);
            let orig_server_id = server_id.to_string();
            let sid = w.session_id;
            tokio::spawn(async move {
                reroute_waiter_after_invalidation(core, orig_server_id, sid, w).await;
            });
        }
    }

    #[allow(clippy::result_large_err)]
    pub fn wake_server(
        self: &Arc<Self>,
        server_id: &str,
        cwd_override: Option<String>,
    ) -> Result<(), ApiError> {
        if self.drain_mode.load(Ordering::Acquire) {
            return Err(ApiError::new(
                ErrorCode::ErrBrokerUnavailable,
                "Broker is draining for shutdown",
            ));
        }
        if check_kill_switch_file(&self.paths) {
            return Err(ApiError::new(
                ErrorCode::ErrKillSwitchActive,
                "v2 kill-switch (disable-v2) is active",
            ));
        }

        let path_entries = self.effective_path_entries();
        let spec = UpstreamLaunchSpec::load_from_state_db_with_context(
            &self.paths.state_db_path,
            server_id,
            &self.salt,
            Some(&self.paths),
            &path_entries,
        )
        .map_err(|msg| ApiError::new(ErrorCode::ErrNotFound, msg))?;

        let safety_class = SafetyClass::from_str_lossy(&spec.record.safety_class)
            .as_str()
            .to_string();
        let share_mode = resolve_effective_share_mode(self, &spec, false);

        if share_mode == ShareMode::LazyOnlyNoShare {
            return Err(ApiError::new(
                ErrorCode::ErrUnsupportedWrap,
                "LazyOnlyCannotPrewarm: LAZY_ONLY_NO_SHARE servers cannot be pre-warmed and wake on demand per session",
            ));
        }

        let cwd = cwd_override.unwrap_or_else(|| self.paths.data_dir.display().to_string());
        let preferred_proto = {
            let sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            sessions
                .values()
                .find(|s| s.server_id == server_id && s.info.protocol_version.is_some())
                .and_then(|s| s.info.protocol_version.clone())
        }
        .or_else(|| {
            StateDb::open_readonly(&self.paths.state_db_path)
                .ok()
                .and_then(|db| db.get_manifest(server_id, None).ok().flatten())
                .map(|m| m.protocol_version)
        })
        .unwrap_or_else(|| DEFAULT_MCP_PROTOCOL_VERSION.to_string());
        let key = match share_mode {
            ShareMode::SharedGlobal => {
                let canon_key =
                    compute_shared_pool_cache_key(&self.paths, &spec, &preferred_proto, &json!({}));
                PoolKey::SharedGlobal {
                    server_id: server_id.to_string(),
                    canonical_config_key: canon_key,
                }
            }
            ShareMode::LazyOnlyNoShare => unreachable!("handled above"),
            ShareMode::IsolatePerCwd => PoolKey::IsolatePerCwd {
                server_id: server_id.to_string(),
                cwd: cwd.clone(),
            },
        };

        let should_spawn = {
            let mut pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
            let inst = pool.instances.entry(key.clone()).or_insert_with(|| {
                PoolInstance::new(
                    key.clone(),
                    server_id.to_string(),
                    spec.record.server_name.clone(),
                    safety_class.clone(),
                    share_mode,
                    (share_mode != ShareMode::SharedGlobal).then_some(cwd.clone()),
                    Duration::from_secs((spec.record.idle_minutes.max(1) as u64) * 60).min(
                        self.config
                            .default_idle_timeout
                            .max(Duration::from_secs(60)),
                    ),
                    Duration::from_secs(spec.record.call_timeout_secs.max(5) as u64),
                )
            });
            inst.safety_class = safety_class;
            inst.unhealthy_until = None;
            inst.unhealthy_reason = None;
            inst.crash_times.clear();
            if inst.state == ProxyInstanceStateDto::Sleeping
                || inst.state == ProxyInstanceStateDto::Unhealthy
            {
                inst.state = ProxyInstanceStateDto::Warming;
                inst.warming_started_at = Some(Instant::now());
                self.fast_tick_wake.notify_one();
                Some(inst.instance_id)
            } else {
                None
            }
        };

        if let Some(iid) = should_spawn {
            let core = Arc::clone(self);
            let sid = server_id.to_string();
            let proto_for_wake = preferred_proto;
            tokio::spawn(async move {
                wake_instance_task(core, iid, sid, false, Vec::new(), Some(proto_for_wake)).await;
            });
        }
        Ok(())
    }

    pub fn sleep_server(self: &Arc<Self>, server_id: &str) {
        let mut children = Vec::new();
        {
            let mut pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
            for (k, inst) in pool.instances.iter_mut() {
                if pool_key_server_id(k) == server_id {
                    if let Some(child) = inst.child.take() {
                        children.push(child);
                    }
                    inst.state = ProxyInstanceStateDto::Sleeping;
                    inst.upstream_init = None;
                    inst.rusage_prev.clear();
                    inst.idle_since = None;
                    inst.internal_waiters.clear();
                }
            }
            if pool.total_in_flight_for_server(server_id) == 0 {
                pool.server_locks.remove(server_id);
            }
        }
        for child in children {
            tokio::spawn(async move {
                child.terminate_gracefully().await;
            });
        }
    }

    /// Cleanly sleeps all currently `Active`, non-draining instances with zero in-flight, queued,
    /// or live internal probe work, skipping any busy instances safely. Returns the count of
    /// instances transitioned to `Sleeping`.
    pub fn sleep_all_active(&self) -> usize {
        let mut children = Vec::new();
        let mut slept_count = 0usize;
        {
            let mut pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
            let mut slept_servers = Vec::new();
            for inst in pool.instances.values_mut() {
                if inst.state == ProxyInstanceStateDto::Active
                    && !inst.dirty_draining
                    && !inst.has_pending_work()
                {
                    if let Some(child) = inst.child.take() {
                        children.push(child);
                    }
                    inst.state = ProxyInstanceStateDto::Sleeping;
                    inst.upstream_init = None;
                    inst.rusage_prev.clear();
                    inst.idle_since = None;
                    inst.internal_waiters.clear();
                    slept_count += 1;
                    slept_servers.push(inst.server_id.clone());
                }
            }
            for sid in slept_servers {
                let still_active_or_busy = pool.instances.values().any(|i| {
                    i.server_id == sid
                        && (i.state != ProxyInstanceStateDto::Sleeping || i.has_pending_work())
                }) || pool
                    .draining
                    .values()
                    .any(|i| i.server_id == sid && i.has_pending_work());
                if !still_active_or_busy {
                    pool.server_locks.remove(&sid);
                }
            }
        }
        for child in children {
            tokio::spawn(async move {
                child.terminate_gracefully().await;
            });
        }
        slept_count
    }

    /// Gracefully drains in-flight calls for `server_id` up to `timeout_secs` and shuts down
    /// matching upstream instances (`DrainServer` control command, `NEW-04`).
    pub async fn drain_server(&self, server_id: &str, timeout_secs: u32) {
        {
            let mut draining = self
                .draining_servers
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            draining.insert(server_id.to_string());
        }

        let mut fail_calls = Vec::new();
        let mut activity_records = Vec::new();
        let mut immediate_children = Vec::new();
        {
            let mut pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
            let keys: Vec<PoolKey> = pool
                .instances
                .keys()
                .filter(|k| pool_key_server_id(k) == server_id)
                .cloned()
                .collect();

            for k in keys {
                if let Some(mut inst) = pool.instances.remove(&k) {
                    inst.dirty_draining = true;
                    inst.state = ProxyInstanceStateDto::DirtyDraining;
                    inst.dirty_marked_at = Some(Instant::now());
                    inst.warming_started_at = None;
                    for (_, w) in inst.internal_waiters.drain() {
                        drop(w);
                    }
                    for mut req in inst.active_discover_requests.drain(..) {
                        if let Some(tx) = req.cancel_tx.take() {
                            let _ = tx.send(());
                        }
                        if !req.cancelled {
                            fail_calls.push((req.session_id, req.stream_id, req.downstream_id));
                        }
                    }
                    for q in inst.fifo_queue.drain(..) {
                        if let Some(rec) = PendingActivityRecord::from_queued(
                            &inst.server_id,
                            &q,
                            "upstream_error",
                        ) {
                            activity_records.push(rec);
                        }
                        fail_calls.push((q.session_id, q.stream_id, q.downstream_id));
                    }
                    for w in inst.warming_waiters.drain(..) {
                        if let Some(rec) = PendingActivityRecord::from_queued(
                            &inst.server_id,
                            &w,
                            "upstream_error",
                        ) {
                            activity_records.push(rec);
                        }
                        fail_calls.push((w.session_id, w.stream_id, w.downstream_id));
                    }
                    if inst.in_flight.is_empty() {
                        if let Some(child) = inst.child.take() {
                            immediate_children.push(child);
                        }
                    } else {
                        pool.draining.insert(inst.instance_id, inst);
                    }
                }
            }
        }

        self.record_pending_activities(activity_records);
        for (sid, stid, did) in fail_calls {
            send_jsonrpc_err(self, sid, stid, did, -32000, "Server is draining");
        }
        for child in immediate_children {
            tokio::spawn(async move {
                child.terminate_gracefully().await;
            });
        }

        let deadline = Instant::now() + Duration::from_secs(timeout_secs as u64);
        loop {
            let any_draining_work = {
                let pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
                pool.draining.values().any(|inst| {
                    inst.server_id == server_id
                        && (!inst.in_flight.is_empty() || !inst.active_discover_requests.is_empty())
                })
            };
            if !any_draining_work || Instant::now() >= deadline {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        let mut remaining_children = Vec::new();
        let mut remaining_fails = Vec::new();
        let mut remaining_activities = Vec::new();
        {
            let mut pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
            let ids: Vec<Uuid> = pool
                .draining
                .iter()
                .filter(|(_, inst)| inst.server_id == server_id)
                .map(|(&iid, _)| iid)
                .collect();
            for iid in ids {
                if let Some(mut inst) = pool.draining.remove(&iid) {
                    if let Some(child) = inst.child.take() {
                        remaining_children.push(child);
                    }
                    for (_, w) in inst.internal_waiters.drain() {
                        drop(w);
                    }
                    for mut req in inst.active_discover_requests.drain(..) {
                        if let Some(tx) = req.cancel_tx.take() {
                            let _ = tx.send(());
                        }
                        if !req.cancelled {
                            remaining_fails.push((
                                req.session_id,
                                req.stream_id,
                                req.downstream_id,
                            ));
                        }
                    }
                    for (_, slot) in inst.in_flight.drain() {
                        if !slot.cancelled {
                            if let Some(rec) = PendingActivityRecord::from_in_flight(
                                &inst.server_id,
                                &slot,
                                "upstream_error",
                            ) {
                                remaining_activities.push(rec);
                            }
                            remaining_fails.push((
                                slot.session_id,
                                slot.stream_id,
                                slot.downstream_id,
                            ));
                        }
                    }
                }
            }
            pool.server_locks.remove(server_id);
        }

        self.record_pending_activities(remaining_activities);
        for (sid, stid, did) in remaining_fails {
            send_jsonrpc_err(self, sid, stid, did, -32000, "Server drained");
        }

        let mut join_set = JoinSet::new();
        for child in remaining_children {
            join_set.spawn(async move {
                child.terminate_gracefully().await;
            });
        }
        while join_set.join_next().await.is_some() {}

        self.clear_negative_discover_for_server(server_id);
        self.invalidate_governance_for_server(server_id);
        {
            let mut draining = self
                .draining_servers
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            draining.remove(server_id);
        }
    }

    pub async fn break_server_lock(&self, server_id: &str) {
        let mut children = Vec::new();
        let mut fail_calls = Vec::new();
        let mut activity_records = Vec::new();

        {
            let mut pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(old_lock) = pool.server_locks.remove(server_id) {
                pool.displaced_sessions.insert(
                    (server_id.to_string(), old_lock.owner_session_id),
                    "manual_break_lock".to_string(),
                );
            }

            for (k, inst) in pool.instances.iter_mut() {
                if pool_key_server_id(k) == server_id {
                    if let Some(child) = inst.child.take() {
                        children.push(child);
                    }
                    inst.state = ProxyInstanceStateDto::Sleeping;
                    inst.upstream_init = None;
                    inst.warming_started_at = None;
                    inst.rusage_prev.clear();
                    inst.idle_since = None;
                    inst.progress_token_to_up_id.clear();
                    for (_, w) in inst.internal_waiters.drain() {
                        drop(w);
                    }
                    for mut req in inst.active_discover_requests.drain(..) {
                        if let Some(tx) = req.cancel_tx.take() {
                            let _ = tx.send(());
                        }
                        if !req.cancelled {
                            fail_calls.push((req.session_id, req.stream_id, req.downstream_id));
                        }
                    }
                    for (_, slot) in inst.in_flight.drain() {
                        if !slot.cancelled {
                            if let Some(rec) = PendingActivityRecord::from_in_flight(
                                &inst.server_id,
                                &slot,
                                "upstream_error",
                            ) {
                                activity_records.push(rec);
                            }
                            fail_calls.push((slot.session_id, slot.stream_id, slot.downstream_id));
                        }
                    }
                    for q in inst.fifo_queue.drain(..) {
                        if let Some(rec) = PendingActivityRecord::from_queued(
                            &inst.server_id,
                            &q,
                            "upstream_error",
                        ) {
                            activity_records.push(rec);
                        }
                        fail_calls.push((q.session_id, q.stream_id, q.downstream_id));
                    }
                    for w in inst.warming_waiters.drain(..) {
                        if let Some(rec) = PendingActivityRecord::from_queued(
                            &inst.server_id,
                            &w,
                            "upstream_error",
                        ) {
                            activity_records.push(rec);
                        }
                        fail_calls.push((w.session_id, w.stream_id, w.downstream_id));
                    }
                }
            }

            let draining_ids: Vec<Uuid> = pool
                .draining
                .iter()
                .filter(|(_, inst)| inst.server_id == server_id)
                .map(|(&iid, _)| iid)
                .collect();
            for iid in draining_ids {
                if let Some(mut inst) = pool.draining.remove(&iid) {
                    if let Some(child) = inst.child.take() {
                        children.push(child);
                    }
                    inst.progress_token_to_up_id.clear();
                    for (_, w) in inst.internal_waiters.drain() {
                        drop(w);
                    }
                    for mut req in inst.active_discover_requests.drain(..) {
                        if let Some(tx) = req.cancel_tx.take() {
                            let _ = tx.send(());
                        }
                        if !req.cancelled {
                            fail_calls.push((req.session_id, req.stream_id, req.downstream_id));
                        }
                    }
                    for (_, slot) in inst.in_flight.drain() {
                        if !slot.cancelled {
                            if let Some(rec) = PendingActivityRecord::from_in_flight(
                                &inst.server_id,
                                &slot,
                                "upstream_error",
                            ) {
                                activity_records.push(rec);
                            }
                            fail_calls.push((slot.session_id, slot.stream_id, slot.downstream_id));
                        }
                    }
                    for q in inst.fifo_queue.drain(..) {
                        if let Some(rec) = PendingActivityRecord::from_queued(
                            &inst.server_id,
                            &q,
                            "upstream_error",
                        ) {
                            activity_records.push(rec);
                        }
                        fail_calls.push((q.session_id, q.stream_id, q.downstream_id));
                    }
                    for w in inst.warming_waiters.drain(..) {
                        if let Some(rec) = PendingActivityRecord::from_queued(
                            &inst.server_id,
                            &w,
                            "upstream_error",
                        ) {
                            activity_records.push(rec);
                        }
                        fail_calls.push((w.session_id, w.stream_id, w.downstream_id));
                    }
                }
            }
        }

        self.record_pending_activities(activity_records);
        for (sid, stid, did) in fail_calls {
            send_jsonrpc_err(
                self,
                sid,
                stid,
                did,
                -32000,
                "Server lock manually released",
            );
        }

        let mut join_set = JoinSet::new();
        for child in children {
            join_set.spawn(async move {
                child.terminate_gracefully().await;
            });
        }
        while join_set.join_next().await.is_some() {}
    }

    pub async fn enter_drain_mode(&self, timeout_secs: u32) {
        self.drain_mode.store(true, Ordering::Release);
        let deadline = Instant::now() + Duration::from_secs(timeout_secs as u64);

        loop {
            let all_idle = {
                let pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
                pool.instances
                    .values()
                    .chain(pool.draining.values())
                    .all(|inst| {
                        inst.in_flight.is_empty() && inst.active_discover_requests.is_empty()
                    })
            };
            if all_idle || Instant::now() >= deadline {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        let mut children = Vec::new();
        let mut fail_calls = Vec::new();
        let mut activity_records = Vec::new();
        {
            let mut pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
            pool.server_locks.clear();
            pool.displaced_sessions.clear();
            let PoolState {
                instances,
                draining,
                ..
            } = &mut *pool;

            for inst in instances.values_mut() {
                if let Some(child) = inst.child.take() {
                    children.push(child);
                }
                inst.state = ProxyInstanceStateDto::Sleeping;
                inst.upstream_init = None;
                inst.warming_started_at = None;
                inst.rusage_prev.clear();
                inst.idle_since = None;
                inst.progress_token_to_up_id.clear();
                for (_, w) in inst.internal_waiters.drain() {
                    drop(w);
                }
                for mut req in inst.active_discover_requests.drain(..) {
                    if let Some(tx) = req.cancel_tx.take() {
                        let _ = tx.send(());
                    }
                    if !req.cancelled {
                        fail_calls.push((req.session_id, req.stream_id, req.downstream_id));
                    }
                }
                for (_, slot) in inst.in_flight.drain() {
                    if !slot.cancelled {
                        if let Some(rec) = PendingActivityRecord::from_in_flight(
                            &inst.server_id,
                            &slot,
                            "upstream_error",
                        ) {
                            activity_records.push(rec);
                        }
                        fail_calls.push((slot.session_id, slot.stream_id, slot.downstream_id));
                    }
                }
                for q in inst.fifo_queue.drain(..) {
                    if let Some(rec) =
                        PendingActivityRecord::from_queued(&inst.server_id, &q, "upstream_error")
                    {
                        activity_records.push(rec);
                    }
                    fail_calls.push((q.session_id, q.stream_id, q.downstream_id));
                }
                for w in inst.warming_waiters.drain(..) {
                    if let Some(rec) =
                        PendingActivityRecord::from_queued(&inst.server_id, &w, "upstream_error")
                    {
                        activity_records.push(rec);
                    }
                    fail_calls.push((w.session_id, w.stream_id, w.downstream_id));
                }
            }
            for (_, mut inst) in draining.drain() {
                if let Some(child) = inst.child.take() {
                    children.push(child);
                }
                inst.progress_token_to_up_id.clear();
                for (_, w) in inst.internal_waiters.drain() {
                    drop(w);
                }
                for mut req in inst.active_discover_requests.drain(..) {
                    if let Some(tx) = req.cancel_tx.take() {
                        let _ = tx.send(());
                    }
                    if !req.cancelled {
                        fail_calls.push((req.session_id, req.stream_id, req.downstream_id));
                    }
                }
                for (_, slot) in inst.in_flight.drain() {
                    if !slot.cancelled {
                        if let Some(rec) = PendingActivityRecord::from_in_flight(
                            &inst.server_id,
                            &slot,
                            "upstream_error",
                        ) {
                            activity_records.push(rec);
                        }
                        fail_calls.push((slot.session_id, slot.stream_id, slot.downstream_id));
                    }
                }
                for q in inst.fifo_queue.drain(..) {
                    if let Some(rec) =
                        PendingActivityRecord::from_queued(&inst.server_id, &q, "upstream_error")
                    {
                        activity_records.push(rec);
                    }
                    fail_calls.push((q.session_id, q.stream_id, q.downstream_id));
                }
                for w in inst.warming_waiters.drain(..) {
                    if let Some(rec) =
                        PendingActivityRecord::from_queued(&inst.server_id, &w, "upstream_error")
                    {
                        activity_records.push(rec);
                    }
                    fail_calls.push((w.session_id, w.stream_id, w.downstream_id));
                }
            }
        }

        self.record_pending_activities(activity_records);
        for (sid, stid, did) in fail_calls {
            send_jsonrpc_err(
                self,
                sid,
                stid,
                did,
                -32000,
                "Broker is draining for shutdown",
            );
        }

        let mut join_set = JoinSet::new();
        for child in children {
            join_set.spawn(async move {
                child.terminate_gracefully().await;
            });
        }
        while join_set.join_next().await.is_some() {}

        let mut pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
        pool.server_locks.clear();
    }

    pub fn refresh_manifest(self: &Arc<Self>, server_id: &str) {
        self.invalidate_manifest_cache_for_server(server_id);
        let awake_instance = {
            let mut pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
            pool.instances
                .iter_mut()
                .find(|(k, i)| {
                    pool_key_server_id(k) == server_id
                        && i.state == ProxyInstanceStateDto::Active
                        && !i.dirty_draining
                })
                .map(|(_, i)| i.instance_id)
        };
        if let Some(iid) = awake_instance {
            let core = Arc::clone(self);
            let sid = server_id.to_string();
            tokio::spawn(async move {
                let _ = capture_and_persist_manifest(&core, iid, &sid, None, None).await;
            });
        } else {
            let _ = self.wake_server(server_id, None);
        }
    }

    pub async fn terminate_all_children(&self) {
        let mut children = Vec::new();
        {
            let mut pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
            pool.server_locks.clear();
            pool.displaced_sessions.clear();
            let PoolState {
                instances,
                draining,
                ..
            } = &mut *pool;
            for inst in instances.values_mut().chain(draining.values_mut()) {
                if let Some(child) = inst.child.take() {
                    children.push(child);
                }
                inst.state = ProxyInstanceStateDto::Sleeping;
                inst.upstream_init = None;
            }
        }
        for child in children {
            child.terminate_gracefully().await;
        }
        self.epoch_file.remove_file();
    }
}

fn build_initial_path_entries(raw_override: Option<&str>, home: &Path) -> Vec<String> {
    let euid = unsafe { libc::geteuid() };
    let mut entries = Vec::new();
    if let Some(raw) = raw_override {
        let split: Vec<String> = raw
            .split(':')
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        for p in validate_path_entries(&split, euid) {
            if !entries.contains(&p) {
                entries.push(p);
            }
        }
    }
    for fallback in build_deterministic_macos_path(home).entries {
        if !entries.contains(&fallback) {
            entries.push(fallback);
        }
    }
    entries
}

fn recompute_attached_clients(inst: &mut PoolInstance, session_clients: &HashMap<Uuid, String>) {
    inst.attached_clients.clear();
    for sid in &inst.attached_sessions {
        if let Some(client) = session_clients.get(sid) {
            if !inst.attached_clients.iter().any(|c| c == client) {
                inst.attached_clients.push(client.clone());
            }
        }
    }
    inst.attached_clients.sort();
}

pub fn pool_key_server_id(k: &PoolKey) -> &str {
    match k {
        PoolKey::IsolatePerCwd { server_id, .. }
        | PoolKey::LazyOnly {
            instance_id: server_id,
            ..
        }
        | PoolKey::SharedGlobal { server_id, .. } => server_id,
    }
}

pub async fn handle_stub_connection(core: Arc<BrokerCore>, stream: UnixStream, auth: AuthSession) {
    let (mut reader, mut writer) = stream.into_split();
    let (writer_tx, mut writer_rx) = mpsc::unbounded_channel::<(u32, u8, Vec<u8>)>();
    let wrapped_lookup = StateDb::open_readonly(&core.paths.state_db_path)
        .and_then(|db| db.get_wrapped_server(&auth.server_id));
    let (config_version, stub_started_after_wrap, rec_config_hmac) = match wrapped_lookup {
        Ok(Some(rec)) => {
            core.observe_wrap_lifetime(&auth.server_id, rec.wrapped_at_ms);
            let after_wrap = rec.wrapped_at_ms <= 0 || (now_unix_ms() as i64) >= rec.wrapped_at_ms;
            (rec.config_version as u64, after_wrap, rec.config_hmac)
        }
        Ok(None) => {
            core.invalidate_governance_for_server(&auth.server_id);
            (1, true, None)
        }
        Err(err) => {
            // Retain cached governance on transient DB read failure so a new stub connection
            // cannot evict an active policy or pin restriction while SQLite is unavailable.
            tracing::warn!(
                server_id = %auth.server_id,
                error = %err,
                "wrap lookup failed on stub connect; retaining cached governance"
            );
            (1, true, None)
        }
    };
    core.register_session(&auth, config_version, writer_tx);
    core.reports.push(BrokerReport::StubConnected {
        server_id: auth.server_id.clone(),
        client: auth.client.clone(),
        config_version,
        stub_started_after_wrap,
        stub_pid: auth.stub_pid,
        stub_start_abstime: auth.stub_start_abstime,
        config_hmac: rec_config_hmac,
        broker_epoch: core.epoch.clone(),
    });

    let (write_done_tx, mut write_done_rx) = oneshot::channel::<()>();
    let write_task = tokio::spawn(async move {
        while let Some((stream_id, flags, payload)) = writer_rx.recv().await {
            if write_chunked_message(&mut writer, stream_id, flags, &payload)
                .await
                .is_err()
            {
                break;
            }
        }
        let _ = write_done_tx.send(());
    });

    let mut shutdown_rx = core.shutdown_tx.subscribe();
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            _ = &mut write_done_rx => {
                break;
            }
            msg_res = read_chunked_message(
                &mut reader,
                &core.budget,
                DEFAULT_MAX_MESSAGE_SIZE,
                Duration::from_secs(STREAM_FIN_TIMEOUT_SECS),
            ) => {
                match msg_res {
                    Ok(msg) => {
                        if let Ok(json_val) = serde_json::from_slice::<Value>(&msg.payload) {
                            handle_client_jsonrpc(&core, &auth, msg.stream_id, json_val).await;
                        }
                    }
                    Err(_) => break,
                }
            }
        }
    }

    core.unregister_session(auth.session_id);
    write_task.abort();
}

async fn handle_client_jsonrpc(
    core: &Arc<BrokerCore>,
    auth: &AuthSession,
    stream_id: u32,
    msg: Value,
) {
    let id = msg.get("id").cloned().filter(|v| !v.is_null());
    let method = msg.get("method").and_then(|v| v.as_str()).map(String::from);

    match (id, method) {
        // Response from client to an upstream-initiated request (sampling/elicitation/roots)
        (Some(resp_id), None) => {
            handle_client_response_to_upstream(core, auth.session_id, resp_id, msg);
        }
        // Notification from client
        (None, Some(m)) => {
            if m == "notifications/cancelled" || m == "$/cancelRequest" {
                handle_client_cancel(core, auth.session_id, &msg).await;
            } else if m == "notifications/initialized" {
                core.flush_session_replay(auth.session_id);
            } else {
                forward_client_notification_if_awake(core, auth, &msg);
            }
        }
        // Request from client
        (Some(req_id), Some(m)) => {
            if check_kill_switch_file(&core.paths) {
                send_jsonrpc_err(
                    core,
                    auth.session_id,
                    stream_id,
                    req_id,
                    -32000,
                    "ERR_KILL_SWITCH_ACTIVE: v2 kill-switch (disable-v2) is active",
                );
                return;
            }

            if m == "ping" {
                core.send_jsonrpc_to_session(
                    auth.session_id,
                    stream_id,
                    &json!({ "jsonrpc": "2.0", "id": req_id, "result": {} }),
                );
                return;
            }

            // Intercept `tools/call` BEFORE activity reset, `needs_refresh`, and `dispatch_or_queue_call`
            // so disabled or drift-blocked tools NEVER wake sleeping upstreams.
            if m == "tools/call" {
                if let Some(tool_name) = msg.pointer("/params/name").and_then(|v| v.as_str()) {
                    match core.get_or_load_tool_policy(&auth.server_id) {
                        Ok(policy) => {
                            if !policy.is_tool_enabled(tool_name) {
                                core.record_tool_call_activity(
                                    &auth.client,
                                    &auth.server_id,
                                    tool_name,
                                    0,
                                    "blocked_policy",
                                );
                                send_tool_disabled_err(
                                    core,
                                    auth.session_id,
                                    stream_id,
                                    req_id,
                                    &auth.server_id,
                                    tool_name,
                                );
                                return;
                            }
                        }
                        Err(err_msg) => {
                            core.record_tool_call_activity(
                                &auth.client,
                                &auth.server_id,
                                tool_name,
                                0,
                                "upstream_error",
                            );
                            send_jsonrpc_err(
                                core,
                                auth.session_id,
                                stream_id,
                                req_id,
                                -32000,
                                &err_msg,
                            );
                            return;
                        }
                    }
                    match core.is_tool_drift_blocked(&auth.server_id, tool_name) {
                        Ok(true) => {
                            core.record_tool_call_activity(
                                &auth.client,
                                &auth.server_id,
                                tool_name,
                                0,
                                "blocked_drift",
                            );
                            send_tool_drift_blocked_err(
                                core,
                                auth.session_id,
                                stream_id,
                                req_id,
                                &auth.server_id,
                                tool_name,
                            );
                            return;
                        }
                        Ok(false) => {}
                        Err(err_msg) => {
                            core.record_tool_call_activity(
                                &auth.client,
                                &auth.server_id,
                                tool_name,
                                0,
                                "upstream_error",
                            );
                            send_jsonrpc_err(
                                core,
                                auth.session_id,
                                stream_id,
                                req_id,
                                -32000,
                                &err_msg,
                            );
                            return;
                        }
                    }
                }
            }

            if is_activity_reset_method(&m) {
                touch_session_instances_activity(core, auth.session_id, &auth.server_id);
            }

            if m == "initialize" {
                let req_proto = msg
                    .pointer("/params/protocolVersion")
                    .and_then(|v| v.as_str())
                    .map(String::from);
                let client_caps = msg
                    .pointer("/params/capabilities")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                let client_info = msg.pointer("/params/clientInfo").cloned();
                {
                    let mut sessions = core.sessions.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(sess) = sessions.get_mut(&auth.session_id) {
                        sess.info.capabilities = client_caps;
                        sess.info.protocol_version = req_proto.clone();
                        sess.info.client_info = client_info;
                    }
                }

                // 1. Check Pool-Hit first (`X3`): if warm upstream already exists for this session's
                //    resolved pool key, serve InitializeResult directly from UpstreamInitState
                //    WITHOUT re-sending `initialize` to the upstream (even on manifest Cache-Miss!).
                if let Ok(resolved) = resolve_pool_key_for_auth(core, auth).await {
                    let warm_init = {
                        let mut pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
                        if let Some(inst) = pool.instances.get_mut(&resolved.pool_key) {
                            if inst.state == ProxyInstanceStateDto::Active && !inst.dirty_draining {
                                inst.attached_sessions.insert(auth.session_id);
                                if !inst.attached_clients.iter().any(|c| c == &auth.client) {
                                    inst.attached_clients.push(auth.client.clone());
                                }
                                inst.mark_activity(
                                    Instant::now(),
                                    clock_uptime_raw_secs(),
                                    now_unix_ms(),
                                );
                                inst.upstream_init.clone().map(|u| (inst.instance_id, u))
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    };
                    if let Some((iid, init_state)) = warm_init {
                        let result = build_initialize_result(&auth.server_id, &init_state);
                        core.send_jsonrpc_to_session(
                            auth.session_id,
                            stream_id,
                            &json!({ "jsonrpc": "2.0", "id": req_id, "result": result }),
                        );
                        if lookup_manifest_cache(core, auth, &resolved, req_proto.as_deref())
                            .is_none()
                        {
                            let core_c = Arc::clone(core);
                            let sid = auth.server_id.clone();
                            let ctx = Some(resolved.cache_ctx);
                            tokio::spawn(async move {
                                let _ = capture_and_persist_manifest(&core_c, iid, &sid, None, ctx)
                                    .await;
                            });
                        }
                        core.flush_session_replay(auth.session_id);
                        return;
                    }

                    // 2. Cold-start zero-wake check against v5/v6 manifest cache / DiskManifest.
                    if let Some(cached) =
                        lookup_manifest_cache(core, auth, &resolved, req_proto.as_deref())
                    {
                        let init_state = UpstreamInitState {
                            protocol_version: cached.key.protocol_version,
                            capabilities: cached.capabilities,
                            server_info: cached.server_info,
                            instructions: cached.instructions,
                        };
                        let result = build_initialize_result(&auth.server_id, &init_state);
                        core.send_jsonrpc_to_session(
                            auth.session_id,
                            stream_id,
                            &json!({ "jsonrpc": "2.0", "id": req_id, "result": result }),
                        );
                        core.flush_session_replay(auth.session_id);
                        return;
                    }
                } else if let Some(cached) =
                    load_valid_disk_manifest(&auth.manifest_path, req_proto.as_deref())
                {
                    let init_state = UpstreamInitState {
                        protocol_version: cached.protocol_version,
                        capabilities: cached.capabilities,
                        server_info: cached.server_info,
                        instructions: cached.instructions,
                    };
                    let result = build_initialize_result(&auth.server_id, &init_state);
                    core.send_jsonrpc_to_session(
                        auth.session_id,
                        stream_id,
                        &json!({ "jsonrpc": "2.0", "id": req_id, "result": result }),
                    );
                    core.flush_session_replay(auth.session_id);
                    return;
                }
            }

            if m == "server/discover" {
                let req_proto = msg
                    .pointer("/params/protocolVersion")
                    .and_then(|v| v.as_str())
                    .map(String::from)
                    .or_else(|| {
                        let sessions = core.sessions.lock().unwrap_or_else(|e| e.into_inner());
                        sessions
                            .get(&auth.session_id)
                            .and_then(|s| s.info.protocol_version.clone())
                    });
                if let Some(ref proto) = req_proto {
                    let mut sessions = core.sessions.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(sess) = sessions.get_mut(&auth.session_id) {
                        if sess.info.protocol_version.is_none() {
                            sess.info.protocol_version = Some(proto.clone());
                        }
                    }
                }

                match resolve_pool_key_for_auth(core, auth).await {
                    Ok(resolved) => {
                        if let Some(cached) = lookup_manifest_cache_for_discover(
                            core,
                            auth,
                            &resolved,
                            req_proto.as_deref(),
                        ) {
                            match cached.supports_server_discover {
                                Some(false) => {
                                    send_jsonrpc_err(
                                        core,
                                        auth.session_id,
                                        stream_id,
                                        req_id,
                                        -32601,
                                        "Method not found: server/discover",
                                    );
                                    return;
                                }
                                Some(true) => {
                                    match try_build_server_discover_result(
                                        core,
                                        &auth.server_id,
                                        &cached,
                                    ) {
                                        Ok(result_body) => {
                                            core.send_jsonrpc_to_session(
                                                auth.session_id,
                                                stream_id,
                                                &json!({ "jsonrpc": "2.0", "id": req_id, "result": result_body }),
                                            );
                                        }
                                        Err(err_msg) => {
                                            send_jsonrpc_err(
                                                core,
                                                auth.session_id,
                                                stream_id,
                                                req_id,
                                                -32000,
                                                &err_msg,
                                            );
                                        }
                                    }
                                    return;
                                }
                                None => {}
                            }
                        }

                        // Active upstream (or unprobed warm instance): spawn tracked non-blocking
                        // `server/discover` probe so the session reader loop remains free to serve
                        // `ping` and process `notifications/cancelled`.
                        let warm_iid = {
                            let mut pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
                            pool.instances.get_mut(&resolved.pool_key).and_then(|inst| {
                                if inst.state == ProxyInstanceStateDto::Active
                                    && !inst.dirty_draining
                                {
                                    inst.attached_sessions.insert(auth.session_id);
                                    if !inst.attached_clients.iter().any(|c| c == &auth.client) {
                                        inst.attached_clients.push(auth.client.clone());
                                    }
                                    Some(inst.instance_id)
                                } else {
                                    None
                                }
                            })
                        };
                        if let Some(iid) = warm_iid {
                            spawn_tracked_active_discover_probe(
                                core,
                                iid,
                                auth.server_id.clone(),
                                auth.session_id,
                                stream_id,
                                req_id,
                                Some(resolved.cache_ctx.clone()),
                            );
                            return;
                        }
                    }
                    Err(err_msg) => {
                        send_jsonrpc_err(
                            core,
                            auth.session_id,
                            stream_id,
                            req_id,
                            -32000,
                            &err_msg,
                        );
                        return;
                    }
                }
            }

            if matches!(m.as_str(), "tools/list" | "resources/list" | "prompts/list") {
                let req_proto = {
                    let sessions = core.sessions.lock().unwrap_or_else(|e| e.into_inner());
                    sessions
                        .get(&auth.session_id)
                        .and_then(|s| s.info.protocol_version.clone())
                };
                if let Ok(resolved) = resolve_pool_key_for_auth(core, auth).await {
                    if let Some(cached) =
                        lookup_manifest_cache(core, auth, &resolved, req_proto.as_deref())
                    {
                        match try_build_list_result(
                            core,
                            &auth.server_id,
                            m.as_str(),
                            &cached.tools,
                            &cached.resources,
                            &cached.prompts,
                            cached.list_meta.as_ref(),
                        ) {
                            Ok(result_body) => {
                                core.send_jsonrpc_to_session(
                                    auth.session_id,
                                    stream_id,
                                    &json!({ "jsonrpc": "2.0", "id": req_id, "result": result_body }),
                                );
                            }
                            Err(err_msg) => {
                                send_jsonrpc_err(
                                    core,
                                    auth.session_id,
                                    stream_id,
                                    req_id,
                                    -32000,
                                    &err_msg,
                                );
                            }
                        }
                        return;
                    }

                    // Pool-Hit + Cache-Miss (`X3`): refresh lists on warm upstream WITHOUT re-sending `initialize`!
                    let warm_iid = {
                        let mut pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
                        pool.instances.get_mut(&resolved.pool_key).and_then(|inst| {
                            if inst.state == ProxyInstanceStateDto::Active && !inst.dirty_draining {
                                inst.attached_sessions.insert(auth.session_id);
                                if !inst.attached_clients.iter().any(|c| c == &auth.client) {
                                    inst.attached_clients.push(auth.client.clone());
                                }
                                inst.mark_activity(
                                    Instant::now(),
                                    clock_uptime_raw_secs(),
                                    now_unix_ms(),
                                );
                                Some(inst.instance_id)
                            } else {
                                None
                            }
                        })
                    };
                    if let Some(iid) = warm_iid {
                        let retry_deadline =
                            Instant::now() + core.config.manifest_pagination_timeout;
                        let mut final_entry: Result<CachedManifestEntry, String> =
                            Err("manifest capture superseded by tools update; retry request"
                                .to_string());
                        for attempt in 0..2 {
                            match capture_and_persist_manifest_with_deadline(
                                core,
                                iid,
                                &auth.server_id,
                                None,
                                Some(resolved.cache_ctx.clone()),
                                retry_deadline,
                            )
                            .await
                            {
                                Ok(entry) => {
                                    final_entry = Ok(entry);
                                    break;
                                }
                                Err(CaptureManifestError::Superseded) => {
                                    if let Some(fresh) = lookup_manifest_cache(
                                        core,
                                        auth,
                                        &resolved,
                                        req_proto.as_deref(),
                                    ) {
                                        final_entry = Ok(fresh);
                                        break;
                                    }
                                    let still_active = {
                                        let pool =
                                            core.pool.lock().unwrap_or_else(|e| e.into_inner());
                                        pool.instances.values().any(|inst| {
                                            inst.instance_id == iid
                                                && inst.state == ProxyInstanceStateDto::Active
                                                && !inst.dirty_draining
                                        })
                                    };
                                    if attempt == 0
                                        && still_active
                                        && Instant::now() < retry_deadline
                                    {
                                        continue;
                                    }
                                    final_entry = Err(
                                        "manifest capture superseded by tools update; retry request"
                                            .to_string(),
                                    );
                                    break;
                                }
                                Err(CaptureManifestError::Failed(err_msg)) => {
                                    final_entry = Err(err_msg);
                                    break;
                                }
                            }
                        }
                        match final_entry {
                            Ok(entry) => {
                                match try_build_list_result(
                                    core,
                                    &auth.server_id,
                                    m.as_str(),
                                    &entry.tools,
                                    &entry.resources,
                                    &entry.prompts,
                                    entry.list_meta.as_ref(),
                                ) {
                                    Ok(result_body) => {
                                        core.send_jsonrpc_to_session(
                                            auth.session_id,
                                            stream_id,
                                            &json!({ "jsonrpc": "2.0", "id": req_id, "result": result_body }),
                                        );
                                    }
                                    Err(err_msg) => {
                                        send_jsonrpc_err(
                                            core,
                                            auth.session_id,
                                            stream_id,
                                            req_id,
                                            -32000,
                                            &err_msg,
                                        );
                                    }
                                }
                            }
                            Err(err_msg) => {
                                send_jsonrpc_err(
                                    core,
                                    auth.session_id,
                                    stream_id,
                                    req_id,
                                    -32001,
                                    &err_msg,
                                );
                            }
                        }
                        return;
                    }
                } else if let Some(cached) =
                    load_valid_disk_manifest(&auth.manifest_path, req_proto.as_deref())
                {
                    match try_build_list_result(
                        core,
                        &auth.server_id,
                        m.as_str(),
                        &cached.tools,
                        &cached.resources,
                        &cached.prompts,
                        cached.list_meta.as_ref(),
                    ) {
                        Ok(result_body) => {
                            core.send_jsonrpc_to_session(
                                auth.session_id,
                                stream_id,
                                &json!({ "jsonrpc": "2.0", "id": req_id, "result": result_body }),
                            );
                        }
                        Err(err_msg) => {
                            send_jsonrpc_err(
                                core,
                                auth.session_id,
                                stream_id,
                                req_id,
                                -32000,
                                &err_msg,
                            );
                        }
                    }
                    return;
                }
            }

            let mut needs_refresh = false;
            let call_tool_name = if m == "tools/call" {
                msg.pointer("/params/name")
                    .and_then(|v| v.as_str())
                    .map(String::from)
            } else {
                None
            };
            if m == "tools/call" {
                if let Some(tool_name) = msg.pointer("/params/name").and_then(|v| v.as_str()) {
                    if let Some(cached) = load_valid_disk_manifest(&auth.manifest_path, None) {
                        if let Some(arr) = cached.tools.as_array() {
                            if !arr
                                .iter()
                                .any(|t| t.get("name").and_then(|n| n.as_str()) == Some(tool_name))
                            {
                                needs_refresh = true;
                            }
                        }
                    }
                }
            }

            let progress_token = msg.pointer("/params/_meta/progressToken").cloned();
            let is_discovery = matches!(
                m.as_str(),
                "initialize" | "server/discover" | "tools/list" | "resources/list" | "prompts/list"
            );
            let call = QueuedCall {
                session_id: auth.session_id,
                stream_id,
                downstream_id: req_id,
                client: auth.client.clone(),
                method: m,
                tool_name: call_tool_name,
                payload_json: msg,
                progress_token,
                queued_at: Instant::now(),
                last_wake_progress_at: Instant::now(),
                wake_progress_step: 0,
                is_discovery,
                needs_manifest_refresh: needs_refresh,
            };
            dispatch_or_queue_call(core, auth, call).await;
        }
        (None, None) => {}
    }
}

fn is_activity_reset_method(method: &str) -> bool {
    method == "tools/call"
        || method == "tools/list"
        || method == "completion/complete"
        || method.starts_with("resources/")
        || method.starts_with("prompts/")
}

fn touch_session_instances_activity(core: &BrokerCore, session_id: Uuid, server_id: &str) {
    let now = Instant::now();
    let now_uptime = clock_uptime_raw_secs();
    let now_ms = now_unix_ms();
    let mut pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
    for (k, inst) in pool.instances.iter_mut() {
        if pool_key_server_id(k) == server_id && inst.attached_sessions.contains(&session_id) {
            inst.mark_activity(now, now_uptime, now_ms);
        }
    }
}

fn build_initialize_result(server_id: &str, init: &UpstreamInitState) -> Value {
    let mut res = json!({
        "protocolVersion": init.protocol_version,
        "capabilities": init.capabilities,
        "serverInfo": init.server_info.clone().unwrap_or_else(|| json!({
            "name": server_id,
            "version": env!("CARGO_PKG_VERSION")
        })),
    });
    if let Some(ref instr) = init.instructions {
        if let Some(obj) = res.as_object_mut() {
            obj.insert("instructions".to_string(), Value::String(instr.clone()));
        }
    }
    res
}

fn strip_shared_capabilities(caps: &Value) -> Value {
    let Some(obj) = caps.as_object() else {
        return json!({});
    };
    let mut filtered = serde_json::Map::new();
    for (k, v) in obj {
        if !matches!(k.as_str(), "roots" | "sampling" | "elicitation" | "logging") {
            filtered.insert(k.clone(), v.clone());
        }
    }
    Value::Object(filtered)
}

fn shared_broker_client_info() -> Value {
    json!({ "name": "mcp-pulse-broker", "version": env!("CARGO_PKG_VERSION") })
}

fn load_tool_policy_from_db(db_path: &Path, server_id: &str) -> Result<ToolPolicyState, String> {
    let db = StateDb::open_readonly(db_path)
        .map_err(|e| format!("failed to open state.db for tool policy: {e}"))?;
    let mode = match db
        .get_tool_policy_mode(server_id)
        .map_err(|e| format!("failed to read tool policy mode for '{server_id}': {e}"))?
        .as_deref()
    {
        Some("allowlist") => ToolPolicyMode::Allowlist,
        _ => ToolPolicyMode::Denylist,
    };
    let entries = db
        .list_tool_policies(server_id)
        .map_err(|e| format!("failed to read tool policies for '{server_id}': {e}"))?
        .into_iter()
        .map(|rec| (rec.tool_name, rec.enabled))
        .collect();
    Ok(ToolPolicyState { mode, entries })
}

fn load_tool_pin_from_db(paths: &AppPaths, server_id: &str) -> Result<ToolPinRuntimeState, String> {
    let db = StateDb::open_readonly(&paths.state_db_path)
        .map_err(|e| format!("failed to open state.db for tool pin: {e}"))?;
    let Some(rec) = db
        .get_tool_pin(server_id)
        .map_err(|e| format!("failed to read tool pin for '{server_id}': {e}"))?
    else {
        return Ok(ToolPinRuntimeState::default());
    };
    let per_tool_hashes: BTreeMap<String, String> = serde_json::from_str(&rec.per_tool_hashes_json)
        .map_err(|e| format!("failed to parse per_tool_hashes_json for '{server_id}': {e}"))?;
    let drift_state = if rec.drift_state.is_empty() {
        "clean".to_string()
    } else {
        rec.drift_state
    };
    let mut blocked_tools = HashSet::new();
    if drift_state == "blocked" || (rec.strict_block && drift_state == "drifted") {
        let latest_tools: Option<Vec<Value>> = paths
            .manifest_cache_path(server_id)
            .ok()
            .and_then(|p| load_valid_disk_manifest(&p, None))
            .and_then(|dm| dm.tools.as_array().cloned())
            .or_else(|| {
                db.get_manifest(server_id, None)
                    .ok()
                    .flatten()
                    .and_then(|m| serde_json::from_str::<Value>(&m.tools_json).ok())
                    .and_then(|v| v.as_array().cloned())
            });
        if let Some(tools_arr) = latest_tools {
            if let Ok(observed_pin) = compute_tool_set_hashes(&tools_arr) {
                let diff = diff_tool_pins(&per_tool_hashes, &observed_pin.per_tool_hashes);
                for name in diff.added.into_iter().chain(diff.modified) {
                    blocked_tools.insert(name);
                }
            }
        }
    }
    Ok(ToolPinRuntimeState {
        approved_tools_sha256: Some(rec.approved_tools_sha256),
        per_tool_hashes,
        strict_block: rec.strict_block,
        drift_state,
        blocked_tools,
        updated_at: Some(rec.updated_at),
    })
}

fn try_filter_tools_for_server(
    core: &BrokerCore,
    server_id: &str,
    tools: &Value,
) -> Result<Value, String> {
    let Some(arr) = tools.as_array() else {
        return Ok(tools.clone());
    };
    let policy = core.get_or_load_tool_policy(server_id)?;
    let filtered: Vec<Value> = arr
        .iter()
        .filter(|tool| match tool.get("name").and_then(|v| v.as_str()) {
            Some(name) => policy.is_tool_enabled(name),
            None => policy.mode == ToolPolicyMode::Denylist,
        })
        .cloned()
        .collect();
    Ok(Value::Array(filtered))
}

pub fn filter_tools_for_server(core: &BrokerCore, server_id: &str, tools: &Value) -> Value {
    try_filter_tools_for_server(core, server_id, tools).unwrap_or_else(|_| Value::Array(Vec::new()))
}

fn build_list_meta(
    tools_meta: Option<Value>,
    resources_meta: Option<Value>,
    prompts_meta: Option<Value>,
    discover_meta: Option<Value>,
) -> Option<Value> {
    let mut map = serde_json::Map::new();
    if let Some(m) = tools_meta.filter(|v| !v.is_null()) {
        map.insert("tools".to_string(), m);
    }
    if let Some(m) = resources_meta.filter(|v| !v.is_null()) {
        map.insert("resources".to_string(), m);
    }
    if let Some(m) = prompts_meta.filter(|v| !v.is_null()) {
        map.insert("prompts".to_string(), m);
    }
    if let Some(m) = discover_meta.filter(|v| !v.is_null()) {
        map.insert("discover".to_string(), m);
    }
    if map.is_empty() {
        None
    } else {
        Some(Value::Object(map))
    }
}

fn try_build_list_result(
    core: &BrokerCore,
    server_id: &str,
    method: &str,
    tools: &Value,
    resources: &Value,
    prompts: &Value,
    list_meta: Option<&Value>,
) -> Result<Value, String> {
    let mut obj = serde_json::Map::new();
    let meta_key = match method {
        "tools/list" => {
            obj.insert(
                "tools".to_string(),
                try_filter_tools_for_server(core, server_id, tools)?,
            );
            Some("tools")
        }
        "resources/list" => {
            obj.insert("resources".to_string(), resources.clone());
            Some("resources")
        }
        "prompts/list" => {
            obj.insert("prompts".to_string(), prompts.clone());
            Some("prompts")
        }
        _ => None,
    };
    if let Some(k) = meta_key {
        if let Some(meta) = list_meta.and_then(|m| m.get(k)).filter(|v| !v.is_null()) {
            obj.insert("_meta".to_string(), meta.clone());
        }
    }
    Ok(Value::Object(obj))
}

fn try_build_server_discover_result(
    core: &BrokerCore,
    server_id: &str,
    entry: &CachedManifestEntry,
) -> Result<Value, String> {
    let filtered_tools = try_filter_tools_for_server(core, server_id, &entry.tools)?;
    let mut obj = serde_json::Map::new();
    obj.insert(
        "protocolVersion".to_string(),
        Value::String(entry.key.protocol_version.clone()),
    );
    obj.insert("capabilities".to_string(), entry.capabilities.clone());
    obj.insert(
        "serverInfo".to_string(),
        entry.server_info.clone().unwrap_or_else(|| {
            json!({
                "name": server_id,
                "version": env!("CARGO_PKG_VERSION")
            })
        }),
    );
    if let Some(ref instr) = entry.instructions {
        obj.insert("instructions".to_string(), Value::String(instr.clone()));
    }
    obj.insert("tools".to_string(), filtered_tools);
    if entry
        .capabilities
        .get("resources")
        .is_some_and(|v| !v.is_null())
        || entry.resources.as_array().is_some_and(|a| !a.is_empty())
    {
        obj.insert("resources".to_string(), entry.resources.clone());
    }
    if entry
        .capabilities
        .get("prompts")
        .is_some_and(|v| !v.is_null())
        || entry.prompts.as_array().is_some_and(|a| !a.is_empty())
    {
        obj.insert("prompts".to_string(), entry.prompts.clone());
    }
    if let Some(meta) = entry
        .list_meta
        .as_ref()
        .and_then(|m| m.get("discover").or_else(|| m.get("tools")))
        .filter(|v| !v.is_null())
    {
        obj.insert("_meta".to_string(), meta.clone());
    }
    Ok(Value::Object(obj))
}

fn read_hmac_key_bytes_for_cache(path: &Path) -> [u8; 32] {
    if let Ok(mut f) = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
    {
        let mut buf = Vec::with_capacity(33);
        if f.read_to_end(&mut buf).is_ok() && buf.len() == 32 {
            let mut key = [0u8; 32];
            key.copy_from_slice(&buf);
            return key;
        }
    }
    [0u8; 32]
}

#[derive(Debug, Clone)]
struct ManifestCacheContext {
    server_id: String,
    share_profile: String,
    config_hmac: String,
    binary_sha256: String,
    protocol_version: String,
    cache_key_hmac: String,
    hmac_epoch: i64,
    client_caps_hash: String,
    cwd_hash: String,
    roots_hash: String,
    client_info_hash: String,
    allow_disk_legacy_fallback: bool,
}

fn read_hmac_epoch_from_db(paths: &AppPaths) -> i64 {
    StateDb::open_readonly(&paths.state_db_path)
        .ok()
        .and_then(|db| db.get_daemon_meta("hmac_key_epoch").ok().flatten())
        .and_then(|s| s.trim().trim_matches('"').parse::<i64>().ok())
        .unwrap_or(1)
}

#[allow(clippy::too_many_arguments)]
fn build_manifest_cache_context_from_fields(
    paths: &AppPaths,
    server_id: &str,
    share_mode: ShareMode,
    config_hmac: String,
    binary_sha256: String,
    hmac_epoch: i64,
    session_info: Option<&ClientSessionInfo>,
    protocol_version: String,
    allow_disk_legacy_fallback: bool,
) -> ManifestCacheContext {
    let key = read_hmac_key_bytes_for_cache(&paths.hmac_key_path);

    let (client_caps, cwd_hash, roots_hash, client_info) = match share_mode {
        ShareMode::SharedGlobal => (
            strip_shared_capabilities(
                &session_info
                    .map(|s| s.capabilities.clone())
                    .unwrap_or_else(|| json!({})),
            ),
            String::new(),
            String::new(),
            shared_broker_client_info(),
        ),
        ShareMode::LazyOnlyNoShare | ShareMode::IsolatePerCwd => (
            session_info
                .map(|s| s.capabilities.clone())
                .unwrap_or_else(|| json!({})),
            session_info
                .map(|s| sha256_hex(s.kernel_cwd.as_bytes()))
                .unwrap_or_default(),
            String::new(),
            session_info
                .and_then(|s| s.client_info.clone())
                .unwrap_or_else(shared_broker_client_info),
        ),
    };

    let client_caps_hash = canonicalize_json_jcs(&client_caps)
        .map(|j| sha256_hex(j.as_bytes()))
        .unwrap_or_default();
    let client_info_hash = canonicalize_json_jcs(&client_info)
        .map(|j| sha256_hex(j.as_bytes()))
        .unwrap_or_default();
    let cache_key_hmac = hmac_manifest(
        &key,
        server_id,
        &config_hmac,
        &binary_sha256,
        &protocol_version,
        &client_caps,
        &cwd_hash,
        &roots_hash,
        &client_info,
    )
    .unwrap_or_default();

    ManifestCacheContext {
        server_id: server_id.to_string(),
        share_profile: share_mode.share_profile_str().to_string(),
        config_hmac,
        binary_sha256,
        protocol_version,
        cache_key_hmac,
        hmac_epoch,
        client_caps_hash,
        cwd_hash,
        roots_hash,
        client_info_hash,
        allow_disk_legacy_fallback,
    }
}

fn build_manifest_cache_context(
    paths: &AppPaths,
    spec: &UpstreamLaunchSpec,
    share_mode: ShareMode,
    session_info: Option<&ClientSessionInfo>,
    proto_override: Option<&str>,
) -> ManifestCacheContext {
    let protocol_version = proto_override
        .map(String::from)
        .or_else(|| session_info.and_then(|s| s.protocol_version.clone()))
        .unwrap_or_else(|| DEFAULT_MCP_PROTOCOL_VERSION.to_string());
    let config_hmac = spec
        .record
        .config_hmac
        .clone()
        .unwrap_or_else(|| spec.record.wrapped_node_sha256.clone());
    let binary_sha256 = spec
        .record
        .binary_sha256
        .clone()
        .unwrap_or_else(|| spec.resolved.binary_sha256.clone());
    let hmac_epoch = spec
        .record
        .hmac_epoch
        .unwrap_or_else(|| read_hmac_epoch_from_db(paths));
    let allow_disk_legacy_fallback =
        spec.record.config_hmac.is_none() && spec.record.binary_sha256.is_none();

    build_manifest_cache_context_from_fields(
        paths,
        &spec.record.server_id,
        share_mode,
        config_hmac,
        binary_sha256,
        hmac_epoch,
        session_info,
        protocol_version,
        allow_disk_legacy_fallback,
    )
}

fn compute_shared_pool_cache_key(
    paths: &AppPaths,
    spec: &UpstreamLaunchSpec,
    protocol_version: &str,
    raw_client_caps: &Value,
) -> String {
    let key = read_hmac_key_bytes_for_cache(&paths.hmac_key_path);
    let config_hmac = spec
        .record
        .config_hmac
        .clone()
        .unwrap_or_else(|| spec.record.wrapped_node_sha256.clone());
    let binary_sha256 = spec
        .record
        .binary_sha256
        .clone()
        .unwrap_or_else(|| spec.resolved.binary_sha256.clone());
    let stripped_caps = strip_shared_capabilities(raw_client_caps);
    let scope = spec.secret_scope_digest.as_deref().unwrap_or("");
    let base_hmac = hmac_manifest(
        &key,
        &spec.record.server_id,
        &config_hmac,
        &binary_sha256,
        protocol_version,
        &stripped_caps,
        "",
        "",
        &shared_broker_client_info(),
    )
    .unwrap_or_default();
    if scope.is_empty() {
        base_hmac
    } else {
        sha256_hex(format!("{base_hmac}:{scope}").as_bytes())
    }
}

fn cached_entry_from_db_record(
    rec: mcp_pulse_core::storage::state_db::ServerManifestRecord,
) -> CachedManifestEntry {
    let server_info = rec
        .server_info_json
        .as_deref()
        .and_then(|s| serde_json::from_str::<Value>(s).ok());
    let capabilities = serde_json::from_str(&rec.capabilities_json).unwrap_or_else(|_| json!({}));
    let tools = serde_json::from_str(&rec.tools_json).unwrap_or_else(|_| json!([]));
    let prompts = serde_json::from_str(&rec.prompts_json).unwrap_or_else(|_| json!([]));
    let resources = serde_json::from_str(&rec.resources_json).unwrap_or_else(|_| json!([]));
    let list_meta = rec
        .list_meta_json
        .as_deref()
        .and_then(|s| serde_json::from_str::<Value>(s).ok());
    CachedManifestEntry {
        key: ManifestCacheKey {
            server_id: rec.server_id,
            protocol_version: rec.protocol_version,
            cache_key_hmac: rec.cache_key_hmac,
        },
        share_profile: rec.share_profile,
        config_hmac: rec.config_hmac,
        binary_sha256: rec.binary_sha256,
        client_caps_hash: rec.client_caps_hash,
        cwd_hash: rec.cwd_hash,
        roots_hash: rec.roots_hash,
        client_info_hash: rec.client_info_hash,
        server_info,
        instructions: rec.instructions,
        capabilities,
        tools,
        prompts,
        resources,
        supports_server_discover: rec.supports_server_discover,
        list_meta,
    }
}

fn manifest_context_matches_entry(entry: &CachedManifestEntry, ctx: &ManifestCacheContext) -> bool {
    entry.key.server_id == ctx.server_id
        && entry.share_profile == ctx.share_profile
        && entry.config_hmac == ctx.config_hmac
        && entry.binary_sha256 == ctx.binary_sha256
        && entry.client_caps_hash == ctx.client_caps_hash
        && entry.cwd_hash == ctx.cwd_hash
        && entry.roots_hash == ctx.roots_hash
        && entry.client_info_hash == ctx.client_info_hash
}

fn manifest_context_matches_db_record(
    rec: &mcp_pulse_core::storage::state_db::ServerManifestRecord,
    ctx: &ManifestCacheContext,
) -> bool {
    rec.server_id == ctx.server_id
        && rec.share_profile == ctx.share_profile
        && rec.config_hmac == ctx.config_hmac
        && rec.binary_sha256 == ctx.binary_sha256
        && rec.client_caps_hash == ctx.client_caps_hash
        && rec.cwd_hash == ctx.cwd_hash
        && rec.roots_hash == ctx.roots_hash
        && rec.client_info_hash == ctx.client_info_hash
}

fn lookup_prior_discover_metadata_for_identity(
    core: &BrokerCore,
    ctx: &ManifestCacheContext,
) -> (Option<bool>, Option<Value>) {
    {
        let cache = core
            .manifest_mem_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = cache.values().find(|entry| {
            manifest_context_matches_entry(entry, ctx) && entry.supports_server_discover.is_some()
        }) {
            let meta = entry
                .list_meta
                .as_ref()
                .and_then(|m| m.get("discover"))
                .cloned();
            return (entry.supports_server_discover, meta);
        }
    }
    if !core.is_sqlite_manifest_stale(&ctx.server_id) {
        if let Ok(db) = StateDb::open_readonly(&core.paths.state_db_path) {
            let hmac_key = read_hmac_key_bytes_for_cache(&core.paths.hmac_key_path);
            if let Ok(rows) = db.list_manifests(&ctx.server_id) {
                for rec in rows {
                    if !manifest_context_matches_db_record(&rec, ctx) {
                        continue;
                    }
                    if !core.is_sqlite_manifest_fresh_for_cutoff(&ctx.server_id, rec.captured_at) {
                        continue;
                    }
                    let expected = compute_manifest_row_hmac(&hmac_key, &rec);
                    if !constant_time_eq(expected.as_bytes(), rec.row_hmac.as_bytes()) {
                        continue;
                    }
                    if rec.supports_server_discover.is_some() {
                        let meta = rec
                            .list_meta_json
                            .as_deref()
                            .and_then(|s| serde_json::from_str::<Value>(s).ok())
                            .and_then(|m| m.get("discover").cloned());
                        return (rec.supports_server_discover, meta);
                    }
                }
            }
        }
    }
    if core.has_negative_discover_context(ctx) {
        return (Some(false), None);
    }
    (None, None)
}

fn has_conflicting_mem_cache_context(core: &BrokerCore, ctx: &ManifestCacheContext) -> bool {
    let cache = core
        .manifest_mem_cache
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    cache.values().any(|entry| {
        entry.key.server_id == ctx.server_id
            && (entry.cwd_hash != ctx.cwd_hash
                || entry.client_caps_hash != ctx.client_caps_hash
                || entry.roots_hash != ctx.roots_hash
                || entry.client_info_hash != ctx.client_info_hash)
    })
}

fn manifest_context_identity(ctx: &ManifestCacheContext) -> ManifestContextIdentity {
    ManifestContextIdentity {
        server_id: ctx.server_id.clone(),
        share_profile: ctx.share_profile.clone(),
        config_hmac: ctx.config_hmac.clone(),
        binary_sha256: ctx.binary_sha256.clone(),
        client_caps_hash: ctx.client_caps_hash.clone(),
        cwd_hash: ctx.cwd_hash.clone(),
        roots_hash: ctx.roots_hash.clone(),
        client_info_hash: ctx.client_info_hash.clone(),
    }
}

fn lookup_manifest_cache(
    core: &BrokerCore,
    auth: &AuthSession,
    resolved: &ResolvedPoolInfo,
    req_proto: Option<&str>,
) -> Option<CachedManifestEntry> {
    lookup_manifest_cache_inner(core, auth, resolved, req_proto, true)
}

fn lookup_manifest_cache_inner(
    core: &BrokerCore,
    auth: &AuthSession,
    resolved: &ResolvedPoolInfo,
    req_proto: Option<&str>,
    allow_isolated_disk_fallback: bool,
) -> Option<CachedManifestEntry> {
    let ctx = &resolved.cache_ctx;
    let key = ManifestCacheKey {
        server_id: ctx.server_id.clone(),
        protocol_version: ctx.protocol_version.clone(),
        cache_key_hmac: ctx.cache_key_hmac.clone(),
    };

    // 1. Check broker's in-memory v5/v6 manifest cache first (immediately reflects recent captures
    //    and invalidations before the daemon asynchronously updates SQLite).
    {
        let cache = core
            .manifest_mem_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = cache.get(&key) {
            if manifest_context_matches_entry(entry, ctx) {
                return Some(entry.clone());
            }
        }
    }

    // 2. Check read-only SQLite `server_manifests` (v5/v6 HMAC row verification), skipping rows
    //    invalidated by `notifications/*/list_changed` or config changes.
    if !core.is_sqlite_manifest_stale(&ctx.server_id) {
        if let Ok(db) = StateDb::open_readonly(&core.paths.state_db_path) {
            let hmac_key = read_hmac_key_bytes_for_cache(&core.paths.hmac_key_path);
            if let Ok(Some(rec)) = db.get_manifest_v5(
                &key.server_id,
                &key.protocol_version,
                &key.cache_key_hmac,
                Some(&hmac_key),
            ) {
                if manifest_context_matches_db_record(&rec, ctx)
                    && core.is_sqlite_manifest_fresh_for_cutoff(&ctx.server_id, rec.captured_at)
                {
                    return Some(cached_entry_from_db_record(rec));
                }
            }
        }
    }

    // 3. Legacy v2.2 DiskManifest fallback (only when v5 config_hmac/binary_sha256 are NULL,
    //    no conflicting client context exists in memory, and either caller permits isolated
    //    legacy fallback or share_mode is SharedGlobal where context is non-CWD-scoped).
    let disk_allowed_for_mode =
        allow_isolated_disk_fallback || resolved.share_mode == ShareMode::SharedGlobal;
    if ctx.allow_disk_legacy_fallback
        && disk_allowed_for_mode
        && !has_conflicting_mem_cache_context(core, ctx)
    {
        if let Some(dm) = load_valid_disk_manifest(&auth.manifest_path, req_proto) {
            return Some(CachedManifestEntry {
                key: ManifestCacheKey {
                    server_id: ctx.server_id.clone(),
                    protocol_version: dm.protocol_version,
                    cache_key_hmac: ctx.cache_key_hmac.clone(),
                },
                share_profile: ctx.share_profile.clone(),
                config_hmac: ctx.config_hmac.clone(),
                binary_sha256: ctx.binary_sha256.clone(),
                client_caps_hash: ctx.client_caps_hash.clone(),
                cwd_hash: ctx.cwd_hash.clone(),
                roots_hash: ctx.roots_hash.clone(),
                client_info_hash: ctx.client_info_hash.clone(),
                server_info: dm.server_info,
                instructions: dm.instructions,
                capabilities: dm.capabilities,
                tools: dm.tools,
                prompts: dm.prompts,
                resources: dm.resources,
                supports_server_discover: dm.supports_server_discover,
                list_meta: dm.list_meta,
            });
        }
    }

    None
}

/// Zero-wake `server/discover` manifest lookup: checks exact protocol key first, then relaxes
/// ONLY `protocol_version` while strictly matching the remaining client & server context
/// (`share_profile`, `config_hmac`, `binary_sha256`, `client_caps_hash`, `cwd_hash`, `roots_hash`,
/// `client_info_hash`) so a `"2025-03-26"` manifest still answers a `"2026-07-28"`
/// `server/discover` probe in the same context without leaking across directories/clients.
/// Never falls back to an unkeyed per-server `DiskManifest` for isolated modes (`ISOLATE_PER_CWD`
/// / `LAZY_ONLY_NO_SHARE`) because `DiskManifest` does not store `cwd_hash` or client context.
fn lookup_manifest_cache_for_discover(
    core: &BrokerCore,
    auth: &AuthSession,
    resolved: &ResolvedPoolInfo,
    req_proto: Option<&str>,
) -> Option<CachedManifestEntry> {
    if let Some(exact) = lookup_manifest_cache_inner(core, auth, resolved, req_proto, false) {
        if exact.supports_server_discover.is_some() {
            return Some(exact);
        }
    }

    let ctx = &resolved.cache_ctx;

    // 1. Check in-memory manifest cache across protocol versions for matching context.
    {
        let cache = core
            .manifest_mem_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = cache.values().find(|entry| {
            manifest_context_matches_entry(entry, ctx) && entry.supports_server_discover.is_some()
        }) {
            return Some(entry.clone());
        }
    }

    // 2. Check read-only SQLite `server_manifests` across protocol versions (latest HMAC-valid,
    //    non-invalidated, full context match).
    if !core.is_sqlite_manifest_stale(&ctx.server_id) {
        if let Ok(db) = StateDb::open_readonly(&core.paths.state_db_path) {
            let hmac_key = read_hmac_key_bytes_for_cache(&core.paths.hmac_key_path);
            if let Ok(rows) = db.list_manifests(&ctx.server_id) {
                for rec in rows {
                    if !manifest_context_matches_db_record(&rec, ctx) {
                        continue;
                    }
                    if !core.is_sqlite_manifest_fresh_for_cutoff(&ctx.server_id, rec.captured_at) {
                        continue;
                    }
                    let expected = compute_manifest_row_hmac(&hmac_key, &rec);
                    if !constant_time_eq(expected.as_bytes(), rec.row_hmac.as_bytes()) {
                        continue;
                    }
                    if rec.supports_server_discover.is_some() {
                        return Some(cached_entry_from_db_record(rec));
                    }
                }
            }
        }
    }

    // 2b. Check negative-discover memo recorded immediately on upstream `-32601` (even when
    //     fallback `tools/list` failed or timed out, so we never re-probe unsupported upstreams).
    if core.has_negative_discover_context(ctx) {
        return Some(CachedManifestEntry {
            key: ManifestCacheKey {
                server_id: ctx.server_id.clone(),
                protocol_version: ctx.protocol_version.clone(),
                cache_key_hmac: ctx.cache_key_hmac.clone(),
            },
            share_profile: ctx.share_profile.clone(),
            config_hmac: ctx.config_hmac.clone(),
            binary_sha256: ctx.binary_sha256.clone(),
            client_caps_hash: ctx.client_caps_hash.clone(),
            cwd_hash: ctx.cwd_hash.clone(),
            roots_hash: ctx.roots_hash.clone(),
            client_info_hash: ctx.client_info_hash.clone(),
            server_info: None,
            instructions: None,
            capabilities: json!({}),
            tools: json!([]),
            prompts: json!([]),
            resources: json!([]),
            supports_server_discover: Some(false),
            list_meta: None,
        });
    }

    // 3. Legacy DiskManifest fallback ONLY for non-isolated SharedGlobal mode (isolated modes
    //    require stored context verification from memory or SQLite so directory A never leaks to B).
    if ctx.allow_disk_legacy_fallback
        && resolved.share_mode == ShareMode::SharedGlobal
        && !has_conflicting_mem_cache_context(core, ctx)
    {
        if let Some(dm) = load_valid_disk_manifest(&auth.manifest_path, None) {
            if dm.supports_server_discover.is_some() {
                return Some(CachedManifestEntry {
                    key: ManifestCacheKey {
                        server_id: ctx.server_id.clone(),
                        protocol_version: dm.protocol_version,
                        cache_key_hmac: ctx.cache_key_hmac.clone(),
                    },
                    share_profile: ctx.share_profile.clone(),
                    config_hmac: ctx.config_hmac.clone(),
                    binary_sha256: ctx.binary_sha256.clone(),
                    client_caps_hash: ctx.client_caps_hash.clone(),
                    cwd_hash: ctx.cwd_hash.clone(),
                    roots_hash: ctx.roots_hash.clone(),
                    client_info_hash: ctx.client_info_hash.clone(),
                    server_info: dm.server_info,
                    instructions: dm.instructions,
                    capabilities: dm.capabilities,
                    tools: dm.tools,
                    prompts: dm.prompts,
                    resources: dm.resources,
                    supports_server_discover: dm.supports_server_discover,
                    list_meta: dm.list_meta,
                });
            }
        }
    }

    None
}

fn load_valid_disk_manifest(
    path: &std::path::Path,
    req_proto: Option<&str>,
) -> Option<DiskManifest> {
    read_manifest_validated(path, None, req_proto)
        .ok()
        .flatten()
}

fn read_manifest_invalidation_cutoff(path: &Path) -> Option<i64> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() || meta.len() > 64 {
        return None;
    }
    let f = OpenOptions::new().read(true).open(path).ok()?;
    let mut buf = String::new();
    f.take(64).read_to_string(&mut buf).ok()?;
    buf.trim().parse::<i64>().ok()
}

fn write_manifest_invalidation_cutoff_atomic(path: &Path, cutoff: i64) -> std::io::Result<()> {
    let Some(parent) = path.parent() else {
        return Ok(());
    };
    if !parent.exists() {
        fs::create_dir_all(parent)?;
    }
    let tmp_name = format!(
        ".{}.{}.{}.tmp",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("cutoff"),
        std::process::id(),
        Uuid::new_v4().simple()
    );
    let tmp_path = parent.join(tmp_name);
    let write_res = (|| -> std::io::Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp_path)?;
        f.write_all(format!("{cutoff}\n").as_bytes())?;
        f.sync_all()?;
        fs::rename(&tmp_path, path)?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

struct ResolvedPoolInfo {
    pool_key: PoolKey,
    share_mode: ShareMode,
    effective_cwd: Option<String>,
    idle_timeout: Duration,
    call_timeout: Duration,
    server_name: String,
    safety_class: String,
    cache_ctx: ManifestCacheContext,
}

fn resolve_effective_share_mode(
    core: &BrokerCore,
    spec: &UpstreamLaunchSpec,
    emit_notice: bool,
) -> ShareMode {
    let de_shared = {
        let pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
        pool.de_shared_servers.contains(&spec.record.server_id)
    };
    let mut share_mode = ShareMode::parse(&spec.record.share_mode);
    if share_mode == ShareMode::SharedGlobal {
        if !spec.record.shared_eligible || de_shared {
            return ShareMode::LazyOnlyNoShare;
        }
        let env_pairs: Vec<(String, secrecy::SecretString)> = spec
            .server_only_env_map
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        if let Err(reason) =
            check_6_share_gates(&spec.record.server_name, &spec.args, &env_pairs, de_shared)
        {
            share_mode = ShareMode::LazyOnlyNoShare;
            if emit_notice {
                core.reports.push(BrokerReport::DeShareNotice {
                    server_id: spec.record.server_id.clone(),
                    reason: reason.to_string(),
                });
            }
        }
    }
    share_mode
}

async fn resolve_pool_key_for_auth(
    core: &Arc<BrokerCore>,
    auth: &AuthSession,
) -> Result<ResolvedPoolInfo, String> {
    let db_path = core.paths.state_db_path.clone();
    let paths_clone = core.paths.clone();
    let server_id = auth.server_id.clone();
    let salt = core.salt;
    let path_entries = core.effective_path_entries();
    let spec = tokio::task::spawn_blocking(move || {
        UpstreamLaunchSpec::load_from_state_db_with_context(
            &db_path,
            &server_id,
            &salt,
            Some(&paths_clone),
            &path_entries,
        )
    })
    .await
    .map_err(|e| e.to_string())??;
    core.observe_wrap_lifetime(&auth.server_id, spec.record.wrapped_at_ms);

    let safety_class = SafetyClass::from_str_lossy(&spec.record.safety_class)
        .as_str()
        .to_string();

    let share_mode = resolve_effective_share_mode(core, &spec, true);

    let session_info = {
        let sessions = core.sessions.lock().unwrap_or_else(|e| e.into_inner());
        sessions.get(&auth.session_id).map(|s| s.info.clone())
    };
    let proto_str = session_info
        .as_ref()
        .and_then(|s| s.protocol_version.as_deref())
        .unwrap_or(DEFAULT_MCP_PROTOCOL_VERSION);
    let raw_caps = session_info
        .as_ref()
        .map(|s| s.capabilities.clone())
        .unwrap_or_else(|| json!({}));

    let (pool_key, effective_cwd) = match share_mode {
        ShareMode::IsolatePerCwd => (
            PoolKey::IsolatePerCwd {
                server_id: auth.server_id.clone(),
                cwd: auth.kernel_cwd.clone(),
            },
            Some(auth.kernel_cwd.clone()),
        ),
        ShareMode::LazyOnlyNoShare => (
            PoolKey::LazyOnly {
                instance_id: auth.server_id.clone(),
                session_id: auth.session_id,
            },
            Some(auth.kernel_cwd.clone()),
        ),
        ShareMode::SharedGlobal => (
            PoolKey::SharedGlobal {
                server_id: auth.server_id.clone(),
                canonical_config_key: compute_shared_pool_cache_key(
                    &core.paths,
                    &spec,
                    proto_str,
                    &raw_caps,
                ),
            },
            None,
        ),
    };

    let idle_timeout = if core.config.default_idle_timeout < Duration::from_secs(60) {
        core.config.default_idle_timeout
    } else {
        Duration::from_secs((spec.record.idle_minutes.max(1) as u64) * 60)
    };
    let call_timeout = if core.config.default_call_timeout < Duration::from_secs(30) {
        core.config.default_call_timeout
    } else {
        Duration::from_secs(spec.record.call_timeout_secs.max(5) as u64)
    };

    let cache_ctx = build_manifest_cache_context(
        &core.paths,
        &spec,
        share_mode,
        session_info.as_ref(),
        Some(proto_str),
    );

    Ok(ResolvedPoolInfo {
        pool_key,
        share_mode,
        effective_cwd,
        idle_timeout,
        call_timeout,
        server_name: spec.record.server_name,
        safety_class,
        cache_ctx,
    })
}

fn is_operational_method(method: &str) -> bool {
    matches!(method, "tools/call" | "resources/read" | "prompts/get")
}

async fn reroute_waiter_after_invalidation(
    core: Arc<BrokerCore>,
    server_id: String,
    session_id: Uuid,
    call: QueuedCall,
) {
    let auth_opt = {
        let sessions = core.sessions.lock().unwrap_or_else(|e| e.into_inner());
        sessions.get(&session_id).map(|s| AuthSession {
            session_id,
            server_id: s.server_id.clone(),
            client: s.info.client.clone(),
            stub_pid: s.stub_pid,
            stub_start_abstime: s.stub_start_abstime,
            audit_token: s.audit_token,
            strict_peer_auth: s.strict_peer_auth,
            owner_euid: unsafe { libc::geteuid() },
            owner_host_label: s.info.client.clone(),
            kernel_cwd: s.info.kernel_cwd.clone(),
            manifest_path: s.manifest_path.clone(),
        })
    };
    if let Some(auth) = auth_opt {
        dispatch_or_queue_call(&core, &auth, call).await;
    } else {
        if let Some(rec) = PendingActivityRecord::from_queued(&server_id, &call, "upstream_error") {
            core.record_pending_activities(vec![rec]);
        }
        send_jsonrpc_err(
            &core,
            call.session_id,
            call.stream_id,
            call.downstream_id,
            -32000,
            "session disconnected before re-routing invalidated call",
        );
    }
}

async fn dispatch_or_queue_call(core: &Arc<BrokerCore>, auth: &AuthSession, call: QueuedCall) {
    if core.drain_mode.load(Ordering::Acquire) {
        if let Some(rec) =
            PendingActivityRecord::from_queued(&auth.server_id, &call, "upstream_error")
        {
            core.record_pending_activities(vec![rec]);
        }
        send_jsonrpc_err(
            core,
            call.session_id,
            call.stream_id,
            call.downstream_id,
            -32000,
            "Broker is draining for shutdown",
        );
        return;
    }

    if check_kill_switch_file(&core.paths) {
        if let Some(rec) =
            PendingActivityRecord::from_queued(&auth.server_id, &call, "upstream_error")
        {
            core.record_pending_activities(vec![rec]);
        }
        send_jsonrpc_err(
            core,
            call.session_id,
            call.stream_id,
            call.downstream_id,
            -32000,
            "ERR_KILL_SWITCH_ACTIVE: v2 kill-switch (disable-v2) is active",
        );
        return;
    }

    if core
        .draining_servers
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .contains(&auth.server_id)
    {
        if let Some(rec) =
            PendingActivityRecord::from_queued(&auth.server_id, &call, "upstream_error")
        {
            core.record_pending_activities(vec![rec]);
        }
        send_jsonrpc_err(
            core,
            call.session_id,
            call.stream_id,
            call.downstream_id,
            -32000,
            "Server is draining",
        );
        return;
    }

    let resolved = match resolve_pool_key_for_auth(core, auth).await {
        Ok(r) => r,
        Err(msg) => {
            if let Some(rec) =
                PendingActivityRecord::from_queued(&auth.server_id, &call, "upstream_error")
            {
                core.record_pending_activities(vec![rec]);
            }
            send_jsonrpc_err(
                core,
                call.session_id,
                call.stream_id,
                call.downstream_id,
                -32000,
                &msg,
            );
            return;
        }
    };

    // Ensure tool governance is loaded & verified (handles calls re-routed after config
    // invalidation or wrap-lifetime eviction before entering the pool lock).
    if call.method == "tools/call" {
        if let Some(ref full_tool_name) = call.tool_name {
            match core.get_or_load_tool_policy(&auth.server_id) {
                Ok(policy) if !policy.is_tool_enabled(full_tool_name) => {
                    core.record_tool_call_activity(
                        &call.client,
                        &auth.server_id,
                        full_tool_name,
                        0,
                        "blocked_policy",
                    );
                    send_tool_disabled_err(
                        core,
                        call.session_id,
                        call.stream_id,
                        call.downstream_id,
                        &auth.server_id,
                        full_tool_name,
                    );
                    return;
                }
                Ok(_) => {}
                Err(err_msg) => {
                    core.record_tool_call_activity(
                        &call.client,
                        &auth.server_id,
                        full_tool_name,
                        0,
                        "upstream_error",
                    );
                    send_jsonrpc_err(
                        core,
                        call.session_id,
                        call.stream_id,
                        call.downstream_id,
                        -32000,
                        &err_msg,
                    );
                    return;
                }
            }
            match core.is_tool_drift_blocked(&auth.server_id, full_tool_name) {
                Ok(true) => {
                    core.record_tool_call_activity(
                        &call.client,
                        &auth.server_id,
                        full_tool_name,
                        0,
                        "blocked_drift",
                    );
                    send_tool_drift_blocked_err(
                        core,
                        call.session_id,
                        call.stream_id,
                        call.downstream_id,
                        &auth.server_id,
                        full_tool_name,
                    );
                    return;
                }
                Ok(false) => {}
                Err(err_msg) => {
                    core.record_tool_call_activity(
                        &call.client,
                        &auth.server_id,
                        full_tool_name,
                        0,
                        "upstream_error",
                    );
                    send_jsonrpc_err(
                        core,
                        call.session_id,
                        call.stream_id,
                        call.downstream_id,
                        -32000,
                        &err_msg,
                    );
                    return;
                }
            }
        }
    }

    if resolved.share_mode == ShareMode::SharedGlobal
        && matches!(
            call.method.as_str(),
            "resources/subscribe" | "logging/setLevel"
        )
    {
        send_jsonrpc_err(
            core,
            call.session_id,
            call.stream_id,
            call.downstream_id,
            -32601,
            "Method not supported on shared_global upstream; use lazy_only_no_share",
        );
        return;
    }

    let key = resolved.pool_key;
    let share_mode = resolved.share_mode;
    let effective_cwd = resolved.effective_cwd;
    let idle_timeout = resolved.idle_timeout;
    let call_timeout = resolved.call_timeout;
    let server_name = resolved.server_name;
    let safety_class = resolved.safety_class;
    let cache_ctx = resolved.cache_ctx;

    let call_stream_id = call.stream_id;
    let call_downstream_id = call.downstream_id.clone();
    let call_activity_on_err =
        PendingActivityRecord::from_queued(&auth.server_id, &call, "upstream_error");
    let trigger_active_refresh = call.needs_manifest_refresh;
    let is_operational = is_operational_method(&call.method);
    let requires_lock = is_operational
        && SafetyClass::from_str_lossy(&safety_class).requires_single_consumer_lock();
    let mut active_refresh_iid = None;

    enum Action {
        Sent(Option<DeferredDispatchEffect>),
        ReloadGovernanceAndDispatch(Uuid, QueuedCall),
        ServeInit(UpstreamInitState, Uuid),
        ProbeDiscover(Uuid),
        FailFast(i64, String),
        FailServerLocked { owner_host: String, owner_pid: u32 },
        FailSessionDisplaced { reason: String },
        SpawnWake(Uuid, Vec<Arc<UpstreamChildHandle>>),
        Queued,
    }

    let mut displaced_discover_fails: Vec<(Uuid, u32, Value)> = Vec::new();
    let action = {
        let mut pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        let now_uptime = clock_uptime_raw_secs();
        let now_ms = now_unix_ms();

        if core.drain_mode.load(Ordering::Acquire) {
            Action::FailFast(-32000, "Broker is draining for shutdown".to_string())
        } else {
            let mut prior_children = Vec::new();
            let mut lock_reject: Option<Action> = None;

            if requires_lock {
                if let Some(reason) = pool
                    .displaced_sessions
                    .remove(&(auth.server_id.clone(), auth.session_id))
                {
                    lock_reject = Some(Action::FailSessionDisplaced { reason });
                } else {
                    enum LockDecision {
                        Acquire,
                        RefreshOwner,
                        ContendedTransfer(Uuid),
                        Reject { owner_host: String, owner_pid: u32 },
                    }

                    let decision = match pool.server_locks.get(&auth.server_id) {
                        None => LockDecision::Acquire,
                        Some(lock)
                            if lock.owner_session_id == auth.session_id
                                && lock.owner_stub_pid == auth.stub_pid
                                && lock.owner_stub_start_abstime == auth.stub_start_abstime =>
                        {
                            LockDecision::RefreshOwner
                        }
                        Some(lock) => {
                            let total_in_flight = pool.total_in_flight_for_server(&auth.server_id);
                            if total_in_flight == 0
                                && now.duration_since(lock.last_activity_at)
                                    >= core.config.contended_idle_release
                            {
                                LockDecision::ContendedTransfer(lock.owner_session_id)
                            } else {
                                LockDecision::Reject {
                                    owner_host: lock.owner_host_label.clone(),
                                    owner_pid: lock.owner_stub_pid,
                                }
                            }
                        }
                    };

                    match decision {
                        LockDecision::Acquire => {
                            pool.server_locks.insert(
                                auth.server_id.clone(),
                                ServerLock {
                                    server_id: auth.server_id.clone(),
                                    owner_session_id: auth.session_id,
                                    owner_host_label: auth.owner_host_label.clone(),
                                    owner_stub_pid: auth.stub_pid,
                                    owner_stub_start_abstime: auth.stub_start_abstime,
                                    owner_euid: auth.owner_euid,
                                    acquired_at: now,
                                    acquired_at_unix_ms: now_ms,
                                    last_activity_at: now,
                                    last_activity_unix_ms: now_ms,
                                    broker_epoch: core.epoch.clone(),
                                },
                            );
                        }
                        LockDecision::RefreshOwner => {
                            if let Some(lock) = pool.server_locks.get_mut(&auth.server_id) {
                                lock.last_activity_at = now;
                                lock.last_activity_unix_ms = now_ms;
                            }
                        }
                        LockDecision::ContendedTransfer(old_owner_session_id) => {
                            pool.displaced_sessions.insert(
                                (auth.server_id.clone(), old_owner_session_id),
                                "displaced_by_other_client".to_string(),
                            );
                            let old_keys: Vec<PoolKey> = pool
                                .instances
                                .keys()
                                .filter(|k| pool_key_server_id(k) == auth.server_id)
                                .cloned()
                                .collect();
                            for k in old_keys {
                                if let Some(mut old_inst) = pool.instances.remove(&k) {
                                    old_inst.internal_waiters.clear();
                                    for mut req in old_inst.active_discover_requests.drain(..) {
                                        if let Some(tx) = req.cancel_tx.take() {
                                            let _ = tx.send(());
                                        }
                                        if !req.cancelled {
                                            displaced_discover_fails.push((
                                                req.session_id,
                                                req.stream_id,
                                                req.downstream_id,
                                            ));
                                        }
                                    }
                                    old_inst.progress_token_to_up_id.clear();
                                    if let Some(child) = old_inst.child.take() {
                                        prior_children.push(child);
                                    }
                                }
                            }
                            pool.server_locks.insert(
                                auth.server_id.clone(),
                                ServerLock {
                                    server_id: auth.server_id.clone(),
                                    owner_session_id: auth.session_id,
                                    owner_host_label: auth.owner_host_label.clone(),
                                    owner_stub_pid: auth.stub_pid,
                                    owner_stub_start_abstime: auth.stub_start_abstime,
                                    owner_euid: auth.owner_euid,
                                    acquired_at: now,
                                    acquired_at_unix_ms: now_ms,
                                    last_activity_at: now,
                                    last_activity_unix_ms: now_ms,
                                    broker_epoch: core.epoch.clone(),
                                },
                            );
                        }
                        LockDecision::Reject {
                            owner_host,
                            owner_pid,
                        } => {
                            lock_reject = Some(Action::FailServerLocked {
                                owner_host,
                                owner_pid,
                            });
                        }
                    }
                }
            }

            if let Some(reject_action) = lock_reject {
                reject_action
            } else {
                // `NEW-04`: Never attach new waiters or requests to a `DirtyDraining` instance!
                let existing_is_dirty = pool.instances.get(&key).is_some_and(|i| {
                    i.dirty_draining || i.state == ProxyInstanceStateDto::DirtyDraining
                });
                if existing_is_dirty {
                    if let Some(mut dying) = pool.instances.remove(&key) {
                        if dying.in_flight.is_empty() && dying.active_discover_requests.is_empty() {
                            if let Some(ch) = dying.child.take() {
                                prior_children.push(ch);
                            }
                        } else {
                            pool.draining.insert(dying.instance_id, dying);
                        }
                    }
                }

                let inst = pool.instances.entry(key.clone()).or_insert_with(|| {
                    PoolInstance::new(
                        key.clone(),
                        auth.server_id.clone(),
                        server_name,
                        safety_class.clone(),
                        share_mode,
                        effective_cwd,
                        idle_timeout,
                        call_timeout,
                    )
                });
                inst.safety_class = safety_class;
                inst.attached_sessions.insert(auth.session_id);
                if !inst.attached_clients.iter().any(|c| c == &auth.client) {
                    inst.attached_clients.push(auth.client.clone());
                }
                inst.mark_activity(now, now_uptime, now_ms);

                if let Some(until) = inst.unhealthy_until {
                    if now < until {
                        Action::FailFast(
                            -32000,
                            inst.unhealthy_reason.clone().unwrap_or_else(|| {
                                "MCP server circuit breaker open (ServerUnhealthy)".into()
                            }),
                        )
                    } else {
                        inst.unhealthy_until = None;
                        inst.unhealthy_reason = None;
                        inst.crash_times.clear();
                        inst.state = ProxyInstanceStateDto::Warming;
                        inst.warming_started_at = Some(now);
                        inst.warming_waiters.push(call);
                        core.fast_tick_wake.notify_one();
                        Action::SpawnWake(inst.instance_id, prior_children)
                    }
                } else {
                    match inst.state {
                        ProxyInstanceStateDto::Sleeping | ProxyInstanceStateDto::Unhealthy => {
                            inst.state = ProxyInstanceStateDto::Warming;
                            inst.warming_started_at = Some(now);
                            inst.warming_waiters.push(call);
                            core.fast_tick_wake.notify_one();
                            Action::SpawnWake(inst.instance_id, prior_children)
                        }
                        ProxyInstanceStateDto::Warming => {
                            inst.warming_waiters.push(call);
                            Action::Queued
                        }
                        ProxyInstanceStateDto::Active => {
                            if call.method == "initialize" {
                                if let Some(ref init_state) = inst.upstream_init {
                                    Action::ServeInit(init_state.clone(), inst.instance_id)
                                } else {
                                    Action::FailFast(
                                        -32000,
                                        "warm upstream missing UpstreamInitState".into(),
                                    )
                                }
                            } else if call.method == "server/discover" {
                                Action::ProbeDiscover(inst.instance_id)
                            } else {
                                if trigger_active_refresh {
                                    active_refresh_iid = Some(inst.instance_id);
                                }
                                if inst.in_flight.len() < MAX_IN_FLIGHT_PER_INSTANCE
                                    && inst.fifo_queue.is_empty()
                                {
                                    match dispatch_call_to_active_instance(core, inst, call, now) {
                                        DispatchOutcome::Sent => Action::Sent(None),
                                        DispatchOutcome::Deferred(eff) => Action::Sent(Some(eff)),
                                        DispatchOutcome::NeedsGovernanceReload(c) => {
                                            Action::ReloadGovernanceAndDispatch(inst.instance_id, c)
                                        }
                                    }
                                } else {
                                    inst.fifo_queue.push_back(call);
                                    Action::Queued
                                }
                            }
                        }
                        ProxyInstanceStateDto::DirtyDraining | ProxyInstanceStateDto::Direct => {
                            Action::FailFast(-32000, "invalid state".into())
                        }
                    }
                }
            }
        }
    };

    for (sid, stid, did) in displaced_discover_fails {
        send_jsonrpc_err(
            core,
            sid,
            stid,
            did,
            -32000,
            "Server lock transferred to another client",
        );
    }

    match action {
        Action::ReloadGovernanceAndDispatch(iid, c) => {
            reload_governance_and_dispatch_call(core, iid, &auth.server_id, c);
        }
        Action::ServeInit(init_state, iid) => {
            let result = build_initialize_result(&auth.server_id, &init_state);
            core.send_jsonrpc_to_session(
                auth.session_id,
                call_stream_id,
                &json!({ "jsonrpc": "2.0", "id": call_downstream_id, "result": result }),
            );
            let core_c = Arc::clone(core);
            let sid = auth.server_id.clone();
            tokio::spawn(async move {
                let _ =
                    capture_and_persist_manifest(&core_c, iid, &sid, None, Some(cache_ctx)).await;
            });
        }
        Action::ProbeDiscover(iid) => {
            spawn_tracked_active_discover_probe(
                core,
                iid,
                auth.server_id.clone(),
                auth.session_id,
                call_stream_id,
                call_downstream_id,
                Some(cache_ctx),
            );
        }
        Action::FailFast(code, msg) => {
            if let Some(rec) = call_activity_on_err {
                core.record_pending_activities(vec![rec]);
            }
            send_jsonrpc_err(
                core,
                auth.session_id,
                call_stream_id,
                call_downstream_id,
                code,
                &msg,
            );
        }
        Action::FailServerLocked {
            owner_host,
            owner_pid,
        } => {
            if let Some(rec) = call_activity_on_err {
                core.record_pending_activities(vec![rec]);
            }
            send_server_locked_err(
                core,
                auth.session_id,
                call_stream_id,
                call_downstream_id,
                &auth.server_id,
                &owner_host,
                owner_pid,
            );
        }
        Action::FailSessionDisplaced { reason } => {
            if let Some(rec) = call_activity_on_err {
                core.record_pending_activities(vec![rec]);
            }
            send_session_displaced_err(
                core,
                auth.session_id,
                call_stream_id,
                call_downstream_id,
                &auth.server_id,
                &reason,
            );
        }
        Action::SpawnWake(iid, prior_children) => {
            let core_c = Arc::clone(core);
            let sid = auth.server_id.clone();
            tokio::spawn(async move {
                wake_instance_task(core_c, iid, sid, true, prior_children, None).await;
            });
        }
        Action::Sent(deferred) => {
            if let Some(eff) = deferred {
                core.apply_deferred_dispatch_effects(vec![eff]);
            } else if let Some(iid) = active_refresh_iid {
                let core_c = Arc::clone(core);
                let sid = auth.server_id.clone();
                tokio::spawn(async move {
                    let _ = capture_and_persist_manifest(&core_c, iid, &sid, None, Some(cache_ctx))
                        .await;
                });
            }
        }
        Action::Queued => {
            if let Some(iid) = active_refresh_iid {
                let core_c = Arc::clone(core);
                let sid = auth.server_id.clone();
                tokio::spawn(async move {
                    let _ = capture_and_persist_manifest(&core_c, iid, &sid, None, Some(cache_ctx))
                        .await;
                });
            }
        }
    }
}

#[must_use]
fn dispatch_call_to_active_instance(
    core: &BrokerCore,
    inst: &mut PoolInstance,
    mut call: QueuedCall,
    now: Instant,
) -> DispatchOutcome {
    // Recheck live governance immediately before upstream dispatch using the full untruncated
    // tool name so calls queued during warm-up or FIFO wait cannot bypass a policy reload or
    // warm-up drift block. If governance cache was evicted, require DB reload (fail closed).
    if call.method == "tools/call" {
        if let Some(ref full_tool_name) = call.tool_name {
            match core.check_tool_governance_in_memory(&inst.server_id, full_tool_name) {
                ToolGovernanceRecheck::Allowed => {}
                ToolGovernanceRecheck::MissingCache => {
                    return DispatchOutcome::NeedsGovernanceReload(call);
                }
                ToolGovernanceRecheck::PolicyDisabled => {
                    return DispatchOutcome::Deferred(DeferredDispatchEffect {
                        session_id: call.session_id,
                        stream_id: call.stream_id,
                        payload: build_tool_disabled_err_json(
                            call.downstream_id,
                            &inst.server_id,
                            full_tool_name,
                        ),
                        activity: Some(PendingActivityRecord {
                            client: call.client,
                            server_id: inst.server_id.clone(),
                            tool_name: full_tool_name.clone(),
                            duration_ms: 0,
                            outcome: "blocked_policy",
                        }),
                    });
                }
                ToolGovernanceRecheck::DriftBlocked => {
                    return DispatchOutcome::Deferred(DeferredDispatchEffect {
                        session_id: call.session_id,
                        stream_id: call.stream_id,
                        payload: build_tool_drift_blocked_err_json(
                            call.downstream_id,
                            &inst.server_id,
                            full_tool_name,
                        ),
                        activity: Some(PendingActivityRecord {
                            client: call.client,
                            server_id: inst.server_id.clone(),
                            tool_name: full_tool_name.clone(),
                            duration_ms: 0,
                            outcome: "blocked_drift",
                        }),
                    });
                }
            }
        }
    }

    let up_id = inst.alloc_upstream_id();
    let up_prog_token = if call.progress_token.is_some() {
        let tok = core.alloc_progress_token();
        if let Some(params) = call
            .payload_json
            .get_mut("params")
            .and_then(|p| p.as_object_mut())
        {
            if let Some(meta) = params.get_mut("_meta").and_then(|m| m.as_object_mut()) {
                meta.insert("progressToken".to_string(), Value::String(tok.clone()));
            }
        }
        inst.progress_token_to_up_id.insert(tok.clone(), up_id);
        Some(tok)
    } else {
        None
    };

    if let Some(obj) = call.payload_json.as_object_mut() {
        obj.insert("id".to_string(), Value::Number(up_id.into()));
    }

    let deadline = now + inst.call_timeout;
    let max_deadline = now + core.config.max_progress_timeout;
    let slot = InFlightCall {
        upstream_id: up_id,
        session_id: call.session_id,
        stream_id: call.stream_id,
        downstream_id: call.downstream_id.clone(),
        client: call.client.clone(),
        method: call.method.clone(),
        tool_name: call.tool_name.clone(),
        downstream_progress_token: call.progress_token.clone(),
        upstream_progress_token: up_prog_token.clone(),
        cancelled: false,
        started_at: now,
        deadline,
        max_deadline,
        last_progress_val: None,
        last_progress_total: None,
        last_progress_msg: None,
        had_advancing_progress: false,
    };

    let Some(ref child) = inst.child else {
        if let Some(tok) = up_prog_token {
            inst.progress_token_to_up_id.remove(&tok);
        }
        let activity = PendingActivityRecord::from_queued(&inst.server_id, &call, "upstream_error");
        return DispatchOutcome::Deferred(DeferredDispatchEffect {
            session_id: call.session_id,
            stream_id: call.stream_id,
            payload: json!({
                "jsonrpc": "2.0",
                "id": call.downstream_id,
                "error": { "code": -32000, "message": "upstream process missing" }
            }),
            activity,
        });
    };

    if serde_json::to_string(&call.payload_json).is_ok_and(|line| child.stdin_tx.send(line).is_ok())
    {
        inst.in_flight.insert(up_id, slot);
        core.fast_tick_wake.notify_one();
        DispatchOutcome::Sent
    } else {
        if let Some(tok) = up_prog_token {
            inst.progress_token_to_up_id.remove(&tok);
        }
        let activity = PendingActivityRecord::from_queued(&inst.server_id, &call, "upstream_error");
        DispatchOutcome::Deferred(DeferredDispatchEffect {
            session_id: call.session_id,
            stream_id: call.stream_id,
            payload: json!({
                "jsonrpc": "2.0",
                "id": call.downstream_id,
                "error": { "code": -32000, "message": "failed to write to upstream stdin" }
            }),
            activity,
        })
    }
}

/// Reloads evicted governance state outside `core.pool` lock and either rejects the call fail-closed
/// (if DB reload fails or governance blocks it) or dispatches it onto the still-active instance.
fn reload_governance_and_dispatch_call(
    core: &BrokerCore,
    instance_id: Uuid,
    server_id: &str,
    call: QueuedCall,
) {
    let policy_res = core.get_or_load_tool_policy(server_id);
    let pin_res = core.get_or_load_tool_pin(server_id);
    if let Err(err_msg) = policy_res.and_then(|_| pin_res.map(|_| ())) {
        if let Some(rec) = PendingActivityRecord::from_queued(server_id, &call, "upstream_error") {
            core.record_pending_activities(vec![rec]);
        }
        send_jsonrpc_err(
            core,
            call.session_id,
            call.stream_id,
            call.downstream_id,
            -32000,
            &err_msg,
        );
        return;
    }

    let effect = {
        let mut pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        let Some(inst) = pool
            .instances
            .values_mut()
            .find(|i| i.instance_id == instance_id)
        else {
            let rec = PendingActivityRecord::from_queued(server_id, &call, "upstream_error");
            drop(pool);
            if let Some(r) = rec {
                core.record_pending_activities(vec![r]);
            }
            send_jsonrpc_err(
                core,
                call.session_id,
                call.stream_id,
                call.downstream_id,
                -32000,
                "upstream instance unavailable after governance reload",
            );
            return;
        };
        if inst.state != ProxyInstanceStateDto::Active || inst.dirty_draining {
            let rec = PendingActivityRecord::from_queued(server_id, &call, "upstream_error");
            drop(pool);
            if let Some(r) = rec {
                core.record_pending_activities(vec![r]);
            }
            send_jsonrpc_err(
                core,
                call.session_id,
                call.stream_id,
                call.downstream_id,
                -32000,
                "upstream instance no longer active after governance reload",
            );
            return;
        }
        if inst.in_flight.len() < MAX_IN_FLIGHT_PER_INSTANCE && inst.fifo_queue.is_empty() {
            match dispatch_call_to_active_instance(core, inst, call, now) {
                DispatchOutcome::Sent => None,
                DispatchOutcome::Deferred(eff) => Some(eff),
                DispatchOutcome::NeedsGovernanceReload(c) => {
                    let rec = PendingActivityRecord::from_queued(server_id, &c, "upstream_error");
                    Some(DeferredDispatchEffect {
                        session_id: c.session_id,
                        stream_id: c.stream_id,
                        payload: json!({
                            "jsonrpc": "2.0",
                            "id": c.downstream_id,
                            "error": { "code": -32000, "message": "tool governance cache unavailable; retry call" }
                        }),
                        activity: rec,
                    })
                }
            }
        } else {
            inst.fifo_queue.push_back(call);
            None
        }
    };
    if let Some(eff) = effect {
        core.apply_deferred_dispatch_effects(vec![eff]);
    }
}

/// Reloads tool policies and tool pins outside `core.pool`, then pumps `inst.fifo_queue`
/// strictly in FIFO order so a deferred governance reload never reorders later queued calls
/// ahead of the head call. Fails `tools/call` closed (`-32000`) when `state.db` is unreadable.
fn reload_governance_and_pump_fifo(core: &BrokerCore, instance_id: Uuid, server_id: &str) {
    let gov_res = core
        .get_or_load_tool_policy(server_id)
        .and_then(|_| core.get_or_load_tool_pin(server_id).map(|_| ()));
    let mut dispatch_effects: Vec<DeferredDispatchEffect> = Vec::new();
    {
        let mut pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        let now_ms = now_unix_ms();
        let mut op_sessions = HashSet::new();
        if let Some(inst) = pool
            .instances
            .values_mut()
            .find(|i| i.instance_id == instance_id)
        {
            if inst.state == ProxyInstanceStateDto::Active && !inst.dirty_draining {
                while inst.in_flight.len() < MAX_IN_FLIGHT_PER_INSTANCE {
                    let Some(next_call) = inst.fifo_queue.pop_front() else {
                        break;
                    };
                    if let Err(ref err_msg) = gov_res {
                        if next_call.method == "tools/call" {
                            let rec = PendingActivityRecord::from_queued(
                                server_id,
                                &next_call,
                                "upstream_error",
                            );
                            dispatch_effects.push(DeferredDispatchEffect {
                                session_id: next_call.session_id,
                                stream_id: next_call.stream_id,
                                payload: json!({
                                    "jsonrpc": "2.0",
                                    "id": next_call.downstream_id,
                                    "error": { "code": -32000, "message": err_msg }
                                }),
                                activity: rec,
                            });
                            continue;
                        }
                    }
                    if is_operational_method(&next_call.method) {
                        op_sessions.insert(next_call.session_id);
                    }
                    match dispatch_call_to_active_instance(core, inst, next_call, now) {
                        DispatchOutcome::Sent => {}
                        DispatchOutcome::Deferred(eff) => dispatch_effects.push(eff),
                        DispatchOutcome::NeedsGovernanceReload(c) => {
                            let rec =
                                PendingActivityRecord::from_queued(server_id, &c, "upstream_error");
                            dispatch_effects.push(DeferredDispatchEffect {
                                session_id: c.session_id,
                                stream_id: c.stream_id,
                                payload: json!({
                                    "jsonrpc": "2.0",
                                    "id": c.downstream_id,
                                    "error": {
                                        "code": -32000,
                                        "message": "tool governance cache unavailable; retry call"
                                    }
                                }),
                                activity: rec,
                            });
                        }
                    }
                }
            }
        }
        if !op_sessions.is_empty() {
            if let Some(lock) = pool.server_locks.get_mut(server_id) {
                if op_sessions.contains(&lock.owner_session_id) {
                    lock.last_activity_at = now;
                    lock.last_activity_unix_ms = now_ms;
                }
            }
        }
    }
    if !dispatch_effects.is_empty() {
        core.apply_deferred_dispatch_effects(dispatch_effects);
    }
}

async fn wake_instance_task(
    core: Arc<BrokerCore>,
    instance_id: Uuid,
    server_id: String,
    capture_if_needed: bool,
    prior_children: Vec<Arc<UpstreamChildHandle>>,
    preferred_proto_override: Option<String>,
) {
    for old_child in prior_children {
        old_child.terminate_gracefully().await;
    }

    if core.drain_mode.load(Ordering::Acquire) {
        fail_warming_waiters(&core, instance_id, "Broker is draining for shutdown");
        return;
    }

    if check_kill_switch_file(&core.paths) {
        fail_warming_waiters(
            &core,
            instance_id,
            "ERR_KILL_SWITCH_ACTIVE: v2 kill-switch (disable-v2) is active",
        );
        return;
    }

    let db_path = core.paths.state_db_path.clone();
    let paths_clone = core.paths.clone();
    let sid_clone = server_id.clone();
    let salt = core.salt;
    let path_entries = core.effective_path_entries();
    let spec_res = tokio::task::spawn_blocking(move || {
        UpstreamLaunchSpec::load_from_state_db_with_context(
            &db_path,
            &sid_clone,
            &salt,
            Some(&paths_clone),
            &path_entries,
        )
    })
    .await;

    let spec = match spec_res {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            fail_warming_waiters(&core, instance_id, &e);
            return;
        }
        Err(e) => {
            fail_warming_waiters(&core, instance_id, &e.to_string());
            return;
        }
    };

    let (effective_cwd, share_mode, attached_caps, first_session_info, waiter_proto) = {
        let pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
        // `NEW-04`: Only inspect `pool.instances` (NEVER `pool.draining`).
        let Some(inst) = pool
            .instances
            .values()
            .find(|i| i.instance_id == instance_id)
        else {
            return;
        };
        if inst.state != ProxyInstanceStateDto::Warming || inst.dirty_draining {
            return;
        }
        let attached: Vec<Uuid> = inst.attached_sessions.iter().copied().collect();
        let cwd = inst.effective_cwd.clone();
        let sm = inst.share_mode;
        let w_proto = inst.warming_waiters.iter().find_map(|w| {
            w.payload_json
                .pointer("/params/protocolVersion")
                .and_then(|v| v.as_str())
                .map(String::from)
        });
        drop(pool);
        let caps = intersect_client_capabilities(&core, &attached);
        let sess_info = {
            let sessions = core.sessions.lock().unwrap_or_else(|e| e.into_inner());
            attached
                .first()
                .and_then(|sid| sessions.get(sid).map(|s| s.info.clone()))
        };
        (cwd, sm, caps, sess_info, w_proto)
    };

    let (stdout_tx, stdout_rx) = mpsc::unbounded_channel();
    let child_res = spawn_upstream_child_with_resolver(
        &spec,
        effective_cwd.as_deref(),
        &core.epoch,
        &core.epoch_file,
        &core.paths,
        core.config.soft_stdout_limit,
        core.stderr_logger.clone(),
        stdout_tx,
        core.config.keychain_resolver.as_ref(),
    );

    let child = match child_res {
        Ok(c) => Arc::new(c),
        Err(e) => {
            fail_warming_waiters(&core, instance_id, &e);
            return;
        }
    };

    // Attach child and spawn stdout listener; abort cleanly if waiters cancelled or invalidated.
    let still_warming = {
        let mut pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(inst) = pool
            .instances
            .values_mut()
            .find(|i| i.instance_id == instance_id)
        {
            if inst.state != ProxyInstanceStateDto::Warming || inst.dirty_draining {
                false
            } else {
                inst.child = Some(Arc::clone(&child));
                true
            }
        } else {
            false
        }
    };
    if !still_warming {
        child.terminate_gracefully().await;
        return;
    }

    let child_pid = child.pid;
    let core_stdout = Arc::clone(&core);
    tokio::spawn(async move {
        upstream_stdout_loop(core_stdout, instance_id, child_pid, stdout_rx).await;
    });

    // Perform upstream MCP initialize + notifications/initialized.
    let requested_proto = first_session_info
        .as_ref()
        .and_then(|s| s.protocol_version.clone())
        .or(waiter_proto)
        .or(preferred_proto_override)
        .unwrap_or_else(|| DEFAULT_MCP_PROTOCOL_VERSION.to_string());
    let upstream_caps = if share_mode == ShareMode::SharedGlobal {
        strip_shared_capabilities(&attached_caps)
    } else {
        attached_caps
    };
    let init_id = alloc_internal_id(&core, instance_id);
    let init_rx = register_internal_waiter(&core, instance_id, init_id, true);
    let mut init_waiter_guard = InternalWaiterGuard::new(&core, instance_id, init_id);
    let init_req = json!({
        "jsonrpc": "2.0",
        "id": init_id,
        "method": "initialize",
        "params": {
            "protocolVersion": requested_proto,
            "capabilities": upstream_caps,
            "clientInfo": shared_broker_client_info()
        }
    });
    let _ = child.stdin_tx.send(init_req.to_string());

    let init_resp =
        match tokio::time::timeout(core.config.upstream_init_hard_timeout, init_rx).await {
            Ok(Ok(v)) => {
                init_waiter_guard.disarm();
                v
            }
            _ => {
                drop(init_waiter_guard);
                kill_pgid_and_descendants(child.pid);
                child.terminate_gracefully().await;
                fail_warming_waiters(
                    &core,
                    instance_id,
                    "upstream initialize exceeded 60s hard ceiling",
                );
                return;
            }
        };

    let _ = child
        .stdin_tx
        .send(json!({"jsonrpc":"2.0","method":"notifications/initialized"}).to_string());

    let init_protocol = init_resp
        .pointer("/result/protocolVersion")
        .and_then(|v| v.as_str())
        .unwrap_or(&requested_proto)
        .to_string();
    let init_caps = init_resp
        .pointer("/result/capabilities")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let init_server_info = init_resp.pointer("/result/serverInfo").cloned();
    let init_instructions = init_resp
        .pointer("/result/instructions")
        .and_then(|v| v.as_str())
        .map(String::from);
    let upstream_init_state = UpstreamInitState {
        protocol_version: init_protocol.clone(),
        capabilities: init_caps.clone(),
        server_info: init_server_info,
        instructions: init_instructions,
    };

    // Probe `auto_sleep_eligible` on first `initialize` response (`F-09` / `SPEC_V2_3.md §5`).
    let should_emit_auto_sleep_probe = {
        let mut probed = core
            .probed_auto_sleep_servers
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        spec.record.auto_sleep_eligible.is_none() && probed.insert(server_id.clone())
    };
    if should_emit_auto_sleep_probe {
        let has_resource_subscribe = init_caps
            .pointer("/resources/subscribe")
            .and_then(|v| v.as_bool())
            == Some(true);
        let is_stateless =
            SafetyClass::from_str_lossy(&spec.record.safety_class) == SafetyClass::Stateless;
        core.reports.push(BrokerReport::AutoSleepEligibilityProbed {
            server_id: server_id.clone(),
            eligible: !has_resource_subscribe && is_stateless,
        });
    }

    // Check `NEW-04`: if instance became `DirtyDraining` or left `pool.instances` during init,
    // NEVER dispatch `warming_waiters` onto the dying child!
    let became_dirty_during_init = {
        let mut pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(inst) = pool
            .instances
            .values_mut()
            .find(|i| i.instance_id == instance_id)
        {
            if inst.dirty_draining || inst.state != ProxyInstanceStateDto::Warming {
                true
            } else {
                inst.cached_protocol_version = Some(init_protocol.clone());
                inst.cached_capabilities = Some(init_caps.clone());
                inst.upstream_init = Some(upstream_init_state.clone());
                false
            }
        } else {
            true
        }
    };
    if became_dirty_during_init {
        let orphan_waiters = {
            let mut pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
            pool.draining
                .get_mut(&instance_id)
                .map(|inst| std::mem::take(&mut inst.warming_waiters))
                .unwrap_or_default()
        };
        child.terminate_gracefully().await;
        let mut activities = Vec::new();
        for w in orphan_waiters {
            if let Some(rec) = PendingActivityRecord::from_queued(&server_id, &w, "upstream_error")
            {
                activities.push(rec);
            }
            send_jsonrpc_err(
                &core,
                w.session_id,
                w.stream_id,
                w.downstream_id,
                -32000,
                "upstream invalidated while warming; retry request",
            );
        }
        core.record_pending_activities(activities);
        return;
    }

    let cache_ctx = build_manifest_cache_context(
        &core.paths,
        &spec,
        share_mode,
        first_session_info.as_ref(),
        Some(&init_protocol),
    );
    // Seed known discover status on this PoolInstance ONLY from a prior manifest matching the
    // exact same upstream identity/context so list-only refreshes preserve it without leaking
    // across config or binary changes.
    let (prior_discover_flag, prior_discover_meta) =
        lookup_prior_discover_metadata_for_identity(&core, &cache_ctx);
    if prior_discover_flag.is_some() || prior_discover_meta.is_some() {
        let mut pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(inst) = find_instance_mut(&mut pool, instance_id) {
            if inst.known_server_discover.is_none() {
                inst.known_server_discover = prior_discover_flag;
            }
            if inst.known_discover_meta.is_none() && inst.known_server_discover != Some(false) {
                inst.known_discover_meta = prior_discover_meta;
            }
        }
    }
    let cache_exists = core
        .paths
        .manifest_cache_path(&server_id)
        .is_ok_and(|p| p.is_file());
    let needs_capture = capture_if_needed && !cache_exists;
    let (waiter_needs_refresh, has_discover_waiter) = {
        let pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
        pool.instances
            .values()
            .find(|i| i.instance_id == instance_id)
            .map(|i| {
                (
                    i.warming_waiters
                        .iter()
                        .any(|w| w.is_discovery || w.needs_manifest_refresh),
                    i.warming_waiters
                        .iter()
                        .any(|w| w.method == "server/discover"),
                )
            })
            .unwrap_or((false, false))
    };

    let mut discover_outcome: Option<DiscoverProbeOutcome> = None;
    let captured_entry = if has_discover_waiter {
        let mut entry_out = None;
        for attempt in 0..2 {
            match probe_and_persist_server_discover(
                &core,
                instance_id,
                &server_id,
                Some(&init_resp),
                Some(cache_ctx.clone()),
            )
            .await
            {
                Ok(DiscoverProbeOutcome::Supported(entry)) => {
                    discover_outcome = Some(DiscoverProbeOutcome::Supported(entry.clone()));
                    entry_out = Some(entry);
                    break;
                }
                Ok(DiscoverProbeOutcome::Unsupported(entry_opt)) => {
                    discover_outcome = Some(DiscoverProbeOutcome::Unsupported(entry_opt.clone()));
                    entry_out = entry_opt;
                    break;
                }
                Ok(DiscoverProbeOutcome::Superseded) => {
                    let still_warming = {
                        let pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
                        pool.instances.values().any(|i| {
                            i.instance_id == instance_id
                                && i.state == ProxyInstanceStateDto::Warming
                                && !i.dirty_draining
                        })
                    };
                    if attempt == 0 && still_warming {
                        continue;
                    }
                    discover_outcome = Some(DiscoverProbeOutcome::Superseded);
                    break;
                }
                Err(_) => break,
            }
        }
        entry_out
    } else if needs_capture || waiter_needs_refresh {
        let mut entry_out = None;
        for attempt in 0..2 {
            match capture_and_persist_manifest(
                &core,
                instance_id,
                &server_id,
                Some(&init_resp),
                Some(cache_ctx.clone()),
            )
            .await
            {
                Ok(entry) => {
                    entry_out = Some(entry);
                    break;
                }
                Err(CaptureManifestError::Superseded) => {
                    let still_warming = {
                        let pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
                        pool.instances.values().any(|i| {
                            i.instance_id == instance_id
                                && i.state == ProxyInstanceStateDto::Warming
                                && !i.dirty_draining
                        })
                    };
                    if attempt == 0 && still_warming {
                        continue;
                    }
                    break;
                }
                Err(CaptureManifestError::Failed(_)) => break,
            }
        }
        entry_out
    } else {
        None
    };

    let dm = core
        .paths
        .manifest_cache_path(&server_id)
        .ok()
        .and_then(|p| load_valid_disk_manifest(&p, None));

    // Pre-warm governance caches outside `core.pool` lock so queued `tools/call` waiters
    // drained on activation recheck against fresh policy & pin state without holding `pool`.
    let _ = core.get_or_load_tool_policy(&server_id);
    let _ = core.get_or_load_tool_pin(&server_id);

    let mut discovery_replies = Vec::new();
    let mut pending_discovery_waiters: Vec<(Uuid, u32, Value, String)> = Vec::new();
    let mut late_discover_immediate_unsupported: Vec<(Uuid, u32, Value)> = Vec::new();
    let mut late_discover_missing_child: Vec<(Uuid, u32, Value)> = Vec::new();
    let mut late_discover_probe: Option<RegisteredDiscoverProbe> = None;
    let mut flush_sessions = Vec::new();
    let mut dispatch_effects = Vec::new();
    let mut needs_governance_reload = false;

    {
        let mut pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
        // `NEW-04`: STRICTLY look in `pool.instances` (NEVER `pool.draining`)!
        if let Some(inst) = pool
            .instances
            .values_mut()
            .find(|i| i.instance_id == instance_id)
        {
            if inst.state == ProxyInstanceStateDto::Warming && !inst.dirty_draining {
                inst.state = ProxyInstanceStateDto::Active;
                inst.warming_started_at = None;

                inst.manifest_cached = captured_entry.is_some() || dm.is_some();
                if inst.tools_count.is_none() {
                    inst.tools_count = captured_entry
                        .as_ref()
                        .and_then(|e| e.tools.as_array())
                        .or_else(|| dm.as_ref().and_then(|d| d.tools.as_array()))
                        .and_then(|arr| u32::try_from(arr.len()).ok());
                }

                let now = Instant::now();
                let now_uptime = clock_uptime_raw_secs();
                let now_ms = now_unix_ms();
                let mut touched_op_sessions: HashSet<Uuid> = HashSet::new();
                let mut late_discover_waiters: Vec<(Uuid, u32, Value)> = Vec::new();
                let waiters = std::mem::take(&mut inst.warming_waiters);
                for w in waiters {
                    if w.method == "initialize" {
                        let body = build_initialize_result(&server_id, &upstream_init_state);
                        discovery_replies.push((
                            w.session_id,
                            w.stream_id,
                            json!({ "jsonrpc": "2.0", "id": w.downstream_id, "result": body }),
                        ));
                        flush_sessions.push(w.session_id);
                        continue;
                    }
                    if w.is_discovery {
                        if w.method == "server/discover"
                            && !has_discover_waiter
                            && discover_outcome.is_none()
                        {
                            late_discover_waiters.push((
                                w.session_id,
                                w.stream_id,
                                w.downstream_id,
                            ));
                        } else {
                            pending_discovery_waiters.push((
                                w.session_id,
                                w.stream_id,
                                w.downstream_id,
                                w.method,
                            ));
                        }
                        continue;
                    }

                    if is_operational_method(&w.method) {
                        touched_op_sessions.insert(w.session_id);
                    }
                    if is_activity_reset_method(&w.method) {
                        inst.mark_activity(now, now_uptime, now_ms);
                    }
                    if !needs_governance_reload
                        && inst.in_flight.len() < MAX_IN_FLIGHT_PER_INSTANCE
                        && inst.fifo_queue.is_empty()
                    {
                        match dispatch_call_to_active_instance(&core, inst, w, now) {
                            DispatchOutcome::Sent => {}
                            DispatchOutcome::Deferred(eff) => dispatch_effects.push(eff),
                            DispatchOutcome::NeedsGovernanceReload(call) => {
                                // Preserve strict FIFO ordering: place head call back at front and
                                // queue all remaining operational waiters behind it until reload.
                                inst.fifo_queue.push_front(call);
                                needs_governance_reload = true;
                            }
                        }
                    } else {
                        inst.fifo_queue.push_back(w);
                    }
                }
                // Register all late `server/discover` waiters into ONE tracked shared probe inside
                // the SAME `core.pool` lock that drained `warming_waiters`, leaving zero race
                // window for client `notifications/cancelled`, disconnect, or server drain.
                if !late_discover_waiters.is_empty() {
                    if inst.known_server_discover == Some(false) {
                        late_discover_immediate_unsupported = late_discover_waiters;
                    } else if let Some(stdin_tx) = inst.child.as_ref().map(|c| c.stdin_tx.clone()) {
                        let up_id = inst.alloc_upstream_id();
                        let (resp_tx, resp_rx) = oneshot::channel::<Value>();
                        let (cancel_tx, cancel_rx) = oneshot::channel::<()>();
                        inst.internal_waiters.insert(
                            up_id,
                            InternalWaiter {
                                tx: resp_tx,
                                blocks_sleep: true,
                            },
                        );
                        let mut cancel_tx_opt = Some(cancel_tx);
                        for (sid, stid, did) in late_discover_waiters {
                            inst.active_discover_requests.push(TrackedDiscoverRequest {
                                session_id: sid,
                                stream_id: stid,
                                downstream_id: did,
                                upstream_id: up_id,
                                cancelled: false,
                                cancel_tx: cancel_tx_opt.take(),
                            });
                        }
                        late_discover_probe = Some(RegisteredDiscoverProbe {
                            up_id,
                            stdin_tx,
                            resp_rx,
                            cancel_rx,
                        });
                    } else {
                        late_discover_missing_child = late_discover_waiters;
                    }
                }
                if !touched_op_sessions.is_empty() {
                    if let Some(lock) = pool.server_locks.get_mut(&server_id) {
                        if touched_op_sessions.contains(&lock.owner_session_id) {
                            lock.last_activity_at = now;
                            lock.last_activity_unix_ms = now_ms;
                        }
                    }
                }
            }
        }
    }

    if !dispatch_effects.is_empty() {
        core.apply_deferred_dispatch_effects(dispatch_effects);
    }
    if needs_governance_reload {
        reload_governance_and_pump_fifo(&core, instance_id, &server_id);
    }

    for (sess_id, stream_id, val) in discovery_replies {
        core.send_jsonrpc_to_session(sess_id, stream_id, &val);
    }

    let has_late_discover_waiter = late_discover_probe.is_some()
        || !late_discover_immediate_unsupported.is_empty()
        || !late_discover_missing_child.is_empty();
    for (sess_id, stream_id, did) in late_discover_immediate_unsupported {
        send_jsonrpc_err(
            &core,
            sess_id,
            stream_id,
            did,
            -32601,
            "Method not found: server/discover",
        );
    }
    for (sess_id, stream_id, did) in late_discover_missing_child {
        send_jsonrpc_err(
            &core,
            sess_id,
            stream_id,
            did,
            -32001,
            "upstream instance missing for server/discover",
        );
    }
    if let Some(probe) = late_discover_probe {
        spawn_registered_discover_probe_task(
            &core,
            instance_id,
            server_id.clone(),
            probe,
            Some(init_resp.clone()),
            Some(cache_ctx.clone()),
        );
    }

    for (sess_id, stream_id, did, method) in pending_discovery_waiters {
        if method == "server/discover" {
            match &discover_outcome {
                Some(DiscoverProbeOutcome::Supported(entry)) => {
                    match try_build_server_discover_result(&core, &server_id, entry) {
                        Ok(body) => {
                            core.send_jsonrpc_to_session(
                                sess_id,
                                stream_id,
                                &json!({ "jsonrpc": "2.0", "id": did, "result": body }),
                            );
                        }
                        Err(err_msg) => {
                            send_jsonrpc_err(&core, sess_id, stream_id, did, -32000, &err_msg);
                        }
                    }
                }
                Some(DiscoverProbeOutcome::Unsupported(_)) => {
                    send_jsonrpc_err(
                        &core,
                        sess_id,
                        stream_id,
                        did,
                        -32601,
                        "Method not found: server/discover",
                    );
                }
                Some(DiscoverProbeOutcome::Superseded) => {
                    send_jsonrpc_err(
                        &core,
                        sess_id,
                        stream_id,
                        did,
                        -32001,
                        "server/discover superseded by server update; retry request",
                    );
                }
                None => {
                    send_jsonrpc_err(
                        &core,
                        sess_id,
                        stream_id,
                        did,
                        -32001,
                        "server/discover probe timed out or failed",
                    );
                }
            }
            continue;
        }

        let tools_val = captured_entry
            .as_ref()
            .map(|e| &e.tools)
            .or_else(|| dm.as_ref().map(|d| &d.tools));
        let resources_val = captured_entry
            .as_ref()
            .map(|e| &e.resources)
            .or_else(|| dm.as_ref().map(|d| &d.resources));
        let prompts_val = captured_entry
            .as_ref()
            .map(|e| &e.prompts)
            .or_else(|| dm.as_ref().map(|d| &d.prompts));
        let list_meta_val = captured_entry
            .as_ref()
            .and_then(|e| e.list_meta.as_ref())
            .or_else(|| dm.as_ref().and_then(|d| d.list_meta.as_ref()));

        if let (Some(tools), Some(resources), Some(prompts)) =
            (tools_val, resources_val, prompts_val)
        {
            match try_build_list_result(
                &core,
                &server_id,
                method.as_str(),
                tools,
                resources,
                prompts,
                list_meta_val,
            ) {
                Ok(body) => {
                    core.send_jsonrpc_to_session(
                        sess_id,
                        stream_id,
                        &json!({ "jsonrpc": "2.0", "id": did, "result": body }),
                    );
                }
                Err(err_msg) => {
                    send_jsonrpc_err(&core, sess_id, stream_id, did, -32000, &err_msg);
                }
            }
        } else {
            send_jsonrpc_err(
                &core,
                sess_id,
                stream_id,
                did,
                -32001,
                "manifest capture timed out or failed",
            );
        }
    }
    for sid in flush_sessions {
        core.flush_session_replay(sid);
    }

    if capture_if_needed
        && !needs_capture
        && !waiter_needs_refresh
        && !has_discover_waiter
        && !has_late_discover_waiter
        && init_caps.get("tools").is_some_and(|v| !v.is_null())
    {
        let core_c = Arc::clone(&core);
        let sid_c = server_id.clone();
        let init_c = init_resp.clone();
        tokio::spawn(async move {
            let _ =
                refresh_manifest_on_wake(&core_c, instance_id, &sid_c, &init_c, cache_ctx).await;
        });
    }
}

struct InternalWaiterGuard<'a> {
    core: &'a BrokerCore,
    instance_id: Uuid,
    req_id: u64,
    armed: bool,
}

impl<'a> InternalWaiterGuard<'a> {
    fn new(core: &'a BrokerCore, instance_id: Uuid, req_id: u64) -> Self {
        Self {
            core,
            instance_id,
            req_id,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for InternalWaiterGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let mut pool = self.core.pool.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(inst) = find_instance_mut(&mut pool, self.instance_id) {
                inst.internal_waiters.remove(&self.req_id);
            }
        }
    }
}

enum DiscoverProbeOutcome {
    Supported(CachedManifestEntry),
    Unsupported(Option<CachedManifestEntry>),
    Superseded,
}

enum PersistManifestOutcome {
    Published(Box<CachedManifestEntry>),
    Superseded,
}

enum CaptureManifestError {
    Superseded,
    Failed(String),
}

struct RegisteredDiscoverProbe {
    up_id: u64,
    stdin_tx: mpsc::UnboundedSender<String>,
    resp_rx: oneshot::Receiver<Value>,
    cancel_rx: oneshot::Receiver<()>,
}

/// Synchronously registers an active `server/discover` probe in `inst.active_discover_requests`
/// and `inst.internal_waiters`, then executes the wait/persist off the session reader loop so the
/// session remains responsive to `ping`, cancellation, and concurrent requests.
fn spawn_tracked_active_discover_probe(
    core: &Arc<BrokerCore>,
    instance_id: Uuid,
    server_id: String,
    session_id: Uuid,
    stream_id: u32,
    downstream_id: Value,
    cache_ctx: Option<ManifestCacheContext>,
) {
    let registration = {
        let mut pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
        find_instance_mut(&mut pool, instance_id).and_then(|inst| {
            let stdin_tx = inst.child.as_ref()?.stdin_tx.clone();
            let up_id = inst.alloc_upstream_id();
            let (resp_tx, resp_rx) = oneshot::channel::<Value>();
            let (cancel_tx, cancel_rx) = oneshot::channel::<()>();
            inst.internal_waiters.insert(
                up_id,
                InternalWaiter {
                    tx: resp_tx,
                    blocks_sleep: true,
                },
            );
            inst.active_discover_requests.push(TrackedDiscoverRequest {
                session_id,
                stream_id,
                downstream_id: downstream_id.clone(),
                upstream_id: up_id,
                cancelled: false,
                cancel_tx: Some(cancel_tx),
            });
            Some((up_id, stdin_tx, resp_rx, cancel_rx))
        })
    };

    let Some((up_id, stdin_tx, resp_rx, cancel_rx)) = registration else {
        send_jsonrpc_err(
            core,
            session_id,
            stream_id,
            downstream_id,
            -32001,
            "upstream instance missing for server/discover",
        );
        return;
    };

    spawn_registered_discover_probe_task(
        core,
        instance_id,
        server_id,
        RegisteredDiscoverProbe {
            up_id,
            stdin_tx,
            resp_rx,
            cancel_rx,
        },
        None,
        cache_ctx,
    );
}

fn spawn_registered_discover_probe_task(
    core: &Arc<BrokerCore>,
    instance_id: Uuid,
    server_id: String,
    probe: RegisteredDiscoverProbe,
    init_resp: Option<Value>,
    cache_ctx: Option<ManifestCacheContext>,
) {
    let RegisteredDiscoverProbe {
        mut up_id,
        stdin_tx,
        mut resp_rx,
        mut cancel_rx,
    } = probe;
    let mut capture_gen = core.manifest_generation(&server_id);
    let req = json!({
        "jsonrpc": "2.0",
        "id": up_id,
        "method": "server/discover",
        "params": {}
    });
    let sent = serde_json::to_string(&req).is_ok_and(|line| stdin_tx.send(line).is_ok());
    if !sent {
        let waiters = remove_tracked_discover_requests(core, instance_id, up_id, true);
        for (session_id, stream_id, downstream_id) in waiters {
            send_jsonrpc_err(
                core,
                session_id,
                stream_id,
                downstream_id,
                -32001,
                "failed sending server/discover to upstream",
            );
        }
        return;
    }

    let core_c = Arc::clone(core);
    tokio::spawn(async move {
        let deadline = Instant::now() + core_c.config.manifest_pagination_timeout;

        enum WaitResult {
            Response(Value),
            Cancelled,
            TimedOut,
            Dropped,
        }

        for attempt in 0..2 {
            let mut waiter_guard = InternalWaiterGuard::new(&core_c, instance_id, up_id);
            let rem = deadline.saturating_duration_since(Instant::now());
            let wait_res = tokio::select! {
                _ = &mut cancel_rx => WaitResult::Cancelled,
                res = tokio::time::timeout(rem, resp_rx) => match res {
                    Ok(Ok(val)) => {
                        waiter_guard.disarm();
                        WaitResult::Response(val)
                    }
                    Ok(Err(_)) => WaitResult::Dropped,
                    Err(_) => WaitResult::TimedOut,
                }
            };
            drop(waiter_guard);

            match wait_res {
                WaitResult::Cancelled => {
                    let _ = remove_tracked_discover_requests(&core_c, instance_id, up_id, true);
                    return;
                }
                WaitResult::TimedOut => {
                    let waiters =
                        remove_tracked_discover_requests(&core_c, instance_id, up_id, true);
                    let _ = stdin_tx.send(
                        json!({
                            "jsonrpc": "2.0",
                            "method": "notifications/cancelled",
                            "params": { "requestId": up_id, "reason": "timeout" }
                        })
                        .to_string(),
                    );
                    for (session_id, stream_id, downstream_id) in waiters {
                        send_jsonrpc_err(
                            &core_c,
                            session_id,
                            stream_id,
                            downstream_id,
                            -32001,
                            "server/discover timed out",
                        );
                    }
                    return;
                }
                WaitResult::Dropped => {
                    let waiters =
                        remove_tracked_discover_requests(&core_c, instance_id, up_id, true);
                    for (session_id, stream_id, downstream_id) in waiters {
                        send_jsonrpc_err(
                            &core_c,
                            session_id,
                            stream_id,
                            downstream_id,
                            -32001,
                            "server/discover waiter dropped",
                        );
                    }
                    return;
                }
                WaitResult::Response(resp) => {
                    let outcome = tokio::select! {
                        _ = &mut cancel_rx => {
                            let _ = remove_tracked_discover_requests(&core_c, instance_id, up_id, true);
                            return;
                        }
                        res = finalize_server_discover_probe_response(
                            &core_c,
                            instance_id,
                            &server_id,
                            init_resp.as_ref(),
                            cache_ctx.clone(),
                            resp,
                            capture_gen,
                            deadline,
                        ) => res,
                    };
                    if matches!(outcome, Ok(DiscoverProbeOutcome::Superseded))
                        && attempt == 0
                        && Instant::now() < deadline
                    {
                        if let Some((next_up_id, next_resp_rx)) =
                            rearm_tracked_discover_probe(&core_c, instance_id, up_id)
                        {
                            capture_gen = core_c.manifest_generation(&server_id);
                            let retry_req = json!({
                                "jsonrpc": "2.0",
                                "id": next_up_id,
                                "method": "server/discover",
                                "params": {}
                            });
                            if serde_json::to_string(&retry_req)
                                .is_ok_and(|line| stdin_tx.send(line).is_ok())
                            {
                                up_id = next_up_id;
                                resp_rx = next_resp_rx;
                                continue;
                            }
                            let waiters = remove_tracked_discover_requests(
                                &core_c,
                                instance_id,
                                next_up_id,
                                true,
                            );
                            for (session_id, stream_id, downstream_id) in waiters {
                                send_jsonrpc_err(
                                    &core_c,
                                    session_id,
                                    stream_id,
                                    downstream_id,
                                    -32001,
                                    "failed sending server/discover retry to upstream",
                                );
                            }
                            return;
                        }
                    }

                    let waiters =
                        remove_tracked_discover_requests(&core_c, instance_id, up_id, false);
                    if waiters.is_empty() {
                        return;
                    }
                    match outcome {
                        Ok(DiscoverProbeOutcome::Supported(entry)) => {
                            match try_build_server_discover_result(&core_c, &server_id, &entry) {
                                Ok(result_body) => {
                                    for (session_id, stream_id, downstream_id) in waiters {
                                        core_c.send_jsonrpc_to_session(
                                            session_id,
                                            stream_id,
                                            &json!({ "jsonrpc": "2.0", "id": downstream_id, "result": result_body }),
                                        );
                                    }
                                }
                                Err(err_msg) => {
                                    for (session_id, stream_id, downstream_id) in waiters {
                                        send_jsonrpc_err(
                                            &core_c,
                                            session_id,
                                            stream_id,
                                            downstream_id,
                                            -32000,
                                            &err_msg,
                                        );
                                    }
                                }
                            }
                        }
                        Ok(DiscoverProbeOutcome::Unsupported(_)) => {
                            for (session_id, stream_id, downstream_id) in waiters {
                                send_jsonrpc_err(
                                    &core_c,
                                    session_id,
                                    stream_id,
                                    downstream_id,
                                    -32601,
                                    "Method not found: server/discover",
                                );
                            }
                        }
                        Ok(DiscoverProbeOutcome::Superseded) => {
                            for (session_id, stream_id, downstream_id) in waiters {
                                send_jsonrpc_err(
                                    &core_c,
                                    session_id,
                                    stream_id,
                                    downstream_id,
                                    -32001,
                                    "server/discover superseded by server update; retry request",
                                );
                            }
                        }
                        Err(err_msg) => {
                            for (session_id, stream_id, downstream_id) in waiters {
                                send_jsonrpc_err(
                                    &core_c,
                                    session_id,
                                    stream_id,
                                    downstream_id,
                                    -32001,
                                    &err_msg,
                                );
                            }
                        }
                    }
                    return;
                }
            }
        }
    });
}

/// Rearms a live tracked `server/discover` probe with a fresh `upstream_id` on the same active,
/// non-draining instance when a concurrent `notifications/tools/list_changed` superseded the
/// first attempt. Preserves existing waiters and `cancel_tx` registration cleanly.
fn rearm_tracked_discover_probe(
    core: &BrokerCore,
    instance_id: Uuid,
    old_upstream_id: u64,
) -> Option<(u64, oneshot::Receiver<Value>)> {
    let mut pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
    let inst = pool
        .instances
        .values_mut()
        .find(|i| i.instance_id == instance_id)?;
    if inst.state != ProxyInstanceStateDto::Active || inst.dirty_draining {
        return None;
    }
    let any_live = inst
        .active_discover_requests
        .iter()
        .any(|r| r.upstream_id == old_upstream_id && !r.cancelled);
    if !any_live {
        return None;
    }
    let next_up_id = inst.alloc_upstream_id();
    let (resp_tx, resp_rx) = oneshot::channel::<Value>();
    inst.internal_waiters.insert(
        next_up_id,
        InternalWaiter {
            tx: resp_tx,
            blocks_sleep: true,
        },
    );
    for req in inst.active_discover_requests.iter_mut() {
        if req.upstream_id == old_upstream_id {
            req.upstream_id = next_up_id;
        }
    }
    Some((next_up_id, resp_rx))
}

/// Removes all `TrackedDiscoverRequest` entries for `upstream_id` (and optionally its
/// `internal_waiters` entry), returning ONLY waiters that were still present and NOT cancelled.
fn remove_tracked_discover_requests(
    core: &BrokerCore,
    instance_id: Uuid,
    upstream_id: u64,
    remove_internal_waiter: bool,
) -> Vec<(Uuid, u32, Value)> {
    let mut pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
    let Some(inst) = find_instance_mut(&mut pool, instance_id) else {
        return Vec::new();
    };
    if remove_internal_waiter {
        inst.internal_waiters.remove(&upstream_id);
    }
    let mut live = Vec::new();
    let mut kept = Vec::with_capacity(inst.active_discover_requests.len());
    for req in inst.active_discover_requests.drain(..) {
        if req.upstream_id == upstream_id {
            if !req.cancelled {
                live.push((req.session_id, req.stream_id, req.downstream_id));
            }
        } else {
            kept.push(req);
        }
    }
    inst.active_discover_requests = kept;
    live
}

async fn probe_and_persist_server_discover(
    core: &Arc<BrokerCore>,
    instance_id: Uuid,
    server_id: &str,
    init_resp: Option<&Value>,
    cache_ctx: Option<ManifestCacheContext>,
) -> Result<DiscoverProbeOutcome, String> {
    let capture_gen = core.manifest_generation(server_id);
    let deadline = Instant::now() + core.config.manifest_pagination_timeout;
    let req_id = try_alloc_internal_id(core, instance_id)
        .ok_or_else(|| "upstream instance missing for server/discover".to_string())?;
    let rx = register_internal_waiter(core, instance_id, req_id, true);
    let mut waiter_guard = InternalWaiterGuard::new(core, instance_id, req_id);
    let req = json!({
        "jsonrpc": "2.0",
        "id": req_id,
        "method": "server/discover",
        "params": {}
    });
    if !send_to_instance_stdin(core, instance_id, &req) {
        return Err("failed sending server/discover to upstream".to_string());
    }
    let rem = deadline.saturating_duration_since(Instant::now());
    let resp = tokio::time::timeout(rem, rx)
        .await
        .map_err(|_| "server/discover timed out".to_string())?
        .map_err(|_| "server/discover waiter dropped".to_string())?;
    waiter_guard.disarm();
    finalize_server_discover_probe_response(
        core,
        instance_id,
        server_id,
        init_resp,
        cache_ctx,
        resp,
        capture_gen,
        deadline,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn finalize_server_discover_probe_response(
    core: &Arc<BrokerCore>,
    instance_id: Uuid,
    server_id: &str,
    init_resp: Option<&Value>,
    cache_ctx: Option<ManifestCacheContext>,
    resp: Value,
    capture_gen: u64,
    deadline: Instant,
) -> Result<DiscoverProbeOutcome, String> {
    if let Some(err) = resp.get("error") {
        let code = err.get("code").and_then(|v| v.as_i64()).unwrap_or(0);
        if code == -32601 {
            // Read context metadata without mutating instance state yet; negative `server/discover`
            // memo and instance metadata MUST ONLY be written if `capture_gen` still matches the
            // current generation so a draining upstream can never poison its replacement.
            let (share_mode, fallback_proto) = {
                let pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(inst) = find_instance_ref(&pool, instance_id) {
                    let proto = init_resp
                        .and_then(|v| v.pointer("/result/protocolVersion"))
                        .and_then(|v| v.as_str())
                        .map(ToString::to_string)
                        .or_else(|| {
                            inst.upstream_init
                                .as_ref()
                                .map(|u| u.protocol_version.clone())
                        })
                        .or_else(|| inst.cached_protocol_version.clone())
                        .or_else(|| cache_ctx.as_ref().map(|c| c.protocol_version.clone()))
                        .unwrap_or_else(|| DEFAULT_MCP_PROTOCOL_VERSION.to_string());
                    (inst.share_mode, proto)
                } else {
                    (
                        ShareMode::IsolatePerCwd,
                        cache_ctx
                            .as_ref()
                            .map(|c| c.protocol_version.clone())
                            .unwrap_or_else(|| DEFAULT_MCP_PROTOCOL_VERSION.to_string()),
                    )
                }
            };
            let effective_ctx = cache_ctx.unwrap_or_else(|| {
                build_manifest_ctx_for_instance(
                    core,
                    instance_id,
                    server_id,
                    share_mode,
                    &fallback_proto,
                )
            });
            if !core.record_negative_discover_if_current(server_id, capture_gen, &effective_ctx) {
                return Ok(DiscoverProbeOutcome::Superseded);
            }
            {
                let mut pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(inst) = find_instance_mut(&mut pool, instance_id) {
                    if !inst.dirty_draining && core.manifest_generation(server_id) == capture_gen {
                        inst.known_server_discover = Some(false);
                        inst.known_discover_meta = None;
                    }
                }
            }
            match capture_and_persist_manifest_with_discover_and_deadline(
                core,
                instance_id,
                server_id,
                init_resp,
                Some(effective_ctx),
                Some(false),
                Some(capture_gen),
                deadline,
            )
            .await
            {
                Ok(entry) => return Ok(DiscoverProbeOutcome::Unsupported(Some(entry))),
                Err(CaptureManifestError::Superseded) => {
                    return Ok(DiscoverProbeOutcome::Superseded);
                }
                Err(CaptureManifestError::Failed(_)) => {
                    if core.manifest_generation(server_id) != capture_gen {
                        return Ok(DiscoverProbeOutcome::Superseded);
                    }
                    // Preserve current-generation `-32601` even if fallback `tools/list` failed or
                    // hit the remaining discover deadline.
                    return Ok(DiscoverProbeOutcome::Unsupported(None));
                }
            }
        }
        let msg = err
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("server/discover returned error");
        return Err(msg.to_string());
    }

    let result = resp
        .get("result")
        .ok_or_else(|| "server/discover response missing result".to_string())?;

    let (cached_init, share_mode, cached_proto, cached_caps) = {
        let pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
        pool.instances
            .values()
            .find(|i| i.instance_id == instance_id)
            .map(|i| {
                (
                    i.upstream_init.clone(),
                    i.share_mode,
                    i.cached_protocol_version.clone(),
                    i.cached_capabilities.clone(),
                )
            })
            .unwrap_or((None, ShareMode::IsolatePerCwd, None, None))
    };

    let protocol_version = result
        .get("protocolVersion")
        .and_then(|v| v.as_str())
        .map(ToString::to_string)
        .or_else(|| {
            init_resp
                .and_then(|v| v.pointer("/result/protocolVersion"))
                .and_then(|v| v.as_str())
                .map(ToString::to_string)
        })
        .or_else(|| cached_init.as_ref().map(|u| u.protocol_version.clone()))
        .or(cached_proto)
        .or_else(|| cache_ctx.as_ref().map(|c| c.protocol_version.clone()))
        .unwrap_or_else(|| DEFAULT_MCP_PROTOCOL_VERSION.to_string());

    let capabilities = result
        .get("capabilities")
        .cloned()
        .or_else(|| {
            init_resp
                .and_then(|v| v.pointer("/result/capabilities"))
                .cloned()
        })
        .or_else(|| cached_init.as_ref().map(|u| u.capabilities.clone()))
        .or(cached_caps)
        .unwrap_or_else(|| json!({}));

    let server_info = result
        .get("serverInfo")
        .cloned()
        .or_else(|| {
            init_resp
                .and_then(|v| v.pointer("/result/serverInfo"))
                .cloned()
        })
        .or_else(|| cached_init.as_ref().and_then(|u| u.server_info.clone()));

    let instructions = result
        .get("instructions")
        .and_then(|v| v.as_str())
        .map(String::from)
        .or_else(|| {
            init_resp
                .and_then(|v| v.pointer("/result/instructions"))
                .and_then(|v| v.as_str())
                .map(String::from)
        })
        .or_else(|| cached_init.as_ref().and_then(|u| u.instructions.clone()));

    let tools = result
        .get("tools")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let resources = result
        .get("resources")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let prompts = result
        .get("prompts")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let discover_meta = result.get("_meta").cloned().filter(|v| !v.is_null());
    let list_meta = build_list_meta(None, None, None, discover_meta);

    let effective_ctx = match cache_ctx {
        Some(ctx) if ctx.protocol_version == protocol_version => Some(ctx),
        _ => Some(build_manifest_ctx_for_instance(
            core,
            instance_id,
            server_id,
            share_mode,
            &protocol_version,
        )),
    };

    match persist_captured_manifest(
        core,
        instance_id,
        server_id,
        protocol_version,
        capabilities,
        server_info,
        instructions,
        tools,
        prompts,
        resources,
        effective_ctx,
        Some(true),
        list_meta,
        capture_gen,
    ) {
        PersistManifestOutcome::Published(entry) => Ok(DiscoverProbeOutcome::Supported(*entry)),
        PersistManifestOutcome::Superseded => Ok(DiscoverProbeOutcome::Superseded),
    }
}

fn build_manifest_ctx_for_instance(
    core: &BrokerCore,
    instance_id: Uuid,
    server_id: &str,
    share_mode: ShareMode,
    protocol_version: &str,
) -> ManifestCacheContext {
    let first_sess_id = {
        let pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
        pool.instances
            .values()
            .find(|i| i.instance_id == instance_id)
            .and_then(|i| i.attached_sessions.iter().next().copied())
    };
    let sess_info = first_sess_id.and_then(|sid| {
        let sessions = core.sessions.lock().unwrap_or_else(|e| e.into_inner());
        sessions.get(&sid).map(|s| s.info.clone())
    });
    let meta_epoch = read_hmac_epoch_from_db(&core.paths);
    let (config_hmac, binary_sha256, hmac_epoch, allow_disk_legacy_fallback) =
        if let Ok(db) = StateDb::open_readonly(&core.paths.state_db_path) {
            if let Some(rec) = db.get_wrapped_server(server_id).ok().flatten() {
                let legacy = rec.config_hmac.is_none() && rec.binary_sha256.is_none();
                let cfg = rec.config_hmac.unwrap_or(rec.wrapped_node_sha256);
                let bin = rec.binary_sha256.unwrap_or_default();
                let ep = rec.hmac_epoch.unwrap_or(meta_epoch);
                (cfg, bin, ep, legacy)
            } else {
                (String::new(), String::new(), meta_epoch, true)
            }
        } else {
            (String::new(), String::new(), meta_epoch, true)
        };
    build_manifest_cache_context_from_fields(
        &core.paths,
        server_id,
        share_mode,
        config_hmac,
        binary_sha256,
        hmac_epoch,
        sess_info.as_ref(),
        protocol_version.to_string(),
        allow_disk_legacy_fallback,
    )
}

async fn refresh_manifest_on_wake(
    core: &Arc<BrokerCore>,
    instance_id: Uuid,
    server_id: &str,
    init_resp: &Value,
    cache_ctx: ManifestCacheContext,
) -> Result<(), String> {
    let capture_gen = core.manifest_generation(server_id);
    let deadline = Instant::now() + core.config.manifest_pagination_timeout;
    let Some((tools, tools_meta)) =
        paginate_upstream_list_checked(core, instance_id, "tools/list", "tools", deadline, false)
            .await
    else {
        return Ok(());
    };
    let protocol_version = init_resp
        .pointer("/result/protocolVersion")
        .and_then(|v| v.as_str())
        .map(ToString::to_string)
        .unwrap_or_else(|| cache_ctx.protocol_version.clone());
    let capabilities = init_resp
        .pointer("/result/capabilities")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let server_info = init_resp.pointer("/result/serverInfo").cloned();
    let instructions = init_resp
        .pointer("/result/instructions")
        .and_then(|v| v.as_str())
        .map(String::from);

    let existing = core
        .paths
        .manifest_cache_path(server_id)
        .ok()
        .and_then(|p| load_valid_disk_manifest(&p, None));

    let (resources, resources_meta) = if capabilities.get("resources").is_some_and(|v| !v.is_null())
    {
        match paginate_upstream_list_checked(
            core,
            instance_id,
            "resources/list",
            "resources",
            deadline,
            false,
        )
        .await
        {
            Some(pair) => pair,
            None => (
                existing
                    .as_ref()
                    .and_then(|e| e.resources.as_array().cloned())
                    .ok_or_else(|| "resources/list pagination timed out".to_string())?,
                existing.as_ref().and_then(|e| {
                    e.list_meta
                        .as_ref()
                        .and_then(|m| m.get("resources"))
                        .cloned()
                }),
            ),
        }
    } else {
        (Vec::new(), None)
    };

    let (prompts, prompts_meta) = if capabilities.get("prompts").is_some_and(|v| !v.is_null()) {
        match paginate_upstream_list_checked(
            core,
            instance_id,
            "prompts/list",
            "prompts",
            deadline,
            false,
        )
        .await
        {
            Some(pair) => pair,
            None => (
                existing
                    .as_ref()
                    .and_then(|e| e.prompts.as_array().cloned())
                    .ok_or_else(|| "prompts/list pagination timed out".to_string())?,
                existing
                    .as_ref()
                    .and_then(|e| e.list_meta.as_ref().and_then(|m| m.get("prompts")).cloned()),
            ),
        }
    } else {
        (Vec::new(), None)
    };

    let (inst_known_discover, inst_known_discover_meta) = {
        let pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
        find_instance_ref(&pool, instance_id)
            .map(|i| (i.known_server_discover, i.known_discover_meta.clone()))
            .unwrap_or((None, None))
    };
    let (prev_discover_flag, prev_discover_meta) = if inst_known_discover.is_some() {
        (inst_known_discover, inst_known_discover_meta)
    } else {
        lookup_prior_discover_metadata_for_identity(core, &cache_ctx)
    };
    let list_meta = build_list_meta(tools_meta, resources_meta, prompts_meta, prev_discover_meta);

    let _ = persist_captured_manifest(
        core,
        instance_id,
        server_id,
        protocol_version,
        capabilities,
        server_info,
        instructions,
        tools,
        prompts,
        resources,
        Some(cache_ctx),
        prev_discover_flag,
        list_meta,
        capture_gen,
    );
    Ok(())
}

async fn capture_and_persist_manifest(
    core: &Arc<BrokerCore>,
    instance_id: Uuid,
    server_id: &str,
    init_resp: Option<&Value>,
    cache_ctx: Option<ManifestCacheContext>,
) -> Result<CachedManifestEntry, CaptureManifestError> {
    let deadline = Instant::now() + core.config.manifest_pagination_timeout;
    capture_and_persist_manifest_with_discover_and_deadline(
        core,
        instance_id,
        server_id,
        init_resp,
        cache_ctx,
        None,
        None,
        deadline,
    )
    .await
}

async fn capture_and_persist_manifest_with_deadline(
    core: &Arc<BrokerCore>,
    instance_id: Uuid,
    server_id: &str,
    init_resp: Option<&Value>,
    cache_ctx: Option<ManifestCacheContext>,
    deadline: Instant,
) -> Result<CachedManifestEntry, CaptureManifestError> {
    capture_and_persist_manifest_with_discover_and_deadline(
        core,
        instance_id,
        server_id,
        init_resp,
        cache_ctx,
        None,
        None,
        deadline,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn capture_and_persist_manifest_with_discover_and_deadline(
    core: &Arc<BrokerCore>,
    instance_id: Uuid,
    server_id: &str,
    init_resp: Option<&Value>,
    cache_ctx: Option<ManifestCacheContext>,
    supports_server_discover: Option<bool>,
    expected_gen: Option<u64>,
    deadline: Instant,
) -> Result<CachedManifestEntry, CaptureManifestError> {
    let capture_gen = expected_gen.unwrap_or_else(|| core.manifest_generation(server_id));
    if core.manifest_generation(server_id) != capture_gen {
        return Err(CaptureManifestError::Superseded);
    }
    let (
        cached_init,
        share_mode,
        cached_proto,
        cached_caps,
        inst_known_discover,
        inst_known_discover_meta,
    ) = {
        let pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
        pool.instances
            .values()
            .find(|i| i.instance_id == instance_id)
            .map(|i| {
                (
                    i.upstream_init.clone(),
                    i.share_mode,
                    i.cached_protocol_version.clone(),
                    i.cached_capabilities.clone(),
                    i.known_server_discover,
                    i.known_discover_meta.clone(),
                )
            })
            .unwrap_or((None, ShareMode::IsolatePerCwd, None, None, None, None))
    };

    let protocol_version = init_resp
        .and_then(|v| v.pointer("/result/protocolVersion"))
        .and_then(|v| v.as_str())
        .map(ToString::to_string)
        .or_else(|| cached_init.as_ref().map(|u| u.protocol_version.clone()))
        .or(cached_proto)
        .or_else(|| cache_ctx.as_ref().map(|c| c.protocol_version.clone()))
        .unwrap_or_else(|| DEFAULT_MCP_PROTOCOL_VERSION.to_string());
    let capabilities = init_resp
        .and_then(|v| v.pointer("/result/capabilities"))
        .cloned()
        .or_else(|| cached_init.as_ref().map(|u| u.capabilities.clone()))
        .or(cached_caps)
        .unwrap_or_else(|| json!({}));
    let server_info = init_resp
        .and_then(|v| v.pointer("/result/serverInfo"))
        .cloned()
        .or_else(|| cached_init.as_ref().and_then(|u| u.server_info.clone()));
    let instructions = init_resp
        .and_then(|v| v.pointer("/result/instructions"))
        .and_then(|v| v.as_str())
        .map(String::from)
        .or_else(|| cached_init.as_ref().and_then(|u| u.instructions.clone()));

    // `X3` / `F-09`: NEVER overwrite an existing valid manifest cache with `tools: []` on timeout/error!
    let (tools, tools_meta) = if capabilities.get("tools").is_some_and(|v| !v.is_null()) {
        paginate_upstream_list_checked(core, instance_id, "tools/list", "tools", deadline, true)
            .await
            .ok_or_else(|| {
                CaptureManifestError::Failed("tools/list pagination failed or timed out".into())
            })?
    } else {
        (Vec::new(), None)
    };

    let (resources, resources_meta) = if capabilities.get("resources").is_some_and(|v| !v.is_null())
    {
        paginate_upstream_list_checked(
            core,
            instance_id,
            "resources/list",
            "resources",
            deadline,
            true,
        )
        .await
        .ok_or_else(|| {
            CaptureManifestError::Failed("resources/list pagination failed or timed out".into())
        })?
    } else {
        (Vec::new(), None)
    };

    let (prompts, prompts_meta) = if capabilities.get("prompts").is_some_and(|v| !v.is_null()) {
        paginate_upstream_list_checked(core, instance_id, "prompts/list", "prompts", deadline, true)
            .await
            .ok_or_else(|| {
                CaptureManifestError::Failed("prompts/list pagination failed or timed out".into())
            })?
    } else {
        (Vec::new(), None)
    };

    let effective_ctx = cache_ctx.unwrap_or_else(|| {
        build_manifest_ctx_for_instance(core, instance_id, server_id, share_mode, &protocol_version)
    });

    // Preserve known `server/discover` support & discover-specific metadata on list-only
    // refreshes (`supports_server_discover == None`) for the same upstream identity without
    // carrying stale metadata across config or binary identity changes.
    let (effective_discover_flag, effective_discover_meta) =
        if let Some(flag) = supports_server_discover {
            let meta = if flag { inst_known_discover_meta } else { None };
            (Some(flag), meta)
        } else if inst_known_discover.is_some() {
            (inst_known_discover, inst_known_discover_meta)
        } else {
            lookup_prior_discover_metadata_for_identity(core, &effective_ctx)
        };

    let list_meta = build_list_meta(
        tools_meta,
        resources_meta,
        prompts_meta,
        effective_discover_meta,
    );

    match persist_captured_manifest(
        core,
        instance_id,
        server_id,
        protocol_version,
        capabilities,
        server_info,
        instructions,
        tools,
        prompts,
        resources,
        Some(effective_ctx),
        effective_discover_flag,
        list_meta,
        capture_gen,
    ) {
        PersistManifestOutcome::Published(entry) => Ok(*entry),
        PersistManifestOutcome::Superseded => Err(CaptureManifestError::Superseded),
    }
}

#[allow(clippy::too_many_arguments)]
fn persist_captured_manifest(
    core: &Arc<BrokerCore>,
    instance_id: Uuid,
    server_id: &str,
    protocol_version: String,
    capabilities: Value,
    server_info: Option<Value>,
    instructions: Option<String>,
    tools: Vec<Value>,
    prompts: Vec<Value>,
    resources: Vec<Value>,
    cache_ctx: Option<ManifestCacheContext>,
    supports_server_discover: Option<bool>,
    list_meta: Option<Value>,
    capture_gen: u64,
) -> PersistManifestOutcome {
    let config_fp = {
        let db = StateDb::open_readonly(&core.paths.state_db_path).ok();
        db.and_then(|d| d.get_wrapped_server(server_id).ok().flatten())
            .map(|r| r.config_hmac.unwrap_or(r.wrapped_node_sha256))
            .unwrap_or_else(|| "fp".to_string())
    };
    let tools_count = u32::try_from(tools.len()).ok();

    let server_info_json = server_info
        .as_ref()
        .and_then(|v| serde_json::to_string(v).ok());
    let list_meta_json = list_meta
        .as_ref()
        .and_then(|v| serde_json::to_string(v).ok());
    let ctx = cache_ctx.unwrap_or(ManifestCacheContext {
        server_id: server_id.to_string(),
        share_profile: "lazy_only".to_string(),
        config_hmac: config_fp.clone(),
        binary_sha256: String::new(),
        protocol_version: protocol_version.clone(),
        cache_key_hmac: String::new(),
        hmac_epoch: read_hmac_epoch_from_db(&core.paths),
        client_caps_hash: String::new(),
        cwd_hash: String::new(),
        roots_hash: String::new(),
        client_info_hash: String::new(),
        allow_disk_legacy_fallback: true,
    });
    let effective_config_fp = if !ctx.config_hmac.is_empty() {
        ctx.config_hmac.clone()
    } else {
        config_fp.clone()
    };

    let mem_entry = CachedManifestEntry {
        key: ManifestCacheKey {
            server_id: server_id.to_string(),
            protocol_version: protocol_version.clone(),
            cache_key_hmac: ctx.cache_key_hmac.clone(),
        },
        share_profile: ctx.share_profile.clone(),
        config_hmac: ctx.config_hmac.clone(),
        binary_sha256: ctx.binary_sha256.clone(),
        client_caps_hash: ctx.client_caps_hash.clone(),
        cwd_hash: ctx.cwd_hash.clone(),
        roots_hash: ctx.roots_hash.clone(),
        client_info_hash: ctx.client_info_hash.clone(),
        server_info: server_info.clone(),
        instructions: instructions.clone(),
        capabilities: capabilities.clone(),
        tools: Value::Array(tools.clone()),
        prompts: Value::Array(prompts.clone()),
        resources: Value::Array(resources.clone()),
        supports_server_discover,
        list_meta: list_meta.clone(),
    };

    // Atomically guard monotonic `captured_at` assignment, disk write, and mem-cache insert with
    // `manifest_invalidation_gen` so a pre-invalidation capture can NEVER republish stale tools,
    // and every post-invalidation capture strictly exceeds any persisted `<server_id>.invalidated`
    // cutoff across broker restarts.
    let published_captured_at = {
        let gens = core
            .manifest_invalidation_gen
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let current_gen = gens.get(server_id).copied().unwrap_or(0);
        if current_gen != capture_gen {
            None
        } else {
            let cutoff = {
                let mut cutoffs = core
                    .manifest_sqlite_cutoffs
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                match cutoffs.get(server_id).copied() {
                    Some(v) => v,
                    None => {
                        let disk_cutoff =
                            core.paths
                                .manifest_cache_path(server_id)
                                .ok()
                                .and_then(|p| {
                                    read_manifest_invalidation_cutoff(
                                        &p.with_extension("invalidated"),
                                    )
                                });
                        cutoffs.insert(server_id.to_string(), disk_cutoff);
                        disk_cutoff
                    }
                }
            };
            let captured_at = match cutoff {
                Some(c) => now_epoch_secs().max(c.saturating_add(1)),
                None => now_epoch_secs(),
            };
            {
                let mut last_caps = core
                    .last_manifest_captured_at
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                let prev = last_caps.get(server_id).copied().unwrap_or(i64::MIN);
                last_caps.insert(server_id.to_string(), prev.max(captured_at));
            }
            let disk = DiskManifest {
                schema_version: MANIFEST_CACHE_SCHEMA_VERSION,
                server_id: server_id.to_string(),
                config_fingerprint: config_fp,
                protocol_version: protocol_version.clone(),
                captured_at,
                capabilities: capabilities.clone(),
                tools: Value::Array(tools.clone()),
                prompts: Value::Array(prompts.clone()),
                resources: Value::Array(resources.clone()),
                server_info,
                instructions: instructions.clone(),
                supports_server_discover,
                list_meta,
            };
            if let Ok(path) = core.paths.manifest_cache_path(server_id) {
                let _ = write_manifest_atomic(&path, &disk);
            }
            if !mem_entry.key.cache_key_hmac.is_empty() {
                let mut mem_cache = core
                    .manifest_mem_cache
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                mem_cache.insert(mem_entry.key.clone(), mem_entry.clone());
            }
            Some(captured_at)
        }
    };
    let Some(captured_at) = published_captured_at else {
        core.stale_manifest_discards.fetch_add(1, Ordering::Release);
        tracing::debug!(
            server_id = %server_id,
            capture_gen = capture_gen,
            "discarding stale manifest capture superseded by newer invalidation"
        );
        return PersistManifestOutcome::Superseded;
    };

    let report = BrokerReport::ManifestCaptured {
        server_id: server_id.to_string(),
        config_fingerprint: effective_config_fp,
        protocol_version,
        capabilities_json: serde_json::to_string(&capabilities).unwrap_or_else(|_| "{}".into()),
        tools_json: serde_json::to_string(&tools).unwrap_or_else(|_| "[]".into()),
        prompts_json: serde_json::to_string(&prompts).unwrap_or_else(|_| "[]".into()),
        resources_json: serde_json::to_string(&resources).unwrap_or_else(|_| "[]".into()),
        captured_at: captured_at.max(0) as u64,
        cache_key_hmac: ctx.cache_key_hmac,
        hmac_epoch: ctx.hmac_epoch,
        share_profile: ctx.share_profile,
        binary_sha256: ctx.binary_sha256,
        client_caps_hash: ctx.client_caps_hash,
        cwd_hash: ctx.cwd_hash,
        roots_hash: ctx.roots_hash,
        client_info_hash: ctx.client_info_hash,
        server_info_json,
        instructions,
        supports_server_discover,
        list_meta_json,
    };

    {
        let mut pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(inst) = find_instance_mut(&mut pool, instance_id) {
            if !inst.dirty_draining && core.manifest_generation(server_id) == capture_gen {
                inst.manifest_cached = true;
                inst.tools_count = tools_count;
                if let Some(flag) = supports_server_discover {
                    inst.known_server_discover = Some(flag);
                    if !flag {
                        inst.known_discover_meta = None;
                    }
                }
                if let Some(discover_meta) = mem_entry
                    .list_meta
                    .as_ref()
                    .and_then(|m| m.get("discover"))
                    .filter(|v| !v.is_null())
                {
                    inst.known_discover_meta = Some(discover_meta.clone());
                }
            }
        }
    }

    // Re-check generation atomically with pushing `ManifestCaptured` so a pre-invalidation
    // report cannot slip into `ReportQueue` after `invalidate_manifest_cache_for_server` purged it.
    let pushed_report = {
        let gens = core
            .manifest_invalidation_gen
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let current_gen = gens.get(server_id).copied().unwrap_or(0);
        if current_gen != capture_gen {
            false
        } else {
            core.reports.push(report);
            true
        }
    };
    if !pushed_report {
        core.stale_manifest_discards.fetch_add(1, Ordering::Release);
        return PersistManifestOutcome::Superseded;
    }

    if let Some(raw_tools) = mem_entry.tools.as_array() {
        evaluate_and_report_tool_pin_drift(core, server_id, raw_tools, captured_at);
    }

    PersistManifestOutcome::Published(Box::new(mem_entry))
}

fn evaluate_and_report_tool_pin_drift(
    core: &BrokerCore,
    server_id: &str,
    tools: &[Value],
    captured_at: i64,
) {
    let Ok(observed_pin) = compute_tool_set_hashes(tools) else {
        return;
    };
    let poison_by_tool = scan_tools_poisoning(tools);
    let mut risk_flag_set = BTreeSet::new();
    for flags in poison_by_tool.values() {
        for flag in flags {
            risk_flag_set.insert(flag.clone());
        }
    }
    let risk_flags: Vec<String> = risk_flag_set.into_iter().collect();

    let current = match core.get_or_load_tool_pin(server_id) {
        Ok(pin) => pin,
        Err(err) => {
            tracing::warn!(
                server_id = %server_id,
                error = %err,
                "skipping tool pin drift evaluation because state.db pin read failed"
            );
            return;
        }
    };
    match current.approved_tools_sha256.as_deref() {
        None | Some("") => {
            if risk_flags.is_empty() && current.drift_state == "clean" {
                // First clean capture: daemon TOFU-pins on `ManifestCaptured`; seed in-memory
                // baseline so any subsequent in-process drift is caught immediately.
                let mut pins = core.tool_pins.lock().unwrap_or_else(|e| e.into_inner());
                let entry = pins.entry(server_id.to_string()).or_default();
                if entry
                    .approved_tools_sha256
                    .as_deref()
                    .is_none_or(str::is_empty)
                {
                    entry.approved_tools_sha256 = Some(observed_pin.set_sha256);
                    entry.per_tool_hashes = observed_pin.per_tool_hashes;
                    entry.drift_state = "clean".to_string();
                    entry.blocked_tools.clear();
                }
            } else {
                // Unapproved initial capture that triggered poisoning heuristics or remains blocked.
                let added_tools: Vec<String> =
                    observed_pin.per_tool_hashes.keys().cloned().collect();
                {
                    let mut pins = core.tool_pins.lock().unwrap_or_else(|e| e.into_inner());
                    let entry = pins
                        .entry(server_id.to_string())
                        .or_insert_with(|| current.clone());
                    if entry.strict_block || entry.drift_state == "blocked" {
                        entry.blocked_tools.clear();
                        for name in &added_tools {
                            entry.blocked_tools.insert(name.clone());
                        }
                        if entry.strict_block {
                            entry.drift_state = "blocked".to_string();
                        }
                    } else {
                        entry.drift_state = "drifted".to_string();
                    }
                }
                core.reports.push(BrokerReport::ToolDriftDetected {
                    server_id: server_id.to_string(),
                    prev_sha256: String::new(),
                    observed_sha256: observed_pin.set_sha256,
                    added_tools,
                    modified_tools: Vec::new(),
                    removed_tools: Vec::new(),
                    risk_flags,
                    detected_at: captured_at.max(0) as u64,
                });
            }
        }
        Some(prev_sha256) => {
            let hash_matches =
                constant_time_eq(prev_sha256.as_bytes(), observed_pin.set_sha256.as_bytes());
            if hash_matches {
                // This exact JCS tool-set hash is already approved; do NOT re-trigger drift even
                // if static offline heuristics match its wording.
                if current.drift_state == "clean" {
                    let mut pins = core.tool_pins.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(entry) = pins.get_mut(server_id) {
                        entry.blocked_tools.clear();
                    }
                }
                return;
            }
            let diff = diff_tool_pins(&current.per_tool_hashes, &observed_pin.per_tool_hashes);
            {
                let mut pins = core.tool_pins.lock().unwrap_or_else(|e| e.into_inner());
                let entry = pins
                    .entry(server_id.to_string())
                    .or_insert_with(|| current.clone());
                if entry.strict_block || entry.drift_state == "blocked" {
                    entry.blocked_tools.clear();
                    for name in diff.added.iter().chain(diff.modified.iter()) {
                        entry.blocked_tools.insert(name.clone());
                    }
                    if entry.strict_block {
                        entry.drift_state = "blocked".to_string();
                    }
                } else {
                    entry.drift_state = "drifted".to_string();
                }
            }
            core.reports.push(BrokerReport::ToolDriftDetected {
                server_id: server_id.to_string(),
                prev_sha256: prev_sha256.to_string(),
                observed_sha256: observed_pin.set_sha256,
                added_tools: diff.added,
                modified_tools: diff.modified,
                removed_tools: diff.removed,
                risk_flags,
                detected_at: captured_at.max(0) as u64,
            });
        }
    }
}

async fn paginate_upstream_list_checked(
    core: &Arc<BrokerCore>,
    instance_id: Uuid,
    method: &str,
    array_key: &str,
    deadline: Instant,
    blocks_sleep: bool,
) -> Option<(Vec<Value>, Option<Value>)> {
    let mut items = Vec::new();
    let mut merged_meta: Option<serde_json::Map<String, Value>> = None;
    let mut cursor: Option<String> = None;
    let mut got_response = false;

    for _ in 0..32 {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return None;
        }
        let req_id = try_alloc_internal_id(core, instance_id)?;
        let rx = register_internal_waiter(core, instance_id, req_id, blocks_sleep);
        let mut waiter_guard = InternalWaiterGuard::new(core, instance_id, req_id);
        let params = match cursor {
            Some(ref c) => json!({ "cursor": c }),
            None => json!({}),
        };
        let req = json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "method": method,
            "params": params
        });
        let sent = send_to_instance_stdin(core, instance_id, &req);
        if !sent {
            return None;
        }
        let Ok(Ok(resp)) = tokio::time::timeout(rem, rx).await else {
            return None;
        };
        waiter_guard.disarm();
        if resp.get("error").is_some() {
            return None;
        }
        got_response = true;
        if let Some(arr) = resp
            .pointer(&format!("/result/{array_key}"))
            .and_then(|v| v.as_array())
        {
            items.extend(arr.iter().cloned());
        }
        if let Some(meta_obj) = resp.pointer("/result/_meta").and_then(|v| v.as_object()) {
            let target = merged_meta.get_or_insert_with(serde_json::Map::new);
            for (k, v) in meta_obj {
                target.insert(k.clone(), v.clone());
            }
        }
        match resp
            .pointer("/result/nextCursor")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        {
            Some(next) => cursor = Some(next.to_string()),
            None => break,
        }
    }
    if got_response {
        let meta_val = merged_meta.filter(|m| !m.is_empty()).map(Value::Object);
        Some((items, meta_val))
    } else {
        None
    }
}

fn try_alloc_internal_id(core: &BrokerCore, instance_id: Uuid) -> Option<u64> {
    let mut pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
    find_instance_mut(&mut pool, instance_id).map(|i| i.alloc_upstream_id())
}

fn alloc_internal_id(core: &BrokerCore, instance_id: Uuid) -> u64 {
    try_alloc_internal_id(core, instance_id).unwrap_or(1)
}

fn register_internal_waiter(
    core: &BrokerCore,
    instance_id: Uuid,
    req_id: u64,
    blocks_sleep: bool,
) -> oneshot::Receiver<Value> {
    let (tx, rx) = oneshot::channel();
    let mut pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(inst) = find_instance_mut(&mut pool, instance_id) {
        inst.internal_waiters
            .insert(req_id, InternalWaiter { tx, blocks_sleep });
    }
    rx
}

fn send_to_instance_stdin(core: &BrokerCore, instance_id: Uuid, val: &Value) -> bool {
    let tx = {
        let mut pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
        find_instance_mut(&mut pool, instance_id)
            .and_then(|i| i.child.as_ref().map(|c| c.stdin_tx.clone()))
    };
    if let Some(tx) = tx {
        if let Ok(line) = serde_json::to_string(val) {
            return tx.send(line).is_ok();
        }
    }
    false
}

fn find_instance_ref(pool: &PoolState, instance_id: Uuid) -> Option<&PoolInstance> {
    pool.instances
        .values()
        .find(|i| i.instance_id == instance_id)
        .or_else(|| pool.draining.get(&instance_id))
}

fn find_instance_mut(pool: &mut PoolState, instance_id: Uuid) -> Option<&mut PoolInstance> {
    pool.instances
        .values_mut()
        .find(|i| i.instance_id == instance_id)
        .or_else(|| pool.draining.get_mut(&instance_id))
}

async fn upstream_stdout_loop(
    core: Arc<BrokerCore>,
    instance_id: Uuid,
    child_pid: u32,
    mut stdout_rx: mpsc::UnboundedReceiver<UpstreamStdoutEvent>,
) {
    while let Some(ev) = stdout_rx.recv().await {
        match ev {
            UpstreamStdoutEvent::Json(msg) => {
                handle_upstream_json(&core, instance_id, msg).await;
            }
            UpstreamStdoutEvent::LineTooLarge(len) => {
                tracing::warn!(instance = %instance_id, bytes = len, "upstream stdout line exceeded hard limit");
                handle_upstream_unexpected_exit(
                    &core,
                    instance_id,
                    child_pid,
                    "upstream stdout line too large",
                )
                .await;
                break;
            }
            UpstreamStdoutEvent::Eof => {
                handle_upstream_unexpected_exit(
                    &core,
                    instance_id,
                    child_pid,
                    "upstream exited unexpectedly",
                )
                .await;
                break;
            }
        }
    }
}

async fn handle_upstream_json(core: &Arc<BrokerCore>, instance_id: Uuid, mut msg: Value) {
    // 1. Check if response matches an internal broker handshake/manifest capture waiter.
    if msg.get("method").is_none() {
        if let Some(id_u64) = msg.get("id").and_then(|v| v.as_u64()) {
            let waiter = {
                let mut pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
                find_instance_mut(&mut pool, instance_id)
                    .and_then(|i| i.internal_waiters.remove(&id_u64))
            };
            if let Some(waiter) = waiter {
                let _ = waiter.tx.send(msg);
                return;
            }
        }
    }

    let id = msg.get("id").cloned().filter(|v| !v.is_null());
    let method = msg.get("method").and_then(|v| v.as_str()).map(String::from);

    match (id, method) {
        // Response to an in-flight client RPC
        (Some(resp_id), None) => {
            let up_id = match resp_id.as_u64() {
                Some(n) => n,
                None => return,
            };
            let mut reply: Option<(Uuid, u32, String, String, Value)> = None;
            let mut activity_record: Option<PendingActivityRecord> = None;
            let mut dispatch_effects: Vec<DeferredDispatchEffect> = Vec::new();
            let mut needs_governance_reload_server: Option<String> = None;
            let mut terminate_drained_child = None;
            let mut refresh_on_tool_not_found: Option<(String, Uuid)> = None;

            {
                let mut pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
                let mut lock_activity_update: Option<(String, HashSet<Uuid>)> = None;
                let now = Instant::now();
                let now_uptime = clock_uptime_raw_secs();
                let now_ms = now_unix_ms();

                if let Some(inst) = find_instance_mut(&mut pool, instance_id) {
                    inst.last_rpc_activity = now;
                    inst.last_activity_uptime_secs = now_uptime;
                    inst.idle_since = None;
                    let mut op_sessions = HashSet::new();

                    if let Some(slot) = inst.in_flight.remove(&up_id) {
                        if is_operational_method(&slot.method) {
                            op_sessions.insert(slot.session_id);
                        }
                        if let Some(tok) = slot.upstream_progress_token.clone() {
                            inst.progress_token_to_up_id.remove(&tok);
                        }
                        if !slot.cancelled {
                            if slot.method == "tools/call" {
                                let outcome = if msg.get("error").is_some() {
                                    "rpc_error"
                                } else if msg.pointer("/result/isError").and_then(|v| v.as_bool())
                                    == Some(true)
                                {
                                    "tool_error"
                                } else {
                                    "ok"
                                };
                                activity_record = PendingActivityRecord::from_in_flight(
                                    &inst.server_id,
                                    &slot,
                                    outcome,
                                );
                                if is_tool_not_found_error(&msg) {
                                    refresh_on_tool_not_found =
                                        Some((inst.server_id.clone(), inst.instance_id));
                                }
                            }
                            if let Some(obj) = msg.as_object_mut() {
                                obj.insert("id".to_string(), slot.downstream_id);
                            }
                            reply = Some((
                                slot.session_id,
                                slot.stream_id,
                                inst.server_id.clone(),
                                slot.method,
                                msg,
                            ));
                        }
                    }

                    // Pump next FIFO call if active and not draining.
                    if inst.state == ProxyInstanceStateDto::Active && !inst.dirty_draining {
                        while inst.in_flight.len() < MAX_IN_FLIGHT_PER_INSTANCE {
                            let Some(next_call) = inst.fifo_queue.pop_front() else {
                                break;
                            };
                            if is_operational_method(&next_call.method) {
                                op_sessions.insert(next_call.session_id);
                            }
                            match dispatch_call_to_active_instance(core, inst, next_call, now) {
                                DispatchOutcome::Sent => {}
                                DispatchOutcome::Deferred(eff) => dispatch_effects.push(eff),
                                DispatchOutcome::NeedsGovernanceReload(call) => {
                                    // Preserve strict FIFO ordering: put the call back at the front
                                    // and stop pumping until governance reloads outside `pool` lock.
                                    inst.fifo_queue.push_front(call);
                                    needs_governance_reload_server = Some(inst.server_id.clone());
                                    break;
                                }
                            }
                        }
                    } else if inst.dirty_draining
                        && inst.in_flight.is_empty()
                        && inst.active_discover_requests.is_empty()
                    {
                        terminate_drained_child = inst.child.take();
                    }

                    if !op_sessions.is_empty() {
                        lock_activity_update = Some((inst.server_id.clone(), op_sessions));
                    }
                }
                if let Some((sid, op_sessions)) = lock_activity_update {
                    if let Some(lock) = pool.server_locks.get_mut(&sid) {
                        if op_sessions.contains(&lock.owner_session_id) {
                            lock.last_activity_at = now;
                            lock.last_activity_unix_ms = now_ms;
                        }
                    }
                }
                if terminate_drained_child.is_some() {
                    pool.draining.remove(&instance_id);
                }
            }

            if !dispatch_effects.is_empty() {
                core.apply_deferred_dispatch_effects(dispatch_effects);
            }
            if let Some(sid) = needs_governance_reload_server {
                reload_governance_and_pump_fifo(core, instance_id, &sid);
            }
            if let Some(rec) = activity_record {
                core.record_pending_activities(vec![rec]);
            }
            if let Some((sid, iid)) = refresh_on_tool_not_found {
                core.invalidate_manifest_cache_for_server(&sid);
                let core_c = Arc::clone(core);
                tokio::spawn(async move {
                    let _ = capture_and_persist_manifest(&core_c, iid, &sid, None, None).await;
                });
            }
            if let Some((sid, stid, server_id, method, mut val)) = reply {
                if method == "tools/list" {
                    if let Some(tools_val) = val.pointer("/result/tools").cloned() {
                        match try_filter_tools_for_server(core, &server_id, &tools_val) {
                            Ok(filtered) => {
                                if let Some(res_obj) =
                                    val.get_mut("result").and_then(|v| v.as_object_mut())
                                {
                                    res_obj.insert("tools".to_string(), filtered);
                                }
                            }
                            Err(err_msg) => {
                                let resp_id = val.get("id").cloned().unwrap_or(Value::Null);
                                send_jsonrpc_err(core, sid, stid, resp_id, -32000, &err_msg);
                                if let Some(child) = terminate_drained_child {
                                    tokio::spawn(async move {
                                        child.terminate_gracefully().await;
                                    });
                                }
                                return;
                            }
                        }
                    }
                }
                core.send_jsonrpc_to_session(sid, stid, &val);
            }
            if let Some(child) = terminate_drained_child {
                tokio::spawn(async move {
                    child.terminate_gracefully().await;
                });
            }
        }
        // Server-initiated notification
        (None, Some(m)) => {
            if m == "notifications/progress" {
                let mut target: Option<(Uuid, u32, Value)> = None;
                {
                    let mut pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
                    let now = Instant::now();
                    let now_uptime = clock_uptime_raw_secs();
                    let now_ms = now_unix_ms();
                    let mut progress_lock_session: Option<(String, Option<Uuid>)> = None;

                    if let Some(inst) = find_instance_mut(&mut pool, instance_id) {
                        inst.last_rpc_activity = now;
                        inst.last_activity_uptime_secs = now_uptime;
                        let mut matched_session = None;
                        if let Some(tok) = msg
                            .pointer("/params/progressToken")
                            .and_then(|v| v.as_str())
                            .map(String::from)
                        {
                            if let Some(&up_id) = inst.progress_token_to_up_id.get(&tok) {
                                if let Some(slot) = inst.in_flight.get_mut(&up_id) {
                                    matched_session = Some(slot.session_id);
                                    let p_val =
                                        msg.pointer("/params/progress").and_then(|v| v.as_f64());
                                    let p_total =
                                        msg.pointer("/params/total").and_then(|v| v.as_f64());
                                    let p_msg = msg
                                        .pointer("/params/message")
                                        .and_then(|v| v.as_str())
                                        .map(String::from);

                                    let advanced = match (p_val, slot.last_progress_val) {
                                        (Some(new_v), Some(old_v)) => new_v > old_v,
                                        (Some(_), None) => true,
                                        _ => false,
                                    } || (p_total.is_some()
                                        && p_total != slot.last_progress_total)
                                        || (p_msg.is_some() && p_msg != slot.last_progress_msg);

                                    if advanced {
                                        slot.last_progress_val = p_val.or(slot.last_progress_val);
                                        slot.last_progress_total =
                                            p_total.or(slot.last_progress_total);
                                        slot.last_progress_msg =
                                            p_msg.or_else(|| slot.last_progress_msg.clone());
                                        slot.had_advancing_progress = true;
                                        slot.deadline = (slot.deadline
                                            + core.config.progress_extend_step)
                                            .min(slot.max_deadline);
                                    }

                                    if let Some(orig_tok) = slot.downstream_progress_token.clone() {
                                        if let Some(params) =
                                            msg.get_mut("params").and_then(|v| v.as_object_mut())
                                        {
                                            params.insert("progressToken".to_string(), orig_tok);
                                        }
                                        if !slot.cancelled {
                                            target = Some((slot.session_id, slot.stream_id, msg));
                                        }
                                    }
                                }
                            }
                        }
                        if matched_session.is_some()
                            || inst
                                .in_flight
                                .values()
                                .any(|s| is_operational_method(&s.method))
                        {
                            progress_lock_session = Some((inst.server_id.clone(), matched_session));
                        }
                    }

                    if let Some((sid, maybe_sess)) = progress_lock_session {
                        if let Some(lock) = pool.server_locks.get_mut(&sid) {
                            if maybe_sess.is_none_or(|sess| lock.owner_session_id == sess) {
                                lock.last_activity_at = now;
                                lock.last_activity_unix_ms = now_ms;
                            }
                        }
                    }
                }
                if let Some((sid, stid, val)) = target {
                    core.send_jsonrpc_to_session(sid, stid, &val);
                }
                return;
            }

            let is_list_changed = matches!(
                m.as_str(),
                "notifications/tools/list_changed"
                    | "notifications/prompts/list_changed"
                    | "notifications/resources/list_changed"
            );
            let is_log_msg = m == "notifications/message";

            let (server_id_opt, share_mode, attached): (Option<String>, ShareMode, Vec<Uuid>) = {
                let mut pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(inst) = find_instance_mut(&mut pool, instance_id) {
                    inst.last_server_notification = Instant::now();
                    (
                        Some(inst.server_id.clone()),
                        inst.share_mode,
                        inst.attached_sessions.iter().copied().collect(),
                    )
                } else {
                    (None, ShareMode::IsolatePerCwd, Vec::new())
                }
            };

            if is_log_msg && share_mode == ShareMode::SharedGlobal {
                return;
            }

            if is_list_changed {
                if let Some(ref sid) = server_id_opt {
                    core.invalidate_manifest_cache_for_server(sid);
                }
            }

            for sid in attached {
                core.deliver_or_queue_session_notification(sid, &msg);
            }
        }
        // Server-initiated request (`ping`, `sampling/createMessage`, `elicitation/create`, `roots/list`)
        (Some(up_req_id), Some(m)) => {
            if m == "ping" {
                let pong = json!({ "jsonrpc": "2.0", "id": up_req_id, "result": {} });
                send_to_instance_stdin(core, instance_id, &pong);
                return;
            }

            if matches!(
                m.as_str(),
                "sampling/createMessage" | "elicitation/create" | "roots/list"
            ) {
                route_upstream_request_to_client(core, instance_id, up_req_id, &m, msg).await;
            } else {
                let err = json!({
                    "jsonrpc": "2.0",
                    "id": up_req_id,
                    "error": { "code": -32601, "message": format!("Unsupported upstream request '{m}'") }
                });
                send_to_instance_stdin(core, instance_id, &err);
            }
        }
        (None, None) => {}
    }
}

fn is_tool_not_found_error(msg: &Value) -> bool {
    let Some(err) = msg.get("error") else {
        return false;
    };
    let code = err.get("code").and_then(|v| v.as_i64()).unwrap_or(0);
    let text = err
        .get("message")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    code == -32601
        || (code == -32602 && text.contains("tool"))
        || text.contains("unknown tool")
        || text.contains("tool not found")
}

async fn route_upstream_request_to_client(
    core: &Arc<BrokerCore>,
    instance_id: Uuid,
    up_req_id: Value,
    method: &str,
    mut msg: Value,
) {
    // RM4: Log metadata ONLY, NEVER sampling/elicitation bodies!
    tracing::debug!(instance = %instance_id, method = method, "routing upstream request");

    let (server_id, share_mode, attached, active_sessions): (
        String,
        ShareMode,
        Vec<Uuid>,
        Vec<Uuid>,
    ) = {
        let pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
        let Some(inst) = pool
            .instances
            .values()
            .find(|i| i.instance_id == instance_id)
            .or_else(|| pool.draining.get(&instance_id))
        else {
            return;
        };
        let active_call_sessions: HashSet<Uuid> =
            inst.in_flight.values().map(|c| c.session_id).collect();
        (
            inst.server_id.clone(),
            inst.share_mode,
            inst.attached_sessions.iter().copied().collect(),
            active_call_sessions.into_iter().collect(),
        )
    };

    // `X4` Shared-Mode Reverse-Request Contract:
    // 1. Reply immediately to upstream with JSON-RPC -32601.
    // 2. Emit `BrokerReport::SharedIneligibleDetected { server_id, reason }` to daemon.
    // 3. Transition shared pool instance to `DirtyDraining` and fail affected in-flight requests
    //    WITHOUT auto-retrying `tools/call`; future sessions route to `LAZY_ONLY_NO_SHARE`.
    if share_mode == ShareMode::SharedGlobal {
        let err_reply = json!({
            "jsonrpc": "2.0",
            "id": up_req_id,
            "error": {
                "code": -32601,
                "message": format!("Method '{method}' not supported in shared_global mode")
            }
        });
        send_to_instance_stdin(core, instance_id, &err_reply);

        let reason = format!("shared upstream sent interactive reverse request '{method}'");
        let (fail_calls, activity_records, dying_child) = {
            let mut pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
            pool.de_shared_servers.insert(server_id.clone());

            let matching_key = pool
                .instances
                .iter()
                .find(|(_, i)| i.instance_id == instance_id)
                .map(|(k, _)| k.clone());

            let mut inst_opt = matching_key.and_then(|k| pool.instances.remove(&k));
            if inst_opt.is_none() {
                inst_opt = pool.draining.remove(&instance_id);
            }

            let mut fails = Vec::new();
            let mut activities = Vec::new();
            let mut child_to_kill = None;
            if let Some(mut inst) = inst_opt {
                inst.de_shared = true;
                inst.dirty_draining = true;
                inst.state = ProxyInstanceStateDto::DirtyDraining;
                inst.dirty_marked_at = Some(Instant::now());
                inst.progress_token_to_up_id.clear();
                for (_, w) in inst.internal_waiters.drain() {
                    drop(w);
                }
                for mut req in inst.active_discover_requests.drain(..) {
                    if let Some(tx) = req.cancel_tx.take() {
                        let _ = tx.send(());
                    }
                    if !req.cancelled {
                        fails.push((req.session_id, req.stream_id, req.downstream_id));
                    }
                }
                for (_, slot) in inst.in_flight.drain() {
                    if !slot.cancelled {
                        if let Some(rec) = PendingActivityRecord::from_in_flight(
                            &inst.server_id,
                            &slot,
                            "upstream_error",
                        ) {
                            activities.push(rec);
                        }
                        fails.push((slot.session_id, slot.stream_id, slot.downstream_id));
                    }
                }
                for q in inst.fifo_queue.drain(..) {
                    if let Some(rec) =
                        PendingActivityRecord::from_queued(&inst.server_id, &q, "upstream_error")
                    {
                        activities.push(rec);
                    }
                    fails.push((q.session_id, q.stream_id, q.downstream_id));
                }
                for w in inst.warming_waiters.drain(..) {
                    if let Some(rec) =
                        PendingActivityRecord::from_queued(&inst.server_id, &w, "upstream_error")
                    {
                        activities.push(rec);
                    }
                    fails.push((w.session_id, w.stream_id, w.downstream_id));
                }
                child_to_kill = inst.child.take();
            }
            (fails, activities, child_to_kill)
        };

        core.record_pending_activities(activity_records);
        core.reports
            .push(BrokerReport::SharedIneligibleDetected { server_id, reason });

        for (sid, stid, did) in fail_calls {
            send_jsonrpc_err(
                core,
                sid,
                stid,
                did,
                -32000,
                "Shared upstream required client capability; downgraded to lazy_only_no_share (not retried)",
            );
        }
        if let Some(child) = dying_child {
            tokio::spawn(async move {
                // Allow `stdin_task` to flush the `-32601` reply before signaling child shutdown.
                tokio::time::sleep(Duration::from_millis(20)).await;
                child.terminate_gracefully().await;
            });
        }
        return;
    }

    let target_session = if active_sessions.len() == 1 {
        Some(active_sessions[0])
    } else if attached.len() == 1 {
        Some(attached[0])
    } else {
        None
    };

    let Some(target_sid) = target_session else {
        let err = json!({
            "jsonrpc": "2.0",
            "id": up_req_id,
            "error": { "code": -32601, "message": "ambiguous or missing client session for capability request" }
        });
        send_to_instance_stdin(core, instance_id, &err);
        return;
    };

    let has_capability = {
        let sessions = core.sessions.lock().unwrap_or_else(|e| e.into_inner());
        sessions.get(&target_sid).is_some_and(|s| match method {
            "sampling/createMessage" => s
                .info
                .capabilities
                .get("sampling")
                .is_some_and(|v| !v.is_null()),
            "elicitation/create" => s
                .info
                .capabilities
                .get("elicitation")
                .is_some_and(|v| !v.is_null()),
            "roots/list" => s
                .info
                .capabilities
                .get("roots")
                .is_some_and(|v| !v.is_null()),
            _ => false,
        })
    };

    if !has_capability {
        let err = json!({
            "jsonrpc": "2.0",
            "id": up_req_id,
            "error": { "code": -32601, "message": format!("client lacks capability for {method}") }
        });
        send_to_instance_stdin(core, instance_id, &err);
        return;
    }

    let broker_req_id = alloc_internal_id(core, instance_id);
    {
        let mut pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(inst) = find_instance_mut(&mut pool, instance_id) {
            inst.pending_upstream_reqs.insert(
                broker_req_id,
                PendingUpstreamRequest {
                    upstream_id: up_req_id,
                    session_id: target_sid,
                    method: method.to_string(),
                },
            );
        }
    }
    if let Some(obj) = msg.as_object_mut() {
        obj.insert("id".to_string(), Value::Number(broker_req_id.into()));
    }
    core.send_jsonrpc_to_session(target_sid, 0, &msg);
}

fn handle_client_response_to_upstream(
    core: &Arc<BrokerCore>,
    session_id: Uuid,
    resp_id: Value,
    mut msg: Value,
) {
    let Some(broker_req_id) = resp_id.as_u64() else {
        return;
    };
    let mut forward: Option<(Uuid, Value)> = None;
    {
        let mut pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
        let PoolState {
            instances,
            draining,
            ..
        } = &mut *pool;
        for inst in instances.values_mut().chain(draining.values_mut()) {
            if let Some(pending) = inst.pending_upstream_reqs.get(&broker_req_id) {
                if pending.session_id == session_id {
                    let pending = inst.pending_upstream_reqs.remove(&broker_req_id).unwrap();
                    tracing::debug!(method = %pending.method, "forwarding client capability response upstream");
                    if let Some(obj) = msg.as_object_mut() {
                        obj.insert("id".to_string(), pending.upstream_id);
                    }
                    forward = Some((inst.instance_id, msg));
                    break;
                }
            }
        }
    }
    if let Some((iid, val)) = forward {
        send_to_instance_stdin(core, iid, &val);
    }
}

async fn handle_client_cancel(core: &Arc<BrokerCore>, session_id: Uuid, msg: &Value) {
    let Some(target_id) = msg
        .pointer("/params/requestId")
        .or_else(|| msg.pointer("/params/id"))
        .cloned()
    else {
        return;
    };
    let cancel_reason = msg
        .pointer("/params/reason")
        .and_then(|v| v.as_str())
        .unwrap_or("cancelled by client")
        .to_string();

    let mut cancelled_replies = Vec::new();
    let mut activity_records = Vec::new();
    let mut forward_cancels = Vec::new();
    let mut kill_boot_children = Vec::new();

    {
        let mut pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
        let PoolState {
            instances,
            draining,
            ..
        } = &mut *pool;
        for inst in instances.values_mut().chain(draining.values_mut()) {
            // 1. Check FIFO queue -> cancel immediately without waking!
            if let Some(pos) = inst
                .fifo_queue
                .iter()
                .position(|q| q.session_id == session_id && q.downstream_id == target_id)
            {
                let removed = inst.fifo_queue.remove(pos).unwrap();
                if let Some(rec) =
                    PendingActivityRecord::from_queued(&inst.server_id, &removed, "cancelled")
                {
                    activity_records.push(rec);
                }
                cancelled_replies.push((
                    removed.session_id,
                    removed.stream_id,
                    removed.downstream_id,
                ));
                continue;
            }

            // 2. Check warming waiters -> if sole waiter, cancel & kill boot!
            if let Some(pos) = inst
                .warming_waiters
                .iter()
                .position(|w| w.session_id == session_id && w.downstream_id == target_id)
            {
                let removed = inst.warming_waiters.remove(pos);
                if let Some(rec) =
                    PendingActivityRecord::from_queued(&inst.server_id, &removed, "cancelled")
                {
                    activity_records.push(rec);
                }
                cancelled_replies.push((
                    removed.session_id,
                    removed.stream_id,
                    removed.downstream_id,
                ));
                if inst.warming_waiters.is_empty() && inst.state == ProxyInstanceStateDto::Warming {
                    inst.state = ProxyInstanceStateDto::Sleeping;
                    inst.warming_started_at = None;
                    if let Some(child) = inst.child.take() {
                        kill_boot_children.push(child);
                    }
                }
                continue;
            }

            // 3. Check in-flight -> mark slot cancelled = true & forward notifications/cancelled!
            for slot in inst.in_flight.values_mut() {
                if slot.session_id == session_id
                    && slot.downstream_id == target_id
                    && !slot.cancelled
                {
                    slot.cancelled = true;
                    if let Some(rec) =
                        PendingActivityRecord::from_in_flight(&inst.server_id, slot, "cancelled")
                    {
                        activity_records.push(rec);
                    }
                    cancelled_replies.push((
                        slot.session_id,
                        slot.stream_id,
                        slot.downstream_id.clone(),
                    ));
                    if let Some(ref child) = inst.child {
                        forward_cancels.push((child.stdin_tx.clone(), slot.upstream_id));
                    }
                    break;
                }
            }

            // 4. Check tracked active `server/discover` probes -> mark matching waiter cancelled;
            //    stop the shared upstream probe & forward `notifications/cancelled` ONLY once no
            //    other live waiter shares the same `upstream_id`.
            let mut cancelled_discover_up_id: Option<u64> = None;
            for req in inst.active_discover_requests.iter_mut() {
                if req.session_id == session_id && req.downstream_id == target_id && !req.cancelled
                {
                    req.cancelled = true;
                    cancelled_discover_up_id = Some(req.upstream_id);
                    cancelled_replies.push((
                        req.session_id,
                        req.stream_id,
                        req.downstream_id.clone(),
                    ));
                    break;
                }
            }
            if let Some(up_id) = cancelled_discover_up_id {
                let any_other_live = inst
                    .active_discover_requests
                    .iter()
                    .any(|r| r.upstream_id == up_id && !r.cancelled);
                if !any_other_live {
                    inst.internal_waiters.remove(&up_id);
                    for req in inst.active_discover_requests.iter_mut() {
                        if req.upstream_id == up_id {
                            if let Some(tx) = req.cancel_tx.take() {
                                let _ = tx.send(());
                            }
                        }
                    }
                    if let Some(ref child) = inst.child {
                        forward_cancels.push((child.stdin_tx.clone(), up_id));
                    }
                }
            }
        }
    }

    core.record_pending_activities(activity_records);
    for (sid, stid, did) in cancelled_replies {
        send_jsonrpc_err(core, sid, stid, did, -32800, "Request cancelled");
    }
    for (tx, up_id) in forward_cancels {
        let fwd = json!({
            "jsonrpc": "2.0",
            "method": "notifications/cancelled",
            "params": { "requestId": up_id, "reason": cancel_reason }
        });
        let _ = tx.send(fwd.to_string());
    }
    for child in kill_boot_children {
        tokio::spawn(async move {
            child.terminate_gracefully().await;
        });
    }
}

fn forward_client_notification_if_awake(core: &BrokerCore, auth: &AuthSession, msg: &Value) {
    let method = msg.get("method").and_then(|v| v.as_str()).unwrap_or("");
    let is_progress = method == "notifications/progress";
    let tx = {
        let mut pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
        if is_progress {
            if let Some(lock) = pool.server_locks.get_mut(&auth.server_id) {
                if lock.owner_session_id == auth.session_id {
                    lock.last_activity_at = Instant::now();
                    lock.last_activity_unix_ms = now_unix_ms();
                }
            }
        }
        pool.instances
            .iter()
            .find(|(k, i)| {
                pool_key_server_id(k) == auth.server_id
                    && i.state == ProxyInstanceStateDto::Active
                    && !i.dirty_draining
                    && i.attached_sessions.contains(&auth.session_id)
            })
            .and_then(|(_, i)| i.child.as_ref().map(|c| c.stdin_tx.clone()))
    };
    if let Some(tx) = tx {
        if let Ok(line) = serde_json::to_string(msg) {
            let _ = tx.send(line);
        }
    }
}

async fn handle_upstream_unexpected_exit(
    core: &Arc<BrokerCore>,
    instance_id: Uuid,
    expected_child_pid: u32,
    reason: &str,
) {
    let mut fail_calls = Vec::new();
    let mut activity_records = Vec::new();
    let mut breaker_report = None;

    {
        let mut pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
        let matches_expected_child = find_instance_mut(&mut pool, instance_id)
            .is_some_and(|inst| inst.child.as_ref().map(|c| c.pid) == Some(expected_child_pid));
        if !matches_expected_child {
            // Stale stdout EOF/error from an already-slept/replaced child — do not clobber newer child!
            return;
        }
        if let Some(inst) = find_instance_mut(&mut pool, instance_id) {
            let was_deliberate = inst.child.is_none()
                || inst.state == ProxyInstanceStateDto::Sleeping
                || inst.dirty_draining;
            inst.child = None;
            inst.upstream_init = None;
            inst.rusage_prev.clear();

            for (_, w) in inst.internal_waiters.drain() {
                drop(w);
            }
            for mut req in inst.active_discover_requests.drain(..) {
                if let Some(tx) = req.cancel_tx.take() {
                    let _ = tx.send(());
                }
                if !req.cancelled {
                    fail_calls.push((req.session_id, req.stream_id, req.downstream_id));
                }
            }
            for (_, slot) in inst.in_flight.drain() {
                if !slot.cancelled {
                    if let Some(rec) = PendingActivityRecord::from_in_flight(
                        &inst.server_id,
                        &slot,
                        "upstream_error",
                    ) {
                        activity_records.push(rec);
                    }
                    fail_calls.push((slot.session_id, slot.stream_id, slot.downstream_id));
                }
            }
            for q in inst.fifo_queue.drain(..) {
                if let Some(rec) =
                    PendingActivityRecord::from_queued(&inst.server_id, &q, "upstream_error")
                {
                    activity_records.push(rec);
                }
                fail_calls.push((q.session_id, q.stream_id, q.downstream_id));
            }
            for w in inst.warming_waiters.drain(..) {
                if let Some(rec) =
                    PendingActivityRecord::from_queued(&inst.server_id, &w, "upstream_error")
                {
                    activity_records.push(rec);
                }
                fail_calls.push((w.session_id, w.stream_id, w.downstream_id));
            }
            inst.progress_token_to_up_id.clear();

            if was_deliberate {
                if !inst.dirty_draining {
                    inst.state = ProxyInstanceStateDto::Sleeping;
                }
            } else {
                let now = Instant::now();
                inst.crash_times
                    .retain(|t| now.duration_since(*t) <= Duration::from_secs(60));
                inst.crash_times.push_back(now);
                if inst.crash_times.len() >= 3 {
                    inst.state = ProxyInstanceStateDto::Unhealthy;
                    inst.unhealthy_until = Some(now + core.config.circuit_breaker_cooldown);
                    inst.unhealthy_reason = Some(format!("3 upstream crashes in 60s ({reason})"));
                    breaker_report = Some(BrokerReport::ServerUnhealthy {
                        server_id: inst.server_id.clone(),
                        crash_count: inst.crash_times.len() as u32,
                        retry_after_secs: core.config.circuit_breaker_cooldown.as_secs(),
                    });
                } else {
                    inst.state = ProxyInstanceStateDto::Sleeping;
                }
            }
        }
        pool.draining.remove(&instance_id);
    }

    core.record_pending_activities(activity_records);
    if let Some(rep) = breaker_report {
        core.reports.push(rep);
    }
    for (sid, stid, did) in fail_calls {
        send_jsonrpc_err(core, sid, stid, did, -32000, reason);
    }
}

fn fail_warming_waiters(core: &BrokerCore, instance_id: Uuid, msg: &str) {
    let (server_id, waiters) = {
        let mut pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
        let Some(inst) = find_instance_mut(&mut pool, instance_id) else {
            return;
        };
        inst.state = ProxyInstanceStateDto::Sleeping;
        inst.warming_started_at = None;
        (
            inst.server_id.clone(),
            std::mem::take(&mut inst.warming_waiters),
        )
    };
    let mut activities = Vec::new();
    for w in waiters {
        if let Some(rec) = PendingActivityRecord::from_queued(&server_id, &w, "upstream_error") {
            activities.push(rec);
        }
        send_jsonrpc_err(
            core,
            w.session_id,
            w.stream_id,
            w.downstream_id,
            -32000,
            msg,
        );
    }
    core.record_pending_activities(activities);
}

async fn drain_dirty_instance(core: Arc<BrokerCore>, instance_id: Uuid) {
    let mut tick = tokio::time::interval(Duration::from_millis(50));
    loop {
        tick.tick().await;
        let action = {
            let mut pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
            let Some(inst) = pool.draining.get_mut(&instance_id) else {
                return;
            };
            if inst.in_flight.is_empty()
                && inst.warming_waiters.is_empty()
                && inst.active_discover_requests.is_empty()
            {
                let child = inst.child.take();
                pool.draining.remove(&instance_id);
                Some((child, Vec::new(), Vec::new()))
            } else if let Some(marked_at) = inst.dirty_marked_at {
                // VF3: Wait up to 30s for normal calls, or 600s if any call has active monotonic progress!
                let any_progress = inst.in_flight.values().any(|c| c.had_advancing_progress);
                let limit = if any_progress {
                    core.config.max_progress_timeout
                } else {
                    core.config.dirty_drain_normal_timeout
                };
                if marked_at.elapsed() >= limit {
                    let mut expired_fails = Vec::new();
                    let mut expired_activities = Vec::new();
                    for (_, w) in inst.internal_waiters.drain() {
                        drop(w);
                    }
                    for mut req in inst.active_discover_requests.drain(..) {
                        if let Some(tx) = req.cancel_tx.take() {
                            let _ = tx.send(());
                        }
                        if !req.cancelled {
                            expired_fails.push((req.session_id, req.stream_id, req.downstream_id));
                        }
                    }
                    for (_, slot) in inst.in_flight.drain() {
                        if !slot.cancelled {
                            if let Some(rec) = PendingActivityRecord::from_in_flight(
                                &inst.server_id,
                                &slot,
                                "timeout",
                            ) {
                                expired_activities.push(rec);
                            }
                            expired_fails.push((
                                slot.session_id,
                                slot.stream_id,
                                slot.downstream_id,
                            ));
                        }
                    }
                    let child = inst.child.take();
                    pool.draining.remove(&instance_id);
                    Some((child, expired_fails, expired_activities))
                } else {
                    None
                }
            } else {
                None
            }
        };
        if let Some((maybe_child, expired_fails, expired_activities)) = action {
            core.record_pending_activities(expired_activities);
            for (sid, stid, did) in expired_fails {
                send_jsonrpc_err(
                    &core,
                    sid,
                    stid,
                    did,
                    -32000,
                    "Server configuration invalidated; drain timed out",
                );
            }
            if let Some(child) = maybe_child {
                child.terminate_gracefully().await;
            }
            return;
        }
    }
}

pub async fn run_idle_and_timeout_loop(core: Arc<BrokerCore>) {
    let mut shutdown_rx = core.shutdown_tx.subscribe();
    let mut idle_tick = tokio::time::interval(core.config.idle_check_interval);
    idle_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut fast_tick = tokio::time::interval(Duration::from_millis(100));
    fast_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut liveness_tick = tokio::time::interval(core.config.liveness_sweep_interval);
    liveness_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut fast_tick_enabled = false;

    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            _ = idle_tick.tick() => {
                if core.is_in_post_wake_grace() {
                    continue;
                }
                // Phase 1: snapshot candidate PIDs briefly under `core.pool` lock (zero syscalls).
                let (candidates, pool_has_fast_work) = {
                    let now = Instant::now();
                    let mut pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
                    let mut cands = Vec::new();
                    for (key, inst) in pool.instances.iter_mut() {
                        if let Some(ref child) = inst.child {
                            let pid = child.pid;
                            let start_abstime = child.start_abstime;
                            let needs_rusage = inst.passes_idle_rpc_signals(now);
                            cands.push((key.clone(), pid, start_abstime, needs_rusage));
                        }
                    }
                    let has_fast = pool.instances.values().chain(pool.draining.values()).any(|i| {
                        i.state == ProxyInstanceStateDto::Warming
                            || !i.in_flight.is_empty()
                            || i.dirty_draining
                    });
                    (cands, has_fast)
                };
                if pool_has_fast_work && !fast_tick_enabled {
                    fast_tick_enabled = true;
                    fast_tick.reset_immediately();
                }

                if candidates.is_empty() {
                    continue;
                }

                // Phase 2: probe footprint + descendant rusage outside `core.pool` lock!
                let probed = tokio::task::spawn_blocking(move || {
                    candidates
                        .into_iter()
                        .map(|(key, pid, start_abstime, needs_rusage)| {
                            let probe = probe_process_tree_idle_rusage(pid, needs_rusage);
                            (key, pid, start_abstime, needs_rusage, probe)
                        })
                        .collect::<Vec<_>>()
                })
                .await
                .unwrap_or_default();

                // Phase 3: apply footprint updates & sleep confirmed-idle instances under lock.
                let mut to_sleep = Vec::new();
                {
                    let now = Instant::now();
                    let mut pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
                    let mut slept_servers = Vec::new();
                    for (key, pid, start_abstime, needs_rusage, probe) in probed {
                        let Some(inst) = pool.instances.get_mut(&key) else {
                            continue;
                        };
                        let same_child = inst
                            .child
                            .as_ref()
                            .is_some_and(|c| c.pid == pid && c.start_abstime == start_abstime);
                        if !same_child {
                            continue;
                        }
                        if let Some(bytes) = probe.footprint_bytes {
                            let mb = bytes.saturating_add(524_288) / 1_048_576;
                            inst.last_phys_footprint_mb = mb;
                            inst.peak_saved_mb = inst.peak_saved_mb.max(mb);
                        }
                        if needs_rusage && inst.evaluate_idle_rusage_samples(now, &probe.samples) {
                            inst.state = ProxyInstanceStateDto::Sleeping;
                            inst.upstream_init = None;
                            inst.rusage_prev.clear();
                            inst.idle_since = None;
                            inst.internal_waiters.clear();
                            if let Some(child) = inst.child.take() {
                                to_sleep.push(child);
                            }
                            slept_servers.push(inst.server_id.clone());
                        }
                    }
                    for sid in slept_servers {
                        let still_active_or_busy = pool.instances.values().any(|i| {
                            i.server_id == sid
                                && (i.state != ProxyInstanceStateDto::Sleeping
                                    || i.has_pending_work())
                        }) || pool
                            .draining
                            .values()
                            .any(|i| i.server_id == sid && i.has_pending_work());
                        if !still_active_or_busy {
                            pool.server_locks.remove(&sid);
                        }
                    }
                }
                for child in to_sleep {
                    tokio::spawn(async move {
                        child.terminate_gracefully().await;
                    });
                }
            }
            _ = liveness_tick.tick() => {
                let snapshot: Vec<(Uuid, u32, u64, PeerAuditToken, bool)> = {
                    let sessions = core.sessions.lock().unwrap_or_else(|e| e.into_inner());
                    sessions
                        .iter()
                        .map(|(&sid, s)| {
                            (sid, s.stub_pid, s.stub_start_abstime, s.audit_token, s.strict_peer_auth)
                        })
                        .collect()
                };
                if !snapshot.is_empty() {
                    let dead_sids = tokio::task::spawn_blocking(move || {
                        let mut dead = Vec::new();
                        for (sid, pid, start_abs, token, strict) in snapshot {
                            let alive = is_pid_alive_non_zombie(pid)
                                && (start_abs == 0
                                    || read_proc_start_abstime(pid) == Some(start_abs))
                                && (!strict
                                    || verify_peer_audit_token_strict(token, "cli", true).is_ok());
                            if !alive {
                                dead.push(sid);
                            }
                        }
                        dead
                    })
                    .await
                    .unwrap_or_default();

                    for dead_sid in dead_sids {
                        core.unregister_session(dead_sid);
                    }
                }
            }
            _ = core.fast_tick_wake.notified(), if !fast_tick_enabled => {
                fast_tick_enabled = true;
                fast_tick.reset_immediately();
            }
            _ = fast_tick.tick(), if fast_tick_enabled => {
                let mut progress_msgs = Vec::new();
                let mut timeout_replies = Vec::new();
                let mut timeout_activities = Vec::new();
                let mut forward_cancels = Vec::new();
                let mut hard_kill_children = Vec::new();
                {
                    let now = Instant::now();
                    let mut pool = core.pool.lock().unwrap_or_else(|e| e.into_inner());
                    let PoolState { instances, draining, .. } = &mut *pool;
                    for inst in instances.values_mut().chain(draining.values_mut()) {
                        // 1. `NEW-05`: 60s hard upstream spawn/init ceiling vs 25s per-client wait timeout!
                        if inst.state == ProxyInstanceStateDto::Warming {
                            let hit_hard_ceiling = inst.warming_started_at.is_some_and(|t| {
                                now.duration_since(t) >= core.config.upstream_init_hard_timeout
                            });
                            if hit_hard_ceiling {
                                inst.state = ProxyInstanceStateDto::Sleeping;
                                inst.dirty_draining = true;
                                inst.warming_started_at = None;
                                inst.upstream_init = None;
                                if let Some(child) = inst.child.take() {
                                    hard_kill_children.push(child);
                                }
                                for (_, w) in inst.internal_waiters.drain() {
                                    drop(w);
                                }
                                for mut req in inst.active_discover_requests.drain(..) {
                                    if let Some(tx) = req.cancel_tx.take() {
                                        let _ = tx.send(());
                                    }
                                    if !req.cancelled {
                                        timeout_replies.push((
                                            req.session_id,
                                            req.stream_id,
                                            req.downstream_id,
                                            -32000,
                                            "MCP server failed to initialize within 60s hard ceiling",
                                        ));
                                    }
                                }
                                for w in inst.warming_waiters.drain(..) {
                                    if let Some(rec) = PendingActivityRecord::from_queued(
                                        &inst.server_id,
                                        &w,
                                        "timeout",
                                    ) {
                                        timeout_activities.push(rec);
                                    }
                                    timeout_replies.push((
                                        w.session_id,
                                        w.stream_id,
                                        w.downstream_id,
                                        -32000,
                                        "MCP server failed to initialize within 60s hard ceiling",
                                    ));
                                }
                            } else {
                                // Per-client 25s wait timeout: cancels ONLY timed-out clients without
                                // killing the warming upstream or clearing `warming_started_at`!
                                let mut remaining = Vec::with_capacity(inst.warming_waiters.len());
                                for mut w in inst.warming_waiters.drain(..) {
                                    if now.duration_since(w.queued_at)
                                        >= core.config.client_wake_wait_timeout
                                    {
                                        if let Some(rec) = PendingActivityRecord::from_queued(
                                            &inst.server_id,
                                            &w,
                                            "timeout",
                                        ) {
                                            timeout_activities.push(rec);
                                        }
                                        timeout_replies.push((
                                            w.session_id,
                                            w.stream_id,
                                            w.downstream_id,
                                            -32001,
                                            "MCP server warming in background; client wait timed out after 25s",
                                        ));
                                    } else {
                                        if let Some(ref tok) = w.progress_token {
                                            if now.duration_since(w.last_wake_progress_at)
                                                >= Duration::from_secs(5)
                                            {
                                                w.last_wake_progress_at = now;
                                                w.wake_progress_step += 1;
                                                progress_msgs.push((
                                                    w.session_id,
                                                    w.stream_id,
                                                    json!({
                                                        "jsonrpc": "2.0",
                                                        "method": "notifications/progress",
                                                        "params": {
                                                            "progressToken": tok,
                                                            "progress": w.wake_progress_step,
                                                            "message": "Waking MCP server..."
                                                        }
                                                    }),
                                                ));
                                            }
                                        }
                                        remaining.push(w);
                                    }
                                }
                                inst.warming_waiters = remaining;
                            }
                        }

                        // 2. In-flight call deadline timeouts (120s base, extended up to 600s on RH3 progress)
                        let expired_ids: Vec<u64> = inst
                            .in_flight
                            .iter()
                            .filter(|(_, c)| now >= c.deadline)
                            .map(|(&id, _)| id)
                            .collect();
                        for up_id in expired_ids {
                            if let Some(slot) = inst.in_flight.remove(&up_id) {
                                if let Some(tok) = slot.upstream_progress_token.clone() {
                                    inst.progress_token_to_up_id.remove(&tok);
                                }
                                if !slot.cancelled {
                                    if let Some(rec) = PendingActivityRecord::from_in_flight(
                                        &inst.server_id,
                                        &slot,
                                        "timeout",
                                    ) {
                                        timeout_activities.push(rec);
                                    }
                                    timeout_replies.push((
                                        slot.session_id,
                                        slot.stream_id,
                                        slot.downstream_id,
                                        -32001,
                                        "MCP call timed out",
                                    ));
                                }
                                if let Some(ref child) = inst.child {
                                    forward_cancels.push((child.stdin_tx.clone(), up_id));
                                }
                            }
                        }
                    }

                    // Clean out any `dirty_draining` instance from `instances` that hit the 60s hard ceiling.
                    pool.instances.retain(|_, inst| !inst.dirty_draining);
                    fast_tick_enabled = pool
                        .instances
                        .values()
                        .chain(pool.draining.values())
                        .any(|inst| {
                            inst.state == ProxyInstanceStateDto::Warming
                                || !inst.in_flight.is_empty()
                                || inst.dirty_draining
                        });
                }

                core.record_pending_activities(timeout_activities);
                for child in hard_kill_children {
                    kill_pgid_and_descendants(child.pid);
                    tokio::spawn(async move {
                        child.terminate_gracefully().await;
                    });
                }
                for (sid, stid, val) in progress_msgs {
                    core.send_jsonrpc_to_session(sid, stid, &val);
                }
                for (sid, stid, did, code, msg) in timeout_replies {
                    send_jsonrpc_err(&core, sid, stid, did, code, msg);
                }
                for (tx, up_id) in forward_cancels {
                    let _ = tx.send(
                        json!({
                            "jsonrpc": "2.0",
                            "method": "notifications/cancelled",
                            "params": { "requestId": up_id, "reason": "timeout" }
                        })
                        .to_string(),
                    );
                }
            }
        }
    }
}

fn intersect_extension_values(a: &Value, b: &Value) -> Option<Value> {
    match (a, b) {
        (Value::Object(ma), Value::Object(mb)) => {
            let mut merged = serde_json::Map::new();
            for (k, va) in ma {
                if let Some(vb) = mb.get(k) {
                    if let Some(v) = intersect_extension_values(va, vb) {
                        merged.insert(k.clone(), v);
                    }
                }
            }
            Some(Value::Object(merged))
        }
        (Value::Array(aa), Value::Array(ab)) => {
            let common: Vec<Value> = aa.iter().filter(|v| ab.contains(v)).cloned().collect();
            Some(Value::Array(common))
        }
        (va, vb) if va == vb => Some(va.clone()),
        _ => None,
    }
}

fn intersect_client_capabilities(core: &BrokerCore, session_ids: &[Uuid]) -> Value {
    let sessions = core.sessions.lock().unwrap_or_else(|e| e.into_inner());
    let mut caps = serde_json::Map::new();
    let mut all_have_roots = !session_ids.is_empty();
    let mut all_have_sampling = !session_ids.is_empty();
    let mut all_have_elicitation = !session_ids.is_empty();
    let mut common_extensions: Option<serde_json::Map<String, Value>> = None;
    let mut extensions_broken = false;

    for sid in session_ids {
        if let Some(s) = sessions.get(sid) {
            if s.info.capabilities.get("roots").is_none_or(|v| v.is_null()) {
                all_have_roots = false;
            }
            if s.info
                .capabilities
                .get("sampling")
                .is_none_or(|v| v.is_null())
            {
                all_have_sampling = false;
            }
            if s.info
                .capabilities
                .get("elicitation")
                .is_none_or(|v| v.is_null())
            {
                all_have_elicitation = false;
            }
            if !extensions_broken {
                if let Some(ext_obj) = s
                    .info
                    .capabilities
                    .get("extensions")
                    .and_then(|v| v.as_object())
                {
                    match &mut common_extensions {
                        None => {
                            common_extensions = Some(ext_obj.clone());
                        }
                        Some(acc) => {
                            let mut next = serde_json::Map::new();
                            for (k, va) in acc.iter() {
                                if let Some(vb) = ext_obj.get(k) {
                                    if let Some(merged) = intersect_extension_values(va, vb) {
                                        next.insert(k.clone(), merged);
                                    }
                                }
                            }
                            *acc = next;
                        }
                    }
                } else {
                    common_extensions = None;
                    extensions_broken = true;
                }
            }
        }
    }
    if all_have_roots {
        caps.insert("roots".to_string(), json!({}));
    }
    if all_have_sampling {
        caps.insert("sampling".to_string(), json!({}));
    }
    if all_have_elicitation {
        caps.insert("elicitation".to_string(), json!({}));
    }
    if let Some(ext) = common_extensions {
        if !ext.is_empty() {
            caps.insert("extensions".to_string(), Value::Object(ext));
        }
    }
    Value::Object(caps)
}

fn build_tool_disabled_err_json(id: Value, server_id: &str, tool_name: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": -32602,
            "message": format!("Tool '{tool_name}' is disabled by MCP Pulse policy"),
            "data": {
                "code": "ERR_TOOL_DISABLED",
                "server_id": server_id,
                "tool": tool_name
            }
        }
    })
}

fn send_tool_disabled_err(
    core: &BrokerCore,
    session_id: Uuid,
    stream_id: u32,
    id: Value,
    server_id: &str,
    tool_name: &str,
) {
    let payload = build_tool_disabled_err_json(id, server_id, tool_name);
    core.send_jsonrpc_to_session(session_id, stream_id, &payload);
}

fn build_tool_drift_blocked_err_json(id: Value, server_id: &str, tool_name: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": -32602,
            "message": format!("Tool '{tool_name}' is blocked pending MCP Pulse tool-drift review"),
            "data": {
                "code": "ERR_TOOL_DRIFT_BLOCKED",
                "server_id": server_id,
                "tool": tool_name
            }
        }
    })
}

fn send_tool_drift_blocked_err(
    core: &BrokerCore,
    session_id: Uuid,
    stream_id: u32,
    id: Value,
    server_id: &str,
    tool_name: &str,
) {
    let payload = build_tool_drift_blocked_err_json(id, server_id, tool_name);
    core.send_jsonrpc_to_session(session_id, stream_id, &payload);
}

fn send_jsonrpc_err(
    core: &BrokerCore,
    session_id: Uuid,
    stream_id: u32,
    id: Value,
    code: i64,
    message: &str,
) {
    core.send_jsonrpc_to_session(
        session_id,
        stream_id,
        &json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": code, "message": message }
        }),
    );
}

fn send_server_locked_err(
    core: &BrokerCore,
    session_id: Uuid,
    stream_id: u32,
    id: Value,
    server_id: &str,
    owner_host: &str,
    owner_pid: u32,
) {
    core.send_jsonrpc_to_session(
        session_id,
        stream_id,
        &json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": -32001,
                "message": "Server is currently locked by another AI client",
                "data": {
                    "code": "ERR_SERVER_IN_USE",
                    "server_id": server_id,
                    "owner_host": owner_host,
                    "owner_pid": owner_pid,
                    "retry_hint": "Wait until the active session is idle for 60s, or click Release Lock in MCP Pulse."
                }
            }
        }),
    );
}

fn send_session_displaced_err(
    core: &BrokerCore,
    session_id: Uuid,
    stream_id: u32,
    id: Value,
    server_id: &str,
    reason: &str,
) {
    core.send_jsonrpc_to_session(
        session_id,
        stream_id,
        &json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": -32002,
                "message": "Your session lock was released or transferred",
                "data": {
                    "code": "ERR_SESSION_DISPLACED",
                    "server_id": server_id,
                    "reason": reason,
                    "retry_hint": "Retry this call to re-acquire exclusive access."
                }
            }
        }),
    );
}

fn now_epoch_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

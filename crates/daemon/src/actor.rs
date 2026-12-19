use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use chrono::NaiveDate;
use mcp_pulse_core::config::flag_verifier::{
    current_mach_abstime, FlagVerifier, LiveMcpObservation,
};
use mcp_pulse_core::config::jsonc_adapter::{
    patch_jsonc_file_server_env_key_preserving_comments, patch_jsonc_raw_server_node_env_key,
};
use mcp_pulse_core::config::manifest_cache::read_manifest_validated;
use mcp_pulse_core::config::stash::{Plaintext0600Stash, StashCodec};
use mcp_pulse_core::config::wal::{ConfigPatchOutcome, RecoveryOutcome, TxOutcome, WalEngine};
use mcp_pulse_core::config::wrap::{
    check_kill_switch_file, resolve_server_id_collision_free, scan_dangling_proxy_entries,
    wrap_denylist_reason, RemoteSyncLinkOutcome, RemoteUnsyncOutcome, SyncConflictInfo,
    SyncLinkOutcome, UnsyncOutcome, UnwrapOutcome, WrapEngine, WrapOutcome,
};
use mcp_pulse_core::config::{
    adapter_for, detect_project_level_configs, discover_client_configs,
    list_claude_code_project_servers_from_str, parse_original_env_json_pairs,
    project_hint_client_for_kind, resolve_opencode_target, sanitize_remote_url_display,
    wrap_block_reason_message, ClaudeProjectServer, ClientId, DisableStrategy, LiveMcpHint,
    ParsedServer, ProjectLevelConfigHint, RemoteTransportSubtype, TransportKind,
};
use mcp_pulse_core::fs_sync::atomic_write_0600;
use mcp_pulse_core::macos::bundle::{identify_bundled_ai_host, resolve_bundle_executable};
use mcp_pulse_core::macos::code_sign::{
    clock_uptime_raw_secs, read_boot_session_uuid, read_proc_start_abstime,
    STRICT_PEER_AUTH_COMPILE_TIME,
};
use mcp_pulse_core::macos::fd_probe::{
    check_stdin_pipe_peer_closed, probe_capabilities, probe_process_fds,
    tree_has_established_non_loopback_tcp, FdProbeCapabilities, FdSummary, StdinPipeState,
};
use mcp_pulse_core::macos::foreground::{query_frontmost_foreground_app, ForegroundResult};
use mcp_pulse_core::macos::keychain::parse_keychain_uri;
use mcp_pulse_core::macos::port_probe::ListeningPortScanResult;
use mcp_pulse_core::macos::proc_collect::{
    collect_all_processes, collect_descendants_via_proc_listchildpids,
    collect_process_identity_with_meta, collect_tree_rusage_totals, hash_args,
    read_process_footprint_bytes, verify_pid_identity, ProcessIdentity, RawProcess,
    TreeRusageTotals,
};
use mcp_pulse_core::macos::spawn::{spawn_clean, CleanSpawnSpec, CleanStdio};
use mcp_pulse_core::macos::sys_memory::{read_system_memory, MemoryPressure, SystemMemory};
use mcp_pulse_core::model::catalog_vi::{describe_server, describe_server_en};
use mcp_pulse_core::model::classifier::{
    classify_safety_class, classify_snapshot_with_options, extract_outermost_app_bundle,
    match_host_signature, score_process_to_config_with_lineage, CorrelationConfigCandidate,
    CorrelationStatus, ProcessCorrelationInput, SafetyClass,
};
use mcp_pulse_core::model::fingerprint::{
    compute_fingerprint_precanonical, load_or_create_salt, CwdState,
};
use mcp_pulse_core::model::orphan::{
    evaluate_orphan_with_provenance, ActivitySample, LineageTracker, OrphanObservationTracker,
    OrphanVerdict, ProvenanceOrphanInput, UnmanagedIdleSampleInput, UnmanagedIdleTracker,
    UnmanagedIdleVerdict,
};
use mcp_pulse_core::model::token_tax::{estimate_manifest_tokens, grade_client_tokens};
use mcp_pulse_core::model::tool_guard::{
    compute_tool_definition_hash, compute_tool_set_hashes, sanitize_tool_description_display,
    scan_tools_poisoning,
};
use mcp_pulse_core::model::{
    ClassifiedSnapshot, ClassifyOptions, ConfiguredServer, McpStatus, McpTransport,
};
use mcp_pulse_core::paths::AppPaths;
use mcp_pulse_core::policy::circuit_breaker::{BreakerState, CircuitBreaker};
use mcp_pulse_core::policy::denylist::{CallerKind, KillTarget, PolicyEngine, TargetProtection};
use mcp_pulse_core::policy::killer::{bytes_to_mb_round, execute_leaf_first_kill, KillReport};
use mcp_pulse_core::policy::opencode_sleep::{
    execute_opencode_sleep, OpenCodeSleepConfig, OpenCodeSleepDecision, OpenCodeSleepGuard,
    SleepReport,
};
use mcp_pulse_core::policy::path_probe::{
    build_deterministic_macos_path, probe_interactive_posix_shell_path,
    resolve_executable_and_interpreter, validate_path_entries,
};
use mcp_pulse_core::policy::port_policy::{ManagedMcpRegistryState, PortPolicyContext};
use mcp_pulse_core::policy::profiles::{
    ProfileStore, UserProfileConfig, UserProfileEntry, UserProfileStore,
};
use mcp_pulse_core::storage::audit_log::{AuditAction, AuditEntry, AuditLog};
use mcp_pulse_core::storage::hmac::HmacKey;
use mcp_pulse_core::storage::state_db::{
    compute_canonical_logical_db_sha256, compute_manifest_row_hmac, AutoWrapDecisionRecord,
    AutoWrapPolicyRecord, IdempotencyLookup, OrphanObservationRecord, PendingUnwrapRestartRecord,
    RemoteSyncedLinkRecord, ReviewQueueRecord, ServerManifestRecord, StateDb, SyncedLinkRecord,
    ToolCallActivityRecord, ToolPinRecord, WrappedServerRecord,
};
use mcp_pulse_core::CoreError;
use mcp_pulse_ipc::broker_protocol::{
    BrokerControlCommand, BrokerControlReply, BrokerPoolStatsDto, BrokerReport,
    ProxyInstanceStateDto, SharedPoolEntryDto,
};
use mcp_pulse_ipc::errors::{ApiError, ConflictDetail, ErrorCode};
use mcp_pulse_ipc::framing::MAX_FRAME_SIZE;
use mcp_pulse_ipc::protocol::{
    canonical_activity_tool_key, is_valid_tool_call_outcome, AppChildProcDto, AppGroupDto,
    ApplyProfileResult, AuditRecordDto, AutoReapConfigDto, CleanPlanDto, ClientTokenTaxDto,
    Command, CompactAppItem, CompactMcpItem, CompactStatus, DaemonEvent, FullSnapshotDto,
    HandshakeReply, KillJobAccepted, KillJobResult, KillJobState, McpEntryDto, McpStatusDto,
    MemoryPressureDto, OpenCodeAutoSleepConfigDto, PathSnapshotDto, PendingClientRestartDto,
    PendingUnwrapRestartDto, PortOwnerRef, ProfileDto, RequestEnvelope, ResponseEnvelope,
    ResponsePayload, ServerCallSummaryDto, ServerToolInfoDto, ServerToolsResponseDto,
    SyncServerResult, SyncedLinkDto, SystemMemoryDto, ToolCallMetaDto, ToolCallStatsResponseDto,
    ToolDriftDetailDto, ToolPolicyEntryDto, UiConfirmNonceDto, WrapAllSafeCandidateDto,
    WrapAllSafeFailureDto, WrapAllSafeResult, IPC_PROTOCOL_MAJOR, IPC_PROTOCOL_MINOR,
    MAX_ACTIVITY_TOOL_KEY_CHARS, MAX_TOOL_DESCRIPTION_CHARS, TOOL_DRIFT_APPROVAL_MIN_IPC_MINOR,
};
use secrecy::{ExposeSecret, SecretString};
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::sync::{broadcast, mpsc, oneshot, Semaphore};
use toml_edit::{value, Array, DocumentMut, Item, Table};
use uuid::Uuid;

use std::fs::File;

use crate::broker_supervisor::{resolve_binary_for_daemon, BrokerSupervisorHandle};
use crate::engine_v2_3::*;
use crate::ports_manager::{
    build_base_port_policy_context, LivePortPolicyState, PeerQuotaKey, PortKillTestHooks,
    PortKillWorkerOutcome, PortsManager,
};
use crate::reaper::{evaluate_reap_candidates, submit_reap_candidates, ReapReason};
use crate::remote_probe::probe_remote_endpoint;
use crate::watcher::{ExternalConfigChange, RecentWrites};
use mcp_pulse_core::config::wal::RecoveryReport;

pub const CONTROL_CHANNEL_CAP: usize = 256;
pub const HEARTBEAT_CHANNEL_CAP: usize = 16;
pub const KILL_CONCURRENCY_LIMIT: usize = 8;
const ORPHAN_OBSERVATION_PERSIST_INTERVAL_SECS: u64 = 45;
const KILL_SWITCH_RETRY_INITIAL_BACKOFF: Duration = Duration::from_millis(250);
const KILL_SWITCH_RETRY_MAX_BACKOFF: Duration = Duration::from_secs(10);
const MAX_DRIFT_REVIEW_RECOVERY_KEYS: usize = 512;

#[derive(Debug, Clone)]
struct PendingDriftReviewDecision {
    instance_key: String,
    expected_rowid: i64,
    server_id: String,
    approve: bool,
    expected_config_hmac: String,
    saved_pin_updated_at: Option<u64>,
    client_slug: String,
    server_name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PersistedOrphanState {
    last_seen_uptime_secs: u64,
    known_host_pid: u32,
    known_host_start_abstime: u64,
}

fn should_persist_orphan_observation(
    prev: Option<PersistedOrphanState>,
    rec: &OrphanObservationRecord,
) -> bool {
    match prev {
        None => true,
        Some(prev) => {
            prev.known_host_pid != rec.known_host_pid
                || prev.known_host_start_abstime != rec.known_host_start_abstime
                || rec
                    .last_seen_uptime_secs
                    .saturating_sub(prev.last_seen_uptime_secs)
                    >= ORPHAN_OBSERVATION_PERSIST_INTERVAL_SECS
        }
    }
}

#[allow(clippy::result_large_err)]
fn validate_sync_target_path(target_path: &Path) -> Result<(), ApiError> {
    match fs::symlink_metadata(target_path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            fs::canonicalize(target_path).map_err(|e| {
                map_wrap_err(CoreError::Io(std::io::Error::new(
                    e.kind(),
                    format!(
                        "failed to resolve symlink target for {}: {e}",
                        target_path.display()
                    ),
                )))
            })?;
            Ok(())
        }
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(map_wrap_err(CoreError::Io(e))),
    }
}

#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub home: PathBuf,
    pub expected_ui_bundle_id: String,
    pub strict_peer_auth: bool,
    pub allowed_cli_exes: Vec<PathBuf>,
    pub telemetry_interval: Duration,
    pub ui_disconnect_grace: Duration,
    pub heartbeat_silence_timeout: Duration,
    pub tx_watchdog_timeout: Duration,
    #[doc(hidden)]
    pub test_tx_delay: Option<Duration>,
    #[doc(hidden)]
    pub test_tx_ignore_cancel: bool,
    #[doc(hidden)]
    pub test_sync_per_target_delay: Option<Duration>,
    #[doc(hidden)]
    pub test_disable_native_foreground: bool,
    #[doc(hidden)]
    pub test_disable_telemetry: bool,
    #[doc(hidden)]
    pub test_native_foreground_override: Option<ForegroundResult>,
    #[doc(hidden)]
    pub test_auto_wrap_debounce: Duration,
    #[doc(hidden)]
    pub port_kill_test_hooks: Option<Arc<PortKillTestHooks>>,
    pub enable_watcher: bool,
    pub enable_broker: bool,
    pub broker_bin: Option<PathBuf>,
    pub proxy_bin: Option<PathBuf>,
}

impl DaemonConfig {
    pub fn for_home(home: impl Into<PathBuf>) -> Self {
        Self {
            home: home.into(),
            expected_ui_bundle_id: "dev.mcppulse.app".to_string(),
            strict_peer_auth: true,
            allowed_cli_exes: Vec::new(),
            telemetry_interval: Duration::from_secs(2),
            ui_disconnect_grace: Duration::from_secs(15),
            heartbeat_silence_timeout: Duration::from_secs(20),
            tx_watchdog_timeout: Duration::from_secs(30),
            test_tx_delay: None,
            test_tx_ignore_cancel: false,
            test_sync_per_target_delay: None,
            test_disable_native_foreground: false,
            test_disable_telemetry: false,
            test_native_foreground_override: None,
            test_auto_wrap_debounce: Duration::from_secs(10),
            port_kill_test_hooks: None,
            enable_watcher: true,
            enable_broker: true,
            broker_bin: None,
            proxy_bin: None,
        }
    }

    pub fn is_strict_peer_auth(&self) -> bool {
        #[cfg(feature = "release-codesign")]
        {
            true
        }
        #[cfg(not(feature = "release-codesign"))]
        {
            STRICT_PEER_AUTH_COMPILE_TIME || self.strict_peer_auth
        }
    }

    pub fn effective_allowed_cli_exes(&self) -> Vec<PathBuf> {
        let mut out = self.allowed_cli_exes.clone();
        if let Some(ref pb) = self.proxy_bin {
            out.push(pb.clone());
        }
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                out.push(dir.join("mcp-pulse"));
            }
        }
        out.push(self.home.join(".local/bin/mcp-pulse"));
        out.push(PathBuf::from(
            "/Applications/MCPPulse.app/Contents/Helpers/mcp-pulse",
        ));
        out.push(
            self.home
                .join("Applications/MCPPulse.app/Contents/Helpers/mcp-pulse"),
        );
        out
    }
}

#[derive(Debug, Clone)]
pub struct PeerContext {
    pub caller: CallerKind,
    pub peer_pid: u32,
    pub peer_exe: Option<String>,
    pub is_ui: bool,
    pub caller_kind: String,
    pub peer_uid: u32,
    pub peer_start_abstime: u64,
    pub peer_exe_dev: u64,
    pub peer_exe_ino: u64,
    pub negotiated_major: u16,
    pub negotiated_minor: u16,
}

impl PeerContext {
    pub fn with_test_defaults(
        caller: CallerKind,
        peer_pid: u32,
        peer_exe: Option<String>,
        is_ui: bool,
        caller_kind: impl Into<String>,
    ) -> Self {
        Self {
            caller,
            peer_pid,
            peer_exe,
            is_ui,
            caller_kind: caller_kind.into(),
            peer_uid: unsafe { libc::geteuid() },
            peer_start_abstime: 0,
            peer_exe_dev: 0,
            peer_exe_ino: 0,
            negotiated_major: IPC_PROTOCOL_MAJOR,
            negotiated_minor: IPC_PROTOCOL_MINOR,
        }
    }
}

#[allow(clippy::large_enum_variant)]
pub enum ActorReply {
    Immediate(ResponseEnvelope),
    Coalesced {
        request_id: Uuid,
        rx: broadcast::Receiver<ResponsePayload>,
    },
}

pub struct ControlEnvelope {
    pub request: RequestEnvelope,
    pub peer: PeerContext,
    pub reap_reason: Option<ReapReason>,
    pub reply_tx: Option<oneshot::Sender<ActorReply>>,
}

pub struct HeartbeatEnvelope {
    pub request: RequestEnvelope,
    pub reply_tx: oneshot::Sender<ResponseEnvelope>,
}

#[derive(Debug, Clone)]
pub struct IdemBinding {
    pub(crate) caller_identity: String,
    pub(crate) caller_kind: String,
    pub(crate) command_name: String,
    pub(crate) payload_sha256: String,
    pub(crate) summary_json: String,
}

fn normalize_audit_caller_kind(raw: &str) -> &str {
    if raw == "ui" || raw.starts_with("ui:") {
        "ui"
    } else if raw == "auto_wrap" {
        "auto_wrap"
    } else if raw == "auto_reaper" {
        "auto_reaper"
    } else if raw == "broker" {
        "broker"
    } else {
        "cli"
    }
}

pub enum InternalMsg {
    TelemetryCollected(TelemetrySample),
    KillFinished {
        job_id: Uuid,
        pid: u32,
        start_abstime: u64,
        server_key: Option<String>,
        caller_exe: String,
        reap_reason: Option<ReapReason>,
        report: KillReport,
    },
    WalFinished {
        tx_id: String,
        result: WalWorkResult,
    },
    WalWorkerExited {
        tx_id: String,
    },
    ProxyControlFinished {
        idempotency_key: Option<String>,
        idem_binding: Option<IdemBinding>,
        request_id: Uuid,
        reply_tx: Option<oneshot::Sender<ActorReply>>,
        coalesce_tx: Option<broadcast::Sender<ResponsePayload>>,
        payload: ResponsePayload,
        stats_update: Option<BrokerPoolStatsDto>,
        break_lock_audit: Option<String>,
    },
    GovernanceReloadFinished {
        idempotency_key: Option<String>,
        idem_binding: Option<IdemBinding>,
        request_id: Uuid,
        reply_tx: Option<oneshot::Sender<ActorReply>>,
        coalesce_tx: Option<broadcast::Sender<ResponsePayload>>,
        kind: GovernanceReloadKind,
        broker_result: Result<Option<u64>, String>,
    },
    AutoPinReloadFinished {
        server_id: String,
        requested_rev: u64,
        broker_acked: bool,
        confirmed_version: Option<u64>,
    },
    PathSnapshotRefreshed {
        dto: PathSnapshotDto,
    },
    OpenCodeSleepFinished {
        report: SleepReport,
        time_wait_sockets: usize,
    },
    AttachBrokerSupervisor(BrokerSupervisorHandle),
    DisableV2Detected,
    DisableV2Cleared,
    BrokerReportReceived(BrokerReport),
    BrokerStatsUpdated {
        alive: bool,
        pid: Option<u32>,
        stats: Option<BrokerPoolStatsDto>,
    },
    ExternalConfigChanged(ExternalConfigChange),
    UiEventConnected,
    UiEventDisconnected,
    UiPeerRegistered {
        pid: u32,
        start_abstime: u64,
    },
    UiPeerUnregistered {
        pid: u32,
        start_abstime: u64,
    },
    ListDevPortsCompleted {
        quota_key: PeerQuotaKey,
        is_ui: bool,
        include_all: bool,
        policy_ctx: PortPolicyContext,
        scan_res: Result<(u64, Arc<ListeningPortScanResult>), Box<ApiError>>,
        request_id: Uuid,
        reply_tx: Option<oneshot::Sender<ActorReply>>,
    },
    PrepareDryRunScanCompleted {
        quota_key: PeerQuotaKey,
        is_ui: bool,
        port: u16,
        target_owners: Vec<PortOwnerRef>,
        immediate_kill: bool,
        expect_risk_digest: Option<String>,
        policy_ctx: PortPolicyContext,
        scan_res: Result<(u64, Arc<ListeningPortScanResult>), Box<ApiError>>,
        request_id: Uuid,
        reply_tx: Option<oneshot::Sender<ActorReply>>,
    },
    PrepareWithSnapshotCompleted {
        quota_key: PeerQuotaKey,
        is_ui: bool,
        idempotency_key: Option<String>,
        raw_scan: Arc<ListeningPortScanResult>,
        port: u16,
        target_owners: Vec<PortOwnerRef>,
        immediate_kill: bool,
        dry_run: bool,
        expect_risk_digest: Option<String>,
        policy_ctx: Result<PortPolicyContext, Box<ApiError>>,
        request_id: Uuid,
        reply_tx: Option<oneshot::Sender<ActorReply>>,
    },
    PortKillWorkerFinished {
        execution_id: Uuid,
        key: String,
        outcome: PortKillWorkerOutcome,
        reply_tx: Option<oneshot::Sender<ActorReply>>,
        request_id: Uuid,
    },
    QueryAutoIdlePaused(oneshot::Sender<bool>),
}

pub enum WalWorkResult {
    SetMcp {
        client: ClientId,
        server: String,
        enabled: bool,
        outcome: Result<TxOutcome, ApiError>,
    },
    ApplyProfile {
        profile_name: String,
        applied: Vec<(ClientId, String, bool, TxOutcome)>,
        warnings: Vec<String>,
        outcome: Result<(), ApiError>,
    },
    ApplyUserSnapshot {
        profile_name: String,
        applied_count: usize,
        toggled: Vec<(ClientId, String, bool, TxOutcome)>,
        wrapped: Vec<WrapOutcome>,
        unwrapped_ids: Vec<(ClientId, String, String, String)>,
        unsynced_targets: Vec<(ClientId, String)>,
        skipped_missing: Vec<(String, String)>,
        warnings: Vec<String>,
        outcome: Result<(), ApiError>,
    },
    WrapMcp {
        client: ClientId,
        server: String,
        outcome: Result<WrapOutcome, ApiError>,
    },
    WrapAllSafe {
        wrapped_outcomes: Vec<WrapOutcome>,
        wrapped_pairs: Vec<(String, String)>,
        skipped_pairs: Vec<(String, String)>,
        failed: Vec<WrapAllSafeFailureDto>,
        outcome: Result<(), ApiError>,
    },
    SyncServerToClients {
        source_server_id: String,
        safety_class: String,
        auto_wrapped_source: Option<WrapOutcome>,
        synced_outcomes: Vec<SyncLinkOutcome>,
        remote_synced_outcomes: Vec<RemoteSyncLinkOutcome>,
        skipped_conflicts: Vec<ConflictDetail>,
        warnings: Vec<String>,
        outcome: Result<(), ApiError>,
    },
    UnsyncServer {
        outcome: Result<UnsyncOutcome, ApiError>,
    },
    UnsyncRemoteServer {
        source_server_id: String,
        outcome: Result<RemoteUnsyncOutcome, ApiError>,
    },
    UnwrapMcp {
        client: ClientId,
        server: String,
        unsynced_targets: Vec<(ClientId, String)>,
        outcome: Result<UnwrapOutcome, ApiError>,
    },
    UnwrapAll {
        outcomes: Vec<UnwrapOutcome>,
        removed_links: usize,
        remaining_wrapped: usize,
        remaining_links: usize,
        dangling_entries: Vec<serde_json::Value>,
        errors: Vec<String>,
        outcome: Result<(), ApiError>,
    },
    KillSwitchActivate {
        outcomes: Vec<UnwrapOutcome>,
        removed_links: usize,
        remaining_wrapped: usize,
        remaining_links: usize,
        dangling_entries: Vec<serde_json::Value>,
        errors: Vec<String>,
        shutdown_broker: bool,
        outcome: Result<(), ApiError>,
    },
    BindKeychainEnv {
        client: ClientId,
        server_name: String,
        env_key: String,
        keychain_ref: String,
        config_path: PathBuf,
        caller_pid: u32,
        outcome: Result<ConfigPatchOutcome, ApiError>,
    },
}

pub enum GovernanceReloadKind {
    ToolPolicy {
        server_id: String,
    },
    ToolPinStrictBlock {
        server_id: String,
        strict_block: bool,
        drift_state: String,
        expected_pin_updated_at: u64,
    },
    ToolDriftReview {
        instance_key: String,
        server_id: String,
        approve: bool,
        expected_config_hmac: String,
        expected_rowid: i64,
        expected_pin_updated_at: Option<u64>,
        client_slug: String,
        server_name: String,
    },
    WrappedKeychainBind {
        server_id: String,
        saved_config_version: u32,
        client_slug: String,
        server_name: String,
        env_key: String,
        keychain_ref: String,
        config_path: String,
    },
}

#[derive(Debug, Clone)]
pub struct ProcessTreeProbe {
    pub tree_totals: TreeRusageTotals,
    pub child_pids: Vec<u32>,
    pub has_non_loopback_tcp: bool,
    pub stdin_pipe_state: StdinPipeState,
}

pub struct TelemetrySample {
    pub sys_mem: SystemMemory,
    pub procs: Vec<RawProcess>,
    pub fds_by_pid: HashMap<u32, FdSummary>,
    pub tree_probes: HashMap<(u32, u64), ProcessTreeProbe>,
    pub native_foreground: ForegroundResult,
    pub native_foreground_is_fresh: bool,
    pub path_cache_epoch: u64,
    pub preclassified: Option<ClassifiedSnapshot>,
    pub lineage: Option<LineageTracker>,
    pub collected_at: Instant,
}

#[derive(Clone)]
pub struct ActorHandle {
    pub control_tx: mpsc::Sender<ControlEnvelope>,
    pub heartbeat_tx: mpsc::Sender<HeartbeatEnvelope>,
    pub internal_tx: mpsc::UnboundedSender<InternalMsg>,
    pub event_tx: broadcast::Sender<DaemonEvent>,
}

#[derive(Debug, Clone)]
struct ParsedServerMeta {
    transport: TransportKind,
    wrappable: bool,
    has_env: bool,
    env_refs: Vec<String>,
    safety_class: SafetyClass,
    blocked_reason_code: Option<String>,
    wrap_blocked_reason: Option<String>,
    remote_transport: Option<RemoteTransportSubtype>,
    remote_url_display: Option<String>,
    remote_has_headers: bool,
    keychain_env_keys: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CachedManifestMetrics {
    tools_count: u32,
    disabled_tools_count: u32,
    estimated_tokens: u32,
    saved_tokens: u32,
    token_grade: String,
}

struct RawManifestParts {
    tools: Vec<serde_json::Value>,
    prompts: Vec<serde_json::Value>,
    resources: Vec<serde_json::Value>,
    instructions: Option<String>,
}

#[derive(Debug, Clone, Copy)]
#[allow(dead_code)]
struct ConnectedStubRecord {
    config_version: u64,
    stub_pid: u32,
    stub_start_abstime: u64,
}

#[derive(Default)]
struct WrapAllSafePlan {
    wrap_targets: Vec<(ClientId, String)>,
    skipped: Vec<(String, String)>,
    initial_failures: Vec<WrapAllSafeFailureDto>,
    preview_candidates: Vec<WrapAllSafeCandidateDto>,
    preview_excluded: Vec<WrapAllSafeCandidateDto>,
}

struct SyncPlan {
    source_client: ClientId,
    source_server_id: String,
    safety_class: String,
    already_wrapped: bool,
    is_remote: bool,
    targets: Vec<ClientId>,
    warnings: Vec<String>,
}

struct BlockingDoneGuard {
    in_flight: Arc<AtomicBool>,
    tx_id: String,
    internal_tx: mpsc::UnboundedSender<InternalMsg>,
}

impl BlockingDoneGuard {
    fn new(
        in_flight: Arc<AtomicBool>,
        tx_id: String,
        internal_tx: mpsc::UnboundedSender<InternalMsg>,
    ) -> Self {
        Self {
            in_flight,
            tx_id,
            internal_tx,
        }
    }
}

impl Drop for BlockingDoneGuard {
    fn drop(&mut self) {
        self.in_flight.store(false, Ordering::Release);
        let _ = self.internal_tx.send(InternalMsg::WalWorkerExited {
            tx_id: std::mem::take(&mut self.tx_id),
        });
    }
}

#[derive(Debug, Default)]
struct ActiveTxProgress {
    source_server_id: Option<String>,
    committed_links: Vec<SyncedLinkDto>,
    skipped_conflicts: Vec<ConflictDetail>,
}

struct ActiveTx {
    tx_id: String,
    started_at: Instant,
    deadline: Instant,
    handle: tokio::task::JoinHandle<()>,
    cancel_flag: Arc<AtomicBool>,
    blocking_in_flight: Arc<AtomicBool>,
    timed_out_waiting_for_worker: bool,
    late_outcome_recorded: bool,
    progress: Option<Arc<std::sync::Mutex<ActiveTxProgress>>>,
    idempotency_key: Option<String>,
    idem_binding: Option<IdemBinding>,
    request_id: Uuid,
    reply_tx: Option<oneshot::Sender<ActorReply>>,
    coalesce_tx: Option<broadcast::Sender<ResponsePayload>>,
}

const MAX_AUTO_PIN_RELOAD_ATTEMPTS: u8 = 8;

#[derive(Debug, Clone)]
struct PendingAutoPinReload {
    required_rev: u64,
    next_retry_after: Option<Instant>,
    attempts: u8,
}

struct PendingAutoWrapBatch {
    due_at: Instant,
    parse_retries: u8,
}

const BINARY_HEALTH_CACHE_TTL: Duration = Duration::from_secs(30);
const MANIFEST_METRICS_CACHE_TTL: Duration = Duration::from_secs(15);
const ACTIVITY_24H_DB_CACHE_TTL: Duration = Duration::from_secs(15);
const ACTIVITY_RING_CAP: usize = 500;
const ACTIVITY_FLUSH_THRESHOLD: usize = 100;
const ACTIVITY_FLUSH_INTERVAL: Duration = Duration::from_secs(15);
const PROJECT_HINTS_CACHE_TTL: Duration = Duration::from_secs(15);
const SNAPSHOT_HELPER_CACHE_MAX_ENTRIES: usize = 256;
const BACKGROUND_TELEMETRY_INTERVAL: Duration = Duration::from_secs(5);

type FileMetaStamp = (u64, u64, u64, i64, i64, i64, i64);
type StashedServersCache = (Instant, Option<FileMetaStamp>, Vec<(ClientId, String)>);

#[derive(Debug, Clone, Copy)]
struct PrevProcCounters {
    user_time_ns: u64,
    sys_time_ns: u64,
    disk_read_bytes: u64,
    disk_write_bytes: u64,
}

#[derive(Default)]
struct ConfigEnvFileCache {
    stamp: Option<FileMetaStamp>,
    by_server: HashMap<String, Vec<(String, String)>>,
}

struct CachedClientServers {
    path: PathBuf,
    stamp: Option<FileMetaStamp>,
    servers: Vec<ConfiguredServer>,
    parsed_meta: Vec<(String, ParsedServerMeta)>,
    claude_project_servers: Vec<ClaudeProjectServer>,
}

struct ConfiguredCache {
    all: Vec<ConfiguredServer>,
    parsed_meta: HashMap<(ClientId, String), ParsedServerMeta>,
    parsed_by_client: HashMap<ClientId, Vec<ConfiguredServer>>,
    claude_project_servers: Vec<ClaudeProjectServer>,
}

struct ManagerState {
    config: DaemonConfig,
    paths: AppPaths,
    db: StateDb,
    audit: AuditLog,
    stash: Plaintext0600Stash,
    recent_writes: RecentWrites,
    salt: [u8; 32],
    hmac_key: HmacKey,
    hmac_epoch: i64,
    policy: PolicyEngine,
    breaker: CircuitBreaker,
    profiles: ProfileStore,
    user_profiles: UserProfileStore,
    active_profile_name: String,
    flag_verifier: FlagVerifier,
    flag_pending_has_entries: bool,
    lineage: LineageTracker,
    idle_tracker: UnmanagedIdleTracker,
    latest_idle_verdicts: HashMap<(u32, u64), UnmanagedIdleVerdict>,
    orphan_tracker: OrphanObservationTracker,
    persisted_orphan_uptimes: HashMap<(u32, u64), PersistedOrphanState>,
    sleep_wake: SleepWakeTracker,
    cached_path_snapshot: PathSnapshotDto,
    pending_auto_wrap: HashMap<ClientId, PendingAutoWrapBatch>,
    #[allow(clippy::type_complexity)]
    latest_correlation_cache: HashMap<
        (u32, u64),
        (
            CorrelationStatus,
            Option<u8>,
            Option<ClientId>,
            Option<String>,
            Vec<String>,
        ),
    >,
    fd_caps: FdProbeCapabilities,
    auto_reap: AutoReapConfigDto,
    active_tx: Option<ActiveTx>,
    pending_test_tx_delay: Option<Duration>,
    pending_test_tx_ignore_cancel: bool,
    needs_manual_review: Option<(String, String)>,
    pending_committed_journal_reconcile: bool,
    in_flight_tool_pin_reloads: HashSet<String>,
    pending_auto_pin_reloads: HashMap<String, PendingAutoPinReload>,
    auto_pin_reloads_in_flight: HashSet<String>,
    in_flight_tool_policy_reloads: HashSet<String>,
    pending_drift_review_decisions: HashMap<String, PendingDriftReviewDecision>,
    drift_review_recovery_by_key: HashMap<String, PendingDriftReviewDecision>,
    in_flight_idempotency: HashMap<String, broadcast::Sender<ResponsePayload>>,
    in_flight_kills: HashSet<(u32, u64)>,
    jobs: HashMap<Uuid, KillJobResult>,
    kill_server_keys: HashMap<(u32, u64), String>,
    kill_semaphore: Arc<Semaphore>,
    seq: u64,
    prev_proc_counters: HashMap<(u32, u64), PrevProcCounters>,
    prev_collected_at: Option<Instant>,
    latest_raw_procs: Vec<RawProcess>,
    latest_activity: HashMap<(u32, u64), ActivitySample>,
    latest_tree_probes: HashMap<(u32, u64), ProcessTreeProbe>,
    latest_snapshot: ClassifiedSnapshot,
    latest_sys_mem: SystemMemory,
    latest_configured: Vec<ConfiguredServer>,
    latest_parsed_meta: HashMap<(ClientId, String), ParsedServerMeta>,
    last_known_servers_by_client: HashMap<ClientId, Vec<ConfiguredServer>>,
    latest_project_hints: Vec<ProjectLevelConfigHint>,
    latest_claude_project_servers: Vec<ClaudeProjectServer>,
    latest_full_dto: FullSnapshotDto,
    bundle_id_cache: HashMap<PathBuf, Option<String>>,
    config_env_cache: HashMap<ClientId, ConfigEnvFileCache>,
    parsed_client_configs_cache: HashMap<ClientId, CachedClientServers>,
    stashed_servers_cache: Option<StashedServersCache>,
    project_hints_cache: Option<(Instant, Vec<String>, Vec<ProjectLevelConfigHint>)>,
    binary_health_cache: HashMap<(String, String, Option<String>), (Instant, String)>,
    manifest_metrics_cache: HashMap<String, (Instant, Option<CachedManifestMetrics>)>,
    activity_ring: VecDeque<ToolCallMetaDto>,
    pending_activity_flush: Vec<ToolCallMetaDto>,
    #[allow(clippy::type_complexity)]
    activity_24h_db_cache: Option<(Instant, HashMap<String, (u32, Option<u64>)>)>,
    wrapped_restart_sync_dirty: bool,
    path_cache_epoch: u64,
    last_flag_rearm_at: Option<Instant>,
    last_heartbeat_at: Option<Instant>,
    last_native_fg_at: Option<Instant>,
    last_native_fg_result: ForegroundResult,
    foreground_bundle_id: Option<String>,
    foreground_pid: Option<u32>,
    ui_event_connected_count: usize,
    ui_disconnected_since: Option<Instant>,
    foreground_state_unknown: bool,
    telemetry_in_flight: bool,
    broker_supervisor: Option<BrokerSupervisorHandle>,
    broker_alive: bool,
    broker_pid: Option<u32>,
    latest_pool_stats: BrokerPoolStatsDto,
    connected_stubs: HashMap<String, ConnectedStubRecord>,
    lazy_idle_minutes: u32,
    v2_kill_switch_active: bool,
    pending_kill_switch_unwrap: bool,
    kill_switch_retry_at: Option<Instant>,
    kill_switch_retry_backoff: Duration,
    opencode_sleep_guard: OpenCodeSleepGuard,
    opencode_sleep_in_flight: bool,
    opencode_last_dry_run_note: Option<String>,
    opencode_last_sleep_freed_mb: Option<u64>,
    opencode_last_dry_run_logged_key: Option<(u32, u64)>,
    ports_manager: PortsManager,
    live_port_policy_state: Arc<RwLock<LivePortPolicyState>>,
    connected_ui_peers: HashMap<(u32, u64), usize>,
    control_tx: mpsc::Sender<ControlEnvelope>,
    internal_tx: mpsc::UnboundedSender<InternalMsg>,
    event_tx: broadcast::Sender<DaemonEvent>,
}

pub struct ActorInit {
    pub paths: AppPaths,
    pub lock_file: File,
    pub db: StateDb,
    pub audit: AuditLog,
    pub stash: Plaintext0600Stash,
    pub recovery_report: RecoveryReport,
}

pub fn spawn_actor(
    config: DaemonConfig,
    init: ActorInit,
    recent_writes: RecentWrites,
    mut shutdown_rx: oneshot::Receiver<()>,
) -> (ActorHandle, tokio::task::JoinHandle<()>) {
    let (control_tx, mut control_rx) = mpsc::channel::<ControlEnvelope>(CONTROL_CHANNEL_CAP);
    let (heartbeat_tx, mut heartbeat_rx) =
        mpsc::channel::<HeartbeatEnvelope>(HEARTBEAT_CHANNEL_CAP);
    let (internal_tx, mut internal_rx) = mpsc::unbounded_channel::<InternalMsg>();
    let (event_tx, _) = broadcast::channel::<DaemonEvent>(256);

    let salt = load_or_create_salt(&init.paths.salt_path).unwrap_or([0u8; 32]);
    let hmac_key = HmacKey::load_or_create(&init.paths.hmac_key_path)
        .unwrap_or_else(|_| HmacKey::from_bytes(salt));
    let hmac_epoch = init
        .db
        .get_daemon_meta("hmac_key_epoch")
        .ok()
        .flatten()
        .or_else(|| init.db.get_daemon_meta("hmac_epoch").ok().flatten())
        .and_then(|s| s.trim().trim_matches('"').parse::<i64>().ok())
        .unwrap_or(1);
    let sleep_wake = SleepWakeTracker::load(&init.db);
    let mut orphan_tracker = OrphanObservationTracker::new();
    let mut persisted_orphan_uptimes = HashMap::new();
    if let Ok(rows) = init.db.list_orphan_observations() {
        for r in rows {
            persisted_orphan_uptimes.insert(
                (r.pid, r.start_abstime),
                PersistedOrphanState {
                    last_seen_uptime_secs: r.last_seen_uptime_secs,
                    known_host_pid: r.known_host_pid,
                    known_host_start_abstime: r.known_host_start_abstime,
                },
            );
            orphan_tracker.observe_process(
                r.pid,
                r.start_abstime,
                Some((r.known_host_pid, r.known_host_start_abstime)),
                &r.first_seen_boot_uuid,
                r.first_seen_uptime_secs,
            );
            let mut t = r.first_seen_uptime_secs;
            while t < r.last_seen_uptime_secs {
                t = (t + 10).min(r.last_seen_uptime_secs);
                orphan_tracker.observe_process(
                    r.pid,
                    r.start_abstime,
                    None,
                    &r.last_seen_boot_uuid,
                    t,
                );
            }
        }
    }
    let cached_path_snapshot = load_or_default_path_snapshot(&config.home, &init.db);
    let _ = persist_path_snapshot(&init.db, &cached_path_snapshot, now_epoch_secs());

    let loaded_settings = load_or_default_settings(&init.paths.settings_path);
    let auto_reap = loaded_settings.auto_reap;
    let lazy_idle_minutes = loaded_settings.lazy_idle_minutes;
    let opencode_sleep_cfg = loaded_settings.opencode_auto_sleep;
    let kill_switch_active = check_kill_switch_file(&init.paths);
    let flag_pending_has_entries = init
        .db
        .list_flag_pending()
        .map(|v| !v.is_empty())
        .unwrap_or(true);
    let mut policy = PolicyEngine::new();
    policy.set_protected_apps(auto_reap.protected_apps.iter());

    let needs_manual_review = match init.recovery_report.outcome {
        RecoveryOutcome::NeedsManualReview { tx_id, detail } => Some((tx_id, detail)),
        _ => None,
    };

    let fd_caps = probe_capabilities();
    let sys_mem = read_system_memory().unwrap_or(SystemMemory {
        total_bytes: 0,
        used_bytes: 0,
        wired_bytes: 0,
        compressed_bytes: 0,
        active_bytes: 0,
        inactive_bytes: 0,
        free_bytes: 0,
        swap_total_bytes: 0,
        swap_used_bytes: 0,
        pressure: MemoryPressure::Unknown(0),
    });

    let empty_snap = ClassifiedSnapshot {
        mcps: Vec::new(),
        ai_hosts: Vec::new(),
        user_apps: Vec::new(),
        hidden_system_count: 0,
        system_processes: Vec::new(),
    };

    let live_port_policy_state = Arc::new(RwLock::new(LivePortPolicyState::default()));

    let mut state = ManagerState {
        config: config.clone(),
        paths: init.paths,
        db: init.db,
        audit: init.audit,
        stash: init.stash,
        recent_writes,
        salt,
        hmac_key,
        hmac_epoch,
        policy,
        breaker: CircuitBreaker::new(),
        profiles: ProfileStore::defaults(),
        user_profiles: UserProfileStore::defaults(),
        active_profile_name: "all_enabled".to_string(),
        flag_verifier: FlagVerifier::new(),
        flag_pending_has_entries,
        lineage: LineageTracker::new(),
        idle_tracker: UnmanagedIdleTracker::new(),
        latest_idle_verdicts: HashMap::new(),
        orphan_tracker,
        persisted_orphan_uptimes,
        sleep_wake,
        cached_path_snapshot: cached_path_snapshot.clone(),
        pending_auto_wrap: HashMap::new(),
        latest_correlation_cache: HashMap::new(),
        fd_caps,
        auto_reap,
        active_tx: None,
        pending_test_tx_delay: config.test_tx_delay,
        pending_test_tx_ignore_cancel: config.test_tx_ignore_cancel,
        needs_manual_review,
        pending_committed_journal_reconcile: false,
        in_flight_tool_pin_reloads: HashSet::new(),
        pending_auto_pin_reloads: HashMap::new(),
        auto_pin_reloads_in_flight: HashSet::new(),
        in_flight_tool_policy_reloads: HashSet::new(),
        pending_drift_review_decisions: HashMap::new(),
        drift_review_recovery_by_key: HashMap::new(),
        in_flight_idempotency: HashMap::new(),
        in_flight_kills: HashSet::new(),
        jobs: HashMap::new(),
        kill_server_keys: HashMap::new(),
        kill_semaphore: Arc::new(Semaphore::new(KILL_CONCURRENCY_LIMIT)),
        seq: 0,
        prev_proc_counters: HashMap::new(),
        prev_collected_at: None,
        latest_raw_procs: Vec::new(),
        latest_activity: HashMap::new(),
        latest_tree_probes: HashMap::new(),
        latest_snapshot: empty_snap,
        latest_sys_mem: sys_mem,
        latest_configured: Vec::new(),
        latest_parsed_meta: HashMap::new(),
        last_known_servers_by_client: HashMap::new(),
        latest_project_hints: Vec::new(),
        latest_claude_project_servers: Vec::new(),
        latest_full_dto: FullSnapshotDto {
            seq: 0,
            timestamp_unix_ms: now_unix_ms(),
            system_memory: to_sys_mem_dto(&sys_mem),
            mcps: Vec::new(),
            apps: Vec::new(),
            profiles: Vec::new(),
            auto_reap_settings: AutoReapConfigDto {
                auto_clean_orphans: false,
                auto_idle_enabled: false,
                idle_minutes: 15,
                protected_apps: Vec::new(),
            },
            daemon_pid: std::process::id(),
            daemon_self_mb: 0,
            foreground_state_unknown: true,
            shared_pool: Vec::new(),
            opencode_auto_sleep: OpenCodeAutoSleepConfigDto {
                enabled: opencode_sleep_cfg.enabled,
                dry_run: opencode_sleep_cfg.dry_run,
                idle_minutes: opencode_sleep_cfg.idle_minutes,
                last_dry_run_note: None,
                last_sleep_freed_mb: None,
            },
            v2_kill_switch_active: kill_switch_active,
            broker_alive: false,
            lazy_idle_minutes,
            pending_restarts: Vec::new(),
            opencode_detected: false,
            daemon_version: env!("CARGO_PKG_VERSION").to_string(),
            review_queue: Vec::new(),
            auto_wrap: None,
            path_snapshot: Some(cached_path_snapshot),
            post_wake_grace_until_unix_ms: None,
            pending_unwrap_restarts: Vec::new(),
            client_token_tax: Vec::new(),
        },
        bundle_id_cache: HashMap::new(),
        config_env_cache: HashMap::new(),
        parsed_client_configs_cache: HashMap::new(),
        stashed_servers_cache: None,
        project_hints_cache: None,
        binary_health_cache: HashMap::new(),
        manifest_metrics_cache: HashMap::new(),
        activity_ring: VecDeque::new(),
        pending_activity_flush: Vec::new(),
        activity_24h_db_cache: None,
        wrapped_restart_sync_dirty: true,
        path_cache_epoch: 0,
        last_flag_rearm_at: None,
        last_heartbeat_at: None,
        last_native_fg_at: None,
        last_native_fg_result: ForegroundResult::Unknown,
        foreground_bundle_id: None,
        foreground_pid: None,
        ui_event_connected_count: 0,
        ui_disconnected_since: None,
        foreground_state_unknown: true,
        telemetry_in_flight: false,
        broker_supervisor: None,
        broker_alive: false,
        broker_pid: None,
        latest_pool_stats: BrokerPoolStatsDto::default(),
        connected_stubs: HashMap::new(),
        lazy_idle_minutes,
        v2_kill_switch_active: kill_switch_active,
        pending_kill_switch_unwrap: false,
        kill_switch_retry_at: None,
        kill_switch_retry_backoff: KILL_SWITCH_RETRY_INITIAL_BACKOFF,
        opencode_sleep_guard: OpenCodeSleepGuard::new(opencode_sleep_cfg),
        opencode_sleep_in_flight: false,
        opencode_last_dry_run_note: None,
        opencode_last_sleep_freed_mb: None,
        opencode_last_dry_run_logged_key: None,
        ports_manager: PortsManager::with_home_and_live_state(
            config.home.clone(),
            Arc::clone(&live_port_policy_state),
            config.port_kill_test_hooks.clone(),
        ),
        live_port_policy_state,
        connected_ui_peers: HashMap::new(),
        control_tx: control_tx.clone(),
        internal_tx: internal_tx.clone(),
        event_tx: event_tx.clone(),
    };

    for (sid, rev) in state.auto_heal_benign_tool_drift_reviews() {
        state.queue_auto_pin_reload(sid, rev);
    }

    // Load configured servers first so v1->v2 profile migration can expand wildcards & validate server names.
    state.reload_configured_servers();
    match UserProfileStore::load_or_init_with_migration(
        &state.paths.profiles_path,
        &state.paths.user_profiles_path,
        &state.latest_configured,
    ) {
        Ok((profiles, user_profiles, warnings)) => {
            for w in warnings {
                tracing::warn!(warning = %w, "profile v1->v2 migration warning");
            }
            state.active_profile_name = profiles.active_profile().to_string();
            state.profiles = profiles;
            state.user_profiles = user_profiles;
        }
        Err(err) => {
            tracing::warn!(error = %err, "user_profiles migration failed; falling back to defaults");
            let profiles = ProfileStore::load_or_init_defaults(&state.paths.profiles_path)
                .unwrap_or_else(|_| ProfileStore::defaults());
            let user_profiles =
                UserProfileStore::load(&state.paths.user_profiles_path).unwrap_or_default();
            state.active_profile_name = profiles.active_profile().to_string();
            state.profiles = profiles;
            state.user_profiles = user_profiles;
        }
    }

    // Initial synchronous snapshot build from configs so initial queries immediately work.
    state.refresh_snapshot_from_raw(
        Vec::new(),
        &HashMap::new(),
        &HashMap::new(),
        sys_mem,
        Instant::now(),
    );
    state.sync_live_port_policy_state();

    let handle = ActorHandle {
        control_tx: control_tx.clone(),
        heartbeat_tx,
        internal_tx: internal_tx.clone(),
        event_tx: event_tx.clone(),
    };

    let join = tokio::spawn(async move {
        let _lock_guard = init.lock_file;
        let telemetry_sleep = tokio::time::sleep(Duration::ZERO);
        tokio::pin!(telemetry_sleep);
        let max_silence_check_period =
            if config.heartbeat_silence_timeout >= Duration::from_secs(10) {
                Duration::from_secs(2)
            } else {
                Duration::from_millis(500)
            };
        let silence_check_period = (config.heartbeat_silence_timeout / 2)
            .min(max_silence_check_period)
            .max(Duration::from_millis(25));
        let mut heartbeat_guard_tick = tokio::time::interval(silence_check_period);
        heartbeat_guard_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let watchdog_period = (config.tx_watchdog_timeout / 4)
            .min(Duration::from_millis(250))
            .max(Duration::from_millis(25));
        let mut tx_watchdog_tick = tokio::time::interval(watchdog_period);
        tx_watchdog_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut auto_wrap_tick = tokio::time::interval(Duration::from_millis(100));
        auto_wrap_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut kill_switch_retry_tick = tokio::time::interval(KILL_SWITCH_RETRY_INITIAL_BACKOFF);
        kill_switch_retry_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut auto_pin_reload_retry_tick = tokio::time::interval(Duration::from_millis(250));
        auto_pin_reload_retry_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut activity_flush_tick = tokio::time::interval_at(
            tokio::time::Instant::now() + ACTIVITY_FLUSH_INTERVAL,
            ACTIVITY_FLUSH_INTERVAL,
        );
        activity_flush_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            let need_heartbeat_guard = state.last_heartbeat_at.is_some()
                || (state.config.test_disable_native_foreground && !state.foreground_state_unknown);
            tokio::select! {
                biased;

                _ = &mut shutdown_rx => {
                    // Drain any already-queued broker activity reports before the final flush
                    // so biased shutdown selection never drops accepted ToolCallBatch items.
                    while let Ok(internal) = internal_rx.try_recv() {
                        if let InternalMsg::BrokerReportReceived(BrokerReport::ToolCallBatch(
                            batch,
                        )) = internal
                        {
                            state.ingest_tool_call_batch(batch);
                        }
                    }
                    state.flush_pending_activity();
                    break;
                }
                Some(hb) = heartbeat_rx.recv() => {
                    let resp = state.handle_heartbeat(hb.request);
                    let _ = hb.reply_tx.send(resp);
                }
                Some(internal) = internal_rx.recv() => {
                    let was_ui_idle = state.ui_event_connected_count == 0;
                    state.handle_internal(internal);
                    if was_ui_idle && state.ui_event_connected_count > 0 {
                        telemetry_sleep.as_mut().reset(tokio::time::Instant::now());
                    }
                }
                Some(ctrl) = control_rx.recv() => {
                    state.handle_control(ctrl);
                }
                _ = tx_watchdog_tick.tick(), if state.active_tx.is_some() => {
                    state.check_active_tx_watchdog();
                }
                _ = heartbeat_guard_tick.tick(), if need_heartbeat_guard => {
                    state.check_foreground_heartbeat_guard();
                }
                _ = auto_wrap_tick.tick(), if !state.pending_auto_wrap.is_empty() => {
                    state.process_due_auto_wrap_batches();
                }
                _ = kill_switch_retry_tick.tick(), if state.kill_switch_retry_at.is_some() => {
                    state.process_due_kill_switch_unwrap_retry();
                }
                _ = auto_pin_reload_retry_tick.tick(), if state.broker_alive && state.pending_auto_pin_reloads.values().any(|e| e.next_retry_after.is_some()) => {
                    state.flush_pending_auto_pin_reloads();
                }
                _ = activity_flush_tick.tick(), if !state.pending_activity_flush.is_empty() => {
                    state.flush_pending_activity_from_timer();
                }
                _ = &mut telemetry_sleep, if !config.test_disable_telemetry => {
                    state.trigger_telemetry_poll();
                    let next_delay = if config.telemetry_interval >= Duration::from_secs(2)
                        && state.ui_event_connected_count == 0
                        && state.active_tx.is_none()
                        && state.prev_collected_at.is_some()
                    {
                        config.telemetry_interval.max(BACKGROUND_TELEMETRY_INTERVAL)
                    } else {
                        config.telemetry_interval
                    };
                    telemetry_sleep
                        .as_mut()
                        .reset(tokio::time::Instant::now() + next_delay);
                }
            }
        }
    });

    (handle, join)
}

impl ManagerState {
    fn observe_sleep_wake_at_tick_start(&mut self) {
        if let Some(until_uptime) =
            self.sleep_wake
                .observe_tick(&self.db, now_epoch_secs(), now_unix_ms())
        {
            tracing::info!(
                until_uptime,
                "sleep-wake clock jump >30s detected; armed 120s post-wake grace"
            );
            self.latest_full_dto.post_wake_grace_until_unix_ms =
                self.sleep_wake.post_wake_grace_until_unix_ms;
            if let Some(ref sup) = self.broker_supervisor {
                let sup_clone = sup.clone();
                tokio::spawn(async move {
                    let _ = sup_clone
                        .send_control(BrokerControlCommand::SetPostWakeGrace {
                            grace_until_uptime_secs: until_uptime,
                        })
                        .await;
                });
            }
        } else {
            self.latest_full_dto.post_wake_grace_until_unix_ms =
                self.sleep_wake.post_wake_grace_until_unix_ms;
        }
    }

    fn apply_native_foreground_result(&mut self, res: ForegroundResult) {
        let prev_unknown = self.foreground_state_unknown;
        let prev_bundle = self.foreground_bundle_id.clone();

        match res {
            ForegroundResult::Active { bundle_id, pid } => {
                self.foreground_state_unknown = false;
                self.foreground_bundle_id = bundle_id;
                self.foreground_pid = pid;
            }
            ForegroundResult::LockedOrOffConsole => {
                self.foreground_state_unknown = false;
                self.foreground_bundle_id = None;
                self.foreground_pid = None;
            }
            ForegroundResult::Unknown => {
                self.foreground_state_unknown = true;
                self.foreground_bundle_id = None;
                self.foreground_pid = None;
            }
        }

        self.latest_full_dto.foreground_state_unknown = self.foreground_state_unknown;
        if prev_unknown != self.foreground_state_unknown || prev_bundle != self.foreground_bundle_id
        {
            let _ = self.event_tx.send(DaemonEvent::ForegroundStateChanged {
                bundle_id: self.foreground_bundle_id.clone(),
                unknown: self.foreground_state_unknown,
            });
        }
    }

    fn has_fresh_ui_heartbeat(&self) -> bool {
        let Some(last_hb) = self.last_heartbeat_at else {
            return false;
        };
        let now = Instant::now();
        let ui_disconnected_too_long = self.ui_event_connected_count == 0
            && self
                .ui_disconnected_since
                .is_some_and(|t| now.duration_since(t) > self.config.ui_disconnect_grace);
        let heartbeat_silent_too_long =
            now.duration_since(last_hb) > self.config.heartbeat_silence_timeout;
        !ui_disconnected_too_long && !heartbeat_silent_too_long
    }

    fn trigger_telemetry_poll(&mut self) {
        self.observe_sleep_wake_at_tick_start();
        if self.telemetry_in_flight {
            return;
        }
        self.telemetry_in_flight = true;
        let tx = self.internal_tx.clone();
        let configured = self.latest_configured.clone();
        let mut lineage = std::mem::take(&mut self.lineage);
        let path_cache_epoch = self.path_cache_epoch;
        let fd_caps = self.fd_caps;
        let salt = self.salt;
        let need_native_fg = !self.has_fresh_ui_heartbeat();
        let disable_native_fg = self.config.test_disable_native_foreground;
        let native_override = self.config.test_native_foreground_override.clone();
        const NATIVE_FG_POLL_INTERVAL: Duration = Duration::from_secs(10);
        let any_approaching_idle = self.auto_reap.auto_idle_enabled
            && self.latest_idle_verdicts.values().any(|v| {
                matches!(v, UnmanagedIdleVerdict::IdleReady { .. })
                    || matches!(
                        v,
                        UnmanagedIdleVerdict::Warming {
                            idle_elapsed_secs,
                            required_secs,
                            ..
                        } if required_secs.saturating_sub(*idle_elapsed_secs) <= 15
                    )
            });
        let should_query_native_fg = need_native_fg
            && !disable_native_fg
            && (native_override.is_some()
                || any_approaching_idle
                || self
                    .last_native_fg_at
                    .is_none_or(|t| t.elapsed() >= NATIVE_FG_POLL_INTERVAL));
        if should_query_native_fg && native_override.is_none() {
            self.last_native_fg_at = Some(Instant::now());
        }
        let native_foreground_is_fresh =
            !need_native_fg || disable_native_fg || should_query_native_fg;
        let cached_native_fg = self.last_native_fg_result.clone();

        tokio::task::spawn_blocking(move || {
            let native_foreground = if !need_native_fg || disable_native_fg {
                ForegroundResult::Unknown
            } else if let Some(ov) = native_override {
                ov
            } else if should_query_native_fg {
                query_frontmost_foreground_app()
            } else {
                cached_native_fg
            };

            let sys_mem = read_system_memory();
            let procs = collect_all_processes();
            if let (Ok(sys_mem), Ok(procs)) = (sys_mem, procs) {
                let snap = classify_snapshot_with_options(
                    &procs,
                    &configured,
                    &mut lineage,
                    fd_caps,
                    ClassifyOptions {
                        salt,
                        include_system: true,
                    },
                );
                let mut children_by_ppid: HashMap<u32, Vec<u32>> = HashMap::new();
                for p in &procs {
                    if p.ppid > 0 && p.pid != p.ppid {
                        children_by_ppid.entry(p.ppid).or_default().push(p.pid);
                    }
                }
                let mut fds_by_pid = HashMap::new();
                let mut tree_probes = HashMap::new();
                for mcp in &snap.mcps {
                    let pid = mcp.root_pid;
                    let start_abstime = mcp.start_abstime;
                    if let Ok(fd_summary) = probe_process_fds(pid) {
                        fds_by_pid.insert(pid, fd_summary);
                    }
                    let mut child_pids = Vec::new();
                    let mut visited = HashSet::new();
                    visited.insert(pid);
                    let mut queue = std::collections::VecDeque::new();
                    queue.push_back(pid);
                    while let Some(cur) = queue.pop_front() {
                        if let Some(kids) = children_by_ppid.get(&cur) {
                            for &kid in kids {
                                if visited.insert(kid) {
                                    child_pids.push(kid);
                                    queue.push_back(kid);
                                }
                            }
                        }
                    }
                    let tree_totals = collect_tree_rusage_totals(pid, &child_pids);
                    let has_non_loopback_tcp =
                        tree_has_established_non_loopback_tcp(pid, &child_pids);
                    let stdin_pipe_state = check_stdin_pipe_peer_closed(pid);
                    tree_probes.insert(
                        (pid, start_abstime),
                        ProcessTreeProbe {
                            tree_totals,
                            child_pids,
                            has_non_loopback_tcp,
                            stdin_pipe_state,
                        },
                    );
                }
                if let Some(serve_pid) = find_opencode_serve_pid(&procs) {
                    if let std::collections::hash_map::Entry::Vacant(e) =
                        fds_by_pid.entry(serve_pid)
                    {
                        if let Ok(fd_summary) = probe_process_fds(serve_pid) {
                            e.insert(fd_summary);
                        }
                    }
                }
                let _ = tx.send(InternalMsg::TelemetryCollected(TelemetrySample {
                    sys_mem,
                    procs,
                    fds_by_pid,
                    tree_probes,
                    native_foreground,
                    native_foreground_is_fresh,
                    path_cache_epoch,
                    preclassified: Some(snap),
                    lineage: Some(lineage),
                    collected_at: Instant::now(),
                }));
            } else {
                let _ = tx.send(InternalMsg::TelemetryCollected(TelemetrySample {
                    sys_mem: read_system_memory().unwrap_or(SystemMemory {
                        total_bytes: 0,
                        used_bytes: 0,
                        wired_bytes: 0,
                        compressed_bytes: 0,
                        active_bytes: 0,
                        inactive_bytes: 0,
                        free_bytes: 0,
                        swap_total_bytes: 0,
                        swap_used_bytes: 0,
                        pressure: MemoryPressure::Unknown(0),
                    }),
                    procs: Vec::new(),
                    fds_by_pid: HashMap::new(),
                    tree_probes: HashMap::new(),
                    native_foreground,
                    native_foreground_is_fresh,
                    path_cache_epoch,
                    preclassified: None,
                    lineage: Some(lineage),
                    collected_at: Instant::now(),
                }));
            }
        });
    }

    fn handle_heartbeat(&mut self, req: RequestEnvelope) -> ResponseEnvelope {
        let Command::ForegroundHeartbeat {
            bundle_id,
            pid,
            ts_unix_ms,
        } = req.command
        else {
            return ResponseEnvelope::err(
                req.request_id,
                false,
                ApiError::new(ErrorCode::ErrInternal, "non-heartbeat on heartbeat channel"),
            );
        };

        self.last_heartbeat_at = Some(Instant::now());
        self.foreground_bundle_id = Some(bundle_id.clone());
        self.foreground_pid = Some(pid);
        let was_unknown = self.foreground_state_unknown;
        self.foreground_state_unknown = false;
        self.latest_full_dto.foreground_state_unknown = false;

        if was_unknown {
            let _ = self.event_tx.send(DaemonEvent::ForegroundStateChanged {
                bundle_id: Some(bundle_id),
                unknown: false,
            });
        }

        ResponseEnvelope::ok(
            req.request_id,
            false,
            json!({ "ok": true, "ts_unix_ms": ts_unix_ms }),
        )
        .unwrap_or_else(|e| {
            ResponseEnvelope::err(
                req.request_id,
                false,
                ApiError::new(ErrorCode::ErrInternal, e.to_string()),
            )
        })
    }

    fn check_foreground_heartbeat_guard(&mut self) {
        if self.has_fresh_ui_heartbeat() {
            return;
        }
        if self.config.test_disable_native_foreground {
            if !self.foreground_state_unknown {
                self.foreground_state_unknown = true;
                self.latest_full_dto.foreground_state_unknown = true;
                let _ = self.event_tx.send(DaemonEvent::ForegroundStateChanged {
                    bundle_id: None,
                    unknown: true,
                });
            }
            return;
        }
        // When heartbeat goes silent while native foreground has already been cleared,
        // wait for next telemetry native foreground poll if unknown wasn't already set.
        if self.last_heartbeat_at.is_some() && !self.foreground_state_unknown {
            let res = if let Some(ref ov) = self.config.test_native_foreground_override {
                ov.clone()
            } else {
                query_frontmost_foreground_app()
            };
            self.last_heartbeat_at = None;
            self.apply_native_foreground_result(res);
        }
    }

    fn check_active_tx_watchdog(&mut self) {
        let now = Instant::now();
        let (idem_key_clear, blocking_still_running, settle_now_reply) = {
            let Some(active) = self.active_tx.as_mut() else {
                return;
            };
            if now < active.deadline {
                return;
            }

            let mut clear_key = None;
            let mut settle_now_reply = None;
            let blocking_running = active.blocking_in_flight.load(Ordering::Acquire);
            if !active.timed_out_waiting_for_worker {
                active.timed_out_waiting_for_worker = true;
                active.cancel_flag.store(true, Ordering::SeqCst);
                active.handle.abort();

                let elapsed_ms = active.started_at.elapsed().as_millis();
                let (source_server_id, committed_links, skipped_conflicts) = active
                    .progress
                    .as_ref()
                    .map(|p| {
                        let g = p.lock().unwrap_or_else(|e| e.into_inner());
                        (
                            g.source_server_id.clone(),
                            g.committed_links.clone(),
                            g.skipped_conflicts.clone(),
                        )
                    })
                    .unwrap_or_default();

                clear_key = active.idempotency_key.clone();
                if blocking_running {
                    let now_secs = now_epoch_secs();
                    let detail = if committed_links.is_empty() {
                        format!(
                            "Transaction '{}' exceeded {}ms watchdog while worker is still settling; outcome unknown until reconciliation completes",
                            active.tx_id, elapsed_ms
                        )
                    } else {
                        let targets: Vec<String> = committed_links
                            .iter()
                            .map(|l| format!("{}:{}", l.target_client, l.target_server_name))
                            .collect();
                        format!(
                            "Transaction '{}' exceeded {}ms watchdog after committing {} target(s) [{}] while worker is still settling; outcome unknown until reconciliation completes",
                            active.tx_id,
                            elapsed_ms,
                            committed_links.len(),
                            targets.join(", ")
                        )
                    };
                    let _ = self.audit.append_redacted(&AuditEntry {
                        tx_id: active.tx_id.clone(),
                        timestamp_utc: AuditEntry::format_utc(now_secs),
                        epoch_secs: now_secs,
                        action: AuditAction::TxTimeout,
                        client: None,
                        server_name: None,
                        caller_exe: "mcp-pulsed".to_string(),
                        pid: Some(std::process::id()),
                        freed_bytes: None,
                        outcome: "TIMEOUT_UNSETTLED".to_string(),
                        detail: Some(detail),
                    });

                    let mut summary = json!({
                        "tx_id": active.tx_id,
                        "outcome": "unknown_unsettled",
                        "rollback_confirmed": false,
                        "reconcile_required": true,
                    });
                    if source_server_id.is_some()
                        || !committed_links.is_empty()
                        || !skipped_conflicts.is_empty()
                    {
                        if let Some(obj) = summary.as_object_mut() {
                            obj.insert("source_server_id".to_string(), json!(source_server_id));
                            obj.insert("committed_links".to_string(), json!(committed_links));
                            obj.insert("skipped_conflicts".to_string(), json!(skipped_conflicts));
                        }
                    }

                    let msg = if committed_links.is_empty() {
                        format!(
                            "Config transaction '{}' timed out while worker is still settling; outcome is unknown until WAL reconciliation completes",
                            active.tx_id
                        )
                    } else {
                        format!(
                            "Config transaction '{}' timed out after committing {} target(s) while worker is still settling; inspect reconcile_summary and refresh state before retrying",
                            active.tx_id,
                            committed_links.len()
                        )
                    };
                    let payload = ResponsePayload::Error(
                        ApiError::new(ErrorCode::ErrTxTimeout, msg)
                            .with_hint(format!(
                                "Worker for '{}' is still settling; inspect daemon snapshot/audit log to reconcile final state.",
                                active.tx_id
                            ))
                            .with_reconcile_summary(summary),
                    );

                    if let Some(tx) = active.coalesce_tx.take() {
                        let _ = tx.send(payload.clone());
                    }
                    if let Some(tx) = active.reply_tx.take() {
                        let _ = tx.send(ActorReply::Immediate(ResponseEnvelope {
                            request_id: active.request_id,
                            replayed: false,
                            payload,
                        }));
                    }
                } else {
                    settle_now_reply = Some((
                        elapsed_ms,
                        source_server_id,
                        committed_links,
                        skipped_conflicts,
                        active.request_id,
                        active.coalesce_tx.take(),
                        active.reply_tx.take(),
                    ));
                }
            }
            (clear_key, blocking_running, settle_now_reply)
        };

        if let Some(ref key) = idem_key_clear {
            self.clear_in_progress_idempotency(key);
            self.in_flight_idempotency.remove(key);
        }

        if !blocking_still_running {
            if let Some(active) = self.active_tx.take() {
                let tx_id = active.tx_id.clone();
                let rec_outcome = self.complete_timed_out_tx_cleanup(active);
                if let Some((
                    elapsed_ms,
                    source_server_id,
                    committed_links,
                    skipped_conflicts,
                    request_id,
                    coalesce_tx,
                    reply_tx,
                )) = settle_now_reply
                {
                    let rollback_confirmed = committed_links.is_empty()
                        && matches!(rec_outcome, Some(RecoveryOutcome::RolledBack));
                    let outcome_label = if !committed_links.is_empty() {
                        "partial_commit"
                    } else if rollback_confirmed {
                        "rolled_back"
                    } else if matches!(rec_outcome, Some(RecoveryOutcome::CompletedCommit)) {
                        "committed"
                    } else if matches!(rec_outcome, Some(RecoveryOutcome::NeedsManualReview { .. }))
                    {
                        "needs_manual_review"
                    } else {
                        "unknown_settled"
                    };
                    let audit_outcome = if rollback_confirmed {
                        "TIMEOUT_ROLLED_BACK"
                    } else if !committed_links.is_empty() {
                        "TIMEOUT_PARTIAL_COMMIT"
                    } else if matches!(rec_outcome, Some(RecoveryOutcome::CompletedCommit)) {
                        "TIMEOUT_COMMIT_COMPLETED"
                    } else {
                        "TIMEOUT_SETTLED_UNKNOWN"
                    };
                    let now_secs = now_epoch_secs();
                    let _ = self.audit.append_redacted(&AuditEntry {
                        tx_id: tx_id.clone(),
                        timestamp_utc: AuditEntry::format_utc(now_secs),
                        epoch_secs: now_secs,
                        action: AuditAction::TxTimeout,
                        client: None,
                        server_name: None,
                        caller_exe: "mcp-pulsed".to_string(),
                        pid: Some(std::process::id()),
                        freed_bytes: None,
                        outcome: audit_outcome.to_string(),
                        detail: Some(format!(
                            "Transaction '{}' exceeded {}ms watchdog (settled outcome: {})",
                            tx_id, elapsed_ms, outcome_label
                        )),
                    });

                    let mut summary = json!({
                        "tx_id": tx_id,
                        "outcome": outcome_label,
                        "rollback_confirmed": rollback_confirmed,
                        "reconcile_required": !rollback_confirmed,
                    });
                    if source_server_id.is_some()
                        || !committed_links.is_empty()
                        || !skipped_conflicts.is_empty()
                    {
                        if let Some(obj) = summary.as_object_mut() {
                            obj.insert("source_server_id".to_string(), json!(source_server_id));
                            obj.insert("committed_links".to_string(), json!(committed_links));
                            obj.insert("skipped_conflicts".to_string(), json!(skipped_conflicts));
                        }
                    }

                    let msg = if rollback_confirmed {
                        "Config transaction timed out and was rolled back".to_string()
                    } else if !committed_links.is_empty() {
                        format!(
                            "Config transaction '{}' timed out after committing {} target(s); inspect reconcile_summary",
                            tx_id,
                            committed_links.len()
                        )
                    } else {
                        format!(
                            "Config transaction '{}' timed out (settled outcome: {}); inspect snapshot/audit before retrying",
                            tx_id, outcome_label
                        )
                    };
                    let payload = ResponsePayload::Error(
                        ApiError::new(ErrorCode::ErrTxTimeout, msg).with_reconcile_summary(summary),
                    );
                    if let Some(tx) = coalesce_tx {
                        let _ = tx.send(payload.clone());
                    }
                    if let Some(tx) = reply_tx {
                        let _ = tx.send(ActorReply::Immediate(ResponseEnvelope {
                            request_id,
                            replayed: false,
                            payload,
                        }));
                    }
                }
            }
        }
    }

    fn record_late_timed_out_wal_result(&mut self, active: &mut ActiveTx, result: WalWorkResult) {
        let now_secs = now_epoch_secs();
        match result {
            WalWorkResult::BindKeychainEnv {
                client,
                server_name,
                env_key,
                keychain_ref,
                config_path,
                outcome,
                ..
            } => {
                active.late_outcome_recorded = true;
                match outcome {
                    Ok(out) => {
                        self.recent_writes
                            .record(&config_path, out.sha256_after.clone());
                        if out.resolved_path != config_path {
                            self.recent_writes
                                .record(&out.resolved_path, out.sha256_after.clone());
                        }
                        self.invalidate_snapshot_caches();
                        if out.post_commit_cleanup_error.is_some() {
                            self.pending_committed_journal_reconcile = true;
                        }
                        let detail = match out.post_commit_cleanup_error {
                            Some(ref warn) => format!(
                                "Keychain bind for '{}' env '{}' committed after watchdog timeout (tx '{}'); cleanup warning: {}",
                                server_name, env_key, out.tx_id, warn
                            ),
                            None => format!(
                                "Keychain bind for '{}' env '{}' committed after watchdog timeout (tx '{}')",
                                server_name, env_key, out.tx_id
                            ),
                        };
                        let _ = self.audit.append_redacted(&AuditEntry {
                            tx_id: out.tx_id,
                            timestamp_utc: AuditEntry::format_utc(now_secs),
                            epoch_secs: now_secs,
                            action: AuditAction::TxTimeout,
                            client: Some(client),
                            server_name: Some(server_name),
                            caller_exe: "mcp-pulsed".to_string(),
                            pid: Some(std::process::id()),
                            freed_bytes: None,
                            outcome: "TIMEOUT_LATE_COMMITTED".to_string(),
                            detail: Some(detail),
                        });
                    }
                    Err(api_err) => {
                        if api_err.code == ErrorCode::ErrNeedsManualReview {
                            self.needs_manual_review =
                                Some(("wal".into(), api_err.message.clone()));
                        } else if api_err_requires_committed_journal_reconcile(&api_err) {
                            self.pending_committed_journal_reconcile = true;
                            if let Some(ref key) = active.idempotency_key {
                                let uncertain_tx_id = api_err
                                    .reconcile_summary
                                    .as_ref()
                                    .and_then(|s| s.get("tx_id"))
                                    .and_then(|v| v.as_str())
                                    .unwrap_or(active.tx_id.as_str());
                                let resolved_path = fs::canonicalize(&config_path)
                                    .unwrap_or_else(|_| config_path.clone());
                                let summary = json!({
                                    "outcome": "commit_durability_uncertain",
                                    "reconcile_required": true,
                                    "tx_id": uncertain_tx_id,
                                    "command": "bind_keychain_env",
                                    "client": client.slug(),
                                    "server_name": server_name,
                                    "env_key": env_key,
                                    "keychain_ref": keychain_ref,
                                    "config_path": config_path.display().to_string(),
                                    "resolved_path": resolved_path.display().to_string(),
                                });
                                self.preserve_durability_uncertain_idempotency(
                                    key, &summary, now_secs,
                                );
                            }
                        }
                        let outcome_label = if api_err.message.contains("rolled back")
                            || api_err.message.contains("cancelled before")
                        {
                            "TIMEOUT_ROLLBACK_CONFIRMED"
                        } else {
                            "TIMEOUT_LATE_FAILED"
                        };
                        let _ = self.audit.append_redacted(&AuditEntry {
                            tx_id: active.tx_id.clone(),
                            timestamp_utc: AuditEntry::format_utc(now_secs),
                            epoch_secs: now_secs,
                            action: AuditAction::TxTimeout,
                            client: Some(client),
                            server_name: Some(server_name),
                            caller_exe: "mcp-pulsed".to_string(),
                            pid: Some(std::process::id()),
                            freed_bytes: None,
                            outcome: outcome_label.to_string(),
                            detail: Some(api_err.message),
                        });
                    }
                }
            }
            WalWorkResult::SyncServerToClients {
                source_server_id,
                auto_wrapped_source,
                synced_outcomes,
                remote_synced_outcomes,
                outcome,
                ..
            } => {
                active.late_outcome_recorded = true;
                if let Some(ref out) = auto_wrapped_source {
                    self.record_wrap_outcome_side_effects(out);
                }
                let mut committed_labels = Vec::new();
                for s_out in &synced_outcomes {
                    if s_out.post_commit_cleanup_error.is_some() {
                        self.pending_committed_journal_reconcile = true;
                    }
                    if !s_out.already_synced {
                        let t_path = s_out
                            .link
                            .target_client
                            .default_config_path(&self.config.home);
                        self.recent_writes
                            .record(&t_path, s_out.sha256_after.clone());
                        let _ = self.event_tx.send(DaemonEvent::ConfigChanged {
                            client: s_out.link.target_client.slug().to_string(),
                            server: s_out.link.target_server_name.clone(),
                            enabled: true,
                        });
                        committed_labels.push(format!(
                            "{}:{}",
                            s_out.link.target_client.slug(),
                            s_out.link.target_server_name
                        ));
                    }
                }
                for r_out in &remote_synced_outcomes {
                    if r_out.post_commit_cleanup_error.is_some() {
                        self.pending_committed_journal_reconcile = true;
                    }
                    if !r_out.already_synced {
                        let t_path = r_out
                            .link
                            .target_client
                            .default_config_path(&self.config.home);
                        self.recent_writes
                            .record(&t_path, r_out.sha256_after.clone());
                        let _ = self.event_tx.send(DaemonEvent::ConfigChanged {
                            client: r_out.link.target_client.slug().to_string(),
                            server: r_out.link.target_server_name.clone(),
                            enabled: true,
                        });
                        committed_labels.push(format!(
                            "{}:{}",
                            r_out.link.target_client.slug(),
                            r_out.link.target_server_name
                        ));
                    }
                }
                if let Err(ref api_err) = outcome {
                    if api_err.code == ErrorCode::ErrNeedsManualReview {
                        self.needs_manual_review = Some(("wal".into(), api_err.message.clone()));
                    } else if api_err_requires_committed_journal_reconcile(api_err) {
                        self.pending_committed_journal_reconcile = true;
                    }
                }
                let outcome_label = if !committed_labels.is_empty() {
                    "TIMEOUT_PARTIAL_COMMIT"
                } else {
                    "TIMEOUT_LATE_ABORTED"
                };
                let detail = if !committed_labels.is_empty() {
                    format!(
                        "Sync '{}' settled after timeout with {} committed target(s): [{}]",
                        source_server_id,
                        committed_labels.len(),
                        committed_labels.join(", ")
                    )
                } else {
                    format!(
                        "Sync '{}' settled after timeout with 0 committed targets",
                        source_server_id
                    )
                };
                let _ = self.audit.append_redacted(&AuditEntry {
                    tx_id: active.tx_id.clone(),
                    timestamp_utc: AuditEntry::format_utc(now_secs),
                    epoch_secs: now_secs,
                    action: AuditAction::TxTimeout,
                    client: None,
                    server_name: Some(source_server_id),
                    caller_exe: "mcp-pulsed".to_string(),
                    pid: Some(std::process::id()),
                    freed_bytes: None,
                    outcome: outcome_label.to_string(),
                    detail: Some(detail),
                });
            }
            _ => {}
        }
    }

    fn complete_timed_out_tx_cleanup(&mut self, active: ActiveTx) -> Option<RecoveryOutcome> {
        let wal = WalEngine::new(&self.paths.journal_path, &self.stash, &self.db, &self.audit);
        let rec_outcome = match wal.recover_on_startup() {
            Ok(recovery) => {
                let outcome = recovery.outcome;
                match &outcome {
                    RecoveryOutcome::NeedsManualReview { tx_id, detail } => {
                        self.needs_manual_review = Some((tx_id.clone(), detail.clone()));
                    }
                    RecoveryOutcome::CompletedCommit | RecoveryOutcome::NoJournal => {
                        self.pending_committed_journal_reconcile = false;
                    }
                    RecoveryOutcome::RolledBack => {
                        let now_secs = now_epoch_secs();
                        let _ = self.audit.append_redacted(&AuditEntry {
                            tx_id: active.tx_id.clone(),
                            timestamp_utc: AuditEntry::format_utc(now_secs),
                            epoch_secs: now_secs,
                            action: AuditAction::TxTimeout,
                            client: None,
                            server_name: None,
                            caller_exe: "mcp-pulsed".to_string(),
                            pid: Some(std::process::id()),
                            freed_bytes: None,
                            outcome: "TIMEOUT_ROLLBACK_CONFIRMED".to_string(),
                            detail: Some(format!(
                                "WAL recovery confirmed rollback for timed-out transaction '{}'",
                                active.tx_id
                            )),
                        });
                    }
                }
                Some(outcome)
            }
            Err(e) => {
                if matches!(e, CoreError::CommitDurabilityUncertain { .. }) {
                    self.pending_committed_journal_reconcile = true;
                }
                tracing::warn!(
                    tx_id = %active.tx_id,
                    error = %e,
                    "WAL recovery failed while cleaning up timed-out transaction"
                );
                None
            }
        };

        self.reload_configured_servers();
        self.seq = self.seq.saturating_add(1);
        self.rebuild_dto_snapshot();
        self.sync_live_port_policy_state();
        let _ = self
            .event_tx
            .send(DaemonEvent::SnapshotUpdated { seq: self.seq });

        if self.pending_kill_switch_unwrap
            && self.active_tx.is_none()
            && self.needs_manual_review.is_none()
        {
            self.kill_switch_retry_at = None;
            self.start_async_kill_switch_unwrap();
        }
        rec_outcome
    }

    fn handle_internal(&mut self, msg: InternalMsg) {
        match msg {
            InternalMsg::TelemetryCollected(sample) => {
                self.telemetry_in_flight = false;
                let invalidated_in_flight = sample.path_cache_epoch != self.path_cache_epoch;
                if let Some(lineage) = sample.lineage {
                    self.lineage = lineage;
                    if invalidated_in_flight {
                        self.lineage.clear_path_cache();
                    }
                }
                let preclassified = if invalidated_in_flight {
                    None
                } else {
                    sample.preclassified
                };
                self.v2_kill_switch_active = check_kill_switch_file(&self.paths);
                if !self.has_fresh_ui_heartbeat() && !self.config.test_disable_native_foreground {
                    self.last_native_fg_result = sample.native_foreground.clone();
                    self.apply_native_foreground_result(sample.native_foreground);
                }
                let mut wrapped_for_port_policy: Option<Result<Vec<WrappedServerRecord>, ()>> =
                    None;
                if !sample.procs.is_empty() {
                    wrapped_for_port_policy = Some(self.refresh_snapshot_with_preclassified(
                        sample.procs,
                        &sample.fds_by_pid,
                        &sample.tree_probes,
                        sample.sys_mem,
                        sample.collected_at,
                        preclassified,
                        sample.native_foreground_is_fresh,
                        false,
                    ));
                    let serve_fds = find_opencode_serve_pid(&self.latest_raw_procs)
                        .and_then(|pid| sample.fds_by_pid.get(&pid));
                    let decision = self.opencode_sleep_guard.observe_tick(
                        now_epoch_secs().max(0) as u64,
                        &self.latest_raw_procs,
                        serve_fds,
                    );
                    self.handle_opencode_sleep_decision(decision);
                } else {
                    self.latest_sys_mem = sample.sys_mem;
                    self.latest_full_dto.system_memory = to_sys_mem_dto(&sample.sys_mem);
                    self.latest_full_dto.v2_kill_switch_active = self.v2_kill_switch_active;
                    self.maybe_tick_flag_verifier(now_epoch_secs());
                }
                self.check_foreground_heartbeat_guard();
                let wrapped_slice_opt = wrapped_for_port_policy
                    .as_ref()
                    .map(|res| res.as_deref().map_err(|_| ()));
                self.sync_live_port_policy_state_with_wrapped(wrapped_slice_opt);

                let candidates = evaluate_reap_candidates(
                    &self.latest_snapshot,
                    &self.auto_reap,
                    self.foreground_state_unknown,
                    self.sleep_wake.is_post_wake_grace_active(),
                    self.foreground_bundle_id.as_deref(),
                    &self.breaker,
                    &self.latest_idle_verdicts,
                );
                if !candidates.is_empty() {
                    let seq = self.seq;
                    submit_reap_candidates(
                        &candidates,
                        seq,
                        &self.control_tx,
                        |req, caller, reason| ControlEnvelope {
                            request: req,
                            peer: PeerContext::with_test_defaults(
                                caller,
                                std::process::id(),
                                Some("mcp-pulsed".to_string()),
                                false,
                                "auto_reaper",
                            ),
                            reap_reason: Some(reason),
                            reply_tx: None,
                        },
                    );
                }
            }
            InternalMsg::KillFinished {
                job_id,
                pid,
                start_abstime,
                server_key,
                caller_exe,
                reap_reason,
                report,
            } => {
                self.in_flight_kills.remove(&(pid, start_abstime));

                let mut error = None;
                let state =
                    if report.outcomes.values().any(|o| {
                        matches!(o, mcp_pulse_core::policy::killer::KillPidOutcome::PidReused)
                    }) && report.killed_pids.is_empty()
                    {
                        error = Some(ApiError::new(
                            ErrorCode::ErrPidReused,
                            format!("PID {pid} identity changed before signal"),
                        ));
                        KillJobState::Failed
                    } else if report.outcomes.values().any(|o| {
                        matches!(o, mcp_pulse_core::policy::killer::KillPidOutcome::Failed(_))
                    }) && report.killed_pids.is_empty()
                    {
                        error = Some(ApiError::new(
                            ErrorCode::ErrInternal,
                            format!("failed to signal PID {pid}"),
                        ));
                        KillJobState::Failed
                    } else {
                        KillJobState::Completed
                    };

                if state == KillJobState::Completed {
                    if let Some(ref skey) = server_key {
                        if self.breaker.record_kill(skey) == BreakerState::LockedHostManaged {
                            tracing::warn!(server = %skey, "CircuitBreaker tripped into HOST_MANAGED");
                        }
                    }
                    let action = match reap_reason {
                        Some(ReapReason::AutoOrphan) => AuditAction::AutoOrphanKill,
                        Some(ReapReason::AutoIdle) => AuditAction::AutoIdleKill,
                        None => AuditAction::ProcessKill,
                    };
                    let now_secs = now_epoch_secs();
                    let entry = AuditEntry {
                        tx_id: format!("kill-{job_id}"),
                        timestamp_utc: AuditEntry::format_utc(now_secs),
                        epoch_secs: now_secs,
                        action,
                        client: None,
                        server_name: server_key.clone(),
                        caller_exe,
                        pid: Some(pid),
                        freed_bytes: Some(report.freed_bytes),
                        outcome: "COMPLETED".to_string(),
                        detail: Some(format!("killed_pids={:?}", report.killed_pids)),
                    };
                    let _ = self.audit.append_redacted(&entry);

                    if let Some(reason) = reap_reason {
                        let _ = self.event_tx.send(DaemonEvent::AutoReapTriggered {
                            reason: match reason {
                                ReapReason::AutoOrphan => "auto_orphan".to_string(),
                                ReapReason::AutoIdle => "auto_idle".to_string(),
                            },
                            pids: report.killed_pids.clone(),
                            freed_mb: report.freed_mb,
                        });
                    }
                }

                let result = KillJobResult {
                    job_id,
                    state,
                    pid,
                    start_abstime,
                    killed_pids: report.killed_pids,
                    freed_mb: report.freed_mb,
                    error,
                };
                self.jobs.insert(job_id, result.clone());
                let _ = self.event_tx.send(DaemonEvent::KillCompleted { result });
            }
            InternalMsg::WalWorkerExited { tx_id } => {
                let ready_to_clean = self.active_tx.as_ref().is_some_and(|a| {
                    a.tx_id == tx_id
                        && a.timed_out_waiting_for_worker
                        && !a.blocking_in_flight.load(Ordering::Acquire)
                });
                if ready_to_clean {
                    if let Some(active) = self.active_tx.take() {
                        self.complete_timed_out_tx_cleanup(active);
                    }
                }
            }
            InternalMsg::WalFinished { tx_id, result } => {
                let Some(active) = self.active_tx.take() else {
                    tracing::debug!(
                        tx_id = %tx_id,
                        "ignoring late WalFinished after watchdog cleared active_tx"
                    );
                    return;
                };
                if active.tx_id != tx_id {
                    tracing::debug!(
                        finished_tx_id = %tx_id,
                        active_tx_id = %active.tx_id,
                        "ignoring stale WalFinished for superseded or timed-out tx"
                    );
                    self.active_tx = Some(active);
                    return;
                }
                let mut active = active;
                if active.timed_out_waiting_for_worker {
                    self.record_late_timed_out_wal_result(&mut active, result);
                    if active.blocking_in_flight.load(Ordering::Acquire) {
                        self.active_tx = Some(active);
                    } else {
                        self.complete_timed_out_tx_cleanup(active);
                    }
                    return;
                }
                let ActiveTx {
                    idempotency_key,
                    idem_binding,
                    request_id,
                    reply_tx,
                    coalesce_tx,
                    ..
                } = active;

                let now_secs = now_epoch_secs();
                let mut durability_uncertain_summary: Option<serde_json::Value> = None;
                let payload = match result {
                    WalWorkResult::SetMcp {
                        client,
                        server,
                        enabled,
                        outcome,
                    } => match outcome {
                        Ok(tx) => {
                            let target_path = client.default_config_path(&self.config.home);
                            self.recent_writes
                                .record(&target_path, tx.sha256_after.clone());

                            if !enabled && tx.strategy_used == DisableStrategy::ToggleFlag {
                                if self
                                    .flag_verifier
                                    .record_flag_disable(
                                        &self.db,
                                        client,
                                        &server,
                                        &tx.sha256_after,
                                        now_secs,
                                        current_mach_abstime(),
                                    )
                                    .is_ok()
                                {
                                    self.flag_pending_has_entries = true;
                                }
                            } else if enabled {
                                let _ = self.db.delete_flag_pending(client, &server);
                                if self.flag_pending_has_entries {
                                    self.flag_pending_has_entries = self
                                        .db
                                        .list_flag_pending()
                                        .map(|v| !v.is_empty())
                                        .unwrap_or(true);
                                }
                            }

                            let _ = self.event_tx.send(DaemonEvent::ConfigChanged {
                                client: client.slug().to_string(),
                                server: server.clone(),
                                enabled,
                            });

                            if let Some(ref b) = idem_binding {
                                let meta_val = json!({
                                    "sha256_after": tx.sha256_after,
                                    "caller_kind": b.caller_kind,
                                });
                                let _ = self.db.set_daemon_meta(
                                    &format!("audit_meta:{}", tx.tx_id),
                                    &meta_val.to_string(),
                                    now_secs,
                                );
                            }

                            ResponsePayload::Ok(json!({
                                "tx_id": tx.tx_id,
                                "client": client.slug(),
                                "server": server,
                                "enabled": enabled,
                                "strategy": tx.strategy_used.as_str(),
                                "sha256_after": tx.sha256_after,
                            }))
                        }
                        Err(api_err) => {
                            if api_err.code == ErrorCode::ErrNeedsManualReview {
                                self.needs_manual_review =
                                    Some(("wal".into(), api_err.message.clone()));
                            }
                            ResponsePayload::Error(api_err)
                        }
                    },
                    WalWorkResult::ApplyProfile {
                        profile_name,
                        applied,
                        warnings,
                        outcome,
                    } => {
                        for (client, server, enabled, tx) in &applied {
                            let target_path = client.default_config_path(&self.config.home);
                            self.recent_writes
                                .record(&target_path, tx.sha256_after.clone());
                            if !enabled && tx.strategy_used == DisableStrategy::ToggleFlag {
                                if self
                                    .flag_verifier
                                    .record_flag_disable(
                                        &self.db,
                                        *client,
                                        server,
                                        &tx.sha256_after,
                                        now_secs,
                                        current_mach_abstime(),
                                    )
                                    .is_ok()
                                {
                                    self.flag_pending_has_entries = true;
                                }
                            } else if *enabled {
                                let _ = self.db.delete_flag_pending(*client, server);
                                if self.flag_pending_has_entries {
                                    self.flag_pending_has_entries = self
                                        .db
                                        .list_flag_pending()
                                        .map(|v| !v.is_empty())
                                        .unwrap_or(true);
                                }
                            }
                            let _ = self.event_tx.send(DaemonEvent::ConfigChanged {
                                client: client.slug().to_string(),
                                server: server.clone(),
                                enabled: *enabled,
                            });
                        }

                        match outcome {
                            Ok(()) => {
                                self.active_profile_name = profile_name.clone();
                                let _ = self.profiles.set_active(&profile_name);
                                let _ = self.profiles.save(&self.paths.profiles_path);
                                let _ = self.audit.append_redacted(&AuditEntry {
                                    tx_id: format!("profile-{request_id}"),
                                    timestamp_utc: AuditEntry::format_utc(now_secs),
                                    epoch_secs: now_secs,
                                    action: AuditAction::ProfileApply,
                                    client: None,
                                    server_name: Some(profile_name.clone()),
                                    caller_exe: "mcp-pulsed".to_string(),
                                    pid: None,
                                    freed_bytes: None,
                                    outcome: "COMMITTED".to_string(),
                                    detail: Some(format!("changes={}", applied.len())),
                                });
                                let dto = ApplyProfileResult {
                                    profile: profile_name,
                                    applied_count: applied.len(),
                                    dry_run: false,
                                    skipped_missing: Vec::new(),
                                    warnings,
                                };
                                ResponsePayload::Ok(
                                    serde_json::to_value(dto).unwrap_or(serde_json::Value::Null),
                                )
                            }
                            Err(api_err) => {
                                if api_err.code == ErrorCode::ErrNeedsManualReview {
                                    self.needs_manual_review =
                                        Some(("wal".into(), api_err.message.clone()));
                                }
                                ResponsePayload::Error(api_err)
                            }
                        }
                    }
                    WalWorkResult::ApplyUserSnapshot {
                        profile_name,
                        applied_count,
                        toggled,
                        wrapped,
                        unwrapped_ids,
                        unsynced_targets,
                        skipped_missing,
                        warnings,
                        outcome,
                    } => {
                        for (client, server, enabled, tx) in &toggled {
                            let target_path = client.default_config_path(&self.config.home);
                            self.recent_writes
                                .record(&target_path, tx.sha256_after.clone());
                            if !enabled && tx.strategy_used == DisableStrategy::ToggleFlag {
                                if self
                                    .flag_verifier
                                    .record_flag_disable(
                                        &self.db,
                                        *client,
                                        server,
                                        &tx.sha256_after,
                                        now_secs,
                                        current_mach_abstime(),
                                    )
                                    .is_ok()
                                {
                                    self.flag_pending_has_entries = true;
                                }
                            } else if *enabled {
                                let _ = self.db.delete_flag_pending(*client, server);
                                if self.flag_pending_has_entries {
                                    self.flag_pending_has_entries = self
                                        .db
                                        .list_flag_pending()
                                        .map(|v| !v.is_empty())
                                        .unwrap_or(true);
                                }
                            }
                            let _ = self.event_tx.send(DaemonEvent::ConfigChanged {
                                client: client.slug().to_string(),
                                server: server.clone(),
                                enabled: *enabled,
                            });
                        }
                        for out in &wrapped {
                            self.record_wrap_outcome_side_effects(out);
                        }
                        for (client, srv, server_id, sha_after) in &unwrapped_ids {
                            self.connected_stubs.remove(server_id);
                            let target_path = client.default_config_path(&self.config.home);
                            self.recent_writes.record(&target_path, sha_after.clone());
                            if let Ok(cache_path) = self.paths.manifest_cache_path(server_id) {
                                let _ = fs::remove_file(cache_path);
                            }
                            if let Some(ref sup) = self.broker_supervisor {
                                sup.trigger_invalidate(server_id.clone(), 0);
                            }
                            let _ = self.event_tx.send(DaemonEvent::ConfigChanged {
                                client: client.slug().to_string(),
                                server: srv.clone(),
                                enabled: true,
                            });
                        }
                        for (client, srv) in &unsynced_targets {
                            let _ = self.event_tx.send(DaemonEvent::ConfigChanged {
                                client: client.slug().to_string(),
                                server: srv.clone(),
                                enabled: false,
                            });
                        }

                        match outcome {
                            Ok(()) => {
                                self.active_profile_name = profile_name.clone();
                                let skipped_desc = if skipped_missing.is_empty() {
                                    String::new()
                                } else {
                                    let joined: Vec<String> = skipped_missing
                                        .iter()
                                        .map(|(c, s)| format!("{c}:{s}"))
                                        .collect();
                                    format!("; skipped_missing=[{}]", joined.join(","))
                                };
                                let _ = self.audit.append_redacted(&AuditEntry {
                                    tx_id: format!("profile-{request_id}"),
                                    timestamp_utc: AuditEntry::format_utc(now_secs),
                                    epoch_secs: now_secs,
                                    action: AuditAction::ProfileApply,
                                    client: None,
                                    server_name: Some(profile_name.clone()),
                                    caller_exe: "mcp-pulsed".to_string(),
                                    pid: None,
                                    freed_bytes: None,
                                    outcome: "COMMITTED".to_string(),
                                    detail: Some(format!(
                                        "snapshot=true; changes={applied_count}{skipped_desc}"
                                    )),
                                });
                                let dto = ApplyProfileResult {
                                    profile: profile_name,
                                    applied_count,
                                    dry_run: false,
                                    skipped_missing,
                                    warnings,
                                };
                                ResponsePayload::Ok(
                                    serde_json::to_value(dto).unwrap_or(serde_json::Value::Null),
                                )
                            }
                            Err(api_err) => {
                                if api_err.code == ErrorCode::ErrNeedsManualReview {
                                    self.needs_manual_review =
                                        Some(("wal".into(), api_err.message.clone()));
                                }
                                ResponsePayload::Error(api_err)
                            }
                        }
                    }
                    WalWorkResult::WrapMcp {
                        client,
                        server: _,
                        outcome,
                    } => match outcome {
                        Ok(out) => {
                            self.record_wrap_outcome_side_effects(&out);
                            ResponsePayload::Ok(json!({
                                "wrapped": true,
                                "dry_run": false,
                                "already_wrapped": out.already_wrapped,
                                "server_id": out.server_id,
                                "client": client.slug(),
                                "server": out.server_name,
                                "sha256_before": out.sha256_before,
                                "sha256_after": out.sha256_after,
                                "wrapped_node_sha256": out.wrapped_node_sha256,
                            }))
                        }
                        Err(api_err) => {
                            if api_err.code == ErrorCode::ErrNeedsManualReview {
                                self.needs_manual_review =
                                    Some(("wal".into(), api_err.message.clone()));
                            }
                            ResponsePayload::Error(api_err)
                        }
                    },
                    WalWorkResult::WrapAllSafe {
                        wrapped_outcomes,
                        wrapped_pairs,
                        skipped_pairs,
                        failed,
                        outcome,
                    } => {
                        for out in &wrapped_outcomes {
                            self.record_wrap_outcome_side_effects(out);
                        }
                        match outcome {
                            Ok(()) => {
                                let dto = WrapAllSafeResult {
                                    dry_run: false,
                                    wrapped: wrapped_pairs,
                                    skipped: skipped_pairs,
                                    failed,
                                    candidates: Vec::new(),
                                    excluded: Vec::new(),
                                };
                                ResponsePayload::Ok(
                                    serde_json::to_value(dto).unwrap_or(serde_json::Value::Null),
                                )
                            }
                            Err(api_err) => {
                                if api_err.code == ErrorCode::ErrNeedsManualReview {
                                    self.needs_manual_review =
                                        Some(("wal".into(), api_err.message.clone()));
                                }
                                ResponsePayload::Error(api_err)
                            }
                        }
                    }
                    WalWorkResult::SyncServerToClients {
                        source_server_id,
                        safety_class,
                        auto_wrapped_source,
                        synced_outcomes,
                        remote_synced_outcomes,
                        skipped_conflicts,
                        mut warnings,
                        outcome,
                    } => {
                        if let Some(ref out) = auto_wrapped_source {
                            self.record_wrap_outcome_side_effects(out);
                        }
                        let mut synced_dtos = Vec::with_capacity(
                            synced_outcomes.len() + remote_synced_outcomes.len(),
                        );
                        let mut committed_dtos = Vec::new();
                        let mut cleanup_warnings = Vec::new();
                        for s_out in &synced_outcomes {
                            let target_path = s_out
                                .link
                                .target_client
                                .default_config_path(&self.config.home);
                            if !s_out.already_synced {
                                self.recent_writes
                                    .record(&target_path, s_out.sha256_after.clone());
                            }
                            let _ = self.event_tx.send(DaemonEvent::ConfigChanged {
                                client: s_out.link.target_client.slug().to_string(),
                                server: s_out.link.target_server_name.clone(),
                                enabled: true,
                            });
                            let link_dto = synced_link_to_dto(&s_out.link);
                            if !s_out.already_synced {
                                committed_dtos.push(link_dto.clone());
                            }
                            if let Some(ref warn) = s_out.post_commit_cleanup_error {
                                cleanup_warnings.push(warn.clone());
                            }
                            synced_dtos.push(link_dto);
                        }
                        for r_out in &remote_synced_outcomes {
                            let target_path = r_out
                                .link
                                .target_client
                                .default_config_path(&self.config.home);
                            if !r_out.already_synced {
                                self.recent_writes
                                    .record(&target_path, r_out.sha256_after.clone());
                            }
                            let _ = self.event_tx.send(DaemonEvent::ConfigChanged {
                                client: r_out.link.target_client.slug().to_string(),
                                server: r_out.link.target_server_name.clone(),
                                enabled: true,
                            });
                            let link_dto = remote_synced_link_to_dto(&r_out.link);
                            if !r_out.already_synced {
                                committed_dtos.push(link_dto.clone());
                            }
                            if let Some(ref warn) = r_out.post_commit_cleanup_error {
                                cleanup_warnings.push(warn.clone());
                            }
                            synced_dtos.push(link_dto);
                        }
                        let cleanup_reconciled = if !cleanup_warnings.is_empty() {
                            let wal = WalEngine::new(
                                &self.paths.journal_path,
                                &self.stash,
                                &self.db,
                                &self.audit,
                            );
                            match wal.recover_on_startup() {
                                Ok(RecoveryReport {
                                    outcome:
                                        RecoveryOutcome::CompletedCommit | RecoveryOutcome::NoJournal,
                                    ..
                                }) => {
                                    self.pending_committed_journal_reconcile = false;
                                    Some(true)
                                }
                                Ok(RecoveryReport {
                                    outcome: RecoveryOutcome::NeedsManualReview { tx_id, detail },
                                    ..
                                }) => {
                                    self.needs_manual_review = Some((tx_id, detail));
                                    self.pending_committed_journal_reconcile = false;
                                    Some(false)
                                }
                                Ok(_) | Err(_) => {
                                    self.pending_committed_journal_reconcile = true;
                                    Some(false)
                                }
                            }
                        } else {
                            None
                        };
                        match outcome {
                            Ok(()) => {
                                for w in &cleanup_warnings {
                                    warnings.push(w.clone());
                                }
                                let dto = SyncServerResult {
                                    dry_run: false,
                                    source_server_id,
                                    safety_class,
                                    synced: synced_dtos,
                                    skipped_conflicts,
                                    warnings,
                                };
                                let mut val =
                                    serde_json::to_value(dto).unwrap_or(serde_json::Value::Null);
                                if !cleanup_warnings.is_empty() {
                                    if let Some(obj) = val.as_object_mut() {
                                        obj.insert(
                                            "cleanup_reconciled".to_string(),
                                            json!(cleanup_reconciled.unwrap_or(false)),
                                        );
                                        obj.insert(
                                            "cleanup_warning".to_string(),
                                            json!(cleanup_warnings.join("; ")),
                                        );
                                    }
                                }
                                ResponsePayload::Ok(val)
                            }
                            Err(mut api_err) => {
                                if api_err.code == ErrorCode::ErrNeedsManualReview {
                                    self.needs_manual_review =
                                        Some(("wal".into(), api_err.message.clone()));
                                }
                                if api_err_requires_committed_journal_reconcile(&api_err) {
                                    self.pending_committed_journal_reconcile = true;
                                    if !committed_dtos.is_empty() || !cleanup_warnings.is_empty() {
                                        if let Some(obj) = api_err
                                            .reconcile_summary
                                            .as_mut()
                                            .and_then(|v| v.as_object_mut())
                                        {
                                            obj.insert(
                                                "source_server_id".to_string(),
                                                json!(source_server_id),
                                            );
                                            obj.insert(
                                                "committed_links".to_string(),
                                                json!(committed_dtos),
                                            );
                                            obj.insert(
                                                "skipped_conflicts".to_string(),
                                                json!(skipped_conflicts),
                                            );
                                            if !cleanup_warnings.is_empty() {
                                                obj.insert(
                                                    "cleanup_reconciled".to_string(),
                                                    json!(cleanup_reconciled.unwrap_or(false)),
                                                );
                                                obj.insert(
                                                    "cleanup_warning".to_string(),
                                                    json!(cleanup_warnings.join("; ")),
                                                );
                                            }
                                        }
                                    }
                                } else if (!committed_dtos.is_empty()
                                    || !cleanup_warnings.is_empty())
                                    && api_err.reconcile_summary.is_none()
                                {
                                    let mut summary = json!({
                                        "source_server_id": source_server_id,
                                        "committed_links": committed_dtos,
                                        "skipped_conflicts": skipped_conflicts,
                                    });
                                    if !cleanup_warnings.is_empty() {
                                        if let Some(obj) = summary.as_object_mut() {
                                            obj.insert(
                                                "cleanup_reconciled".to_string(),
                                                json!(cleanup_reconciled.unwrap_or(false)),
                                            );
                                            obj.insert(
                                                "cleanup_warning".to_string(),
                                                json!(cleanup_warnings.join("; ")),
                                            );
                                        }
                                    }
                                    api_err = api_err.with_reconcile_summary(summary);
                                }
                                ResponsePayload::Error(api_err)
                            }
                        }
                    }
                    WalWorkResult::UnsyncServer { outcome } => match outcome {
                        Ok(out) => {
                            if out.removed_from_config {
                                let target_path =
                                    out.target_client.default_config_path(&self.config.home);
                                self.recent_writes
                                    .record(&target_path, out.sha256_after.clone());
                            }
                            let _ = self.event_tx.send(DaemonEvent::ConfigChanged {
                                client: out.target_client.slug().to_string(),
                                server: out.target_server_name.clone(),
                                enabled: false,
                            });
                            ResponsePayload::Ok(json!({
                                "dry_run": false,
                                "removed": out.removed_from_config,
                                "user_modified_skipped": out.skipped_user_modified,
                                "skipped_not_found": out.skipped_not_found,
                                "warning": out.detail,
                                "source_server_id": out.source_server_id,
                                "target_client": out.target_client.slug(),
                                "target_server_name": out.target_server_name,
                            }))
                        }
                        Err(api_err) => {
                            if api_err.code == ErrorCode::ErrNeedsManualReview {
                                self.needs_manual_review =
                                    Some(("wal".into(), api_err.message.clone()));
                            }
                            ResponsePayload::Error(api_err)
                        }
                    },
                    WalWorkResult::UnsyncRemoteServer {
                        source_server_id,
                        outcome,
                    } => match outcome {
                        Ok(out) => {
                            if out.removed_from_config {
                                let target_path =
                                    out.target_client.default_config_path(&self.config.home);
                                self.recent_writes
                                    .record(&target_path, out.sha256_after.clone());
                                let _ = self.event_tx.send(DaemonEvent::ConfigChanged {
                                    client: out.target_client.slug().to_string(),
                                    server: out.target_server_name.clone(),
                                    enabled: false,
                                });
                            }
                            ResponsePayload::Ok(json!({
                                "dry_run": false,
                                "removed": out.removed_from_config,
                                "user_modified_skipped": out.skipped_user_modified,
                                "skipped_not_found": out.skipped_not_found,
                                "warning": out.detail,
                                "source_server_id": source_server_id,
                                "target_client": out.target_client.slug(),
                                "target_server_name": out.target_server_name,
                            }))
                        }
                        Err(api_err) => {
                            if api_err.code == ErrorCode::ErrNeedsManualReview {
                                self.needs_manual_review =
                                    Some(("wal".into(), api_err.message.clone()));
                            }
                            ResponsePayload::Error(api_err)
                        }
                    },
                    WalWorkResult::UnwrapMcp {
                        client,
                        server: _,
                        unsynced_targets,
                        outcome,
                    } => {
                        for (c, s) in &unsynced_targets {
                            let _ = self.event_tx.send(DaemonEvent::ConfigChanged {
                                client: c.slug().to_string(),
                                server: s.clone(),
                                enabled: false,
                            });
                        }
                        match outcome {
                            Ok(out) => {
                                self.connected_stubs.remove(&out.server_id);
                                if out.sha256_after != out.sha256_before {
                                    let target_path = client.default_config_path(&self.config.home);
                                    self.recent_writes
                                        .record(&target_path, out.sha256_after.clone());
                                }
                                if let Ok(cache_path) =
                                    self.paths.manifest_cache_path(&out.server_id)
                                {
                                    let _ = fs::remove_file(cache_path);
                                }
                                if let Some(ref sup) = self.broker_supervisor {
                                    sup.trigger_invalidate(out.server_id.clone(), 0);
                                }
                                let instance_key = format!("{}:{}", client.slug(), out.server_name);
                                let prev_dec =
                                    self.db.get_auto_wrap_decision(&instance_key).ok().flatten();
                                let auto_wrap_enabled = self
                                    .db
                                    .get_auto_wrap_policy(client)
                                    .ok()
                                    .flatten()
                                    .is_some_and(|p| p.enabled);
                                if prev_dec.as_ref().is_some_and(|d| d.decision == "approved")
                                    || auto_wrap_enabled
                                {
                                    let cfg_hmac = prev_dec
                                        .as_ref()
                                        .map(|d| d.config_hmac.clone())
                                        .unwrap_or_else(|| {
                                            self.hmac_key
                                                .hmac_config(
                                                    client.slug(),
                                                    &out.server_name,
                                                    None,
                                                    &[],
                                                    &[],
                                                    None,
                                                )
                                                .unwrap_or_default()
                                        });
                                    let _ = self.db.upsert_auto_wrap_decision(
                                        &AutoWrapDecisionRecord {
                                            instance_key,
                                            client,
                                            server_name: out.server_name.clone(),
                                            decision: "unwrapped_opt_out".to_string(),
                                            config_hmac: cfg_hmac,
                                            hmac_epoch: self.hmac_epoch,
                                            binary_sha256: prev_dec
                                                .as_ref()
                                                .and_then(|d| d.binary_sha256.clone()),
                                            approved_arg_hashes_json: prev_dec
                                                .as_ref()
                                                .and_then(|d| d.approved_arg_hashes_json.clone()),
                                            consecutive_failures: 0,
                                            next_retry_boot_uuid: None,
                                            next_retry_uptime_secs: None,
                                            updated_at: now_secs,
                                        },
                                    );
                                }
                                let host_instances =
                                    collect_client_host_instances(client, &self.latest_raw_procs);
                                if !host_instances.is_empty() {
                                    let _ = self.db.upsert_pending_unwrap_restart(
                                        &PendingUnwrapRestartRecord {
                                            client,
                                            server_name: out.server_name.clone(),
                                            unwrapped_boot_uuid: self.sleep_wake.boot_uuid.clone(),
                                            unwrapped_uptime_secs: clock_uptime_raw_secs(),
                                            unwrapped_wall_unix: now_secs,
                                            host_instances_json: serde_json::to_string(
                                                &host_instances,
                                            )
                                            .unwrap_or_else(|_| "[]".to_string()),
                                            dismissed: false,
                                        },
                                    );
                                }
                                let _ = self.event_tx.send(DaemonEvent::ConfigChanged {
                                    client: client.slug().to_string(),
                                    server: out.server_name.clone(),
                                    enabled: true,
                                });
                                ResponsePayload::Ok(json!({
                                    "unwrapped": true,
                                    "status": out.status,
                                    "dry_run": false,
                                    "server_id": out.server_id,
                                    "client": client.slug(),
                                    "server": out.server_name,
                                    "sha256_before": out.sha256_before,
                                    "sha256_after": out.sha256_after,
                                }))
                            }
                            Err(api_err) => {
                                if api_err.code == ErrorCode::ErrNeedsManualReview {
                                    self.needs_manual_review =
                                        Some(("wal".into(), api_err.message.clone()));
                                }
                                ResponsePayload::Error(api_err)
                            }
                        }
                    }
                    WalWorkResult::UnwrapAll {
                        outcomes,
                        removed_links,
                        remaining_wrapped,
                        remaining_links,
                        dangling_entries,
                        errors,
                        outcome,
                    } => match outcome {
                        Ok(()) => {
                            let server_ids = self.finish_unwrap_outcomes(&outcomes);
                            if remaining_wrapped == 0 && remaining_links == 0 {
                                if let Some(sup) = self.broker_supervisor.clone() {
                                    tokio::spawn(async move {
                                        let _ =
                                            sup.send_control(BrokerControlCommand::Shutdown).await;
                                    });
                                }
                            }
                            ResponsePayload::Ok(json!({
                                "dry_run": false,
                                "unwrapped": outcomes.len(),
                                "server_ids": server_ids,
                                "removed_links": removed_links,
                                "remaining_wrapped": remaining_wrapped,
                                "remaining_links": remaining_links,
                                "dangling_entries": dangling_entries,
                                "errors": errors,
                            }))
                        }
                        Err(api_err) => {
                            if api_err.code == ErrorCode::ErrNeedsManualReview {
                                self.needs_manual_review =
                                    Some(("wal".into(), api_err.message.clone()));
                            }
                            ResponsePayload::Error(api_err)
                        }
                    },
                    WalWorkResult::KillSwitchActivate {
                        outcomes,
                        removed_links,
                        remaining_wrapped,
                        remaining_links,
                        dangling_entries,
                        errors,
                        shutdown_broker,
                        outcome,
                    } => match outcome {
                        Ok(()) => {
                            let server_ids = self.finish_unwrap_outcomes(&outcomes);
                            if shutdown_broker && remaining_wrapped == 0 && remaining_links == 0 {
                                if let Some(sup) = self.broker_supervisor.clone() {
                                    tokio::spawn(async move {
                                        let _ =
                                            sup.send_control(BrokerControlCommand::Shutdown).await;
                                    });
                                }
                            }
                            ResponsePayload::Ok(json!({
                                "lazy_idle_minutes": self.lazy_idle_minutes,
                                "kill_switch": true,
                                "unwrapped": outcomes.len(),
                                "server_ids": server_ids,
                                "removed_links": removed_links,
                                "remaining_wrapped": remaining_wrapped,
                                "remaining_links": remaining_links,
                                "dangling_entries": dangling_entries,
                                "errors": errors,
                            }))
                        }
                        Err(api_err) => {
                            if api_err.code == ErrorCode::ErrNeedsManualReview {
                                self.needs_manual_review =
                                    Some(("wal".into(), api_err.message.clone()));
                            }
                            ResponsePayload::Error(api_err)
                        }
                    },
                    WalWorkResult::BindKeychainEnv {
                        client,
                        server_name,
                        env_key,
                        keychain_ref,
                        config_path,
                        caller_pid,
                        outcome,
                    } => match outcome {
                        Ok(out) => {
                            self.recent_writes
                                .record(&config_path, out.sha256_after.clone());
                            if out.resolved_path != config_path {
                                self.recent_writes
                                    .record(&out.resolved_path, out.sha256_after.clone());
                            }
                            self.invalidate_snapshot_caches();
                            if let Some(cleanup_err) = out.post_commit_cleanup_error {
                                let wal = WalEngine::new(
                                    &self.paths.journal_path,
                                    &self.stash,
                                    &self.db,
                                    &self.audit,
                                );
                                let cleanup_reconciled = match wal.recover_on_startup() {
                                    Ok(RecoveryReport {
                                        outcome:
                                            RecoveryOutcome::CompletedCommit
                                            | RecoveryOutcome::NoJournal,
                                        ..
                                    }) => {
                                        self.pending_committed_journal_reconcile = false;
                                        true
                                    }
                                    Ok(RecoveryReport {
                                        outcome:
                                            RecoveryOutcome::NeedsManualReview { tx_id, detail },
                                        ..
                                    }) => {
                                        self.needs_manual_review = Some((tx_id, detail));
                                        self.pending_committed_journal_reconcile = false;
                                        false
                                    }
                                    Ok(_) | Err(_) => {
                                        self.pending_committed_journal_reconcile = true;
                                        false
                                    }
                                };
                                tracing::warn!(
                                    client = client.slug(),
                                    server = %server_name,
                                    env_key = %env_key,
                                    caller_pid = caller_pid,
                                    tx_id = %out.tx_id,
                                    cleanup_reconciled = cleanup_reconciled,
                                    cleanup_error = %cleanup_err,
                                    "keychain env reference committed in client config via WAL, but post-commit cleanup encountered an error"
                                );
                                ResponsePayload::Ok(json!({
                                    "ok": true,
                                    "committed": true,
                                    "dry_run": false,
                                    "client": client.slug(),
                                    "server_name": server_name,
                                    "env_key": env_key,
                                    "keychain_ref": keychain_ref,
                                    "wrapped": false,
                                    "config_path": config_path.display().to_string(),
                                    "resolved_path": out.resolved_path.display().to_string(),
                                    "tx_id": out.tx_id,
                                    "cleanup_reconciled": cleanup_reconciled,
                                    "cleanup_warning": cleanup_err,
                                }))
                            } else {
                                tracing::info!(
                                    client = client.slug(),
                                    server = %server_name,
                                    env_key = %env_key,
                                    keychain_ref = %keychain_ref,
                                    caller_pid = caller_pid,
                                    wrapped = false,
                                    tx_id = %out.tx_id,
                                    "bound keychain env reference in client config via WAL"
                                );
                                ResponsePayload::Ok(json!({
                                    "ok": true,
                                    "committed": true,
                                    "dry_run": false,
                                    "client": client.slug(),
                                    "server_name": server_name,
                                    "env_key": env_key,
                                    "keychain_ref": keychain_ref,
                                    "wrapped": false,
                                    "config_path": config_path.display().to_string(),
                                    "resolved_path": out.resolved_path.display().to_string(),
                                    "tx_id": out.tx_id,
                                }))
                            }
                        }
                        Err(api_err) => {
                            if api_err.code == ErrorCode::ErrNeedsManualReview {
                                self.needs_manual_review =
                                    Some(("wal".into(), api_err.message.clone()));
                            } else if api_err_requires_committed_journal_reconcile(&api_err) {
                                let uncertain_tx_id = api_err
                                    .reconcile_summary
                                    .as_ref()
                                    .and_then(|s| s.get("tx_id"))
                                    .and_then(|v| v.as_str())
                                    .unwrap_or(tx_id.as_str());
                                let resolved_path = fs::canonicalize(&config_path)
                                    .unwrap_or_else(|_| config_path.clone());
                                durability_uncertain_summary = Some(json!({
                                    "outcome": "commit_durability_uncertain",
                                    "reconcile_required": true,
                                    "tx_id": uncertain_tx_id,
                                    "command": "bind_keychain_env",
                                    "client": client.slug(),
                                    "server_name": server_name,
                                    "env_key": env_key,
                                    "keychain_ref": keychain_ref,
                                    "config_path": config_path.display().to_string(),
                                    "resolved_path": resolved_path.display().to_string(),
                                }));
                            }
                            ResponsePayload::Error(api_err)
                        }
                    },
                };

                if let ResponsePayload::Error(ref api_err) = payload {
                    if api_err_requires_committed_journal_reconcile(api_err) {
                        self.pending_committed_journal_reconcile = true;
                        if durability_uncertain_summary.is_none() {
                            let uncertain_tx_id = api_err
                                .reconcile_summary
                                .as_ref()
                                .and_then(|s| s.get("tx_id"))
                                .and_then(|v| v.as_str())
                                .unwrap_or(tx_id.as_str());
                            durability_uncertain_summary = Some(json!({
                                "outcome": "commit_durability_uncertain",
                                "reconcile_required": true,
                                "tx_id": uncertain_tx_id,
                                "command": idem_binding
                                    .as_ref()
                                    .map(|b| b.command_name.as_str())
                                    .unwrap_or("wal"),
                            }));
                        }
                    }
                }

                self.reload_configured_servers();
                self.seq = self.seq.saturating_add(1);
                self.rebuild_dto_snapshot();
                self.sync_live_port_policy_state();
                let _ = self
                    .event_tx
                    .send(DaemonEvent::SnapshotUpdated { seq: self.seq });

                if let Some(ref key) = idempotency_key {
                    if let Some(ref uncertain_summary) = durability_uncertain_summary {
                        self.preserve_durability_uncertain_idempotency(
                            key,
                            uncertain_summary,
                            now_secs,
                        );
                    } else {
                        self.finalize_v5_idempotency(
                            key,
                            idem_binding.as_ref(),
                            &payload,
                            now_secs,
                        );
                    }
                    self.in_flight_idempotency.remove(key);
                }

                if let Some(tx) = coalesce_tx {
                    let _ = tx.send(payload.clone());
                }
                if let Some(tx) = reply_tx {
                    let _ = tx.send(ActorReply::Immediate(ResponseEnvelope {
                        request_id,
                        replayed: false,
                        payload,
                    }));
                }

                if self.pending_kill_switch_unwrap
                    && self.active_tx.is_none()
                    && self.needs_manual_review.is_none()
                {
                    self.kill_switch_retry_at = None;
                    self.start_async_kill_switch_unwrap();
                }
            }
            InternalMsg::ProxyControlFinished {
                idempotency_key,
                idem_binding,
                request_id,
                reply_tx,
                coalesce_tx,
                payload,
                stats_update,
                break_lock_audit,
            } => {
                if let Some(server_id) = break_lock_audit {
                    let now_secs = now_epoch_secs();
                    let _ = self.audit.append_redacted(&AuditEntry {
                        tx_id: format!("break-lock-{request_id}"),
                        timestamp_utc: AuditEntry::format_utc(now_secs),
                        epoch_secs: now_secs,
                        action: AuditAction::BreakLock,
                        client: None,
                        server_name: Some(server_id),
                        caller_exe: "mcp-pulsed".to_string(),
                        pid: self.broker_pid,
                        freed_bytes: None,
                        outcome: "COMMITTED".to_string(),
                        detail: Some("single_consumer_lock_released".to_string()),
                    });
                }
                if let Some(stats) = stats_update {
                    self.broker_alive = true;
                    self.broker_pid = Some(stats.broker_pid);
                    self.latest_pool_stats = stats;
                    self.manifest_metrics_cache.clear();
                    self.rebuild_dto_snapshot();
                    self.sync_live_port_policy_state();
                }

                let now_secs = now_epoch_secs();
                if let Some(ref key) = idempotency_key {
                    self.finalize_v5_idempotency(key, idem_binding.as_ref(), &payload, now_secs);
                    self.in_flight_idempotency.remove(key);
                }

                if let Some(tx) = coalesce_tx {
                    let _ = tx.send(payload.clone());
                }
                if let Some(tx) = reply_tx {
                    let _ = tx.send(ActorReply::Immediate(ResponseEnvelope {
                        request_id,
                        replayed: false,
                        payload,
                    }));
                }
            }
            InternalMsg::GovernanceReloadFinished {
                idempotency_key,
                idem_binding,
                request_id,
                reply_tx,
                coalesce_tx,
                kind,
                broker_result,
            } => {
                match &kind {
                    GovernanceReloadKind::ToolPinStrictBlock { server_id, .. }
                    | GovernanceReloadKind::ToolDriftReview { server_id, .. } => {
                        self.in_flight_tool_pin_reloads.remove(server_id);
                    }
                    GovernanceReloadKind::ToolPolicy { server_id } => {
                        self.in_flight_tool_policy_reloads.remove(server_id);
                    }
                    GovernanceReloadKind::WrappedKeychainBind { .. } => {}
                }
                let payload = match broker_result {
                    Ok(ack_version) => match kind {
                        GovernanceReloadKind::ToolPolicy { server_id } => {
                            self.manifest_metrics_cache.clear();
                            self.build_server_tools_policy_reply(&server_id, true)
                        }
                        GovernanceReloadKind::ToolPinStrictBlock {
                            server_id,
                            strict_block,
                            drift_state,
                            expected_pin_updated_at,
                        } => {
                            if ack_version == Some(expected_pin_updated_at) {
                                ResponsePayload::Ok(json!({
                                    "ok": true,
                                    "server_id": server_id,
                                    "strict_block": strict_block,
                                    "drift_state": drift_state,
                                    "broker_applied": true,
                                }))
                            } else if let Some(ack_rev) =
                                ack_version.filter(|&v| v > expected_pin_updated_at)
                            {
                                // Broker loaded a newer pin revision (e.g. concurrent drift);
                                // return the authoritative fields for that exact revision only if
                                // state_db currently matches `ack_rev`, never pairing stale fields.
                                match self.db.get_tool_pin(&server_id) {
                                    Ok(Some(cur)) if cur.updated_at.max(0) as u64 == ack_rev => {
                                        ResponsePayload::Ok(json!({
                                            "ok": true,
                                            "server_id": server_id,
                                            "strict_block": cur.strict_block,
                                            "drift_state": cur.drift_state,
                                            "broker_applied": true,
                                        }))
                                    }
                                    _ => ResponsePayload::Error(
                                        ApiError::new(
                                            ErrorCode::ErrBrokerUnavailable,
                                            format!(
                                                "strict-block setting saved in state DB (rev {expected_pin_updated_at}), but broker ACKed newer pin revision {ack_rev} that no longer matches current DB row"
                                            ),
                                        )
                                        .with_hint(
                                            "Strict-block setting is saved in state.db; retry confirmation with SetToolPinStrictBlock (reload_only=true) without overwriting newer edits.",
                                        ),
                                    ),
                                }
                            } else {
                                ResponsePayload::Error(
                                    ApiError::new(
                                        ErrorCode::ErrBrokerUnavailable,
                                        format!(
                                            "strict-block setting saved in state DB (rev {expected_pin_updated_at}), but broker ACK did not confirm that pin revision (got {ack_version:?})"
                                        ),
                                    )
                                    .with_hint(
                                        "Strict-block setting is saved in state.db; retry confirmation with SetToolPinStrictBlock (reload_only=true) without overwriting newer edits.",
                                    ),
                                )
                            }
                        }
                        GovernanceReloadKind::ToolDriftReview {
                            instance_key,
                            server_id,
                            approve,
                            expected_config_hmac,
                            expected_rowid,
                            expected_pin_updated_at,
                            client_slug,
                            server_name,
                        } => match expected_pin_updated_at {
                            Some(expected_rev) if ack_version == Some(expected_rev) => {
                                self.clear_pending_drift_review_decision(
                                    &instance_key,
                                    expected_rowid,
                                    idempotency_key.as_deref(),
                                );
                                self.finalize_tool_drift_review_queue_delete(
                                    &instance_key,
                                    &server_id,
                                    approve,
                                    &expected_config_hmac,
                                    expected_rowid,
                                    &client_slug,
                                    &server_name,
                                    true,
                                )
                            }
                            None => {
                                self.clear_pending_drift_review_decision(
                                    &instance_key,
                                    expected_rowid,
                                    idempotency_key.as_deref(),
                                );
                                self.finalize_tool_drift_review_queue_delete(
                                    &instance_key,
                                    &server_id,
                                    approve,
                                    &expected_config_hmac,
                                    expected_rowid,
                                    &client_slug,
                                    &server_name,
                                    true,
                                )
                            }
                            Some(expected_rev) => {
                                // Broker ACK did not confirm this exact pin revision.
                                // If a newer drift or newer pin update (e.g. SetToolPinStrictBlock)
                                // superseded this decision while reload was in flight, report
                                // superseded without deleting the newer row or rewriting the pin;
                                // otherwise keep the saved pin revision for reload recovery.
                                let row_superseded =
                                    match self.db.get_review_queue_item_with_rowid(&instance_key) {
                                        Ok(Some((cur, cur_rowid))) => {
                                            cur.kind != "tool_drift"
                                                || cur.config_hmac != expected_config_hmac
                                                || cur_rowid != expected_rowid
                                        }
                                        Ok(None) => true,
                                        Err(_) => false,
                                    };
                                let current_pin = self.db.get_tool_pin(&server_id).ok().flatten();
                                let pin_superseded = current_pin
                                    .as_ref()
                                    .is_none_or(|p| p.updated_at.max(0) as u64 != expected_rev);
                                if ack_version.is_some_and(|v| v > expected_rev)
                                    && (row_superseded || pin_superseded)
                                {
                                    self.clear_pending_drift_review_decision(
                                        &instance_key,
                                        expected_rowid,
                                        idempotency_key.as_deref(),
                                    );
                                    self.manifest_metrics_cache.clear();
                                    self.seq = self.seq.saturating_add(1);
                                    self.rebuild_dto_snapshot();
                                    let _ = self
                                        .event_tx
                                        .send(DaemonEvent::SnapshotUpdated { seq: self.seq });
                                    let current_drift_state = current_pin
                                        .as_ref()
                                        .map(|p| p.drift_state.clone())
                                        .unwrap_or_else(|| {
                                            if approve { "clean" } else { "blocked" }.to_string()
                                        });
                                    let current_strict_block = current_pin
                                        .as_ref()
                                        .map(|p| p.strict_block)
                                        .unwrap_or(!approve);
                                    ResponsePayload::Ok(json!({
                                        "resolved": false,
                                        "approved": approve,
                                        "kind": "tool_drift",
                                        "instance_key": instance_key,
                                        "server_id": server_id,
                                        "reviewed_sha256": expected_config_hmac,
                                        "superseded": true,
                                        "superseded_by_newer_drift": row_superseded,
                                        "drift_state": current_drift_state,
                                        "strict_block": current_strict_block,
                                        "broker_applied": false,
                                        "client": client_slug,
                                        "server": server_name,
                                    }))
                                } else {
                                    let op_label = if approve {
                                        "tool drift approval"
                                    } else {
                                        "tool drift rejection"
                                    };
                                    ResponsePayload::Error(
                                        ApiError::new(
                                            ErrorCode::ErrBrokerUnavailable,
                                            format!(
                                                "{op_label} saved in state DB (rev {expected_rev}), but connected broker ACK did not confirm that exact pin revision (got {ack_version:?})"
                                            ),
                                        )
                                        .with_hint(
                                            "Review item remains pending; confirm live broker enforcement with SetToolPinStrictBlock (reload_only=true) or retry ResolveReviewItem (which verifies saved pin rev before finalizing without rewriting newer edits).",
                                        ),
                                    )
                                }
                            }
                        },
                        GovernanceReloadKind::WrappedKeychainBind {
                            server_id,
                            saved_config_version,
                            client_slug,
                            server_name,
                            env_key,
                            keychain_ref,
                            config_path,
                        } => {
                            let superseded = self
                                .db
                                .get_wrapped_server(&server_id)
                                .ok()
                                .flatten()
                                .is_none_or(|cur| cur.config_version != saved_config_version);
                            let version_confirmed =
                                ack_version.is_none_or(|v| v >= u64::from(saved_config_version));
                            let mut val = json!({
                                "ok": true,
                                "committed": true,
                                "dry_run": false,
                                "client": client_slug,
                                "server_name": server_name,
                                "env_key": env_key,
                                "keychain_ref": keychain_ref,
                                "wrapped": true,
                                "broker_invalidated": version_confirmed,
                                "broker_applied": version_confirmed && !superseded,
                                "superseded": superseded,
                                "config_path": config_path,
                            });
                            if !version_confirmed {
                                if let Some(obj) = val.as_object_mut() {
                                    obj.insert(
                                        "warning".to_string(),
                                        json!(format!(
                                            "keychain env reference saved in state DB (config_version {saved_config_version}), but broker acknowledged older config_version ({ack_version:?}); run `mcp-pulse proxy sleep {server_id}` or restart the broker so warm instances respawn with the new reference"
                                        )),
                                    );
                                }
                            } else if superseded {
                                if let Some(obj) = val.as_object_mut() {
                                    obj.insert(
                                        "warning".to_string(),
                                        json!(format!(
                                            "keychain env reference saved at config_version {saved_config_version} and broker acknowledged invalidation, but a newer config update superseded it in state DB"
                                        )),
                                    );
                                }
                            }
                            ResponsePayload::Ok(val)
                        }
                    },
                    Err(reason) => match kind {
                        // SQLite already committed the wrapped Keychain binding; return Ok with
                        // `committed: true, broker_applied: false` so idempotency records the
                        // committed write and callers do NOT retry BindKeychainEnv with a stale ref
                        // (which could overwrite a newer bind). Callers sleep the server or restart
                        // the broker to respawn warm instances with the updated env without re-mutating state DB.
                        GovernanceReloadKind::WrappedKeychainBind {
                            server_id,
                            saved_config_version,
                            client_slug,
                            server_name,
                            env_key,
                            keychain_ref,
                            config_path,
                        } => {
                            let superseded = self
                                .db
                                .get_wrapped_server(&server_id)
                                .ok()
                                .flatten()
                                .is_none_or(|cur| cur.config_version != saved_config_version);
                            ResponsePayload::Ok(json!({
                                "ok": true,
                                "committed": true,
                                "dry_run": false,
                                "client": client_slug,
                                "server_name": server_name,
                                "env_key": env_key,
                                "keychain_ref": keychain_ref,
                                "wrapped": true,
                                "broker_invalidated": false,
                                "broker_applied": false,
                                "superseded": superseded,
                                "warning": format!(
                                    "keychain env reference saved in state DB for wrapped server, but connected broker did not confirm InvalidateConfig ({reason}); run `mcp-pulse proxy sleep {server_id}` or restart the broker so warm instances respawn with the new reference"
                                ),
                                "config_path": config_path,
                            }))
                        }
                        other_kind => {
                            let (op_label, reload_label, recovery_hint) = match &other_kind {
                                GovernanceReloadKind::ToolPolicy { .. } => (
                                    "tool policy",
                                    "ReloadToolPolicies",
                                    "Tool policy change is saved in state.db; confirm live broker enforcement without overwriting newer edits by sending an empty SetServerToolPolicy request (mode=null, set_tools=[], reset=false).",
                                ),
                                GovernanceReloadKind::ToolPinStrictBlock { .. } => (
                                    "strict-block setting",
                                    "ReloadToolPins",
                                    "Strict-block setting is saved in state.db; confirm live broker enforcement without overwriting newer edits by sending SetToolPinStrictBlock with reload_only=true.",
                                ),
                                GovernanceReloadKind::ToolDriftReview { approve: true, .. } => (
                                    "tool drift approval",
                                    "ReloadToolPins",
                                    "Tool drift approval is saved in state.db; confirm live broker enforcement without overwriting newer edits by running SetToolPinStrictBlock (reload_only=true) or retrying ResolveReviewItem (which verifies the saved pin revision before finalizing).",
                                ),
                                GovernanceReloadKind::ToolDriftReview {
                                    approve: false, ..
                                } => (
                                    "tool drift rejection",
                                    "ReloadToolPins",
                                    "Tool drift rejection is saved in state.db; confirm live broker enforcement without overwriting newer edits by running SetToolPinStrictBlock (reload_only=true) or retrying ResolveReviewItem (which verifies the saved pin revision before finalizing).",
                                ),
                                GovernanceReloadKind::WrappedKeychainBind { .. } => unreachable!(),
                            };
                            ResponsePayload::Error(
                                ApiError::new(
                                    ErrorCode::ErrBrokerUnavailable,
                                    format!(
                                        "{op_label} saved in state DB, but connected broker did not confirm {reload_label}: {reason}"
                                    ),
                                )
                                .with_hint(recovery_hint),
                            )
                        }
                    },
                };

                let now_secs = now_epoch_secs();
                if let Some(ref key) = idempotency_key {
                    self.finalize_v5_idempotency(key, idem_binding.as_ref(), &payload, now_secs);
                    self.in_flight_idempotency.remove(key);
                }

                if let Some(tx) = coalesce_tx {
                    let _ = tx.send(payload.clone());
                }
                if let Some(tx) = reply_tx {
                    let _ = tx.send(ActorReply::Immediate(ResponseEnvelope {
                        request_id,
                        replayed: false,
                        payload,
                    }));
                }
                self.flush_pending_auto_pin_reloads();
            }
            InternalMsg::PathSnapshotRefreshed { dto } => {
                self.cached_path_snapshot = dto.clone();
                self.binary_health_cache.clear();
                self.clear_lineage_path_cache();
                let path_joined = dto.entries.join(":");
                let _ = persist_path_snapshot(&self.db, &dto, now_epoch_secs());
                if let Some(ref sup) = self.broker_supervisor {
                    let sup_clone = sup.clone();
                    tokio::spawn(async move {
                        let _ = sup_clone
                            .send_control(BrokerControlCommand::UpdatePathSnapshot {
                                path_env: path_joined,
                            })
                            .await;
                    });
                }
                self.seq = self.seq.saturating_add(1);
                self.rebuild_dto_snapshot();
                let _ = self
                    .event_tx
                    .send(DaemonEvent::SnapshotUpdated { seq: self.seq });
            }
            InternalMsg::OpenCodeSleepFinished {
                report,
                time_wait_sockets,
            } => {
                self.opencode_sleep_in_flight = false;
                if report.serve_killed || !report.planned_pids.is_empty() {
                    self.opencode_last_sleep_freed_mb = Some(report.freed_mb);
                    self.opencode_last_dry_run_note = Some(format!(
                        "Slept opencode-cli serve (PID {}, freed ~{} MB, late_children={}, TIME_WAIT={time_wait_sockets})",
                        report.serve_pid,
                        report.freed_mb,
                        report.late_children_caught.len(),
                    ));
                    let now_secs = now_epoch_secs();
                    let _ = self.audit.append_redacted(&AuditEntry {
                        tx_id: format!("opencode-sleep-{}-{}", report.serve_pid, now_secs),
                        timestamp_utc: AuditEntry::format_utc(now_secs),
                        epoch_secs: now_secs,
                        action: AuditAction::AutoIdleKill,
                        client: Some(ClientId::OpenCodeJsonc),
                        server_name: Some("opencode-cli serve".to_string()),
                        caller_exe: "mcp-pulsed".to_string(),
                        pid: Some(report.serve_pid),
                        freed_bytes: Some(report.freed_bytes),
                        outcome: "SLEEP_COMMITTED".to_string(),
                        detail: Some(format!(
                            "planned={:?} late_children={:?} time_wait={time_wait_sockets}",
                            report.planned_pids, report.late_children_caught
                        )),
                    });
                    let _ = self.event_tx.send(DaemonEvent::AutoReapTriggered {
                        reason: "opencode_auto_sleep".to_string(),
                        pids: report.planned_pids,
                        freed_mb: report.freed_mb,
                    });
                    self.rebuild_dto_snapshot();
                }
            }
            InternalMsg::AttachBrokerSupervisor(handle) => {
                self.broker_supervisor = Some(handle);
                self.flush_pending_auto_pin_reloads();
            }
            InternalMsg::AutoPinReloadFinished {
                server_id,
                requested_rev,
                broker_acked,
                confirmed_version,
            } => {
                self.auto_pin_reloads_in_flight.remove(&server_id);
                let pin_terminal = match self.db.get_tool_pin(&server_id) {
                    Ok(None) => {
                        broker_acked
                            || self
                                .db
                                .get_wrapped_server(&server_id)
                                .ok()
                                .flatten()
                                .is_none()
                    }
                    Ok(Some(pin)) => pin.drift_state != "clean",
                    Err(_) => false,
                };
                if pin_terminal {
                    self.pending_auto_pin_reloads.remove(&server_id);
                    return;
                }
                let mut should_remove = false;
                let mut retry_now = false;
                if let Some(entry) = self.pending_auto_pin_reloads.get_mut(&server_id) {
                    match confirmed_version {
                        Some(v) if v >= entry.required_rev => {
                            should_remove = true;
                        }
                        Some(v) if v >= requested_rev && entry.required_rev > v => {
                            entry.next_retry_after = None;
                            entry.attempts = 0;
                            retry_now = true;
                        }
                        _ => {
                            entry.attempts = entry.attempts.saturating_add(1);
                            if entry.attempts >= MAX_AUTO_PIN_RELOAD_ATTEMPTS {
                                tracing::warn!(
                                    server_id = %server_id,
                                    requested_rev,
                                    required_rev = entry.required_rev,
                                    attempts = entry.attempts,
                                    "dropping unconfirmed auto-pin ReloadToolPins after max retries"
                                );
                                should_remove = true;
                            } else {
                                let shift = u32::from(entry.attempts.saturating_sub(1).min(6));
                                let backoff =
                                    Duration::from_millis(500u64.saturating_mul(1u64 << shift))
                                        .min(Duration::from_secs(30));
                                tracing::debug!(
                                    server_id = %server_id,
                                    requested_rev,
                                    required_rev = entry.required_rev,
                                    attempts = entry.attempts,
                                    confirmed_version = ?confirmed_version,
                                    "auto-pin ReloadToolPins not yet confirmed; scheduling retry"
                                );
                                entry.next_retry_after = Some(Instant::now() + backoff);
                            }
                        }
                    }
                }
                if should_remove {
                    self.pending_auto_pin_reloads.remove(&server_id);
                } else if retry_now {
                    self.flush_pending_auto_pin_reloads();
                }
            }
            InternalMsg::DisableV2Detected => {
                self.v2_kill_switch_active = true;
                self.start_async_kill_switch_unwrap();
                self.rebuild_dto_snapshot();
                self.sync_live_port_policy_state();
            }
            InternalMsg::DisableV2Cleared => {
                self.v2_kill_switch_active = check_kill_switch_file(&self.paths);
                if !self.v2_kill_switch_active {
                    self.clear_kill_switch_unwrap_retry();
                }
                self.rebuild_dto_snapshot();
                self.sync_live_port_policy_state();
            }
            InternalMsg::BrokerStatsUpdated { alive, pid, stats } => {
                self.broker_alive = alive;
                self.broker_pid = pid;
                if alive {
                    self.flush_pending_auto_pin_reloads();
                }
                if let Some(s) = stats {
                    if self.latest_pool_stats.instances.len() != s.instances.len()
                        || self.latest_pool_stats.active_stub_config_versions
                            != s.active_stub_config_versions
                    {
                        self.manifest_metrics_cache.clear();
                    }
                    self.latest_pool_stats = s;
                }
                self.rebuild_dto_snapshot();
                self.sync_live_port_policy_state();
            }
            InternalMsg::BrokerReportReceived(report) => {
                let changed = self.handle_broker_report(report);
                if changed {
                    self.sync_live_port_policy_state();
                }
            }
            InternalMsg::ExternalConfigChanged(ev) => {
                if self.flag_pending_has_entries {
                    if let Ok(raw) = fs::read_to_string(&ev.path) {
                        let adapter = adapter_for(ev.client);
                        if let Ok(servers) = adapter.list_servers(&raw) {
                            if let Ok(cleared) = self
                                .flag_verifier
                                .on_external_config_reload(&self.db, ev.client, &servers)
                            {
                                if !cleared.is_empty() {
                                    self.flag_pending_has_entries = self
                                        .db
                                        .list_flag_pending()
                                        .map(|v| !v.is_empty())
                                        .unwrap_or(true);
                                }
                            }
                        }
                    }
                }
                self.schedule_auto_wrap_eval(ev.client);
                self.reload_configured_servers();
                self.seq = self.seq.saturating_add(1);
                self.rebuild_dto_snapshot();
                self.sync_live_port_policy_state();
            }
            InternalMsg::UiEventConnected => {
                self.ui_event_connected_count = self.ui_event_connected_count.saturating_add(1);
                self.ui_disconnected_since = None;
            }
            InternalMsg::UiEventDisconnected => {
                self.ui_event_connected_count = self.ui_event_connected_count.saturating_sub(1);
                if self.ui_event_connected_count == 0 {
                    self.ui_disconnected_since = Some(Instant::now());
                }
            }
            InternalMsg::UiPeerRegistered { pid, start_abstime } => {
                if pid > 1 && start_abstime > 0 {
                    *self
                        .connected_ui_peers
                        .entry((pid, start_abstime))
                        .or_insert(0) += 1;
                    self.sync_live_port_policy_state();
                }
            }
            InternalMsg::UiPeerUnregistered { pid, start_abstime } => {
                if let Some(cnt) = self.connected_ui_peers.get_mut(&(pid, start_abstime)) {
                    *cnt = cnt.saturating_sub(1);
                    if *cnt == 0 {
                        self.connected_ui_peers.remove(&(pid, start_abstime));
                    }
                    self.sync_live_port_policy_state();
                }
            }
            InternalMsg::ListDevPortsCompleted {
                quota_key,
                is_ui,
                include_all,
                policy_ctx,
                scan_res,
                request_id,
                reply_tx,
            } => {
                self.ports_manager.finish_list_dev_ports(
                    quota_key,
                    is_ui,
                    include_all,
                    policy_ctx,
                    scan_res,
                    request_id,
                    reply_tx,
                );
            }
            InternalMsg::PrepareDryRunScanCompleted {
                quota_key,
                is_ui,
                port,
                target_owners,
                immediate_kill,
                expect_risk_digest,
                policy_ctx,
                scan_res,
                request_id,
                reply_tx,
            } => {
                self.ports_manager.finish_prepare_dry_run_scan(
                    quota_key,
                    is_ui,
                    port,
                    target_owners,
                    immediate_kill,
                    expect_risk_digest,
                    policy_ctx,
                    scan_res,
                    request_id,
                    reply_tx,
                );
            }
            InternalMsg::PrepareWithSnapshotCompleted {
                quota_key,
                is_ui,
                idempotency_key,
                raw_scan,
                port,
                target_owners,
                immediate_kill,
                dry_run,
                expect_risk_digest,
                policy_ctx,
                request_id,
                reply_tx,
            } => {
                self.ports_manager.finish_prepare_with_snapshot(
                    quota_key,
                    is_ui,
                    idempotency_key,
                    raw_scan,
                    port,
                    target_owners,
                    immediate_kill,
                    dry_run,
                    expect_risk_digest,
                    policy_ctx,
                    request_id,
                    reply_tx,
                );
            }
            InternalMsg::PortKillWorkerFinished {
                execution_id,
                key,
                outcome,
                reply_tx,
                request_id,
            } => {
                self.ports_manager.finish_kill_port(
                    execution_id,
                    &key,
                    outcome,
                    reply_tx,
                    request_id,
                );
            }
            InternalMsg::QueryAutoIdlePaused(tx) => {
                let paused = !self.auto_reap.auto_idle_enabled || self.foreground_state_unknown;
                let _ = tx.send(paused);
            }
        }
    }

    fn clear_in_progress_idempotency(&self, key: &str) {
        let _ = self.db.conn().execute(
            "DELETE FROM idempotency_cache WHERE key = ?1 AND status = 'in_progress'",
            [key],
        );
    }

    fn preserve_durability_uncertain_idempotency(
        &self,
        key: &str,
        summary: &serde_json::Value,
        now_secs: i64,
    ) {
        if let Ok(summary_json) = serde_json::to_string(summary) {
            let expires_at = now_secs.saturating_add(86_400);
            let _ = self.db.conn().execute(
                "UPDATE idempotency_cache
                 SET redacted_summary_json = ?2,
                     expires_at = MAX(expires_at, ?3)
                 WHERE key = ?1 AND status IN ('in_progress', 'expired_in_progress')",
                (key, &summary_json, expires_at),
            );
        }
    }

    fn lookup_durability_uncertain_summary(&self, key: &str) -> Option<serde_json::Value> {
        let raw: Option<String> = self
            .db
            .conn()
            .query_row(
                "SELECT redacted_summary_json FROM idempotency_cache WHERE key = ?1",
                [key],
                |row| row.get(0),
            )
            .ok()
            .flatten();
        let val = raw
            .as_deref()
            .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok())?;
        if val.get("outcome").and_then(|v| v.as_str()) == Some("commit_durability_uncertain")
            && val
                .get("tx_id")
                .and_then(|v| v.as_str())
                .is_some_and(|t| !t.is_empty())
        {
            Some(val)
        } else {
            None
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn reconcile_durability_uncertain_idempotency_retry(
        &mut self,
        key: &str,
        caller_identity: &str,
        cmd_name: &str,
        payload_sha256: &str,
        summary: &serde_json::Value,
        req_id: Uuid,
        reply_tx: Option<oneshot::Sender<ActorReply>>,
        now_secs: i64,
    ) {
        let tx_id = summary
            .get("tx_id")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();
        if self.active_tx.is_some() {
            if let Some(tx) = reply_tx {
                let _ = tx.send(ActorReply::Immediate(ResponseEnvelope::err(
                    req_id,
                    false,
                    ApiError::new(
                        ErrorCode::ErrTxInProgress,
                        format!(
                            "another WAL transaction is active; retry key '{key}' once it settles to reconcile tx '{tx_id}'"
                        ),
                    )
                    .with_reconcile_summary(summary.clone()),
                )));
            }
            return;
        }
        if let Some((ref m_tx, ref detail)) = self.needs_manual_review {
            if let Some(tx) = reply_tx {
                let _ = tx.send(ActorReply::Immediate(ResponseEnvelope::err(
                    req_id,
                    false,
                    ApiError::new(
                        ErrorCode::ErrNeedsManualReview,
                        format!("WAL requires manual review for {m_tx}: {detail}"),
                    )
                    .with_reconcile_summary(summary.clone()),
                )));
            }
            return;
        }

        // If a journal is still present on disk, reconcile it first without re-patching the config.
        if self.paths.journal_path.exists() {
            self.pending_committed_journal_reconcile = true;
        }
        if let Err(err) = self.try_reconcile_pending_committed_journal() {
            let api_err = if err.code == ErrorCode::ErrNeedsManualReview {
                err.with_reconcile_summary(summary.clone())
            } else {
                ApiError::new(
                    ErrorCode::ErrBusy,
                    format!(
                        "WAL commit durability for tx '{tx_id}' is still unresolved: {}",
                        err.message
                    ),
                )
                .with_hint(
                    "The original transaction reservation is preserved; retry once filesystem sync recovers so the transaction settles without re-patching config.",
                )
                .with_reconcile_summary(summary.clone())
            };
            if let Some(tx) = reply_tx {
                let _ = tx.send(ActorReply::Immediate(ResponseEnvelope::err(
                    req_id, false, api_err,
                )));
            }
            return;
        }

        match self.db.is_tx_processed(&tx_id) {
            Ok(true) => {
                // Original transaction is proven durably committed & reconciled — settle the
                // idempotency key WITHOUT re-running the config patch (preserving any newer bind).
                let ok_val = if summary.get("command").and_then(|v| v.as_str())
                    == Some("bind_keychain_env")
                {
                    let cfg_path = summary
                        .get("config_path")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default();
                    let res_path = summary
                        .get("resolved_path")
                        .and_then(|v| v.as_str())
                        .unwrap_or(cfg_path);
                    json!({
                        "ok": true,
                        "committed": true,
                        "dry_run": false,
                        "reconciled": true,
                        "client": summary.get("client").and_then(|v| v.as_str()).unwrap_or_default(),
                        "server_name": summary.get("server_name").and_then(|v| v.as_str()).unwrap_or_default(),
                        "env_key": summary.get("env_key").and_then(|v| v.as_str()).unwrap_or_default(),
                        "keychain_ref": summary.get("keychain_ref").and_then(|v| v.as_str()).unwrap_or_default(),
                        "wrapped": false,
                        "config_path": cfg_path,
                        "resolved_path": res_path,
                        "tx_id": tx_id,
                    })
                } else {
                    json!({
                        "ok": true,
                        "committed": true,
                        "reconciled": true,
                        "tx_id": tx_id,
                    })
                };
                let payload = ResponsePayload::Ok(ok_val);
                let raw_summary = serde_json::to_string(summary).ok();
                if let Ok(json_str) = serde_json::to_string(&payload) {
                    let _ = self.db.complete_idempotency_v5(
                        key,
                        caller_identity,
                        cmd_name,
                        payload_sha256,
                        &json_str,
                        raw_summary.as_deref(),
                        now_secs,
                    );
                }
                self.invalidate_snapshot_caches();
                self.reload_configured_servers();
                self.seq = self.seq.saturating_add(1);
                self.rebuild_dto_snapshot();
                let _ = self
                    .event_tx
                    .send(DaemonEvent::SnapshotUpdated { seq: self.seq });
                if let Some(tx) = reply_tx {
                    let _ = tx.send(ActorReply::Immediate(ResponseEnvelope {
                        request_id: req_id,
                        replayed: false,
                        payload,
                    }));
                }
            }
            Ok(false) => {
                // Journal is absent and tx_id was never recorded in tx_processed (e.g. rolled back
                // before durable commit on power loss). Never silently re-patch over a newer bind;
                // require explicit reconciliation and a fresh idempotency key.
                let mut detail = summary.clone();
                if let Some(obj) = detail.as_object_mut() {
                    obj.insert("outcome".to_string(), json!("tx_not_confirmed_committed"));
                }
                if let Some(tx) = reply_tx {
                    let _ = tx.send(ActorReply::Immediate(ResponseEnvelope::err(
                        req_id,
                        false,
                        ApiError::new(
                            ErrorCode::ErrTxReconcileRequired,
                            format!(
                                "durability-uncertain tx '{tx_id}' for key '{key}' was not confirmed committed after recovery; inspect current config and reconcile key before submitting a new request"
                            ),
                        )
                        .with_reconcile_summary(detail),
                    )));
                }
            }
            Err(e) => {
                if let Some(tx) = reply_tx {
                    let _ = tx.send(ActorReply::Immediate(ResponseEnvelope::err(
                        req_id,
                        false,
                        map_core_err(e),
                    )));
                }
            }
        }
    }

    fn clear_pending_drift_review_decision(
        &mut self,
        instance_key: &str,
        expected_rowid: i64,
        idem_key: Option<&str>,
    ) {
        if self
            .pending_drift_review_decisions
            .get(instance_key)
            .is_some_and(|d| d.expected_rowid == expected_rowid)
        {
            self.pending_drift_review_decisions.remove(instance_key);
        }
        if let Some(k) = idem_key {
            self.drift_review_recovery_by_key.remove(k);
        }
        self.drift_review_recovery_by_key
            .retain(|_, d| !(d.instance_key == instance_key && d.expected_rowid == expected_rowid));
    }

    fn schedule_kill_switch_unwrap_retry(&mut self) {
        self.pending_kill_switch_unwrap = true;
        let delay = self.kill_switch_retry_backoff.clamp(
            KILL_SWITCH_RETRY_INITIAL_BACKOFF,
            KILL_SWITCH_RETRY_MAX_BACKOFF,
        );
        self.kill_switch_retry_at = Some(Instant::now() + delay);
        self.kill_switch_retry_backoff = delay.saturating_mul(2).min(KILL_SWITCH_RETRY_MAX_BACKOFF);
    }

    fn clear_kill_switch_unwrap_retry(&mut self) {
        self.pending_kill_switch_unwrap = false;
        self.kill_switch_retry_at = None;
        self.kill_switch_retry_backoff = KILL_SWITCH_RETRY_INITIAL_BACKOFF;
    }

    fn process_due_kill_switch_unwrap_retry(&mut self) {
        let Some(due) = self.kill_switch_retry_at else {
            return;
        };
        if Instant::now() < due {
            return;
        }
        self.kill_switch_retry_at = None;
        if !self.pending_kill_switch_unwrap {
            self.kill_switch_retry_backoff = KILL_SWITCH_RETRY_INITIAL_BACKOFF;
            return;
        }
        self.start_async_kill_switch_unwrap();
    }

    fn finalize_v5_idempotency(
        &self,
        key: &str,
        binding: Option<&IdemBinding>,
        payload: &ResponsePayload,
        now_secs: i64,
    ) {
        if should_cache_idempotency_payload(payload) {
            if let Ok(json_str) = serde_json::to_string(payload) {
                if let Some(b) = binding {
                    let _ = self.db.complete_idempotency_v5(
                        key,
                        &b.caller_identity,
                        &b.command_name,
                        &b.payload_sha256,
                        &json_str,
                        Some(&b.summary_json),
                        now_secs,
                    );
                } else {
                    let _ = self.db.put_idempotency(key, &json_str, now_secs);
                }
            }
        } else {
            self.clear_in_progress_idempotency(key);
        }
    }

    fn schedule_auto_wrap_eval(&mut self, client: ClientId) {
        if client == ClientId::Hermes {
            return;
        }
        let due_at = Instant::now() + self.config.test_auto_wrap_debounce;
        self.pending_auto_wrap
            .entry(client)
            .and_modify(|b| {
                b.due_at = due_at;
                b.parse_retries = 0;
            })
            .or_insert(PendingAutoWrapBatch {
                due_at,
                parse_retries: 0,
            });
    }

    fn process_due_auto_wrap_batches(&mut self) {
        let now_inst = Instant::now();
        let due_clients: Vec<(ClientId, u8)> = self
            .pending_auto_wrap
            .iter()
            .filter(|(_, b)| now_inst >= b.due_at)
            .map(|(c, b)| (*c, b.parse_retries))
            .collect();
        if due_clients.is_empty() {
            return;
        }
        if self.active_tx.is_some() || self.needs_manual_review.is_some() {
            return;
        }

        let proxy_bin = resolve_binary_for_daemon(
            &self.config.home,
            self.config.proxy_bin.as_deref(),
            "mcp-pulse",
        )
        .unwrap_or_else(|| self.config.home.join(".local/bin/mcp-pulse"));
        let now_secs = now_epoch_secs();
        let boot_uuid = self.sleep_wake.boot_uuid.clone();
        let uptime_secs = clock_uptime_raw_secs();
        let mut any_changed = false;

        for (client, retries) in due_clients {
            self.pending_auto_wrap.remove(&client);
            let tx_prefix = format!("autowrap-{}-{}", client.slug(), Uuid::new_v4());
            match run_auto_wrap_pass_for_client(
                &self.config.home,
                &self.paths,
                &self.db,
                &self.audit,
                &self.stash,
                &self.hmac_key,
                &self.recent_writes,
                client,
                &self.cached_path_snapshot.entries,
                &proxy_bin,
                self.lazy_idle_minutes,
                &boot_uuid,
                uptime_secs,
                now_secs,
                &tx_prefix,
            ) {
                AutoWrapPassOutcome::RetryParseLater => {
                    // 1s + 3s transient parse retry before counting an Auto-Wrap failure.
                    let delay = match retries {
                        0 => Some(Duration::from_secs(1)),
                        1 => Some(Duration::from_secs(3)),
                        _ => None,
                    };
                    if let Some(d) = delay {
                        self.pending_auto_wrap.insert(
                            client,
                            PendingAutoWrapBatch {
                                due_at: Instant::now() + d,
                                parse_retries: retries + 1,
                            },
                        );
                    }
                }
                AutoWrapPassOutcome::Processed {
                    wrapped,
                    db_changed,
                } => {
                    if !wrapped.is_empty() {
                        for out in wrapped {
                            self.record_wrap_outcome_side_effects(&out);
                        }
                        any_changed = true;
                    } else if db_changed {
                        any_changed = true;
                    }
                }
            }
        }

        if any_changed {
            self.reload_configured_servers();
            self.seq = self.seq.saturating_add(1);
            self.rebuild_dto_snapshot();
            self.sync_live_port_policy_state();
            let _ = self
                .event_tx
                .send(DaemonEvent::SnapshotUpdated { seq: self.seq });
        }
    }

    fn compute_live_port_policy_state(
        &self,
        wrapped_override: Option<Result<&[WrappedServerRecord], ()>>,
    ) -> LivePortPolicyState {
        let mut managed_mcp_roots: BTreeSet<(u32, u64)> = BTreeSet::new();
        let mut managed_registry_state = if self.needs_manual_review.is_some() {
            ManagedMcpRegistryState::StaleOrUnreadable
        } else {
            ManagedMcpRegistryState::Verified
        };

        let owned_wrapped: Option<Result<Vec<WrappedServerRecord>, ()>> =
            if wrapped_override.is_none() {
                Some(self.db.list_wrapped_servers().map_err(|_| ()))
            } else {
                None
            };
        let wrapped_res: Result<&[WrappedServerRecord], ()> = match wrapped_override {
            Some(res) => res,
            None => owned_wrapped
                .as_ref()
                .expect("owned_wrapped populated when wrapped_override is None")
                .as_deref()
                .map_err(|_| ()),
        };

        match wrapped_res {
            Ok(wrapped) => {
                for w in wrapped {
                    if let (Some(pid), Some(start)) =
                        (w.legacy_direct_pid, w.legacy_direct_start_abstime)
                    {
                        if pid > 1 && start > 0 {
                            managed_mcp_roots.insert((pid, start));
                        }
                    }
                }
                if !wrapped.is_empty()
                    && self.config.enable_broker
                    && !self.v2_kill_switch_active
                    && !self.broker_alive
                {
                    managed_registry_state = ManagedMcpRegistryState::StaleOrUnreadable;
                }
            }
            Err(()) => {
                managed_registry_state = ManagedMcpRegistryState::StaleOrUnreadable;
            }
        }

        for inst in &self.latest_pool_stats.instances {
            if let Some(pid) = inst.pid {
                if pid > 1 {
                    if let Some(start) = read_proc_start_abstime(pid) {
                        if start > 0 {
                            managed_mcp_roots.insert((pid, start));
                        }
                    }
                }
            }
        }
        for stub in self.connected_stubs.values() {
            if stub.stub_pid > 1 && stub.stub_start_abstime > 0 {
                managed_mcp_roots.insert((stub.stub_pid, stub.stub_start_abstime));
            }
        }
        for mcp in &self.latest_snapshot.mcps {
            let is_correlated_managed = mcp.client.is_some()
                || mcp.is_shared_daemon
                || self
                    .latest_correlation_cache
                    .get(&(mcp.root_pid, mcp.start_abstime))
                    .is_some_and(|(st, _, _, _, _)| {
                        matches!(st, CorrelationStatus::Exact | CorrelationStatus::Strong)
                    });
            if is_correlated_managed && mcp.root_pid > 1 && mcp.start_abstime > 0 {
                managed_mcp_roots.insert((mcp.root_pid, mcp.start_abstime));
            }
        }

        let mut connected_ui_peers: Vec<(u32, u64)> =
            self.connected_ui_peers.keys().copied().collect();
        connected_ui_peers.sort_unstable();

        LivePortPolicyState {
            protected_apps: self.auto_reap.protected_apps.clone(),
            managed_mcp_roots,
            managed_registry_state,
            broker_pid: self.broker_pid,
            connected_ui_peers,
            policy_generation: 0,
        }
    }

    fn sync_and_read_live_port_policy_state_with_wrapped(
        &self,
        wrapped_override: Option<Result<&[WrappedServerRecord], ()>>,
    ) -> LivePortPolicyState {
        let mut next = self.compute_live_port_policy_state(wrapped_override);
        let mut guard = self
            .live_port_policy_state
            .write()
            .unwrap_or_else(|e| e.into_inner());
        let changed = guard.protected_apps != next.protected_apps
            || guard.managed_mcp_roots != next.managed_mcp_roots
            || guard.managed_registry_state != next.managed_registry_state
            || guard.broker_pid != next.broker_pid
            || guard.connected_ui_peers != next.connected_ui_peers;
        next.policy_generation = if changed {
            guard.policy_generation.saturating_add(1)
        } else {
            guard.policy_generation
        };
        *guard = next.clone();
        next
    }

    fn sync_and_read_live_port_policy_state(&self) -> LivePortPolicyState {
        self.sync_and_read_live_port_policy_state_with_wrapped(None)
    }

    fn sync_live_port_policy_state_with_wrapped(
        &self,
        wrapped_override: Option<Result<&[WrappedServerRecord], ()>>,
    ) {
        let _ = self.sync_and_read_live_port_policy_state_with_wrapped(wrapped_override);
    }

    fn sync_live_port_policy_state(&self) {
        let _ = self.sync_and_read_live_port_policy_state();
    }

    fn build_port_policy_context(&self, requesting_peer: &PeerContext) -> PortPolicyContext {
        self.build_port_policy_context_inner(requesting_peer, true)
    }

    fn build_port_policy_context_for_kill(
        &self,
        requesting_peer: &PeerContext,
    ) -> PortPolicyContext {
        self.build_port_policy_context_inner(requesting_peer, false)
    }

    fn build_port_policy_context_inner(
        &self,
        requesting_peer: &PeerContext,
        include_connected_ui_peers: bool,
    ) -> PortPolicyContext {
        let live = self.sync_and_read_live_port_policy_state();
        let ui_peers: &[(u32, u64)] = if include_connected_ui_peers {
            &live.connected_ui_peers
        } else {
            &[]
        };
        let allowed_cli_exes = self.config.effective_allowed_cli_exes();
        let broker_bin = resolve_binary_for_daemon(
            &self.config.home,
            self.config.broker_bin.as_deref(),
            "mcp-pulse-broker",
        );

        let mut ctx = build_base_port_policy_context(
            &self.config.home,
            &allowed_cli_exes,
            broker_bin.as_deref(),
            live.broker_pid,
            ui_peers,
            live.managed_mcp_roots,
            live.managed_registry_state,
            &live.protected_apps,
            requesting_peer,
        );
        if self.ports_manager.allows_in_process_self_descendant() {
            let self_pid = std::process::id();
            ctx.self_descendant_roots.retain(|id| id.pid != self_pid);
        }
        ctx
    }

    fn handle_control(&mut self, ctrl: ControlEnvelope) {
        let req_id = ctrl.request.request_id;

        // Dev Ports v2.4 dedicated state machine (replay-first, zero `.await` between claim & RAM reserve;
        // LaunchAgent disk reads strictly deferred off-actor into spawn_blocking workers).
        match &ctrl.request.command {
            Command::ListDevPorts {
                refresh,
                include_all,
            } => {
                let policy_ctx = self.build_port_policy_context(&ctrl.peer);
                self.ports_manager.handle_list_dev_ports(
                    &ctrl.peer,
                    *refresh,
                    *include_all,
                    policy_ctx,
                    self.internal_tx.clone(),
                    req_id,
                    ctrl.reply_tx,
                );
                return;
            }
            Command::PrepareKillPort {
                snapshot_id,
                port,
                target_owners,
                immediate_kill,
                dry_run,
                replay_probe_only,
                expect_risk_digest,
            } => {
                let boot_uuid = if self.sleep_wake.boot_uuid.is_empty() {
                    read_boot_session_uuid().unwrap_or_default()
                } else {
                    self.sleep_wake.boot_uuid.clone()
                };
                let policy_ctx = self.build_port_policy_context(&ctrl.peer);
                self.ports_manager.handle_prepare_kill_port(
                    &self.db,
                    &boot_uuid,
                    &ctrl.peer,
                    ctrl.request.idempotency_key.as_deref(),
                    snapshot_id.as_deref(),
                    *port,
                    target_owners,
                    *immediate_kill,
                    *dry_run,
                    *replay_probe_only,
                    expect_risk_digest.as_deref(),
                    policy_ctx,
                    self.internal_tx.clone(),
                    req_id,
                    ctrl.reply_tx,
                );
                return;
            }
            Command::KillPort {
                plan_id,
                confirm_nonce,
            } => {
                let boot_uuid = if self.sleep_wake.boot_uuid.is_empty() {
                    read_boot_session_uuid().unwrap_or_default()
                } else {
                    self.sleep_wake.boot_uuid.clone()
                };
                let policy_ctx = self.build_port_policy_context_for_kill(&ctrl.peer);
                self.ports_manager.handle_kill_port(
                    &self.db,
                    self.paths.state_db_path.clone(),
                    self.paths.audit_dir.clone(),
                    &boot_uuid,
                    &ctrl.peer,
                    ctrl.request.idempotency_key.as_deref(),
                    plan_id,
                    confirm_nonce.as_deref(),
                    policy_ctx,
                    self.internal_tx.clone(),
                    req_id,
                    ctrl.reply_tx,
                );
                return;
            }
            _ => {}
        }

        let is_mutation = ctrl.request.command.is_mutation();
        let now_secs = now_epoch_secs();
        let mut acquired_idem_key: Option<String> = None;
        let mut idem_binding: Option<IdemBinding> = None;

        if is_mutation {
            let key_opt = ctrl
                .request
                .idempotency_key
                .as_deref()
                .map(str::trim)
                .filter(|k| !k.is_empty());

            let Some(key) = key_opt else {
                if let Some(tx) = ctrl.reply_tx {
                    let _ = tx.send(ActorReply::Immediate(ResponseEnvelope::err(
                        req_id,
                        false,
                        ApiError::new(
                            ErrorCode::ErrMissingIdempotencyKey,
                            "idempotency_key is required for mutations",
                        ),
                    )));
                }
                return;
            };

            let (cmd_name, payload_sha256) = command_name_and_payload_hash(&ctrl.request.command);
            let (caller_identity, caller_kind) = if ctrl.peer.caller_kind == "auto_wrap" {
                ("auto_wrap".to_string(), "auto_wrap".to_string())
            } else {
                match &ctrl.peer.caller {
                    CallerKind::UiSession { bundle_id, .. } => {
                        (format!("ui:{bundle_id}"), "ui".to_string())
                    }
                    CallerKind::CliOrAgent { .. } => ("cli".to_string(), "cli".to_string()),
                    CallerKind::AutoReaper => {
                        ("auto_reaper".to_string(), "auto_reaper".to_string())
                    }
                }
            };
            let summary_json =
                build_reconcile_summary_json(&cmd_name, &ctrl.request.command, now_secs);
            let boot_uuid = if self.sleep_wake.boot_uuid.is_empty() {
                read_boot_session_uuid().unwrap_or_default()
            } else {
                self.sleep_wake.boot_uuid.clone()
            };
            let uptime_secs = clock_uptime_raw_secs();
            let _ = self.db.prune_expired_idempotency(now_secs);

            match self.db.lookup_idempotency_v5(
                key,
                &caller_identity,
                &cmd_name,
                &payload_sha256,
                Some(&boot_uuid),
                Some(uptime_secs),
                now_secs,
            ) {
                Ok(IdempotencyLookup::Completed(cached_json)) => {
                    if let Ok(payload) = serde_json::from_str::<ResponsePayload>(&cached_json) {
                        if let Some(tx) = ctrl.reply_tx {
                            let _ = tx.send(ActorReply::Immediate(ResponseEnvelope {
                                request_id: req_id,
                                replayed: true,
                                payload,
                            }));
                        }
                        return;
                    }
                }
                Ok(IdempotencyLookup::LegacyCompleted {
                    redacted_summary_json,
                    created_at,
                }) => {
                    let summary_val = redacted_summary_json
                        .as_deref()
                        .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok())
                        .unwrap_or_else(|| json!({ "key": key, "created_at": created_at }));
                    let err = ApiError::new(
                        ErrorCode::ErrIdempotencyReconcileRequired,
                        format!(
                            "legacy v4 idempotency entry '{key}' requires reconciliation before replay"
                        ),
                    )
                    .with_reconcile_summary(summary_val);
                    if let Some(tx) = ctrl.reply_tx {
                        let _ = tx.send(ActorReply::Immediate(ResponseEnvelope::err(
                            req_id, false, err,
                        )));
                    }
                    return;
                }
                Ok(IdempotencyLookup::ExpiredInProgress {
                    redacted_summary_json,
                }) => {
                    let summary_val = redacted_summary_json
                        .as_deref()
                        .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok())
                        .unwrap_or_else(|| json!({ "key": key }));
                    if summary_val.get("outcome").and_then(|v| v.as_str())
                        == Some("commit_durability_uncertain")
                        && summary_val
                            .get("tx_id")
                            .and_then(|v| v.as_str())
                            .is_some_and(|t| !t.is_empty())
                    {
                        self.reconcile_durability_uncertain_idempotency_retry(
                            key,
                            &caller_identity,
                            &cmd_name,
                            &payload_sha256,
                            &summary_val,
                            req_id,
                            ctrl.reply_tx,
                            now_secs,
                        );
                        return;
                    }
                    let err = ApiError::new(
                        ErrorCode::ErrTxReconcileRequired,
                        format!(
                            "stale in-progress transaction for key '{key}' requires reconciliation"
                        ),
                    )
                    .with_reconcile_summary(summary_val);
                    if let Some(tx) = ctrl.reply_tx {
                        let _ = tx.send(ActorReply::Immediate(ResponseEnvelope::err(
                            req_id, false, err,
                        )));
                    }
                    return;
                }
                Ok(IdempotencyLookup::BindingMismatch) => {
                    let err = ApiError::new(
                        ErrorCode::ErrConfigConflict,
                        format!(
                            "idempotency_key '{key}' is bound to a different caller, command, or payload"
                        ),
                    );
                    if let Some(tx) = ctrl.reply_tx {
                        let _ = tx.send(ActorReply::Immediate(ResponseEnvelope::err(
                            req_id, false, err,
                        )));
                    }
                    return;
                }
                Ok(IdempotencyLookup::Tombstoned) => {
                    let err = ApiError::new(
                        ErrorCode::ErrConfigConflict,
                        format!(
                            "idempotency_key '{key}' was reconciled/tombstoned; supply a fresh idempotency_key"
                        ),
                    );
                    if let Some(tx) = ctrl.reply_tx {
                        let _ = tx.send(ActorReply::Immediate(ResponseEnvelope::err(
                            req_id, false, err,
                        )));
                    }
                    return;
                }
                Ok(IdempotencyLookup::InProgress { .. }) => {
                    if let Some(bcast_tx) = self.in_flight_idempotency.get(key) {
                        let rx = bcast_tx.subscribe();
                        if let Some(tx) = ctrl.reply_tx {
                            let _ = tx.send(ActorReply::Coalesced {
                                request_id: req_id,
                                rx,
                            });
                        }
                        return;
                    }
                    if let Some(summary_val) = self.lookup_durability_uncertain_summary(key) {
                        self.reconcile_durability_uncertain_idempotency_retry(
                            key,
                            &caller_identity,
                            &cmd_name,
                            &payload_sha256,
                            &summary_val,
                            req_id,
                            ctrl.reply_tx,
                            now_secs,
                        );
                        return;
                    }
                    let err = ApiError::new(
                        ErrorCode::ErrTxReconcileRequired,
                        format!(
                            "in-progress lease for key '{key}' has no active worker; reconcile first"
                        ),
                    );
                    if let Some(tx) = ctrl.reply_tx {
                        let _ = tx.send(ActorReply::Immediate(ResponseEnvelope::err(
                            req_id, false, err,
                        )));
                    }
                    return;
                }
                Ok(IdempotencyLookup::Miss) | Err(_) => {}
            }

            if let Some(bcast_tx) = self.in_flight_idempotency.get(key) {
                let rx = bcast_tx.subscribe();
                if let Some(tx) = ctrl.reply_tx {
                    let _ = tx.send(ActorReply::Coalesced {
                        request_id: req_id,
                        rx,
                    });
                }
                return;
            }

            let _ = self.db.acquire_idempotency_lease(
                key,
                &caller_identity,
                &cmd_name,
                &payload_sha256,
                &boot_uuid,
                uptime_secs.saturating_add(120),
                Some(&summary_json),
                now_secs,
            );
            acquired_idem_key = Some(key.to_string());
            idem_binding = Some(IdemBinding {
                caller_identity,
                caller_kind,
                command_name: cmd_name,
                payload_sha256,
                summary_json,
            });
        }

        // Dispatch async WAL and broker control commands separately so they coalesce cleanly via in_flight_idempotency.
        enum AsyncControlCmd {
            SetMcp(String, String, bool),
            ApplyProfile(String),
            WrapMcp(String, String, Option<String>),
            WrapAllSafe(Option<Vec<(String, String)>>),
            SyncServerToClients {
                source_client: String,
                source_server: String,
                target_clients: Vec<String>,
                conflict_policy: String,
                allow_stateful_sync: bool,
            },
            UnsyncServer {
                source_server_id: String,
                target_client: String,
                target_server_name: String,
            },
            UnwrapMcp(String, String, bool),
            UnwrapAll,
            KillSwitchActivate(u32),
            ProxyList,
            ProxyWake(String),
            ProxySleep(String),
            ProxyRefresh(String),
            ProxySleepAll,
            ProbeRemoteMcp {
                client: String,
                server_name: String,
            },
            BreakServerLock(String),
            RefreshPathSnapshotProbe,
            ApproveReviewItem {
                instance_key: String,
                expected_config_hmac: String,
            },
            ResolveToolDriftReviewItem {
                instance_key: String,
                approve: bool,
                expected_config_hmac: String,
            },
            SetServerToolPolicy {
                server_id: String,
                mode: Option<String>,
                set_tools: Vec<ToolPolicyEntryDto>,
                reset: bool,
            },
            SetToolPinStrictBlock {
                server_id: String,
                strict_block: bool,
                reload_only: bool,
            },
            BindKeychainEnv {
                client: String,
                server_name: String,
                env_key: String,
                keychain_ref: String,
            },
            UndoAuditEntry {
                tx_id: String,
                expected_sha256: Option<String>,
            },
        }
        let async_cmd = match &ctrl.request.command {
            Command::SetMcp {
                client,
                server,
                enabled,
                dry_run,
            } if !*dry_run => Some(AsyncControlCmd::SetMcp(
                client.clone(),
                server.clone(),
                *enabled,
            )),
            Command::ApplyProfile { name, dry_run } if !*dry_run => {
                Some(AsyncControlCmd::ApplyProfile(name.clone()))
            }
            Command::WrapMcp {
                client,
                server,
                share_mode,
                dry_run,
            } if !*dry_run => Some(AsyncControlCmd::WrapMcp(
                client.clone(),
                server.clone(),
                share_mode.clone(),
            )),
            Command::WrapAllSafe { dry_run, targets } if !*dry_run => {
                Some(AsyncControlCmd::WrapAllSafe(targets.clone()))
            }
            Command::SyncServerToClients {
                source_client,
                source_server,
                target_clients,
                conflict_policy,
                allow_stateful_sync,
                dry_run,
            } if !*dry_run => Some(AsyncControlCmd::SyncServerToClients {
                source_client: source_client.clone(),
                source_server: source_server.clone(),
                target_clients: target_clients.clone(),
                conflict_policy: conflict_policy.clone(),
                allow_stateful_sync: *allow_stateful_sync,
            }),
            Command::UnsyncServer {
                source_server_id,
                target_client,
                target_server_name,
                dry_run,
            } if !*dry_run => Some(AsyncControlCmd::UnsyncServer {
                source_server_id: source_server_id.clone(),
                target_client: target_client.clone(),
                target_server_name: target_server_name.clone(),
            }),
            Command::UnwrapMcp {
                client,
                server,
                dry_run,
                cascade_links,
            } if !*dry_run => Some(AsyncControlCmd::UnwrapMcp(
                client.clone(),
                server.clone(),
                *cascade_links,
            )),
            Command::UnwrapAll { dry_run } if !*dry_run => Some(AsyncControlCmd::UnwrapAll),
            Command::UpdateLazyProxyConfig {
                idle_minutes,
                kill_switch: true,
            } => Some(AsyncControlCmd::KillSwitchActivate(*idle_minutes)),
            Command::ProxyList => Some(AsyncControlCmd::ProxyList),
            Command::ProxyWake { server_id } => Some(AsyncControlCmd::ProxyWake(server_id.clone())),
            Command::ProxySleep { server_id } => {
                Some(AsyncControlCmd::ProxySleep(server_id.clone()))
            }
            Command::ProxyRefresh { server_id } => {
                Some(AsyncControlCmd::ProxyRefresh(server_id.clone()))
            }
            Command::ProxySleepAll => Some(AsyncControlCmd::ProxySleepAll),
            Command::ProbeRemoteMcp {
                client,
                server_name,
            } => Some(AsyncControlCmd::ProbeRemoteMcp {
                client: client.clone(),
                server_name: server_name.clone(),
            }),
            Command::BreakServerLock { server_id } => {
                Some(AsyncControlCmd::BreakServerLock(server_id.clone()))
            }
            Command::RefreshPathSnapshot {
                probe_shell: true,
                confirm_entries: None,
                ..
            } => Some(AsyncControlCmd::RefreshPathSnapshotProbe),
            Command::ResolveReviewItem {
                instance_key,
                approve: true,
                expected_config_hmac,
                ..
            } if !self
                .db
                .get_review_queue_item(instance_key)
                .ok()
                .flatten()
                .is_some_and(|r| r.kind == "tool_drift") =>
            {
                Some(AsyncControlCmd::ApproveReviewItem {
                    instance_key: instance_key.clone(),
                    expected_config_hmac: expected_config_hmac.clone(),
                })
            }
            Command::ResolveReviewItem {
                instance_key,
                approve,
                expected_config_hmac,
                ..
            } if self
                .db
                .get_review_queue_item(instance_key)
                .ok()
                .flatten()
                .is_some_and(|r| r.kind == "tool_drift") =>
            {
                Some(AsyncControlCmd::ResolveToolDriftReviewItem {
                    instance_key: instance_key.clone(),
                    approve: *approve,
                    expected_config_hmac: expected_config_hmac.clone(),
                })
            }
            Command::SetServerToolPolicy {
                server_id,
                mode,
                set_tools,
                reset,
            } => Some(AsyncControlCmd::SetServerToolPolicy {
                server_id: server_id.clone(),
                mode: mode.clone(),
                set_tools: set_tools.clone(),
                reset: *reset,
            }),
            Command::SetToolPinStrictBlock {
                server_id,
                strict_block,
                reload_only,
            } => Some(AsyncControlCmd::SetToolPinStrictBlock {
                server_id: server_id.clone(),
                strict_block: *strict_block,
                reload_only: *reload_only,
            }),
            Command::BindKeychainEnv {
                client,
                server_name,
                env_key,
                keychain_ref,
                dry_run: false,
            } => Some(AsyncControlCmd::BindKeychainEnv {
                client: client.clone(),
                server_name: server_name.clone(),
                env_key: env_key.clone(),
                keychain_ref: keychain_ref.clone(),
            }),
            Command::UndoAuditEntry {
                tx_id,
                expected_sha256,
                dry_run: false,
            } => Some(AsyncControlCmd::UndoAuditEntry {
                tx_id: tx_id.clone(),
                expected_sha256: expected_sha256.clone(),
            }),
            _ => None,
        };
        if let Some(cmd) = async_cmd {
            match cmd {
                AsyncControlCmd::SetMcp(client, server, enabled) => {
                    self.start_async_set_mcp(ctrl, client, server, enabled);
                }
                AsyncControlCmd::ApplyProfile(name) => {
                    self.start_async_apply_profile(ctrl, name);
                }
                AsyncControlCmd::WrapMcp(client, server, share_mode) => {
                    self.start_async_wrap_mcp(ctrl, client, server, share_mode);
                }
                AsyncControlCmd::WrapAllSafe(targets) => {
                    self.start_async_wrap_all_safe(ctrl, targets);
                }
                AsyncControlCmd::SyncServerToClients {
                    source_client,
                    source_server,
                    target_clients,
                    conflict_policy,
                    allow_stateful_sync,
                } => {
                    self.start_async_sync_server_to_clients(
                        ctrl,
                        source_client,
                        source_server,
                        target_clients,
                        conflict_policy,
                        allow_stateful_sync,
                    );
                }
                AsyncControlCmd::UnsyncServer {
                    source_server_id,
                    target_client,
                    target_server_name,
                } => {
                    self.start_async_unsync_server(
                        ctrl,
                        source_server_id,
                        target_client,
                        target_server_name,
                    );
                }
                AsyncControlCmd::UnwrapMcp(client, server, cascade_links) => {
                    self.start_async_unwrap_mcp(ctrl, client, server, cascade_links);
                }
                AsyncControlCmd::UnwrapAll => {
                    self.start_async_unwrap_all(ctrl, false, false);
                }
                AsyncControlCmd::KillSwitchActivate(idle_minutes) => {
                    self.start_async_activate_kill_switch(ctrl, idle_minutes, idem_binding.clone());
                    return;
                }
                AsyncControlCmd::ProxyList => {
                    self.start_async_proxy_list(ctrl);
                }
                AsyncControlCmd::ProxyWake(server_id) => {
                    self.start_async_proxy_server_cmd(
                        ctrl,
                        server_id,
                        ProxyServerAction::Wake,
                        idem_binding.clone(),
                    );
                    return;
                }
                AsyncControlCmd::ProxySleep(server_id) => {
                    self.start_async_proxy_server_cmd(
                        ctrl,
                        server_id,
                        ProxyServerAction::Sleep,
                        idem_binding.clone(),
                    );
                    return;
                }
                AsyncControlCmd::ProxyRefresh(server_id) => {
                    self.start_async_proxy_server_cmd(
                        ctrl,
                        server_id,
                        ProxyServerAction::Refresh,
                        idem_binding.clone(),
                    );
                    return;
                }
                AsyncControlCmd::ProxySleepAll => {
                    self.start_async_proxy_sleep_all(ctrl, idem_binding.clone());
                    return;
                }
                AsyncControlCmd::ProbeRemoteMcp {
                    client,
                    server_name,
                } => {
                    self.start_async_probe_remote_mcp(ctrl, client, server_name);
                    return;
                }
                AsyncControlCmd::BreakServerLock(server_id) => {
                    self.start_async_break_server_lock(ctrl, server_id, idem_binding.clone());
                    return;
                }
                AsyncControlCmd::RefreshPathSnapshotProbe => {
                    self.start_async_refresh_path_snapshot(ctrl, idem_binding.clone());
                    return;
                }
                AsyncControlCmd::ApproveReviewItem {
                    instance_key,
                    expected_config_hmac,
                } => {
                    self.start_async_approve_review_item(ctrl, instance_key, expected_config_hmac);
                }
                AsyncControlCmd::ResolveToolDriftReviewItem {
                    instance_key,
                    approve,
                    expected_config_hmac,
                } => {
                    self.start_async_resolve_tool_drift_review_item(
                        ctrl,
                        instance_key,
                        approve,
                        expected_config_hmac,
                        idem_binding.clone(),
                    );
                    return;
                }
                AsyncControlCmd::SetServerToolPolicy {
                    server_id,
                    mode,
                    set_tools,
                    reset,
                } => {
                    self.start_async_set_server_tool_policy(
                        ctrl,
                        server_id,
                        mode,
                        set_tools,
                        reset,
                        idem_binding.clone(),
                    );
                    return;
                }
                AsyncControlCmd::SetToolPinStrictBlock {
                    server_id,
                    strict_block,
                    reload_only,
                } => {
                    self.start_async_set_tool_pin_strict_block(
                        ctrl,
                        server_id,
                        strict_block,
                        reload_only,
                        idem_binding.clone(),
                    );
                    return;
                }
                AsyncControlCmd::BindKeychainEnv {
                    client,
                    server_name,
                    env_key,
                    keychain_ref,
                } => {
                    self.start_async_bind_keychain_env(
                        ctrl,
                        client,
                        server_name,
                        env_key,
                        keychain_ref,
                        idem_binding.clone(),
                    );
                    return;
                }
                AsyncControlCmd::UndoAuditEntry {
                    tx_id,
                    expected_sha256,
                } => {
                    self.start_async_undo_audit_entry(ctrl, tx_id, expected_sha256);
                }
            }
            if let Some(ref mut active) = self.active_tx {
                if active.request_id == req_id {
                    active.idem_binding = idem_binding;
                } else if let Some(ref key) = acquired_idem_key {
                    self.clear_in_progress_idempotency(key);
                }
            } else if let Some(ref key) = acquired_idem_key {
                self.clear_in_progress_idempotency(key);
            }
            return;
        }

        let payload = self.execute_sync_command(&ctrl.request, &ctrl.peer, ctrl.reap_reason);

        if is_mutation {
            if let Some(key) = acquired_idem_key.as_deref() {
                self.finalize_v5_idempotency(key, idem_binding.as_ref(), &payload, now_secs);
            }
        }

        if let Some(tx) = ctrl.reply_tx {
            let _ = tx.send(ActorReply::Immediate(ResponseEnvelope {
                request_id: req_id,
                replayed: false,
                payload,
            }));
        }
    }

    #[allow(clippy::result_large_err)]
    fn try_reconcile_pending_committed_journal(&mut self) -> Result<(), ApiError> {
        if !self.pending_committed_journal_reconcile
            || self.active_tx.is_some()
            || self.needs_manual_review.is_some()
        {
            return Ok(());
        }
        let wal = WalEngine::new(&self.paths.journal_path, &self.stash, &self.db, &self.audit);
        match wal.recover_on_startup() {
            Ok(RecoveryReport {
                outcome: RecoveryOutcome::CompletedCommit | RecoveryOutcome::NoJournal,
                ..
            }) => {
                self.pending_committed_journal_reconcile = false;
                Ok(())
            }
            Ok(RecoveryReport {
                outcome: RecoveryOutcome::NeedsManualReview { tx_id, detail },
                ..
            }) => {
                self.pending_committed_journal_reconcile = false;
                self.needs_manual_review = Some((tx_id.clone(), detail.clone()));
                Err(ApiError::new(
                    ErrorCode::ErrNeedsManualReview,
                    format!("WAL requires manual review for {tx_id}: {detail}"),
                ))
            }
            Ok(other) => Err(ApiError::new(
                ErrorCode::ErrTxReconcileRequired,
                format!(
                    "previously committed WAL journal requires cleanup reconciliation (outcome={:?})",
                    other.outcome
                ),
            )),
            Err(e) => Err(ApiError::new(
                ErrorCode::ErrTxReconcileRequired,
                format!("previously committed WAL journal cleanup reconciliation failed: {e}"),
            )),
        }
    }

    fn check_tx_ready(
        &mut self,
        req_id: Uuid,
        reply_tx: &mut Option<oneshot::Sender<ActorReply>>,
    ) -> bool {
        if let Err(err) = self.try_reconcile_pending_committed_journal() {
            let resp = ResponseEnvelope::err(req_id, false, err);
            if let Some(tx) = reply_tx.take() {
                let _ = tx.send(ActorReply::Immediate(resp));
            }
            return false;
        }
        if let Some((ref tx_id, ref detail)) = self.needs_manual_review {
            let resp = ResponseEnvelope::err(
                req_id,
                false,
                ApiError::new(
                    ErrorCode::ErrNeedsManualReview,
                    format!("WAL requires manual review for {tx_id}: {detail}"),
                ),
            );
            if let Some(tx) = reply_tx.take() {
                let _ = tx.send(ActorReply::Immediate(resp));
            }
            return false;
        }
        if let Some(ref cur) = self.active_tx {
            let detail = if cur.timed_out_waiting_for_worker {
                format!(
                    "WAL transaction '{}' timed out and is waiting for blocking worker exit",
                    cur.tx_id
                )
            } else {
                format!("WAL transaction '{}' already in progress", cur.tx_id)
            };
            let resp = ResponseEnvelope::err(
                req_id,
                false,
                ApiError::new(ErrorCode::ErrTxInProgress, detail),
            );
            if let Some(tx) = reply_tx.take() {
                let _ = tx.send(ActorReply::Immediate(resp));
            }
            return false;
        }
        true
    }

    fn take_test_tx_delay(&mut self) -> (Option<Duration>, bool) {
        (
            self.pending_test_tx_delay.take(),
            std::mem::take(&mut self.pending_test_tx_ignore_cancel),
        )
    }

    fn prepare_coalesce_tx(
        &mut self,
        idem_key: &Option<String>,
    ) -> Option<broadcast::Sender<ResponsePayload>> {
        idem_key.as_ref().map(|k| {
            let (btx, _) = broadcast::channel(4);
            self.in_flight_idempotency.insert(k.clone(), btx.clone());
            btx
        })
    }

    fn record_wrap_outcome_side_effects(&mut self, out: &WrapOutcome) {
        let target_path = out.client.default_config_path(&self.config.home);
        self.recent_writes
            .record(&target_path, out.sha256_after.clone());
        let instance_key = format!("{}:{}", out.client.slug(), out.server_name);
        let _ = self
            .db
            .delete_review_queue_item_by_kind(&instance_key, "auto_wrap");
        if !out.already_wrapped {
            let wrapped_rec = self.db.get_wrapped_server(&out.server_id).ok().flatten();
            let config_version = wrapped_rec
                .as_ref()
                .map(|r| r.config_version as u64)
                .unwrap_or(1);
            let wrapped_at_ms = now_unix_ms() as i64;
            let main_host = select_client_main_app_process(out.client, &self.latest_raw_procs);
            let (host_was_running, main_pid, main_start) = match main_host {
                Some((pid, st)) => (true, Some(pid), Some(st)),
                None => (false, None, None),
            };
            let _ = self.db.update_wrap_host_tracking(
                &out.server_id,
                wrapped_at_ms,
                config_version,
                host_was_running,
                main_pid,
                main_start,
            );
            let now_secs = now_epoch_secs();
            let boot_uuid = if self.sleep_wake.boot_uuid.is_empty() {
                read_boot_session_uuid().unwrap_or_default()
            } else {
                self.sleep_wake.boot_uuid.clone()
            };
            let uptime_secs = clock_uptime_raw_secs();
            let host_instances = collect_client_host_instances(out.client, &self.latest_raw_procs);
            let host_instances_json =
                serde_json::to_string(&host_instances).unwrap_or_else(|_| "[]".to_string());
            let initial_state = if host_was_running {
                "pending_restart"
            } else {
                "awaiting_stub"
            };
            let (pending_boot, pending_up, pending_wall, await_boot, await_up, await_wall) =
                if host_was_running {
                    (
                        Some(boot_uuid.clone()),
                        Some(uptime_secs),
                        Some(now_secs),
                        None,
                        None,
                        None,
                    )
                } else {
                    (
                        None,
                        None,
                        None,
                        Some(boot_uuid.clone()),
                        Some(uptime_secs),
                        Some(now_secs),
                    )
                };
            if let Ok(Some(mut tracked)) = self.db.get_wrapped_server(&out.server_id) {
                tracked.restart_state = initial_state.to_string();
                tracked.host_instances_json = Some(host_instances_json);
                tracked.pending_since_boot_uuid = pending_boot;
                tracked.pending_since_uptime_secs = pending_up;
                tracked.pending_since_wall_unix = pending_wall;
                tracked.awaiting_since_boot_uuid = await_boot;
                tracked.awaiting_since_uptime_secs = await_up;
                tracked.awaiting_since_wall_unix = await_wall;
                let _ = self.db.upsert_wrapped_server(&tracked);
            }

            if let Some(ref rec) = wrapped_rec {
                if rec.binary_sha256.is_none() || rec.config_hmac.is_none() {
                    let cmd_opt =
                        serde_json::from_str::<Option<String>>(&rec.original_command_json)
                            .ok()
                            .flatten()
                            .or_else(|| {
                                (!rec.original_command_json.is_empty())
                                    .then_some(rec.original_command_json.clone())
                            });
                    let args: Vec<String> =
                        serde_json::from_str(&rec.original_args_json).unwrap_or_default();
                    let env_pairs =
                        parse_original_env_json_pairs(rec.original_env_json.expose_secret())
                            .unwrap_or_default();
                    let cfg_hmac = self
                        .hmac_key
                        .hmac_config(
                            out.client.slug(),
                            &out.server_name,
                            cmd_opt.as_deref(),
                            &args,
                            &env_pairs,
                            None,
                        )
                        .unwrap_or_default();
                    let arg_hashes_json = compute_approved_arg_hashes_json(&args);
                    let resolved = cmd_opt.as_deref().and_then(|cmd| {
                        resolve_executable_and_interpreter(cmd, &self.cached_path_snapshot.entries)
                            .ok()
                    });
                    let _ = self.db.update_wrapped_binary_metadata(
                        &out.server_id,
                        resolved
                            .as_ref()
                            .map(|r| r.resolved_canonical_path.as_str()),
                        resolved
                            .as_ref()
                            .and_then(|r| r.resolved_interpreter_path.as_deref()),
                        resolved.as_ref().map(|r| r.binary_dev as i64),
                        resolved.as_ref().map(|r| r.binary_ino as i64),
                        resolved.as_ref().map(|r| r.binary_size as i64),
                        resolved.as_ref().map(|r| r.binary_mtime_ns),
                        resolved.as_ref().map(|r| r.binary_sha256.as_str()),
                        Some(arg_hashes_json.as_str()),
                        Some(cfg_hmac.as_str()),
                        Some(self.hmac_epoch),
                    );
                }
            }

            if let Some(ref sup) = self.broker_supervisor {
                sup.trigger_invalidate(out.server_id.clone(), config_version);
            }
            let _ = self.event_tx.send(DaemonEvent::ConfigChanged {
                client: out.client.slug().to_string(),
                server: out.server_name.clone(),
                enabled: true,
            });
        }
    }

    #[allow(clippy::result_large_err)]
    fn start_async_set_mcp(
        &mut self,
        mut ctrl: ControlEnvelope,
        client_str: String,
        server: String,
        enabled: bool,
    ) {
        let req_id = ctrl.request.request_id;
        let idem_key = ctrl.request.idempotency_key.clone();
        if !self.check_tx_ready(req_id, &mut ctrl.reply_tx) {
            return;
        }

        let (client, _sibling_warn) =
            match resolve_target_client(&self.config.home, &client_str, Some(&server)) {
                Ok(pair) => pair,
                Err(api_err) => {
                    if let Some(tx) = ctrl.reply_tx {
                        let _ = tx.send(ActorReply::Immediate(ResponseEnvelope::err(
                            req_id, false, api_err,
                        )));
                    }
                    return;
                }
            };

        let tx_id = format!("tx-{}", Uuid::new_v4());
        let coalesce_tx = self.prepare_coalesce_tx(&idem_key);
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let blocking_in_flight = Arc::new(AtomicBool::new(true));
        let (test_delay, ignore_cancel) = self.take_test_tx_delay();

        let paths = self.paths.clone();
        let target_path = client.default_config_path(&self.config.home);
        let recent_writes = self.recent_writes.clone();
        let caller_exe = ctrl
            .peer
            .peer_exe
            .clone()
            .unwrap_or_else(|| format!("pid:{}", ctrl.peer.peer_pid));
        let now_secs = now_epoch_secs();
        let internal_tx = self.internal_tx.clone();
        let reply_tx = ctrl.reply_tx;

        let tx_id_w = tx_id.clone();
        let cancel_w = cancel_flag.clone();
        let blocking_done_guard = BlockingDoneGuard::new(
            Arc::clone(&blocking_in_flight),
            tx_id_w.clone(),
            internal_tx.clone(),
        );
        let handle = tokio::task::spawn_blocking(move || {
            let _blocking_done_guard = blocking_done_guard;
            #[allow(clippy::result_large_err)]
            let res = (|| -> Result<TxOutcome, ApiError> {
                if sleep_test_delay(test_delay, ignore_cancel, &cancel_w) {
                    return Err(ApiError::new(
                        ErrorCode::ErrTxTimeout,
                        "transaction cancelled by watchdog",
                    ));
                }
                let db = StateDb::open(&paths.state_db_path).map_err(map_core_err)?;
                let audit = AuditLog::new(paths.audit_dir.clone());
                let stash =
                    Plaintext0600Stash::new(paths.stash_dir.clone(), paths.backups_dir.clone());
                let wal = WalEngine::new(&paths.journal_path, &stash, &db, &audit);
                let _in_flight = recent_writes.record_in_flight(&target_path);
                let out = if enabled {
                    wal.execute_enable_cancellable(
                        &tx_id_w,
                        client,
                        &server,
                        &target_path,
                        &caller_exe,
                        now_secs,
                        Some(&cancel_w),
                    )
                    .map_err(map_core_err)?
                } else {
                    wal.execute_disable_cancellable(
                        &tx_id_w,
                        client,
                        &server,
                        &target_path,
                        &caller_exe,
                        now_secs,
                        Some(&cancel_w),
                    )
                    .map_err(map_core_err)?
                };
                recent_writes.record(&target_path, out.sha256_after.clone());
                Ok(out)
            })();

            let _ = internal_tx.send(InternalMsg::WalFinished {
                tx_id: tx_id_w,
                result: WalWorkResult::SetMcp {
                    client,
                    server,
                    enabled,
                    outcome: res,
                },
            });
        });

        let now = Instant::now();
        self.active_tx = Some(ActiveTx {
            tx_id,
            started_at: now,
            deadline: now + self.config.tx_watchdog_timeout,
            handle,
            cancel_flag,
            blocking_in_flight,
            timed_out_waiting_for_worker: false,
            late_outcome_recorded: false,
            progress: None,
            idempotency_key: idem_key,
            idem_binding: None,
            request_id: req_id,
            reply_tx,
            coalesce_tx,
        });
    }

    fn start_async_apply_profile(&mut self, mut ctrl: ControlEnvelope, profile_name: String) {
        let req_id = ctrl.request.request_id;
        let idem_key = ctrl.request.idempotency_key.clone();
        if !self.check_tx_ready(req_id, &mut ctrl.reply_tx) {
            return;
        }

        if let Some(profile) = self.profiles.get(&profile_name).cloned() {
            let ops = self.plan_profile_ops(&profile);
            let mut warnings = Vec::new();
            if profile_name == "memory_saver" && ops.is_empty() {
                warnings.push("No heavy browser MCPs detected (0 changes)".to_string());
            }

            let tx_id_prefix = format!("profile-{}", Uuid::new_v4());
            let coalesce_tx = self.prepare_coalesce_tx(&idem_key);
            let cancel_flag = Arc::new(AtomicBool::new(false));
            let blocking_in_flight = Arc::new(AtomicBool::new(true));
            let (test_delay, ignore_cancel) = self.take_test_tx_delay();

            let paths = self.paths.clone();
            let home = self.config.home.clone();
            let recent_writes = self.recent_writes.clone();
            let caller_exe = ctrl
                .peer
                .peer_exe
                .clone()
                .unwrap_or_else(|| format!("pid:{}", ctrl.peer.peer_pid));
            let now_secs = now_epoch_secs();
            let internal_tx = self.internal_tx.clone();
            let reply_tx = ctrl.reply_tx;

            let tx_id_w = tx_id_prefix.clone();
            let cancel_w = cancel_flag.clone();
            let blocking_done_guard = BlockingDoneGuard::new(
                Arc::clone(&blocking_in_flight),
                tx_id_w.clone(),
                internal_tx.clone(),
            );
            let handle = tokio::task::spawn_blocking(move || {
                let _blocking_done_guard = blocking_done_guard;
                let mut applied = Vec::new();
                let mut final_res: Result<(), ApiError> = Ok(());

                if sleep_test_delay(test_delay, ignore_cancel, &cancel_w) {
                    return;
                }

                match StateDb::open(&paths.state_db_path) {
                    Ok(db) => {
                        let audit = AuditLog::new(paths.audit_dir.clone());
                        let stash = Plaintext0600Stash::new(
                            paths.stash_dir.clone(),
                            paths.backups_dir.clone(),
                        );
                        let wal = WalEngine::new(&paths.journal_path, &stash, &db, &audit);

                        for (idx, (client, server, enabled)) in ops.into_iter().enumerate() {
                            if cancel_w.load(Ordering::SeqCst) {
                                return;
                            }
                            let tx_id = format!("{tx_id_w}-{idx}");
                            let target_path = client.default_config_path(&home);
                            let _in_flight = recent_writes.record_in_flight(&target_path);
                            let step_res = if enabled {
                                wal.execute_enable_cancellable(
                                    &tx_id,
                                    client,
                                    &server,
                                    &target_path,
                                    &caller_exe,
                                    now_secs,
                                    Some(&cancel_w),
                                )
                            } else {
                                wal.execute_disable_cancellable(
                                    &tx_id,
                                    client,
                                    &server,
                                    &target_path,
                                    &caller_exe,
                                    now_secs,
                                    Some(&cancel_w),
                                )
                            };

                            match step_res {
                                Ok(outcome) => {
                                    recent_writes
                                        .record(&target_path, outcome.sha256_after.clone());
                                    applied.push((client, server, enabled, outcome));
                                }
                                Err(CoreError::NeedsManualReview { tx_id, detail }) => {
                                    final_res = Err(ApiError::new(
                                        ErrorCode::ErrNeedsManualReview,
                                        format!(
                                            "WAL halted on NEEDS_MANUAL_REVIEW ({tx_id}): {detail}"
                                        ),
                                    ));
                                    break;
                                }
                                Err(e) => {
                                    final_res = Err(map_core_err(e));
                                    break;
                                }
                            }
                        }
                    }
                    Err(e) => final_res = Err(map_core_err(e)),
                }

                let _ = internal_tx.send(InternalMsg::WalFinished {
                    tx_id: tx_id_w,
                    result: WalWorkResult::ApplyProfile {
                        profile_name,
                        applied,
                        warnings,
                        outcome: final_res,
                    },
                });
            });

            let now = Instant::now();
            self.active_tx = Some(ActiveTx {
                tx_id: tx_id_prefix,
                started_at: now,
                deadline: now + self.config.tx_watchdog_timeout,
                handle,
                cancel_flag,
                blocking_in_flight,
                timed_out_waiting_for_worker: false,
                late_outcome_recorded: false,
                progress: None,
                idempotency_key: idem_key,
                idem_binding: None,
                request_id: req_id,
                reply_tx,
                coalesce_tx,
            });
            return;
        }

        if let Some(snapshot) = self.user_profiles.get(&profile_name).cloned() {
            let tx_id_prefix = format!("profile-snap-{}", Uuid::new_v4());
            let coalesce_tx = self.prepare_coalesce_tx(&idem_key);
            let cancel_flag = Arc::new(AtomicBool::new(false));
            let blocking_in_flight = Arc::new(AtomicBool::new(true));
            let (test_delay, ignore_cancel) = self.take_test_tx_delay();

            let paths = self.paths.clone();
            let home = self.config.home.clone();
            let proxy_bin = resolve_binary_for_daemon(
                &self.config.home,
                self.config.proxy_bin.as_deref(),
                "mcp-pulse",
            )
            .unwrap_or_else(|| self.config.home.join(".local/bin/mcp-pulse"));
            let idle_mins = self.lazy_idle_minutes;
            let recent_writes = self.recent_writes.clone();
            let caller_exe = ctrl
                .peer
                .peer_exe
                .clone()
                .unwrap_or_else(|| format!("pid:{}", ctrl.peer.peer_pid));
            let now_secs = now_epoch_secs();
            let internal_tx = self.internal_tx.clone();
            let reply_tx = ctrl.reply_tx;

            let tx_id_w = tx_id_prefix.clone();
            let cancel_w = cancel_flag.clone();
            let blocking_done_guard = BlockingDoneGuard::new(
                Arc::clone(&blocking_in_flight),
                tx_id_w.clone(),
                internal_tx.clone(),
            );
            let handle = tokio::task::spawn_blocking(move || {
                let _blocking_done_guard = blocking_done_guard;
                let mut applied_count = 0usize;
                let mut toggled = Vec::new();
                let mut wrapped = Vec::new();
                let mut unwrapped_ids = Vec::new();
                let mut unsynced_targets = Vec::new();
                let mut skipped_missing = Vec::new();
                let mut warnings = Vec::new();
                let mut final_res: Result<(), ApiError> = Ok(());

                if sleep_test_delay(test_delay, ignore_cancel, &cancel_w) {
                    return;
                }

                match StateDb::open(&paths.state_db_path) {
                    Ok(db) => {
                        let audit = AuditLog::new(paths.audit_dir.clone());
                        let stash = Plaintext0600Stash::new(
                            paths.stash_dir.clone(),
                            paths.backups_dir.clone(),
                        );
                        let wal = WalEngine::new(&paths.journal_path, &stash, &db, &audit);
                        let wrap_engine =
                            WrapEngine::new(&paths.journal_path, &stash, &db, &audit, proxy_bin);

                        for (idx, entry) in snapshot.entries.into_iter().enumerate() {
                            if cancel_w.load(Ordering::SeqCst) {
                                return;
                            }
                            let Some(client) = ClientId::from_slug(&entry.client)
                                .or_else(|| resolve_client_id(&entry.client))
                            else {
                                skipped_missing
                                    .push((entry.client.clone(), entry.server_name.clone()));
                                warnings.push(format!(
                                    "Skipped missing server {}:{}",
                                    entry.client, entry.server_name
                                ));
                                continue;
                            };

                            let target_path = client.default_config_path(&home);
                            let live_list = if target_path.is_file() {
                                match fs::read_to_string(&target_path) {
                                    Ok(raw) => match adapter_for(client).list_servers(&raw) {
                                        Ok(list) => list,
                                        Err(e) => {
                                            final_res = Err(map_core_err(e));
                                            break;
                                        }
                                    },
                                    Err(e) => {
                                        final_res = Err(ApiError::new(
                                            ErrorCode::ErrInternal,
                                            e.to_string(),
                                        ));
                                        break;
                                    }
                                }
                            } else {
                                Vec::new()
                            };
                            let live_entry = live_list.iter().find(|s| s.name == entry.server_name);
                            let wrapped_rec = match db
                                .get_wrapped_server_by_client_server(client, &entry.server_name)
                            {
                                Ok(r) => r,
                                Err(e) => {
                                    final_res = Err(map_core_err(e));
                                    break;
                                }
                            };
                            let sid = wrapped_rec
                                .as_ref()
                                .map(|r| r.server_id.clone())
                                .unwrap_or_default();
                            let is_stashed = stash
                                .read_stash(client, &entry.server_name)
                                .ok()
                                .flatten()
                                .is_some();

                            if live_entry.is_none() && wrapped_rec.is_none() && !is_stashed {
                                skipped_missing
                                    .push((client.slug().to_string(), entry.server_name.clone()));
                                warnings.push(format!(
                                    "Skipped missing server {}:{}",
                                    client.slug(),
                                    entry.server_name
                                ));
                                let _ = audit.append_redacted(&AuditEntry {
                                    tx_id: format!("{tx_id_w}-missing-{idx}"),
                                    timestamp_utc: AuditEntry::format_utc(now_secs),
                                    epoch_secs: now_secs,
                                    action: AuditAction::ProfileApply,
                                    client: Some(client),
                                    server_name: Some(entry.server_name.clone()),
                                    caller_exe: caller_exe.clone(),
                                    pid: None,
                                    freed_bytes: None,
                                    outcome: "SKIPPED_MISSING".to_string(),
                                    detail: Some(format!(
                                        "Skipped missing server {}:{}",
                                        client.slug(),
                                        entry.server_name
                                    )),
                                });
                                continue;
                            }

                            let mut cur_enabled = live_entry.is_some_and(|s| s.enabled);
                            let cur_wrapped = wrapped_rec.is_some();
                            let mut entry_changed = false;

                            if !entry.enabled {
                                if cur_wrapped {
                                    if !entry.wrapped {
                                        // Unsync all linked targets BEFORE unwrapping the source so
                                        // `delete_wrapped_server` (`ON DELETE CASCADE`) never drops
                                        // `synced_links` while orphaned proxy stubs remain in target configs.
                                        if let Ok(links) = db.list_synced_links_for_source(&sid) {
                                            for (lidx, link) in links.into_iter().enumerate() {
                                                let lp =
                                                    link.target_client.default_config_path(&home);
                                                let _in_flight_l =
                                                    recent_writes.record_in_flight(&lp);
                                                match wrap_engine.unsync_server_cancellable(
                                                    &format!("{tx_id_w}-unsync-{idx}-{lidx}"),
                                                    &sid,
                                                    link.target_client,
                                                    &link.target_server_name,
                                                    &lp,
                                                    false,
                                                    &caller_exe,
                                                    now_secs,
                                                    Some(&cancel_w),
                                                ) {
                                                    Ok(uout_l) => {
                                                        if uout_l.removed_from_config {
                                                            recent_writes
                                                                .record(&lp, uout_l.sha256_after);
                                                        }
                                                        unsynced_targets.push((
                                                            link.target_client,
                                                            link.target_server_name,
                                                        ));
                                                    }
                                                    Err(e) => {
                                                        final_res = Err(map_wrap_err(e));
                                                        break;
                                                    }
                                                }
                                            }
                                        }
                                        if final_res.is_err() {
                                            break;
                                        }
                                        let _in_flight =
                                            recent_writes.record_in_flight(&target_path);
                                        match wrap_engine.unwrap_server_at_cancellable(
                                            &format!("{tx_id_w}-unwrap-{idx}"),
                                            client,
                                            &entry.server_name,
                                            &target_path,
                                            false,
                                            &caller_exe,
                                            now_secs,
                                            Some(&cancel_w),
                                        ) {
                                            Ok(uout) => {
                                                if uout.sha256_after != uout.sha256_before {
                                                    recent_writes.record(
                                                        &target_path,
                                                        uout.sha256_after.clone(),
                                                    );
                                                }
                                                if uout.status == "UNWRAPPED_STASHED" {
                                                    // Entry was unwrapped inside stash (absent from live config);
                                                    // do not run `execute_disable_cancellable` and fail with ServerNotFound.
                                                    cur_enabled = false;
                                                } else if uout.status == "USER_MODIFIED_SKIPPED" {
                                                    warnings.push(format!(
                                                        "Skipped overwriting user-modified entry {}:{} during unwrap",
                                                        client.slug(),
                                                        entry.server_name
                                                    ));
                                                }
                                                unwrapped_ids.push((
                                                    client,
                                                    entry.server_name.clone(),
                                                    uout.server_id,
                                                    uout.sha256_after,
                                                ));
                                                entry_changed = true;
                                            }
                                            Err(e) => {
                                                final_res = Err(map_wrap_err(e));
                                                break;
                                            }
                                        }
                                    } else if let Ok(links) = db.list_synced_links_for_source(&sid)
                                    {
                                        for (lidx, link) in links.into_iter().enumerate() {
                                            let _ =
                                                db.set_synced_link_suspended(&link.link_id, true);
                                            let lp = link.target_client.default_config_path(&home);
                                            if lp.is_file() {
                                                let _in_flight_l =
                                                    recent_writes.record_in_flight(&lp);
                                                if let Ok(tout) = wal.execute_disable_cancellable(
                                                    &format!("{tx_id_w}-susp-{idx}-{lidx}"),
                                                    link.target_client,
                                                    &link.target_server_name,
                                                    &lp,
                                                    &caller_exe,
                                                    now_secs,
                                                    Some(&cancel_w),
                                                ) {
                                                    recent_writes.record(&lp, tout.sha256_after);
                                                    unsynced_targets.push((
                                                        link.target_client,
                                                        link.target_server_name,
                                                    ));
                                                }
                                            }
                                        }
                                    }
                                }
                                if cur_enabled {
                                    let _in_flight = recent_writes.record_in_flight(&target_path);
                                    match wal.execute_disable_cancellable(
                                        &format!("{tx_id_w}-dis-{idx}"),
                                        client,
                                        &entry.server_name,
                                        &target_path,
                                        &caller_exe,
                                        now_secs,
                                        Some(&cancel_w),
                                    ) {
                                        Ok(tout) => {
                                            recent_writes
                                                .record(&target_path, tout.sha256_after.clone());
                                            toggled.push((
                                                client,
                                                entry.server_name.clone(),
                                                false,
                                                tout,
                                            ));
                                            entry_changed = true;
                                        }
                                        Err(e) => {
                                            final_res = Err(map_core_err(e));
                                            break;
                                        }
                                    }
                                }
                            } else {
                                // entry.enabled == true
                                if !entry.wrapped {
                                    if cur_wrapped {
                                        if let Ok(links) = db.list_synced_links_for_source(&sid) {
                                            for (lidx, link) in links.into_iter().enumerate() {
                                                let lp =
                                                    link.target_client.default_config_path(&home);
                                                let _in_flight_l =
                                                    recent_writes.record_in_flight(&lp);
                                                match wrap_engine.unsync_server_cancellable(
                                                    &format!("{tx_id_w}-unsync-{idx}-{lidx}"),
                                                    &sid,
                                                    link.target_client,
                                                    &link.target_server_name,
                                                    &lp,
                                                    false,
                                                    &caller_exe,
                                                    now_secs,
                                                    Some(&cancel_w),
                                                ) {
                                                    Ok(uout_l) => {
                                                        if uout_l.removed_from_config {
                                                            recent_writes
                                                                .record(&lp, uout_l.sha256_after);
                                                        }
                                                        unsynced_targets.push((
                                                            link.target_client,
                                                            link.target_server_name,
                                                        ));
                                                    }
                                                    Err(e) => {
                                                        final_res = Err(map_wrap_err(e));
                                                        break;
                                                    }
                                                }
                                            }
                                        }
                                        if final_res.is_err() {
                                            break;
                                        }
                                        let _in_flight =
                                            recent_writes.record_in_flight(&target_path);
                                        match wrap_engine.unwrap_server_at_cancellable(
                                            &format!("{tx_id_w}-unwrap-{idx}"),
                                            client,
                                            &entry.server_name,
                                            &target_path,
                                            false,
                                            &caller_exe,
                                            now_secs,
                                            Some(&cancel_w),
                                        ) {
                                            Ok(uout) => {
                                                if uout.sha256_after != uout.sha256_before {
                                                    recent_writes.record(
                                                        &target_path,
                                                        uout.sha256_after.clone(),
                                                    );
                                                }
                                                if uout.status == "UNWRAPPED_STASHED" {
                                                    cur_enabled = false;
                                                } else if uout.status == "USER_MODIFIED_SKIPPED" {
                                                    warnings.push(format!(
                                                        "Skipped overwriting user-modified entry {}:{} during unwrap",
                                                        client.slug(),
                                                        entry.server_name
                                                    ));
                                                }
                                                unwrapped_ids.push((
                                                    client,
                                                    entry.server_name.clone(),
                                                    uout.server_id,
                                                    uout.sha256_after,
                                                ));
                                                entry_changed = true;
                                            }
                                            Err(e) => {
                                                final_res = Err(map_wrap_err(e));
                                                break;
                                            }
                                        }
                                    }
                                    if !cur_enabled {
                                        let _in_flight =
                                            recent_writes.record_in_flight(&target_path);
                                        match wal.execute_enable_cancellable(
                                            &format!("{tx_id_w}-en-{idx}"),
                                            client,
                                            &entry.server_name,
                                            &target_path,
                                            &caller_exe,
                                            now_secs,
                                            Some(&cancel_w),
                                        ) {
                                            Ok(tout) => {
                                                recent_writes.record(
                                                    &target_path,
                                                    tout.sha256_after.clone(),
                                                );
                                                toggled.push((
                                                    client,
                                                    entry.server_name.clone(),
                                                    true,
                                                    tout,
                                                ));
                                                entry_changed = true;
                                            }
                                            Err(e) => {
                                                final_res = Err(map_core_err(e));
                                                break;
                                            }
                                        }
                                    }
                                } else {
                                    // entry.enabled == true && entry.wrapped == true
                                    if !cur_enabled {
                                        let _in_flight =
                                            recent_writes.record_in_flight(&target_path);
                                        match wal.execute_enable_cancellable(
                                            &format!("{tx_id_w}-en-{idx}"),
                                            client,
                                            &entry.server_name,
                                            &target_path,
                                            &caller_exe,
                                            now_secs,
                                            Some(&cancel_w),
                                        ) {
                                            Ok(tout) => {
                                                recent_writes.record(
                                                    &target_path,
                                                    tout.sha256_after.clone(),
                                                );
                                                toggled.push((
                                                    client,
                                                    entry.server_name.clone(),
                                                    true,
                                                    tout,
                                                ));
                                                entry_changed = true;
                                            }
                                            Err(e) => {
                                                final_res = Err(map_core_err(e));
                                                break;
                                            }
                                        }
                                    }
                                    if cur_wrapped {
                                        if let Ok(links) = db.list_synced_links_for_source(&sid) {
                                            for (lidx, link) in links.into_iter().enumerate() {
                                                if link.suspended_by_profile {
                                                    let lp = link
                                                        .target_client
                                                        .default_config_path(&home);
                                                    if lp.is_file() {
                                                        let _in_flight_l =
                                                            recent_writes.record_in_flight(&lp);
                                                        if let Ok(tout) = wal
                                                            .execute_enable_cancellable(
                                                                &format!(
                                                                    "{tx_id_w}-resusp-{idx}-{lidx}"
                                                                ),
                                                                link.target_client,
                                                                &link.target_server_name,
                                                                &lp,
                                                                &caller_exe,
                                                                now_secs,
                                                                Some(&cancel_w),
                                                            )
                                                        {
                                                            recent_writes
                                                                .record(&lp, tout.sha256_after);
                                                        }
                                                    }
                                                    let _ = db.set_synced_link_suspended(
                                                        &link.link_id,
                                                        false,
                                                    );
                                                }
                                            }
                                        }
                                    }
                                    if !cur_wrapped {
                                        if client == ClientId::Hermes {
                                            warnings.push(format!(
                                                "Skipped wrap for Hermes NO_WRAP_V2 server {}",
                                                entry.server_name
                                            ));
                                        } else if check_kill_switch_file(&paths) {
                                            warnings.push(format!(
                                                "Skipped wrap for {} because v2 kill-switch is active",
                                                entry.server_name
                                            ));
                                        } else {
                                            let _in_flight =
                                                recent_writes.record_in_flight(&target_path);
                                            match wrap_engine.wrap_server_at_cancellable(
                                                &format!("{tx_id_w}-wrap-{idx}"),
                                                client,
                                                &entry.server_name,
                                                &target_path,
                                                None,
                                                Some(idle_mins),
                                                false,
                                                &caller_exe,
                                                now_secs,
                                                Some(&cancel_w),
                                            ) {
                                                Ok(wout) => {
                                                    recent_writes.record(
                                                        &target_path,
                                                        wout.sha256_after.clone(),
                                                    );
                                                    wrapped.push(wout);
                                                    entry_changed = true;
                                                }
                                                Err(e) => {
                                                    final_res = Err(map_wrap_err(e));
                                                    break;
                                                }
                                            }
                                        }
                                    }
                                }
                            }

                            let _ = cur_wrapped;
                            if entry_changed {
                                applied_count += 1;
                            }
                        }
                    }
                    Err(e) => final_res = Err(map_core_err(e)),
                }

                let _ = internal_tx.send(InternalMsg::WalFinished {
                    tx_id: tx_id_w,
                    result: WalWorkResult::ApplyUserSnapshot {
                        profile_name,
                        applied_count,
                        toggled,
                        wrapped,
                        unwrapped_ids,
                        unsynced_targets,
                        skipped_missing,
                        warnings,
                        outcome: final_res,
                    },
                });
            });

            let now = Instant::now();
            self.active_tx = Some(ActiveTx {
                tx_id: tx_id_prefix,
                started_at: now,
                deadline: now + self.config.tx_watchdog_timeout,
                handle,
                cancel_flag,
                blocking_in_flight,
                timed_out_waiting_for_worker: false,
                late_outcome_recorded: false,
                progress: None,
                idempotency_key: idem_key,
                idem_binding: None,
                request_id: req_id,
                reply_tx,
                coalesce_tx,
            });
            return;
        }

        let resp = ResponseEnvelope::err(
            req_id,
            false,
            ApiError::new(
                ErrorCode::ErrNotFound,
                format!("unknown profile '{profile_name}'"),
            ),
        );
        if let Some(tx) = ctrl.reply_tx {
            let _ = tx.send(ActorReply::Immediate(resp));
        }
    }

    #[allow(clippy::result_large_err)]
    fn start_async_wrap_mcp(
        &mut self,
        mut ctrl: ControlEnvelope,
        client_str: String,
        server: String,
        share_mode: Option<String>,
    ) {
        let req_id = ctrl.request.request_id;
        let idem_key = ctrl.request.idempotency_key.clone();
        if self.v2_kill_switch_active || check_kill_switch_file(&self.paths) {
            let resp = ResponseEnvelope::err(
                req_id,
                false,
                ApiError::new(
                    ErrorCode::ErrUnsupportedWrap,
                    "v2 kill-switch (disable-v2) is active; disable kill-switch before wrapping",
                ),
            );
            if let Some(tx) = ctrl.reply_tx {
                let _ = tx.send(ActorReply::Immediate(resp));
            }
            return;
        }
        if !self.check_tx_ready(req_id, &mut ctrl.reply_tx) {
            return;
        }

        let (client, _sibling_warn) =
            match resolve_target_client(&self.config.home, &client_str, Some(&server)) {
                Ok(pair) => pair,
                Err(api_err) => {
                    if let Some(tx) = ctrl.reply_tx {
                        let _ = tx.send(ActorReply::Immediate(ResponseEnvelope::err(
                            req_id, false, api_err,
                        )));
                    }
                    return;
                }
            };
        if client == ClientId::Hermes {
            let resp = ResponseEnvelope::err(
                req_id,
                false,
                ApiError::new(ErrorCode::ErrUnsupportedWrap, "Hermes YAML is NO_WRAP_V2"),
            );
            if let Some(tx) = ctrl.reply_tx {
                let _ = tx.send(ActorReply::Immediate(resp));
            }
            return;
        }

        let tx_id = format!("wrap-{}", Uuid::new_v4());
        let coalesce_tx = self.prepare_coalesce_tx(&idem_key);
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let blocking_in_flight = Arc::new(AtomicBool::new(true));
        let (test_delay, ignore_cancel) = self.take_test_tx_delay();

        let paths = self.paths.clone();
        let target_path = client.default_config_path(&self.config.home);
        let proxy_bin = resolve_binary_for_daemon(
            &self.config.home,
            self.config.proxy_bin.as_deref(),
            "mcp-pulse",
        )
        .unwrap_or_else(|| self.config.home.join(".local/bin/mcp-pulse"));
        let recent_writes = self.recent_writes.clone();
        let idle_mins = self.lazy_idle_minutes;
        let caller_exe = ctrl
            .peer
            .peer_exe
            .clone()
            .unwrap_or_else(|| format!("pid:{}", ctrl.peer.peer_pid));
        let now_secs = now_epoch_secs();
        let internal_tx = self.internal_tx.clone();
        let reply_tx = ctrl.reply_tx;
        let server_clone = server.clone();

        let tx_id_w = tx_id.clone();
        let cancel_w = cancel_flag.clone();
        let blocking_done_guard = BlockingDoneGuard::new(
            Arc::clone(&blocking_in_flight),
            tx_id_w.clone(),
            internal_tx.clone(),
        );
        let handle = tokio::task::spawn_blocking(move || {
            let _blocking_done_guard = blocking_done_guard;
            if sleep_test_delay(test_delay, ignore_cancel, &cancel_w) {
                return;
            }
            #[allow(clippy::result_large_err)]
            let res = (|| -> Result<WrapOutcome, ApiError> {
                let db = StateDb::open(&paths.state_db_path).map_err(map_wrap_err)?;
                let audit = AuditLog::new(paths.audit_dir.clone());
                let stash =
                    Plaintext0600Stash::new(paths.stash_dir.clone(), paths.backups_dir.clone());
                let engine = WrapEngine::new(&paths.journal_path, &stash, &db, &audit, proxy_bin);
                let _in_flight = recent_writes.record_in_flight(&target_path);
                let out = engine
                    .wrap_server_at_cancellable(
                        &tx_id_w,
                        client,
                        &server_clone,
                        &target_path,
                        share_mode.as_deref(),
                        Some(idle_mins),
                        false,
                        &caller_exe,
                        now_secs,
                        Some(&cancel_w),
                    )
                    .map_err(map_wrap_err)?;
                recent_writes.record(&target_path, out.sha256_after.clone());
                Ok(out)
            })();

            let _ = internal_tx.send(InternalMsg::WalFinished {
                tx_id: tx_id_w,
                result: WalWorkResult::WrapMcp {
                    client,
                    server,
                    outcome: res,
                },
            });
        });

        let now = Instant::now();
        self.active_tx = Some(ActiveTx {
            tx_id,
            started_at: now,
            deadline: now + self.config.tx_watchdog_timeout,
            handle,
            cancel_flag,
            blocking_in_flight,
            timed_out_waiting_for_worker: false,
            late_outcome_recorded: false,
            progress: None,
            idempotency_key: idem_key,
            idem_binding: None,
            request_id: req_id,
            reply_tx,
            coalesce_tx,
        });
    }

    fn start_async_wrap_all_safe(
        &mut self,
        mut ctrl: ControlEnvelope,
        targets: Option<Vec<(String, String)>>,
    ) {
        let req_id = ctrl.request.request_id;
        let idem_key = ctrl.request.idempotency_key.clone();
        if self.v2_kill_switch_active || check_kill_switch_file(&self.paths) {
            let resp = ResponseEnvelope::err(
                req_id,
                false,
                ApiError::new(
                    ErrorCode::ErrUnsupportedWrap,
                    "v2 kill-switch (disable-v2) is active; disable kill-switch before wrapping",
                ),
            );
            if let Some(tx) = ctrl.reply_tx {
                let _ = tx.send(ActorReply::Immediate(resp));
            }
            return;
        }
        if !self.check_tx_ready(req_id, &mut ctrl.reply_tx) {
            return;
        }

        let plan = self.plan_wrap_all_safe(targets.as_deref());
        let tx_id_prefix = format!("wrap-all-{}", Uuid::new_v4());
        let coalesce_tx = self.prepare_coalesce_tx(&idem_key);
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let blocking_in_flight = Arc::new(AtomicBool::new(true));
        let (test_delay, ignore_cancel) = self.take_test_tx_delay();

        let paths = self.paths.clone();
        let home = self.config.home.clone();
        let proxy_bin = resolve_binary_for_daemon(
            &self.config.home,
            self.config.proxy_bin.as_deref(),
            "mcp-pulse",
        )
        .unwrap_or_else(|| self.config.home.join(".local/bin/mcp-pulse"));
        let recent_writes = self.recent_writes.clone();
        let idle_mins = self.lazy_idle_minutes;
        let caller_exe = ctrl
            .peer
            .peer_exe
            .clone()
            .unwrap_or_else(|| format!("pid:{}", ctrl.peer.peer_pid));
        let now_secs = now_epoch_secs();
        let internal_tx = self.internal_tx.clone();
        let reply_tx = ctrl.reply_tx;

        let tx_id_w = tx_id_prefix.clone();
        let cancel_w = cancel_flag.clone();
        let blocking_done_guard = BlockingDoneGuard::new(
            Arc::clone(&blocking_in_flight),
            tx_id_w.clone(),
            internal_tx.clone(),
        );
        let handle = tokio::task::spawn_blocking(move || {
            let _blocking_done_guard = blocking_done_guard;
            if sleep_test_delay(test_delay, ignore_cancel, &cancel_w) {
                return;
            }
            let mut wrapped_outcomes = Vec::new();
            let mut wrapped_pairs = Vec::new();
            let mut skipped_pairs = plan.skipped;
            let mut failed = plan.initial_failures;
            let mut final_res: Result<(), ApiError> = Ok(());

            match StateDb::open(&paths.state_db_path) {
                Ok(db) => {
                    let audit = AuditLog::new(paths.audit_dir.clone());
                    let stash =
                        Plaintext0600Stash::new(paths.stash_dir.clone(), paths.backups_dir.clone());
                    let engine =
                        WrapEngine::new(&paths.journal_path, &stash, &db, &audit, proxy_bin);

                    for (idx, (client, server_name)) in plan.wrap_targets.into_iter().enumerate() {
                        if cancel_w.load(Ordering::SeqCst) {
                            return;
                        }
                        let tx_id = format!("{tx_id_w}-{idx}");
                        let target_path = client.default_config_path(&home);
                        let _in_flight = recent_writes.record_in_flight(&target_path);
                        match engine.wrap_server_at_cancellable(
                            &tx_id,
                            client,
                            &server_name,
                            &target_path,
                            None,
                            Some(idle_mins),
                            false,
                            &caller_exe,
                            now_secs,
                            Some(&cancel_w),
                        ) {
                            Ok(out) => {
                                recent_writes.record(&target_path, out.sha256_after.clone());
                                if out.already_wrapped {
                                    skipped_pairs.push((client.slug().to_string(), server_name));
                                } else {
                                    wrapped_pairs
                                        .push((client.slug().to_string(), out.server_name.clone()));
                                    wrapped_outcomes.push(out);
                                }
                            }
                            Err(CoreError::NeedsManualReview { tx_id, detail }) => {
                                final_res = Err(ApiError::new(
                                    ErrorCode::ErrNeedsManualReview,
                                    format!(
                                        "WAL halted on NEEDS_MANUAL_REVIEW ({tx_id}): {detail}"
                                    ),
                                ));
                                break;
                            }
                            Err(err) => {
                                failed.push(WrapAllSafeFailureDto {
                                    client: client.slug().to_string(),
                                    server_name,
                                    error: map_wrap_err(err).message,
                                });
                            }
                        }
                    }
                }
                Err(e) => final_res = Err(map_wrap_err(e)),
            }

            let _ = internal_tx.send(InternalMsg::WalFinished {
                tx_id: tx_id_w,
                result: WalWorkResult::WrapAllSafe {
                    wrapped_outcomes,
                    wrapped_pairs,
                    skipped_pairs,
                    failed,
                    outcome: final_res,
                },
            });
        });

        let now = Instant::now();
        self.active_tx = Some(ActiveTx {
            tx_id: tx_id_prefix,
            started_at: now,
            deadline: now + self.config.tx_watchdog_timeout,
            handle,
            cancel_flag,
            blocking_in_flight,
            timed_out_waiting_for_worker: false,
            late_outcome_recorded: false,
            progress: None,
            idempotency_key: idem_key,
            idem_binding: None,
            request_id: req_id,
            reply_tx,
            coalesce_tx,
        });
    }

    fn start_async_sync_server_to_clients(
        &mut self,
        mut ctrl: ControlEnvelope,
        source_client_str: String,
        source_server: String,
        target_client_strs: Vec<String>,
        conflict_policy: String,
        allow_stateful_sync: bool,
    ) {
        let req_id = ctrl.request.request_id;
        let idem_key = ctrl.request.idempotency_key.clone();
        if !self.check_tx_ready(req_id, &mut ctrl.reply_tx) {
            return;
        }

        let plan = match self.prepare_sync_plan(
            &source_client_str,
            &source_server,
            &target_client_strs,
            &conflict_policy,
            allow_stateful_sync,
        ) {
            Ok(p) => p,
            Err(api_err) => {
                if let Some(tx) = ctrl.reply_tx {
                    let _ = tx.send(ActorReply::Immediate(ResponseEnvelope::err(
                        req_id, false, api_err,
                    )));
                }
                return;
            }
        };

        if !plan.is_remote && (self.v2_kill_switch_active || check_kill_switch_file(&self.paths)) {
            let resp = ResponseEnvelope::err(
                req_id,
                false,
                ApiError::new(
                    ErrorCode::ErrUnsupportedWrap,
                    "v2 kill-switch (disable-v2) is active; disable kill-switch before syncing",
                ),
            );
            if let Some(tx) = ctrl.reply_tx {
                let _ = tx.send(ActorReply::Immediate(resp));
            }
            return;
        }

        let tx_id_prefix = format!("sync-{}", Uuid::new_v4());
        let coalesce_tx = self.prepare_coalesce_tx(&idem_key);
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let blocking_in_flight = Arc::new(AtomicBool::new(true));
        let (test_delay, ignore_cancel) = self.take_test_tx_delay();
        let test_per_target_delay = self.config.test_sync_per_target_delay;
        let progress = Arc::new(std::sync::Mutex::new(ActiveTxProgress {
            source_server_id: Some(plan.source_server_id.clone()),
            committed_links: Vec::new(),
            skipped_conflicts: Vec::new(),
        }));
        let progress_w = Arc::clone(&progress);

        let paths = self.paths.clone();
        let home = self.config.home.clone();
        let proxy_bin = resolve_binary_for_daemon(
            &self.config.home,
            self.config.proxy_bin.as_deref(),
            "mcp-pulse",
        )
        .unwrap_or_else(|| self.config.home.join(".local/bin/mcp-pulse"));
        let recent_writes = self.recent_writes.clone();
        let idle_mins = self.lazy_idle_minutes;
        let caller_exe = ctrl
            .peer
            .peer_exe
            .clone()
            .unwrap_or_else(|| format!("pid:{}", ctrl.peer.peer_pid));
        let now_secs = now_epoch_secs();
        let internal_tx = self.internal_tx.clone();
        let reply_tx = ctrl.reply_tx;

        let tx_id_w = tx_id_prefix.clone();
        let cancel_w = cancel_flag.clone();
        let blocking_done_guard = BlockingDoneGuard::new(
            Arc::clone(&blocking_in_flight),
            tx_id_w.clone(),
            internal_tx.clone(),
        );
        let handle = tokio::task::spawn_blocking(move || {
            let _blocking_done_guard = blocking_done_guard;
            if sleep_test_delay(test_delay, ignore_cancel, &cancel_w) {
                return;
            }
            let mut auto_wrapped_source = None;
            let mut synced_outcomes = Vec::new();
            let mut remote_synced_outcomes = Vec::new();
            let mut skipped_conflicts = Vec::new();
            let warnings = plan.warnings;
            let mut final_res: Result<(), ApiError> = Ok(());

            let mut effective_source_server_id = plan.source_server_id.clone();

            match StateDb::open(&paths.state_db_path) {
                Ok(db) => {
                    let audit = AuditLog::new(paths.audit_dir.clone());
                    let stash =
                        Plaintext0600Stash::new(paths.stash_dir.clone(), paths.backups_dir.clone());
                    let engine =
                        WrapEngine::new(&paths.journal_path, &stash, &db, &audit, proxy_bin);

                    let target_count = plan.targets.len();
                    let src_path = plan.source_client.default_config_path(&home);

                    if plan.is_remote {
                        // Preflight ALL remote targets (dry-run) BEFORE writing the first target,
                        // matching the local stdio sync path so invalid syntax or dangling symlinks
                        // on target N never partially mutate targets 0..N-1.
                        let mut preflight_syncable = 0usize;
                        let mut preflight_conflicts = Vec::new();
                        for (idx, &t_client) in plan.targets.iter().enumerate() {
                            if cancel_w.load(Ordering::SeqCst) {
                                final_res = Err(ApiError::new(
                                    ErrorCode::ErrTxTimeout,
                                    "remote sync cancelled during preflight before writing targets",
                                ));
                                break;
                            }
                            let t_path = t_client.default_config_path(&home);
                            if let Err(err) = validate_sync_target_path(&t_path) {
                                final_res = Err(err);
                                break;
                            }
                            match engine.sync_remote_server_to_client_cancellable(
                                &format!("{tx_id_w}-remote-preflight-{idx}"),
                                plan.source_client,
                                &source_server,
                                &src_path,
                                t_client,
                                &t_path,
                                &conflict_policy,
                                true,
                                &caller_exe,
                                now_secs,
                                Some(&cancel_w),
                            ) {
                                Ok(Ok(_)) => preflight_syncable += 1,
                                Ok(Err(cinfo)) => {
                                    preflight_conflicts.push(sync_conflict_to_detail(&cinfo));
                                }
                                Err(e) => {
                                    final_res = Err(map_wrap_err(e));
                                    break;
                                }
                            }
                        }

                        if final_res.is_ok()
                            && preflight_syncable == 0
                            && !preflight_conflicts.is_empty()
                            && (target_count == 1 || preflight_conflicts.len() == target_count)
                        {
                            let first = preflight_conflicts.remove(0);
                            final_res = Err(ApiError::new(
                                ErrorCode::ErrConfigConflict,
                                format!(
                                    "Server '{}' already exists in {} ({})",
                                    first.target_server_name,
                                    first.target_client,
                                    first.existing_kind
                                ),
                            )
                            .with_conflict(first));
                        }

                        // Apply remote cross-app sync: ZERO stdio broker wrap!
                        if final_res.is_ok() {
                            for (idx, t_client) in plan.targets.into_iter().enumerate() {
                                if idx > 0
                                    && sleep_test_delay(test_per_target_delay, false, &cancel_w)
                                {
                                    final_res = Err(ApiError::new(
                                        ErrorCode::ErrTxTimeout,
                                        if !remote_synced_outcomes.is_empty() {
                                            format!(
                                                "remote sync cancelled after committing {} target(s)",
                                                remote_synced_outcomes.len()
                                            )
                                        } else {
                                            "remote sync cancelled before committing targets"
                                                .to_string()
                                        },
                                    ));
                                    break;
                                }
                                if cancel_w.load(Ordering::SeqCst) {
                                    final_res = Err(ApiError::new(
                                        ErrorCode::ErrTxTimeout,
                                        if !remote_synced_outcomes.is_empty() {
                                            format!(
                                                "remote sync cancelled after committing {} target(s)",
                                                remote_synced_outcomes.len()
                                            )
                                        } else {
                                            "remote sync cancelled before committing targets"
                                                .to_string()
                                        },
                                    ));
                                    break;
                                }
                                let t_path = t_client.default_config_path(&home);
                                if let Err(err) = validate_sync_target_path(&t_path) {
                                    final_res = Err(err);
                                    break;
                                }
                                let _in_flight_t = recent_writes.record_in_flight(&t_path);
                                match engine.sync_remote_server_to_client_cancellable(
                                    &format!("{tx_id_w}-remote-{idx}"),
                                    plan.source_client,
                                    &source_server,
                                    &src_path,
                                    t_client,
                                    &t_path,
                                    &conflict_policy,
                                    false,
                                    &caller_exe,
                                    now_secs,
                                    Some(&cancel_w),
                                ) {
                                    Ok(Ok(r_out)) => {
                                        if !r_out.already_synced {
                                            recent_writes
                                                .record(&t_path, r_out.sha256_after.clone());
                                            let mut guard = progress_w
                                                .lock()
                                                .unwrap_or_else(|e| e.into_inner());
                                            guard
                                                .committed_links
                                                .push(remote_synced_link_to_dto(&r_out.link));
                                        }
                                        let cleanup_err = r_out.post_commit_cleanup_error.clone();
                                        remote_synced_outcomes.push(r_out);
                                        if let Some(warn) = cleanup_err {
                                            if idx + 1 < target_count {
                                                final_res = Err(ApiError::new(
                                                    ErrorCode::ErrTxReconcileRequired,
                                                    format!(
                                                        "remote sync committed target '{}' but post-commit cleanup failed ({warn}); remaining target(s) paused until WAL journal reconciles",
                                                        t_client.slug()
                                                    ),
                                                ));
                                                break;
                                            }
                                        }
                                    }
                                    Ok(Err(cinfo)) => {
                                        let detail = sync_conflict_to_detail(&cinfo);
                                        {
                                            let mut guard = progress_w
                                                .lock()
                                                .unwrap_or_else(|e| e.into_inner());
                                            guard.skipped_conflicts.push(detail.clone());
                                        }
                                        skipped_conflicts.push(detail);
                                    }
                                    Err(CoreError::NeedsManualReview { tx_id, detail }) => {
                                        final_res = Err(ApiError::new(
                                            ErrorCode::ErrNeedsManualReview,
                                            format!(
                                                "WAL halted on NEEDS_MANUAL_REVIEW ({tx_id}): {detail}"
                                            ),
                                        ));
                                        break;
                                    }
                                    Err(e) => {
                                        final_res = Err(map_wrap_err(e));
                                        break;
                                    }
                                }
                            }
                        }

                        if final_res.is_ok()
                            && remote_synced_outcomes.is_empty()
                            && !skipped_conflicts.is_empty()
                            && (target_count == 1 || skipped_conflicts.len() == target_count)
                        {
                            let first = skipped_conflicts.remove(0);
                            final_res = Err(ApiError::new(
                                ErrorCode::ErrConfigConflict,
                                format!(
                                    "Server '{}' already exists in {} ({})",
                                    first.target_server_name,
                                    first.target_client,
                                    first.existing_kind
                                ),
                            )
                            .with_conflict(first));
                        }
                    } else {
                        // Preflight target conflicts, dangling symlinks, & config syntax BEFORE
                        // auto-wrapping source so no target failure ever mutates the source config.
                        let mut preflight_syncable = 0usize;
                        let mut preflight_conflicts = Vec::new();
                        for (idx, &t_client) in plan.targets.iter().enumerate() {
                            if cancel_w.load(Ordering::SeqCst) {
                                final_res = Err(ApiError::new(
                                    ErrorCode::ErrTxTimeout,
                                    "sync cancelled during preflight before writing targets",
                                ));
                                break;
                            }
                            let t_path = t_client.default_config_path(&home);
                            if let Err(err) = validate_sync_target_path(&t_path) {
                                final_res = Err(err);
                                break;
                            }
                            match engine.sync_server_to_client_cancellable(
                                &format!("{tx_id_w}-preflight-{idx}"),
                                &effective_source_server_id,
                                &source_server,
                                t_client,
                                &t_path,
                                &conflict_policy,
                                true,
                                &caller_exe,
                                now_secs,
                                Some(&cancel_w),
                            ) {
                                Ok(Ok(_)) => preflight_syncable += 1,
                                Ok(Err(cinfo)) => {
                                    preflight_conflicts.push(sync_conflict_to_detail(&cinfo));
                                }
                                Err(e) => {
                                    final_res = Err(map_wrap_err(e));
                                    break;
                                }
                            }
                        }

                        if final_res.is_ok()
                            && preflight_syncable == 0
                            && !preflight_conflicts.is_empty()
                            && (target_count == 1 || preflight_conflicts.len() == target_count)
                        {
                            let first = preflight_conflicts.remove(0);
                            final_res = Err(ApiError::new(
                                ErrorCode::ErrConfigConflict,
                                format!(
                                    "Server '{}' already exists in {} ({})",
                                    first.target_server_name,
                                    first.target_client,
                                    first.existing_kind
                                ),
                            )
                            .with_conflict(first));
                        }

                        if final_res.is_ok() && !plan.already_wrapped {
                            let _in_flight_src = recent_writes.record_in_flight(&src_path);
                            match engine.wrap_server_at_cancellable(
                                &format!("{tx_id_w}-wrap-src"),
                                plan.source_client,
                                &source_server,
                                &src_path,
                                None,
                                Some(idle_mins),
                                false,
                                &caller_exe,
                                now_secs,
                                Some(&cancel_w),
                            ) {
                                Ok(out) => {
                                    recent_writes.record(&src_path, out.sha256_after.clone());
                                    effective_source_server_id = out.server_id.clone();
                                    {
                                        let mut guard =
                                            progress_w.lock().unwrap_or_else(|e| e.into_inner());
                                        guard.source_server_id =
                                            Some(effective_source_server_id.clone());
                                    }
                                    auto_wrapped_source = Some(out);
                                }
                                Err(e) => {
                                    final_res = Err(map_wrap_err(e));
                                }
                            }
                        }

                        if final_res.is_ok() {
                            for (idx, t_client) in plan.targets.into_iter().enumerate() {
                                if idx > 0
                                    && sleep_test_delay(test_per_target_delay, false, &cancel_w)
                                {
                                    final_res = Err(ApiError::new(
                                        ErrorCode::ErrTxTimeout,
                                        if !synced_outcomes.is_empty() {
                                            format!(
                                                "sync cancelled after committing {} target(s)",
                                                synced_outcomes.len()
                                            )
                                        } else {
                                            "sync cancelled before committing targets".to_string()
                                        },
                                    ));
                                    break;
                                }
                                if cancel_w.load(Ordering::SeqCst) {
                                    final_res = Err(ApiError::new(
                                        ErrorCode::ErrTxTimeout,
                                        if !synced_outcomes.is_empty() {
                                            format!(
                                                "sync cancelled after committing {} target(s)",
                                                synced_outcomes.len()
                                            )
                                        } else {
                                            "sync cancelled before committing targets".to_string()
                                        },
                                    ));
                                    break;
                                }
                                let t_path = t_client.default_config_path(&home);
                                let _in_flight_t = recent_writes.record_in_flight(&t_path);
                                match engine.sync_server_to_client_cancellable(
                                    &format!("{tx_id_w}-{idx}"),
                                    &effective_source_server_id,
                                    &source_server,
                                    t_client,
                                    &t_path,
                                    &conflict_policy,
                                    false,
                                    &caller_exe,
                                    now_secs,
                                    Some(&cancel_w),
                                ) {
                                    Ok(Ok(s_out)) => {
                                        if !s_out.already_synced {
                                            recent_writes
                                                .record(&t_path, s_out.sha256_after.clone());
                                            let mut guard = progress_w
                                                .lock()
                                                .unwrap_or_else(|e| e.into_inner());
                                            guard
                                                .committed_links
                                                .push(synced_link_to_dto(&s_out.link));
                                        }
                                        let cleanup_err = s_out.post_commit_cleanup_error.clone();
                                        synced_outcomes.push(s_out);
                                        if let Some(warn) = cleanup_err {
                                            if idx + 1 < target_count {
                                                final_res = Err(ApiError::new(
                                                    ErrorCode::ErrTxReconcileRequired,
                                                    format!(
                                                        "sync committed target '{}' but post-commit cleanup failed ({warn}); remaining target(s) paused until WAL journal reconciles",
                                                        t_client.slug()
                                                    ),
                                                ));
                                                break;
                                            }
                                        }
                                    }
                                    Ok(Err(cinfo)) => {
                                        let detail = sync_conflict_to_detail(&cinfo);
                                        {
                                            let mut guard = progress_w
                                                .lock()
                                                .unwrap_or_else(|e| e.into_inner());
                                            guard.skipped_conflicts.push(detail.clone());
                                        }
                                        skipped_conflicts.push(detail);
                                    }
                                    Err(CoreError::NeedsManualReview { tx_id, detail }) => {
                                        final_res = Err(ApiError::new(
                                            ErrorCode::ErrNeedsManualReview,
                                            format!(
                                                "WAL halted on NEEDS_MANUAL_REVIEW ({tx_id}): {detail}"
                                            ),
                                        ));
                                        break;
                                    }
                                    Err(e) => {
                                        final_res = Err(map_wrap_err(e));
                                        break;
                                    }
                                }
                            }

                            if final_res.is_ok()
                                && synced_outcomes.is_empty()
                                && !skipped_conflicts.is_empty()
                                && (target_count == 1 || skipped_conflicts.len() == target_count)
                            {
                                let first = skipped_conflicts.remove(0);
                                final_res = Err(ApiError::new(
                                    ErrorCode::ErrConfigConflict,
                                    format!(
                                        "Server '{}' already exists in {} ({})",
                                        first.target_server_name,
                                        first.target_client,
                                        first.existing_kind
                                    ),
                                )
                                .with_conflict(first));
                            }
                        }
                    }
                }
                Err(e) => final_res = Err(map_wrap_err(e)),
            }

            let _ = internal_tx.send(InternalMsg::WalFinished {
                tx_id: tx_id_w,
                result: WalWorkResult::SyncServerToClients {
                    source_server_id: effective_source_server_id,
                    safety_class: plan.safety_class,
                    auto_wrapped_source,
                    synced_outcomes,
                    remote_synced_outcomes,
                    skipped_conflicts,
                    warnings,
                    outcome: final_res,
                },
            });
        });

        let now = Instant::now();
        self.active_tx = Some(ActiveTx {
            tx_id: tx_id_prefix,
            started_at: now,
            deadline: now + self.config.tx_watchdog_timeout,
            handle,
            cancel_flag,
            blocking_in_flight,
            timed_out_waiting_for_worker: false,
            late_outcome_recorded: false,
            progress: Some(progress),
            idempotency_key: idem_key,
            idem_binding: None,
            request_id: req_id,
            reply_tx,
            coalesce_tx,
        });
    }

    #[allow(clippy::result_large_err)]
    fn start_async_unsync_server(
        &mut self,
        mut ctrl: ControlEnvelope,
        source_server_id: String,
        target_client_str: String,
        target_server_name: String,
    ) {
        let req_id = ctrl.request.request_id;
        let idem_key = ctrl.request.idempotency_key.clone();
        if !self.check_tx_ready(req_id, &mut ctrl.reply_tx) {
            return;
        }

        let (target_client, _warn) = match resolve_target_client(
            &self.config.home,
            &target_client_str,
            Some(&target_server_name),
        ) {
            Ok(pair) => pair,
            Err(api_err) => {
                if let Some(tx) = ctrl.reply_tx {
                    let _ = tx.send(ActorReply::Immediate(ResponseEnvelope::err(
                        req_id, false, api_err,
                    )));
                }
                return;
            }
        };
        if target_client == ClientId::Hermes {
            let resp = ResponseEnvelope::err(
                req_id,
                false,
                ApiError::new(ErrorCode::ErrUnsupportedWrap, "Hermes YAML is NO_SYNC_V2"),
            );
            if let Some(tx) = ctrl.reply_tx {
                let _ = tx.send(ActorReply::Immediate(resp));
            }
            return;
        }

        let tx_id = format!("unsync-{}", Uuid::new_v4());
        let coalesce_tx = self.prepare_coalesce_tx(&idem_key);
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let blocking_in_flight = Arc::new(AtomicBool::new(true));
        let (test_delay, ignore_cancel) = self.take_test_tx_delay();

        let paths = self.paths.clone();
        let target_path = target_client.default_config_path(&self.config.home);
        let proxy_bin = resolve_binary_for_daemon(
            &self.config.home,
            self.config.proxy_bin.as_deref(),
            "mcp-pulse",
        )
        .unwrap_or_else(|| self.config.home.join(".local/bin/mcp-pulse"));
        let recent_writes = self.recent_writes.clone();
        let caller_exe = ctrl
            .peer
            .peer_exe
            .clone()
            .unwrap_or_else(|| format!("pid:{}", ctrl.peer.peer_pid));
        let now_secs = now_epoch_secs();
        let internal_tx = self.internal_tx.clone();
        let reply_tx = ctrl.reply_tx;

        let remote_source = resolve_remote_unsync_source(
            &self.db,
            &source_server_id,
            target_client,
            &target_server_name,
        );

        let tx_id_w = tx_id.clone();
        let cancel_w = cancel_flag.clone();
        let blocking_done_guard = BlockingDoneGuard::new(
            Arc::clone(&blocking_in_flight),
            tx_id_w.clone(),
            internal_tx.clone(),
        );
        let handle = tokio::task::spawn_blocking(move || {
            let _blocking_done_guard = blocking_done_guard;
            if sleep_test_delay(test_delay, ignore_cancel, &cancel_w) {
                return;
            }
            if let Some((src_client, src_server)) = remote_source {
                let res = (|| -> Result<RemoteUnsyncOutcome, ApiError> {
                    let db = StateDb::open(&paths.state_db_path).map_err(map_wrap_err)?;
                    let audit = AuditLog::new(paths.audit_dir.clone());
                    let stash =
                        Plaintext0600Stash::new(paths.stash_dir.clone(), paths.backups_dir.clone());
                    let engine =
                        WrapEngine::new(&paths.journal_path, &stash, &db, &audit, proxy_bin);
                    let _in_flight = recent_writes.record_in_flight(&target_path);
                    let out = engine
                        .unsync_remote_server_cancellable(
                            &tx_id_w,
                            src_client,
                            &src_server,
                            target_client,
                            &target_server_name,
                            &target_path,
                            false,
                            &caller_exe,
                            now_secs,
                            Some(&cancel_w),
                        )
                        .map_err(map_wrap_err)?;
                    if out.removed_from_config {
                        recent_writes.record(&target_path, out.sha256_after.clone());
                    }
                    Ok(out)
                })();

                let _ = internal_tx.send(InternalMsg::WalFinished {
                    tx_id: tx_id_w,
                    result: WalWorkResult::UnsyncRemoteServer {
                        source_server_id,
                        outcome: res,
                    },
                });
                return;
            }

            let res = (|| -> Result<UnsyncOutcome, ApiError> {
                let db = StateDb::open(&paths.state_db_path).map_err(map_wrap_err)?;
                let audit = AuditLog::new(paths.audit_dir.clone());
                let stash =
                    Plaintext0600Stash::new(paths.stash_dir.clone(), paths.backups_dir.clone());
                let engine = WrapEngine::new(&paths.journal_path, &stash, &db, &audit, proxy_bin);
                let _in_flight = recent_writes.record_in_flight(&target_path);
                let out = engine
                    .unsync_server_cancellable(
                        &tx_id_w,
                        &source_server_id,
                        target_client,
                        &target_server_name,
                        &target_path,
                        false,
                        &caller_exe,
                        now_secs,
                        Some(&cancel_w),
                    )
                    .map_err(map_wrap_err)?;
                if out.removed_from_config {
                    recent_writes.record(&target_path, out.sha256_after.clone());
                }
                Ok(out)
            })();

            let _ = internal_tx.send(InternalMsg::WalFinished {
                tx_id: tx_id_w,
                result: WalWorkResult::UnsyncServer { outcome: res },
            });
        });

        let now = Instant::now();
        self.active_tx = Some(ActiveTx {
            tx_id,
            started_at: now,
            deadline: now + self.config.tx_watchdog_timeout,
            handle,
            cancel_flag,
            blocking_in_flight,
            timed_out_waiting_for_worker: false,
            late_outcome_recorded: false,
            progress: None,
            idempotency_key: idem_key,
            idem_binding: None,
            request_id: req_id,
            reply_tx,
            coalesce_tx,
        });
    }

    #[allow(clippy::result_large_err)]
    fn start_async_unwrap_mcp(
        &mut self,
        mut ctrl: ControlEnvelope,
        client_str: String,
        server: String,
        cascade_links: bool,
    ) {
        let req_id = ctrl.request.request_id;
        let idem_key = ctrl.request.idempotency_key.clone();
        if !self.check_tx_ready(req_id, &mut ctrl.reply_tx) {
            return;
        }

        let (client, _sibling_warn) =
            match resolve_target_client(&self.config.home, &client_str, Some(&server)) {
                Ok(pair) => pair,
                Err(api_err) => {
                    if let Some(tx) = ctrl.reply_tx {
                        let _ = tx.send(ActorReply::Immediate(ResponseEnvelope::err(
                            req_id, false, api_err,
                        )));
                    }
                    return;
                }
            };
        if client == ClientId::Hermes {
            let resp = ResponseEnvelope::err(
                req_id,
                false,
                ApiError::new(ErrorCode::ErrUnsupportedWrap, "Hermes YAML is NO_WRAP_V2"),
            );
            if let Some(tx) = ctrl.reply_tx {
                let _ = tx.send(ActorReply::Immediate(resp));
            }
            return;
        }

        let server_id = match self.db.get_wrapped_server_by_client_server(client, &server) {
            Ok(Some(r)) => r.server_id,
            Ok(None) => {
                if let Some(tx) = ctrl.reply_tx {
                    let _ = tx.send(ActorReply::Immediate(ResponseEnvelope::err(
                        req_id,
                        false,
                        ApiError::new(
                            ErrorCode::ErrNotWrapped,
                            format!("server '{server}' in {} is not wrapped", client.slug()),
                        ),
                    )));
                }
                return;
            }
            Err(e) => {
                if let Some(tx) = ctrl.reply_tx {
                    let _ = tx.send(ActorReply::Immediate(ResponseEnvelope::err(
                        req_id,
                        false,
                        map_core_err(e),
                    )));
                }
                return;
            }
        };
        let broker_sup = if self.broker_alive {
            self.broker_supervisor.clone()
        } else {
            None
        };
        let mut live_links = match self.db.list_synced_links_for_source(&server_id) {
            Ok(l) => l,
            Err(e) => {
                if let Some(tx) = ctrl.reply_tx {
                    let _ = tx.send(ActorReply::Immediate(ResponseEnvelope::err(
                        req_id,
                        false,
                        map_core_err(e),
                    )));
                }
                return;
            }
        };
        if !live_links.is_empty() && !cascade_links {
            let target_list: Vec<String> = live_links
                .iter()
                .map(|l| format!("{}:{}", l.target_client.slug(), l.target_server_name))
                .collect();
            let err = ApiError::new(
                ErrorCode::ErrConfigConflict,
                format!(
                    "Server '{}' is synced to {} other app(s): {}. Pass cascade_links=true to remove synced links first.",
                    server,
                    live_links.len(),
                    target_list.join(", ")
                ),
            )
            .with_hint("Confirm cascade unwrap to remove linked proxy stubs first.");
            if let Some(tx) = ctrl.reply_tx {
                let _ = tx.send(ActorReply::Immediate(ResponseEnvelope::err(
                    req_id, false, err,
                )));
            }
            return;
        }

        let tx_id = format!("unwrap-{}", Uuid::new_v4());
        let _ = self.db.set_wrapped_unwrapping_tombstone(&server_id, true);
        if cascade_links {
            for link in &live_links {
                let _ = self.db.tombstone_synced_link(&link.link_id, &tx_id);
            }
        } else {
            live_links.clear();
        }

        let coalesce_tx = self.prepare_coalesce_tx(&idem_key);
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let blocking_in_flight = Arc::new(AtomicBool::new(false));
        let (test_delay, ignore_cancel) = self.take_test_tx_delay();

        let paths = self.paths.clone();
        let home = self.config.home.clone();
        let target_path = client.default_config_path(&self.config.home);
        let proxy_bin = resolve_binary_for_daemon(
            &self.config.home,
            self.config.proxy_bin.as_deref(),
            "mcp-pulse",
        )
        .unwrap_or_else(|| self.config.home.join(".local/bin/mcp-pulse"));
        let recent_writes = self.recent_writes.clone();
        let caller_exe = ctrl
            .peer
            .peer_exe
            .clone()
            .unwrap_or_else(|| format!("pid:{}", ctrl.peer.peer_pid));
        let now_secs = now_epoch_secs();
        let internal_tx = self.internal_tx.clone();
        let reply_tx = ctrl.reply_tx;
        let server_clone = server.clone();

        let tx_id_w = tx_id.clone();
        let cancel_w = cancel_flag.clone();
        let blocking_in_flight_w = Arc::clone(&blocking_in_flight);
        let server_id_w = server_id.clone();
        let handle = tokio::spawn(async move {
            // NEW-03 Step 1: Drain matching upstream server on broker before modifying source config.
            if let Some(ref sup) = broker_sup {
                let _ = sup
                    .send_control_with_timeout(
                        BrokerControlCommand::DrainServer {
                            server_id: server_id_w.clone(),
                            timeout_secs: 5,
                        },
                        Duration::from_secs(2),
                    )
                    .await;
            }
            if cancel_w.load(Ordering::SeqCst) {
                return;
            }

            blocking_in_flight_w.store(true, Ordering::Release);
            let blocking_done_guard = BlockingDoneGuard::new(
                Arc::clone(&blocking_in_flight_w),
                tx_id_w.clone(),
                internal_tx.clone(),
            );
            let cancel_b = cancel_w.clone();
            let tx_id_b = tx_id_w.clone();
            let block_res = tokio::task::spawn_blocking(move || {
                let _blocking_done_guard = blocking_done_guard;
                if sleep_test_delay(test_delay, ignore_cancel, &cancel_b) {
                    return None;
                }
                let mut unsynced_targets = Vec::new();
                let res = (|| -> Result<UnwrapOutcome, ApiError> {
                    let db = StateDb::open(&paths.state_db_path).map_err(map_wrap_err)?;
                    let audit = AuditLog::new(paths.audit_dir.clone());
                    let stash =
                        Plaintext0600Stash::new(paths.stash_dir.clone(), paths.backups_dir.clone());
                    let engine =
                        WrapEngine::new(&paths.journal_path, &stash, &db, &audit, proxy_bin);

                    // NEW-03 Step 2: Dry-run CAS precheck for source and linked targets.
                    if let Err(err) = engine.unwrap_server_at_cancellable(
                        &tx_id_b,
                        client,
                        &server_clone,
                        &target_path,
                        true,
                        &caller_exe,
                        now_secs,
                        Some(&cancel_b),
                    ) {
                        let _ = db.untombstone_synced_links_for_tx(&tx_id_b);
                        let _ = db.set_wrapped_unwrapping_tombstone(&server_id_w, false);
                        let _ = db.set_wrapped_restart_state(&server_id_w, "restore_failed");
                        return Err(map_wrap_err(err));
                    }
                    if cascade_links {
                        for (idx, link) in live_links.iter().enumerate() {
                            let lp = link.target_client.default_config_path(&home);
                            if let Err(err) = engine.unsync_server_cancellable(
                                &format!("{tx_id_b}-precheck-{idx}"),
                                &server_id_w,
                                link.target_client,
                                &link.target_server_name,
                                &lp,
                                true,
                                &caller_exe,
                                now_secs,
                                Some(&cancel_b),
                            ) {
                                let _ = db.untombstone_synced_links_for_tx(&tx_id_b);
                                let _ = db.set_wrapped_unwrapping_tombstone(&server_id_w, false);
                                return Err(map_wrap_err(err));
                            }
                        }
                    }

                    // NEW-03 Step 3: CAS restore source config FIRST!
                    let out = {
                        let _in_flight = recent_writes.record_in_flight(&target_path);
                        let out = match engine.unwrap_server_at_cancellable(
                            &tx_id_b,
                            client,
                            &server_clone,
                            &target_path,
                            false,
                            &caller_exe,
                            now_secs,
                            Some(&cancel_b),
                        ) {
                            Ok(o) => o,
                            Err(err) => {
                                let _ = db.untombstone_synced_links_for_tx(&tx_id_b);
                                let _ = db.set_wrapped_unwrapping_tombstone(&server_id_w, false);
                                let _ =
                                    db.set_wrapped_restart_state(&server_id_w, "restore_failed");
                                return Err(map_wrap_err(err));
                            }
                        };
                        if out.sha256_after != out.sha256_before {
                            recent_writes.record(&target_path, out.sha256_after.clone());
                        }
                        out
                    };

                    // NEW-03 Step 4: ONLY AFTER source restore commits, unsync synced links.
                    if cascade_links {
                        for (idx, link) in live_links.into_iter().enumerate() {
                            let lp = link.target_client.default_config_path(&home);
                            let _in_flight_l = recent_writes.record_in_flight(&lp);
                            let uout = engine
                                .unsync_server_cancellable(
                                    &format!("{tx_id_b}-unsync-{idx}"),
                                    &server_id_w,
                                    link.target_client,
                                    &link.target_server_name,
                                    &lp,
                                    false,
                                    &caller_exe,
                                    now_secs,
                                    Some(&cancel_b),
                                )
                                .map_err(map_wrap_err)?;
                            if uout.removed_from_config {
                                recent_writes.record(&lp, uout.sha256_after);
                            }
                            unsynced_targets.push((link.target_client, link.target_server_name));
                        }
                    }

                    Ok(out)
                })();

                Some((unsynced_targets, res))
            })
            .await;

            let Ok(Some((unsynced_targets, res))) = block_res else {
                return;
            };

            let _ = internal_tx.send(InternalMsg::WalFinished {
                tx_id: tx_id_w,
                result: WalWorkResult::UnwrapMcp {
                    client,
                    server,
                    unsynced_targets,
                    outcome: res,
                },
            });
        });

        let now = Instant::now();
        self.active_tx = Some(ActiveTx {
            tx_id,
            started_at: now,
            deadline: now + self.config.tx_watchdog_timeout,
            handle,
            cancel_flag,
            blocking_in_flight,
            timed_out_waiting_for_worker: false,
            late_outcome_recorded: false,
            progress: None,
            idempotency_key: idem_key,
            idem_binding: None,
            request_id: req_id,
            reply_tx,
            coalesce_tx,
        });
    }

    fn start_async_unwrap_all(
        &mut self,
        mut ctrl: ControlEnvelope,
        is_kill_switch: bool,
        shutdown_broker_on_clean: bool,
    ) {
        let req_id = ctrl.request.request_id;
        let idem_key = ctrl.request.idempotency_key.clone();
        if !self.check_tx_ready(req_id, &mut ctrl.reply_tx) {
            return;
        }

        let tx_id = format!("unwrap-all-{}", Uuid::new_v4());
        let coalesce_tx = self.prepare_coalesce_tx(&idem_key);
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let blocking_in_flight = Arc::new(AtomicBool::new(false));
        let (test_delay, ignore_cancel) = self.take_test_tx_delay();

        let paths = self.paths.clone();
        let home = self.config.home.clone();
        let proxy_bin = resolve_binary_for_daemon(
            &self.config.home,
            self.config.proxy_bin.as_deref(),
            "mcp-pulse",
        )
        .unwrap_or_else(|| self.config.home.join(".local/bin/mcp-pulse"));
        let recent_writes = self.recent_writes.clone();
        let caller_exe = ctrl
            .peer
            .peer_exe
            .clone()
            .unwrap_or_else(|| format!("pid:{}", ctrl.peer.peer_pid));
        let now_secs = now_epoch_secs();
        let internal_tx = self.internal_tx.clone();
        let reply_tx = ctrl.reply_tx;
        let broker_sup = if self.broker_alive {
            self.broker_supervisor.clone()
        } else {
            None
        };

        let tx_id_w = tx_id.clone();
        let cancel_w = cancel_flag.clone();
        let blocking_in_flight_w = Arc::clone(&blocking_in_flight);
        let handle = tokio::spawn(async move {
            if let Some(ref sup) = broker_sup {
                if let Err(e) = sup
                    .send_control_with_timeout(
                        BrokerControlCommand::EnterDrainMode { timeout_secs: 30 },
                        Duration::from_secs(35),
                    )
                    .await
                {
                    tracing::warn!(
                        tx_id = %tx_id_w,
                        is_kill_switch,
                        error = %e.message,
                        "EnterDrainMode failed or timed out; proceeding with unwrap"
                    );
                }
            }
            if cancel_w.load(Ordering::SeqCst) {
                return;
            }

            blocking_in_flight_w.store(true, Ordering::Release);
            let blocking_done_guard = BlockingDoneGuard::new(
                Arc::clone(&blocking_in_flight_w),
                tx_id_w.clone(),
                internal_tx.clone(),
            );
            let cancel_b = cancel_w.clone();
            let tx_id_b = tx_id_w.clone();
            let block_res = tokio::task::spawn_blocking(move || {
                let _blocking_done_guard = blocking_done_guard;
                if sleep_test_delay(test_delay, ignore_cancel, &cancel_b) {
                    return None;
                }
                let mut outcomes = Vec::new();
                let mut removed_links = 0usize;
                let mut errors = Vec::new();
                let mut remaining_wrapped = 0usize;
                let mut remaining_links = 0usize;
                let mut outcome: Result<(), ApiError> = Ok(());

                match StateDb::open(&paths.state_db_path) {
                    Ok(db) => {
                        let audit = AuditLog::new(paths.audit_dir.clone());
                        let stash = Plaintext0600Stash::new(
                            paths.stash_dir.clone(),
                            paths.backups_dir.clone(),
                        );
                        let engine = WrapEngine::new(
                            &paths.journal_path,
                            &stash,
                            &db,
                            &audit,
                            proxy_bin,
                        );

                        if let Ok(links) = db.list_synced_links() {
                            for (idx, link) in links.into_iter().enumerate() {
                                if cancel_b.load(Ordering::SeqCst) {
                                    return None;
                                }
                                let lp = link.target_client.default_config_path(&home);
                                let _in_flight_l = recent_writes.record_in_flight(&lp);
                                match engine.unsync_server_cancellable(
                                    &format!("{tx_id_b}-unsync-{idx}"),
                                    &link.source_server_id,
                                    link.target_client,
                                    &link.target_server_name,
                                    &lp,
                                    false,
                                    &caller_exe,
                                    now_secs,
                                    Some(&cancel_b),
                                ) {
                                    Ok(uout) => {
                                        if uout.removed_from_config {
                                            recent_writes.record(&lp, uout.sha256_after);
                                        }
                                        if uout.removed_from_config || uout.skipped_not_found {
                                            removed_links += 1;
                                        }
                                    }
                                    Err(CoreError::NeedsManualReview { tx_id, detail }) => {
                                        outcome = Err(ApiError::new(
                                            ErrorCode::ErrNeedsManualReview,
                                            format!(
                                                "WAL halted on NEEDS_MANUAL_REVIEW ({tx_id}): {detail}"
                                            ),
                                        ));
                                        break;
                                    }
                                    Err(err) => {
                                        errors.push(format!(
                                            "unsync {}:{}: {err}",
                                            link.target_client.slug(),
                                            link.target_server_name
                                        ));
                                    }
                                }
                            }
                        }

                        if outcome.is_ok() {
                            if let Ok(wrapped_list) = db.list_wrapped_servers() {
                                for (idx, rec) in wrapped_list.into_iter().enumerate() {
                                    if cancel_b.load(Ordering::SeqCst) {
                                        return None;
                                    }
                                    let target_path = rec.client.default_config_path(&home);
                                    let _in_flight = recent_writes.record_in_flight(&target_path);
                                    match engine.unwrap_server_at_cancellable(
                                        &format!("{tx_id_b}-unwrap-{idx}"),
                                        rec.client,
                                        &rec.server_name,
                                        &target_path,
                                        false,
                                        &caller_exe,
                                        now_secs,
                                        Some(&cancel_b),
                                    ) {
                                        Ok(uout) => {
                                            if uout.sha256_after != uout.sha256_before {
                                                recent_writes.record(
                                                    &target_path,
                                                    uout.sha256_after.clone(),
                                                );
                                            }
                                            outcomes.push(uout);
                                        }
                                        Err(CoreError::NeedsManualReview { tx_id, detail }) => {
                                            outcome = Err(ApiError::new(
                                                ErrorCode::ErrNeedsManualReview,
                                                format!(
                                                    "WAL halted on NEEDS_MANUAL_REVIEW ({tx_id}): {detail}"
                                                ),
                                            ));
                                            break;
                                        }
                                        Err(err) => {
                                            errors.push(format!(
                                                "unwrap {}:{}: {err}",
                                                rec.client.slug(),
                                                rec.server_name
                                            ));
                                        }
                                    }
                                }
                            }
                        }

                        remaining_wrapped =
                            db.list_wrapped_servers().map(|v| v.len()).unwrap_or(0);
                        remaining_links = db.list_synced_links().map(|v| v.len()).unwrap_or(0);
                    }
                    Err(e) => outcome = Err(map_wrap_err(e)),
                }

                let dangling_entries: Vec<serde_json::Value> = scan_dangling_proxy_entries(&home)
                    .into_iter()
                    .map(|(client, server_name, server_id)| {
                        json!({
                            "client": client.slug(),
                            "server_name": server_name,
                            "server_id": server_id,
                        })
                    })
                    .collect();

                Some((
                    outcomes,
                    removed_links,
                    remaining_wrapped,
                    remaining_links,
                    dangling_entries,
                    errors,
                    outcome,
                ))
            })
            .await;

            let Ok(Some((
                outcomes,
                removed_links,
                remaining_wrapped,
                remaining_links,
                dangling_entries,
                errors,
                outcome,
            ))) = block_res
            else {
                return;
            };

            let result = if is_kill_switch {
                WalWorkResult::KillSwitchActivate {
                    outcomes,
                    removed_links,
                    remaining_wrapped,
                    remaining_links,
                    dangling_entries,
                    errors,
                    shutdown_broker: shutdown_broker_on_clean,
                    outcome,
                }
            } else {
                WalWorkResult::UnwrapAll {
                    outcomes,
                    removed_links,
                    remaining_wrapped,
                    remaining_links,
                    dangling_entries,
                    errors,
                    outcome,
                }
            };

            let _ = internal_tx.send(InternalMsg::WalFinished {
                tx_id: tx_id_w,
                result,
            });
        });

        let now = Instant::now();
        self.active_tx = Some(ActiveTx {
            tx_id,
            started_at: now,
            deadline: now + self.config.tx_watchdog_timeout + Duration::from_secs(38),
            handle,
            cancel_flag,
            blocking_in_flight,
            timed_out_waiting_for_worker: false,
            late_outcome_recorded: false,
            progress: None,
            idempotency_key: idem_key,
            idem_binding: None,
            request_id: req_id,
            reply_tx,
            coalesce_tx,
        });
    }

    fn start_async_activate_kill_switch(
        &mut self,
        mut ctrl: ControlEnvelope,
        idle_minutes: u32,
        idem_binding: Option<IdemBinding>,
    ) {
        let req_id = ctrl.request.request_id;
        let idem_key = ctrl.request.idempotency_key.clone();
        let clamped = idle_minutes.clamp(2, 60);
        self.lazy_idle_minutes = clamped;
        if let Err(e) = save_settings(
            &self.paths.settings_path,
            &self.auto_reap,
            self.lazy_idle_minutes,
            &self.opencode_sleep_guard.config(),
        ) {
            if let Some(ref key) = idem_key {
                self.clear_in_progress_idempotency(key);
            }
            if let Some(tx) = ctrl.reply_tx.take() {
                let _ = tx.send(ActorReply::Immediate(ResponseEnvelope::err(
                    req_id,
                    false,
                    ApiError::new(ErrorCode::ErrInternal, e.to_string()),
                )));
            }
            return;
        }
        if let Err(e) = atomic_write_0600(&self.paths.disable_v2_path(), b"1") {
            if let Some(ref key) = idem_key {
                self.clear_in_progress_idempotency(key);
            }
            if let Some(tx) = ctrl.reply_tx.take() {
                let _ = tx.send(ActorReply::Immediate(ResponseEnvelope::err(
                    req_id,
                    false,
                    ApiError::new(ErrorCode::ErrInternal, e.to_string()),
                )));
            }
            return;
        }
        self.v2_kill_switch_active = true;
        self.sync_live_port_policy_state();
        // NEW-12: If another config tx is busy or manual review is set, succeed immediately
        // after writing disable-v2 and schedule unwrap reconciliation on completion.
        if self.active_tx.is_some() || self.needs_manual_review.is_some() {
            self.pending_kill_switch_unwrap = true;
            let payload = ResponsePayload::Ok(json!({
                "lazy_idle_minutes": self.lazy_idle_minutes,
                "kill_switch": true,
                "queued_unwrap": true,
            }));
            if let Some(ref key) = idem_key {
                self.finalize_v5_idempotency(
                    key,
                    idem_binding.as_ref(),
                    &payload,
                    now_epoch_secs(),
                );
            }
            if let Some(tx) = ctrl.reply_tx.take() {
                let _ = tx.send(ActorReply::Immediate(ResponseEnvelope {
                    request_id: req_id,
                    replayed: false,
                    payload,
                }));
            }
            return;
        }
        if let Err(err) = self.try_reconcile_pending_committed_journal() {
            if self.needs_manual_review.is_some() {
                self.pending_kill_switch_unwrap = true;
                self.kill_switch_retry_at = None;
            } else {
                self.schedule_kill_switch_unwrap_retry();
            }
            if let Some(ref key) = idem_key {
                self.clear_in_progress_idempotency(key);
                self.in_flight_idempotency.remove(key);
            }
            if let Some(tx) = ctrl.reply_tx.take() {
                let _ = tx.send(ActorReply::Immediate(ResponseEnvelope::err(
                    req_id,
                    false,
                    ApiError::new(
                        err.code,
                        format!(
                            "kill-switch (disable-v2) was saved, but automatic unwrap did not start: {}",
                            err.message
                        ),
                    )
                    .with_hint(
                        "Resolve the pending WAL cleanup issue and retry to complete unwrap.",
                    ),
                )));
            }
            return;
        }
        self.start_async_unwrap_all(ctrl, true, true);
        if let Some(ref mut active) = self.active_tx {
            if active.request_id == req_id {
                active.idem_binding = idem_binding;
                self.clear_kill_switch_unwrap_retry();
            } else {
                self.pending_kill_switch_unwrap = true;
                if let Some(ref key) = idem_key {
                    self.clear_in_progress_idempotency(key);
                    self.in_flight_idempotency.remove(key);
                }
            }
        } else {
            self.schedule_kill_switch_unwrap_retry();
            if let Some(ref key) = idem_key {
                self.clear_in_progress_idempotency(key);
                self.in_flight_idempotency.remove(key);
            }
        }
    }

    fn start_async_kill_switch_unwrap(&mut self) {
        self.v2_kill_switch_active = check_kill_switch_file(&self.paths);
        if !self.v2_kill_switch_active {
            self.clear_kill_switch_unwrap_retry();
            self.sync_live_port_policy_state();
            return;
        }
        let has_wrapped = self
            .db
            .list_wrapped_servers()
            .map(|v| !v.is_empty())
            .unwrap_or(false);
        let has_links = self
            .db
            .list_synced_links()
            .map(|v| !v.is_empty())
            .unwrap_or(false);
        if !has_wrapped && !has_links {
            self.clear_kill_switch_unwrap_retry();
            if self.broker_alive {
                if let Some(sup) = self.broker_supervisor.clone() {
                    tokio::spawn(async move {
                        let _ = sup
                            .send_control_with_timeout(
                                BrokerControlCommand::EnterDrainMode { timeout_secs: 30 },
                                Duration::from_secs(35),
                            )
                            .await;
                        let _ = sup.send_control(BrokerControlCommand::Shutdown).await;
                    });
                }
            }
            return;
        }
        if self.needs_manual_review.is_some() || self.active_tx.is_some() {
            self.pending_kill_switch_unwrap = true;
            self.kill_switch_retry_at = None;
            return;
        }
        if self.try_reconcile_pending_committed_journal().is_err() {
            if self.needs_manual_review.is_some() {
                self.pending_kill_switch_unwrap = true;
                self.kill_switch_retry_at = None;
            } else {
                self.schedule_kill_switch_unwrap_retry();
            }
            return;
        }
        let dummy_ctrl = ControlEnvelope {
            request: RequestEnvelope {
                request_id: Uuid::new_v4(),
                idempotency_key: None,
                command: Command::UnwrapAll { dry_run: false },
            },
            peer: PeerContext::with_test_defaults(
                CallerKind::AutoReaper,
                std::process::id(),
                Some("mcp-pulsed".to_string()),
                false,
                "auto_reaper",
            ),
            reap_reason: None,
            reply_tx: None,
        };
        self.start_async_unwrap_all(dummy_ctrl, true, true);
        if self.active_tx.is_some() {
            self.clear_kill_switch_unwrap_retry();
        } else if self.needs_manual_review.is_some() {
            self.pending_kill_switch_unwrap = true;
            self.kill_switch_retry_at = None;
        } else {
            self.schedule_kill_switch_unwrap_retry();
        }
    }

    fn start_async_proxy_list(&mut self, ctrl: ControlEnvelope) {
        let req_id = ctrl.request.request_id;
        let fallback = self.latest_pool_stats.clone();
        if !self.broker_alive {
            if let Some(tx) = ctrl.reply_tx {
                let _ = tx.send(ActorReply::Immediate(ResponseEnvelope {
                    request_id: req_id,
                    replayed: false,
                    payload: ResponsePayload::Ok(
                        serde_json::to_value(fallback).unwrap_or(serde_json::Value::Null),
                    ),
                }));
            }
            return;
        }
        let Some(sup) = self.broker_supervisor.clone() else {
            if let Some(tx) = ctrl.reply_tx {
                let _ = tx.send(ActorReply::Immediate(ResponseEnvelope {
                    request_id: req_id,
                    replayed: false,
                    payload: ResponsePayload::Ok(
                        serde_json::to_value(fallback).unwrap_or(serde_json::Value::Null),
                    ),
                }));
            }
            return;
        };
        let internal_tx = self.internal_tx.clone();
        let reply_tx = ctrl.reply_tx;
        tokio::spawn(async move {
            let (payload, stats_update) =
                match sup.send_control(BrokerControlCommand::GetPoolStats).await {
                    Ok(BrokerControlReply::PoolStats(stats)) => (
                        ResponsePayload::Ok(
                            serde_json::to_value(&stats).unwrap_or(serde_json::Value::Null),
                        ),
                        Some(stats),
                    ),
                    _ => (
                        ResponsePayload::Ok(
                            serde_json::to_value(fallback).unwrap_or(serde_json::Value::Null),
                        ),
                        None,
                    ),
                };
            let _ = internal_tx.send(InternalMsg::ProxyControlFinished {
                idempotency_key: None,
                idem_binding: None,
                request_id: req_id,
                reply_tx,
                coalesce_tx: None,
                payload,
                stats_update,
                break_lock_audit: None,
            });
        });
    }

    fn start_async_proxy_server_cmd(
        &mut self,
        ctrl: ControlEnvelope,
        raw_server_id: String,
        action: ProxyServerAction,
        idem_binding: Option<IdemBinding>,
    ) {
        let req_id = ctrl.request.request_id;
        let idem_key = ctrl.request.idempotency_key.clone();
        let resolved_id = match resolve_wrapped_server_id(&self.db, &raw_server_id) {
            Ok(id) => id,
            Err(err) => {
                if let Some(ref key) = idem_key {
                    self.clear_in_progress_idempotency(key);
                }
                if let Some(tx) = ctrl.reply_tx {
                    let _ = tx.send(ActorReply::Immediate(ResponseEnvelope::err(
                        req_id, false, err,
                    )));
                }
                return;
            }
        };
        let Some(sup) = self.broker_supervisor.clone() else {
            if let Some(ref key) = idem_key {
                self.clear_in_progress_idempotency(key);
            }
            if let Some(tx) = ctrl.reply_tx {
                let _ = tx.send(ActorReply::Immediate(ResponseEnvelope::err(
                    req_id,
                    false,
                    ApiError::new(
                        ErrorCode::ErrBrokerUnavailable,
                        "mcp-pulse-broker supervisor unavailable",
                    ),
                )));
            }
            return;
        };
        if !self.broker_alive {
            if let Some(ref key) = idem_key {
                self.clear_in_progress_idempotency(key);
            }
            if let Some(tx) = ctrl.reply_tx {
                let _ = tx.send(ActorReply::Immediate(ResponseEnvelope::err(
                    req_id,
                    false,
                    ApiError::new(
                        ErrorCode::ErrBrokerUnavailable,
                        "mcp-pulse-broker is not connected",
                    ),
                )));
            }
            return;
        }

        let coalesce_tx = self.prepare_coalesce_tx(&idem_key);
        let internal_tx = self.internal_tx.clone();
        let reply_tx = ctrl.reply_tx;

        tokio::spawn(async move {
            let cmd = match action {
                ProxyServerAction::Wake => BrokerControlCommand::WakeServer {
                    server_id: resolved_id.clone(),
                    cwd: None,
                },
                ProxyServerAction::Sleep => BrokerControlCommand::SleepServer {
                    server_id: resolved_id.clone(),
                },
                ProxyServerAction::Refresh => BrokerControlCommand::RefreshManifest {
                    server_id: resolved_id.clone(),
                },
            };
            let action_name = match action {
                ProxyServerAction::Wake => "wake",
                ProxyServerAction::Sleep => "sleep",
                ProxyServerAction::Refresh => "refresh",
            };

            let (payload, stats_update) = match sup.send_control(cmd).await {
                Ok(BrokerControlReply::Error(err)) => (ResponsePayload::Error(err), None),
                Ok(_) => {
                    let stats = match sup.send_control(BrokerControlCommand::GetPoolStats).await {
                        Ok(BrokerControlReply::PoolStats(s)) => Some(s),
                        _ => None,
                    };
                    (
                        ResponsePayload::Ok(json!({
                            "ok": true,
                            "server_id": resolved_id,
                            "action": action_name,
                        })),
                        stats,
                    )
                }
                Err(mut err) => {
                    if err.code == ErrorCode::ErrDaemonDown {
                        err.code = ErrorCode::ErrBrokerUnavailable;
                    }
                    (ResponsePayload::Error(err), None)
                }
            };

            let _ = internal_tx.send(InternalMsg::ProxyControlFinished {
                idempotency_key: idem_key,
                idem_binding,
                request_id: req_id,
                reply_tx,
                coalesce_tx,
                payload,
                stats_update,
                break_lock_audit: None,
            });
        });
    }

    fn start_async_proxy_sleep_all(
        &mut self,
        ctrl: ControlEnvelope,
        idem_binding: Option<IdemBinding>,
    ) {
        let req_id = ctrl.request.request_id;
        let idem_key = ctrl.request.idempotency_key.clone();
        let Some(sup) = self.broker_supervisor.clone() else {
            if let Some(ref key) = idem_key {
                self.clear_in_progress_idempotency(key);
            }
            if let Some(tx) = ctrl.reply_tx {
                let _ = tx.send(ActorReply::Immediate(ResponseEnvelope::err(
                    req_id,
                    false,
                    ApiError::new(
                        ErrorCode::ErrBrokerUnavailable,
                        "mcp-pulse-broker supervisor unavailable",
                    ),
                )));
            }
            return;
        };
        if !self.broker_alive {
            if let Some(ref key) = idem_key {
                self.clear_in_progress_idempotency(key);
            }
            if let Some(tx) = ctrl.reply_tx {
                let _ = tx.send(ActorReply::Immediate(ResponseEnvelope::err(
                    req_id,
                    false,
                    ApiError::new(
                        ErrorCode::ErrBrokerUnavailable,
                        "mcp-pulse-broker is not connected",
                    ),
                )));
            }
            return;
        }

        let coalesce_tx = self.prepare_coalesce_tx(&idem_key);
        let internal_tx = self.internal_tx.clone();
        let reply_tx = ctrl.reply_tx;

        tokio::spawn(async move {
            let (payload, stats_update) = match sup
                .send_control(BrokerControlCommand::SleepAllActive)
                .await
            {
                Ok(BrokerControlReply::Error(err)) => (ResponsePayload::Error(err), None),
                Ok(BrokerControlReply::Ack { config_version }) => {
                    let slept = config_version.unwrap_or(0);
                    let stats = match sup.send_control(BrokerControlCommand::GetPoolStats).await {
                        Ok(BrokerControlReply::PoolStats(s)) => Some(s),
                        _ => None,
                    };
                    (
                        ResponsePayload::Ok(json!({
                            "ok": true,
                            "slept_count": slept,
                            "slept": slept,
                            "count": slept,
                        })),
                        stats,
                    )
                }
                Ok(_) => {
                    let stats = match sup.send_control(BrokerControlCommand::GetPoolStats).await {
                        Ok(BrokerControlReply::PoolStats(s)) => Some(s),
                        _ => None,
                    };
                    (
                        ResponsePayload::Ok(json!({
                            "ok": true,
                            "slept_count": 0u64,
                            "slept": 0u64,
                            "count": 0u64,
                        })),
                        stats,
                    )
                }
                Err(mut err) => {
                    if err.code == ErrorCode::ErrDaemonDown {
                        err.code = ErrorCode::ErrBrokerUnavailable;
                    }
                    (ResponsePayload::Error(err), None)
                }
            };

            let _ = internal_tx.send(InternalMsg::ProxyControlFinished {
                idempotency_key: idem_key,
                idem_binding,
                request_id: req_id,
                reply_tx,
                coalesce_tx,
                payload,
                stats_update,
                break_lock_audit: None,
            });
        });
    }

    fn start_async_probe_remote_mcp(
        &mut self,
        ctrl: ControlEnvelope,
        client_str: String,
        server_name: String,
    ) {
        let req_id = ctrl.request.request_id;
        let reply_tx = ctrl.reply_tx;

        let (cid, _warn) =
            match resolve_target_client(&self.config.home, &client_str, Some(&server_name)) {
                Ok(pair) => pair,
                Err(err) => {
                    if let Some(tx) = reply_tx {
                        let _ = tx.send(ActorReply::Immediate(ResponseEnvelope::err(
                            req_id, false, err,
                        )));
                    }
                    return;
                }
            };

        let cfg_path = cid.default_config_path(&self.config.home);
        let parsed_server = fs::read_to_string(&cfg_path)
            .ok()
            .and_then(|raw| adapter_for(cid).list_servers(&raw).ok())
            .and_then(|list| list.into_iter().find(|s| s.name == server_name));

        let Some(server) = parsed_server else {
            if let Some(tx) = reply_tx {
                let _ = tx.send(ActorReply::Immediate(ResponseEnvelope::err(
                    req_id,
                    false,
                    ApiError::new(
                        ErrorCode::ErrNotFound,
                        format!("server '{server_name}' not found in {}", cid.slug()),
                    ),
                )));
            }
            return;
        };

        if server.ambiguous {
            if let Some(tx) = reply_tx {
                let _ = tx.send(ActorReply::Immediate(ResponseEnvelope::err(
                    req_id,
                    false,
                    ApiError::new(
                        ErrorCode::ErrConfigConflict,
                        server.warning.unwrap_or_else(|| {
                            format!(
                                "ambiguous OpenCode entry: '{server_name}' is defined in both mcp.{server_name} and mcp.servers.{server_name}"
                            )
                        }),
                    ),
                )));
            }
            return;
        }

        if server.transport != TransportKind::Remote {
            if let Some(tx) = reply_tx {
                let _ = tx.send(ActorReply::Immediate(ResponseEnvelope::err(
                    req_id,
                    false,
                    ApiError::new(
                        ErrorCode::ErrRemoteProbeFailed,
                        format!(
                            "server '{server_name}' in {} is not a remote MCP server",
                            cid.slug()
                        ),
                    ),
                )));
            }
            return;
        }

        let Some(raw_url) = server.url.filter(|u| !u.trim().is_empty()) else {
            if let Some(tx) = reply_tx {
                let _ = tx.send(ActorReply::Immediate(ResponseEnvelope::err(
                    req_id,
                    false,
                    ApiError::new(
                        ErrorCode::ErrRemoteProbeFailed,
                        format!(
                            "remote server '{server_name}' in {} is missing a URL",
                            cid.slug()
                        ),
                    ),
                )));
            }
            return;
        };

        let client_slug = cid.slug().to_string();
        let configured_subtype = server.remote_transport;

        tokio::spawn(async move {
            let payload = match probe_remote_endpoint(
                &client_slug,
                &server_name,
                &raw_url,
                configured_subtype,
            )
            .await
            {
                Ok(dto) => ResponsePayload::Ok(
                    serde_json::to_value(dto).unwrap_or(serde_json::Value::Null),
                ),
                Err(err) => ResponsePayload::Error(err),
            };
            if let Some(tx) = reply_tx {
                let _ = tx.send(ActorReply::Immediate(ResponseEnvelope {
                    request_id: req_id,
                    replayed: false,
                    payload,
                }));
            }
        });
    }

    fn start_async_break_server_lock(
        &mut self,
        ctrl: ControlEnvelope,
        raw_server_id: String,
        idem_binding: Option<IdemBinding>,
    ) {
        let req_id = ctrl.request.request_id;
        let idem_key = ctrl.request.idempotency_key.clone();
        let resolved_id = match resolve_wrapped_server_id(&self.db, &raw_server_id) {
            Ok(id) => id,
            Err(err) => {
                if let Some(ref key) = idem_key {
                    self.clear_in_progress_idempotency(key);
                }
                if let Some(tx) = ctrl.reply_tx {
                    let _ = tx.send(ActorReply::Immediate(ResponseEnvelope::err(
                        req_id, false, err,
                    )));
                }
                return;
            }
        };
        let Some(sup) = self.broker_supervisor.clone() else {
            if let Some(ref key) = idem_key {
                self.clear_in_progress_idempotency(key);
            }
            if let Some(tx) = ctrl.reply_tx {
                let _ = tx.send(ActorReply::Immediate(ResponseEnvelope::err(
                    req_id,
                    false,
                    ApiError::new(
                        ErrorCode::ErrBrokerUnavailable,
                        "mcp-pulse-broker supervisor unavailable",
                    ),
                )));
            }
            return;
        };
        if !self.broker_alive {
            if let Some(ref key) = idem_key {
                self.clear_in_progress_idempotency(key);
            }
            if let Some(tx) = ctrl.reply_tx {
                let _ = tx.send(ActorReply::Immediate(ResponseEnvelope::err(
                    req_id,
                    false,
                    ApiError::new(
                        ErrorCode::ErrBrokerUnavailable,
                        "mcp-pulse-broker is not connected",
                    ),
                )));
            }
            return;
        }

        let coalesce_tx = self.prepare_coalesce_tx(&idem_key);
        let internal_tx = self.internal_tx.clone();
        let reply_tx = ctrl.reply_tx;

        tokio::spawn(async move {
            let cmd = BrokerControlCommand::BreakServerLock {
                server_id: resolved_id.clone(),
            };
            let (payload, stats_update, break_lock_audit) = match sup.send_control(cmd).await {
                Ok(BrokerControlReply::Error(err)) => (ResponsePayload::Error(err), None, None),
                Ok(_) => {
                    let stats = match sup.send_control(BrokerControlCommand::GetPoolStats).await {
                        Ok(BrokerControlReply::PoolStats(s)) => Some(s),
                        _ => None,
                    };
                    (
                        ResponsePayload::Ok(json!({
                            "broken": true,
                            "server_id": resolved_id,
                        })),
                        stats,
                        Some(resolved_id),
                    )
                }
                Err(mut err) => {
                    if err.code == ErrorCode::ErrDaemonDown {
                        err.code = ErrorCode::ErrBrokerUnavailable;
                    }
                    (ResponsePayload::Error(err), None, None)
                }
            };

            let _ = internal_tx.send(InternalMsg::ProxyControlFinished {
                idempotency_key: idem_key,
                idem_binding,
                request_id: req_id,
                reply_tx,
                coalesce_tx,
                payload,
                stats_update,
                break_lock_audit,
            });
        });
    }

    fn start_async_refresh_path_snapshot(
        &mut self,
        ctrl: ControlEnvelope,
        idem_binding: Option<IdemBinding>,
    ) {
        let req_id = ctrl.request.request_id;
        let idem_key = ctrl.request.idempotency_key.clone();
        let coalesce_tx = self.prepare_coalesce_tx(&idem_key);
        let internal_tx = self.internal_tx.clone();
        let reply_tx = ctrl.reply_tx;
        let home = self.config.home.clone();

        tokio::spawn(async move {
            let home_w = home.clone();
            let dto = tokio::task::spawn_blocking(move || {
                let outcome = probe_interactive_posix_shell_path(&home_w, None);
                path_snapshot_to_dto(outcome.snapshot())
            })
            .await
            .unwrap_or_else(|_| path_snapshot_to_dto(&build_deterministic_macos_path(&home)));

            let _ = internal_tx.send(InternalMsg::PathSnapshotRefreshed { dto: dto.clone() });
            let payload =
                ResponsePayload::Ok(serde_json::to_value(&dto).unwrap_or(serde_json::Value::Null));
            let _ = internal_tx.send(InternalMsg::ProxyControlFinished {
                idempotency_key: idem_key,
                idem_binding,
                request_id: req_id,
                reply_tx,
                coalesce_tx,
                payload,
                stats_update: None,
                break_lock_audit: None,
            });
        });
    }

    fn start_async_approve_review_item(
        &mut self,
        mut ctrl: ControlEnvelope,
        instance_key: String,
        expected_config_hmac: String,
    ) {
        let req_id = ctrl.request.request_id;
        let idem_key = ctrl.request.idempotency_key.clone();
        if self.v2_kill_switch_active || check_kill_switch_file(&self.paths) {
            let err = ApiError::new(
                ErrorCode::ErrKillSwitchActive,
                "v2 kill-switch is active; disable kill-switch before approving auto-wrap",
            );
            if let Some(tx) = ctrl.reply_tx.take() {
                let _ = tx.send(ActorReply::Immediate(ResponseEnvelope::err(
                    req_id, false, err,
                )));
            }
            return;
        }
        if !self.check_tx_ready(req_id, &mut ctrl.reply_tx) {
            return;
        }

        let item = match self.db.get_review_queue_item(&instance_key) {
            Ok(Some(it)) => it,
            Ok(None) => {
                if let Some(tx) = ctrl.reply_tx.take() {
                    let _ = tx.send(ActorReply::Immediate(ResponseEnvelope::err(
                        req_id,
                        false,
                        ApiError::new(
                            ErrorCode::ErrNotFound,
                            format!("review queue item '{instance_key}' not found"),
                        ),
                    )));
                }
                return;
            }
            Err(e) => {
                if let Some(tx) = ctrl.reply_tx.take() {
                    let _ = tx.send(ActorReply::Immediate(ResponseEnvelope::err(
                        req_id,
                        false,
                        map_core_err(e),
                    )));
                }
                return;
            }
        };

        if item.config_hmac != expected_config_hmac {
            if let Some(tx) = ctrl.reply_tx.take() {
                let _ = tx.send(ActorReply::Immediate(ResponseEnvelope::err(
                    req_id,
                    false,
                    ApiError::new(
                        ErrorCode::ErrCasMismatch,
                        "review queue expected_config_hmac does not match current item",
                    ),
                )));
            }
            return;
        }

        let cfg_path = item.client.default_config_path(&self.config.home);
        let live_parsed = fs::read_to_string(&cfg_path)
            .ok()
            .and_then(|raw| adapter_for(item.client).list_servers(&raw).ok())
            .and_then(|list| list.into_iter().find(|s| s.name == item.server_name));
        let Some(parsed) = live_parsed else {
            if let Some(tx) = ctrl.reply_tx.take() {
                let _ = tx.send(ActorReply::Immediate(ResponseEnvelope::err(
                    req_id,
                    false,
                    ApiError::new(
                        ErrorCode::ErrConfigDrift,
                        "server entry changed or removed before review approval",
                    ),
                )));
            }
            return;
        };
        let env_pairs = extract_config_env_pairs(&self.config.home, item.client, &item.server_name);
        let live_hmac = self
            .hmac_key
            .hmac_config(
                item.client.slug(),
                &item.server_name,
                parsed.command.as_deref(),
                &parsed.args,
                &env_pairs,
                None,
            )
            .unwrap_or_default();
        if live_hmac != expected_config_hmac {
            if let Some(tx) = ctrl.reply_tx.take() {
                let _ = tx.send(ActorReply::Immediate(ResponseEnvelope::err(
                    req_id,
                    false,
                    ApiError::new(
                        ErrorCode::ErrConfigDrift,
                        "server config modified externally after review queue capture",
                    ),
                )));
            }
            return;
        }

        let tx_id = format!("wrap-review-{}", Uuid::new_v4());
        let coalesce_tx = self.prepare_coalesce_tx(&idem_key);
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let blocking_in_flight = Arc::new(AtomicBool::new(true));
        let (test_delay, ignore_cancel) = self.take_test_tx_delay();
        let paths = self.paths.clone();
        let proxy_bin = resolve_binary_for_daemon(
            &self.config.home,
            self.config.proxy_bin.as_deref(),
            "mcp-pulse",
        )
        .unwrap_or_else(|| self.config.home.join(".local/bin/mcp-pulse"));
        let recent_writes = self.recent_writes.clone();
        let idle_mins = self.lazy_idle_minutes;
        let caller_exe = ctrl
            .peer
            .peer_exe
            .clone()
            .unwrap_or_else(|| format!("pid:{}", ctrl.peer.peer_pid));
        let now_secs = now_epoch_secs();
        let internal_tx = self.internal_tx.clone();
        let reply_tx = ctrl.reply_tx;
        let client = item.client;
        let server = item.server_name.clone();
        let server_clone = server.clone();

        let tx_id_w = tx_id.clone();
        let cancel_w = cancel_flag.clone();
        let blocking_done_guard = BlockingDoneGuard::new(
            Arc::clone(&blocking_in_flight),
            tx_id_w.clone(),
            internal_tx.clone(),
        );
        let handle = tokio::task::spawn_blocking(move || {
            let _blocking_done_guard = blocking_done_guard;
            if sleep_test_delay(test_delay, ignore_cancel, &cancel_w) {
                return;
            }
            #[allow(clippy::result_large_err)]
            let res = (|| -> Result<WrapOutcome, ApiError> {
                let db = StateDb::open(&paths.state_db_path).map_err(map_wrap_err)?;
                let audit = AuditLog::new(paths.audit_dir.clone());
                let stash =
                    Plaintext0600Stash::new(paths.stash_dir.clone(), paths.backups_dir.clone());
                let engine = WrapEngine::new(&paths.journal_path, &stash, &db, &audit, proxy_bin);
                let _in_flight = recent_writes.record_in_flight(&cfg_path);
                let out = engine
                    .wrap_server_at_cancellable(
                        &tx_id_w,
                        client,
                        &server_clone,
                        &cfg_path,
                        Some(mcp_pulse_core::policy::auto_wrap::AUTO_WRAP_SHARE_MODE),
                        Some(idle_mins),
                        false,
                        &caller_exe,
                        now_secs,
                        Some(&cancel_w),
                    )
                    .map_err(map_wrap_err)?;
                recent_writes.record(&cfg_path, out.sha256_after.clone());
                let _ = db.delete_review_queue_item_by_kind(&instance_key, "auto_wrap");
                Ok(out)
            })();

            let _ = internal_tx.send(InternalMsg::WalFinished {
                tx_id: tx_id_w,
                result: WalWorkResult::WrapMcp {
                    client,
                    server,
                    outcome: res,
                },
            });
        });

        let now = Instant::now();
        self.active_tx = Some(ActiveTx {
            tx_id,
            started_at: now,
            deadline: now + self.config.tx_watchdog_timeout,
            handle,
            cancel_flag,
            blocking_in_flight,
            timed_out_waiting_for_worker: false,
            late_outcome_recorded: false,
            progress: None,
            idempotency_key: idem_key,
            idem_binding: None,
            request_id: req_id,
            reply_tx,
            coalesce_tx,
        });
    }

    fn start_async_undo_audit_entry(
        &mut self,
        mut ctrl: ControlEnvelope,
        target_tx_id: String,
        expected_sha256: Option<String>,
    ) {
        let req_id = ctrl.request.request_id;
        let idem_key = ctrl.request.idempotency_key.clone();
        if !self.check_tx_ready(req_id, &mut ctrl.reply_tx) {
            return;
        }
        let Some(entry) =
            find_audit_entry_by_tx_id(&self.paths.audit_dir, &self.audit, &target_tx_id)
        else {
            if let Some(tx) = ctrl.reply_tx.take() {
                let _ = tx.send(ActorReply::Immediate(ResponseEnvelope::err(
                    req_id,
                    false,
                    ApiError::new(
                        ErrorCode::ErrNotFound,
                        format!("audit tx_id '{target_tx_id}' not found"),
                    ),
                )));
            }
            return;
        };
        if !matches!(
            entry.action,
            AuditAction::McpDisable | AuditAction::McpEnable
        ) || is_auto_pin_audit_outcome(&entry.outcome)
        {
            if let Some(tx) = ctrl.reply_tx.take() {
                let _ = tx.send(ActorReply::Immediate(ResponseEnvelope::err(
                    req_id,
                    false,
                    ApiError::new(
                        ErrorCode::ErrUnsupportedCommand,
                        "only mcp_disable and mcp_enable audit entries support entry-level undo",
                    ),
                )));
            }
            return;
        }
        let (Some(client), Some(server)) = (entry.client, entry.server_name.clone()) else {
            if let Some(tx) = ctrl.reply_tx.take() {
                let _ = tx.send(ActorReply::Immediate(ResponseEnvelope::err(
                    req_id,
                    false,
                    ApiError::new(ErrorCode::ErrNotFound, "audit entry missing client/server"),
                )));
            }
            return;
        };
        let stored_sha = self
            .db
            .get_daemon_meta(&format!("audit_meta:{target_tx_id}"))
            .ok()
            .flatten()
            .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
            .and_then(|v| {
                v.get("sha256_after")
                    .and_then(|x| x.as_str())
                    .map(String::from)
            })
            .or_else(|| extract_sha256_after_from_detail(entry.detail.as_deref()));

        let required_sha = expected_sha256.or(stored_sha);
        let cfg_path = client.default_config_path(&self.config.home);
        if let Some(ref exp_sha) = required_sha {
            match compute_file_sha256(&cfg_path) {
                Ok(live_sha) if &live_sha == exp_sha => {}
                Ok(live_sha) => {
                    if let Some(tx) = ctrl.reply_tx.take() {
                        let _ = tx.send(ActorReply::Immediate(ResponseEnvelope::err(
                            req_id,
                            false,
                            ApiError::new(
                                ErrorCode::ErrConfigConflict,
                                format!(
                                    "cannot undo '{target_tx_id}': live config hash {live_sha} != expected {exp_sha}"
                                ),
                            ),
                        )));
                    }
                    return;
                }
                Err(err) => {
                    if let Some(tx) = ctrl.reply_tx.take() {
                        let _ = tx.send(ActorReply::Immediate(ResponseEnvelope::err(
                            req_id, false, err,
                        )));
                    }
                    return;
                }
            }
        }

        let undo_enable = entry.action == AuditAction::McpDisable;
        let tx_id = format!("undo-{}-{}", target_tx_id, Uuid::new_v4());
        let coalesce_tx = self.prepare_coalesce_tx(&idem_key);
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let blocking_in_flight = Arc::new(AtomicBool::new(true));
        let (test_delay, ignore_cancel) = self.take_test_tx_delay();
        let paths = self.paths.clone();
        let recent_writes = self.recent_writes.clone();
        let caller_exe = ctrl
            .peer
            .peer_exe
            .clone()
            .unwrap_or_else(|| format!("pid:{}", ctrl.peer.peer_pid));
        let now_secs = now_epoch_secs();
        let internal_tx = self.internal_tx.clone();
        let reply_tx = ctrl.reply_tx;

        let tx_id_w = tx_id.clone();
        let cancel_w = cancel_flag.clone();
        let blocking_done_guard = BlockingDoneGuard::new(
            Arc::clone(&blocking_in_flight),
            tx_id_w.clone(),
            internal_tx.clone(),
        );
        let server_clone = server.clone();
        let handle = tokio::task::spawn_blocking(move || {
            let _blocking_done_guard = blocking_done_guard;
            #[allow(clippy::result_large_err)]
            let res = (|| -> Result<TxOutcome, ApiError> {
                if sleep_test_delay(test_delay, ignore_cancel, &cancel_w) {
                    return Err(ApiError::new(
                        ErrorCode::ErrTxTimeout,
                        "transaction cancelled by watchdog",
                    ));
                }
                let db = StateDb::open(&paths.state_db_path).map_err(map_core_err)?;
                let audit = AuditLog::new(paths.audit_dir.clone());
                let stash =
                    Plaintext0600Stash::new(paths.stash_dir.clone(), paths.backups_dir.clone());
                let wal = WalEngine::new(&paths.journal_path, &stash, &db, &audit);
                let _in_flight = recent_writes.record_in_flight(&cfg_path);
                let out = if undo_enable {
                    wal.execute_enable_cancellable(
                        &tx_id_w,
                        client,
                        &server_clone,
                        &cfg_path,
                        &caller_exe,
                        now_secs,
                        Some(&cancel_w),
                    )
                    .map_err(map_core_err)?
                } else {
                    wal.execute_disable_cancellable(
                        &tx_id_w,
                        client,
                        &server_clone,
                        &cfg_path,
                        &caller_exe,
                        now_secs,
                        Some(&cancel_w),
                    )
                    .map_err(map_core_err)?
                };
                recent_writes.record(&cfg_path, out.sha256_after.clone());
                Ok(out)
            })();

            let _ = internal_tx.send(InternalMsg::WalFinished {
                tx_id: tx_id_w,
                result: WalWorkResult::SetMcp {
                    client,
                    server,
                    enabled: undo_enable,
                    outcome: res,
                },
            });
        });

        let now = Instant::now();
        self.active_tx = Some(ActiveTx {
            tx_id,
            started_at: now,
            deadline: now + self.config.tx_watchdog_timeout,
            handle,
            cancel_flag,
            blocking_in_flight,
            timed_out_waiting_for_worker: false,
            late_outcome_recorded: false,
            progress: None,
            idempotency_key: idem_key,
            idem_binding: None,
            request_id: req_id,
            reply_tx,
            coalesce_tx,
        });
    }

    fn finish_unwrap_outcomes(&mut self, outcomes: &[UnwrapOutcome]) -> Vec<String> {
        let mut server_ids = Vec::with_capacity(outcomes.len());
        for out in outcomes {
            self.connected_stubs.remove(&out.server_id);
            if out.sha256_after != out.sha256_before {
                let target_path = out.client.default_config_path(&self.config.home);
                self.recent_writes
                    .record(&target_path, out.sha256_after.clone());
            }
            if let Ok(cache_path) = self.paths.manifest_cache_path(&out.server_id) {
                let _ = fs::remove_file(cache_path);
            }
            if let Some(ref sup) = self.broker_supervisor {
                sup.trigger_invalidate(out.server_id.clone(), 0);
            }
            let _ = self.event_tx.send(DaemonEvent::ConfigChanged {
                client: out.client.slug().to_string(),
                server: out.server_name.clone(),
                enabled: true,
            });
            server_ids.push(out.server_id.clone());
        }
        server_ids
    }

    fn flush_pending_activity(&mut self) -> usize {
        if self.pending_activity_flush.is_empty() {
            return 0;
        }
        let batch: Vec<ToolCallActivityRecord> = self
            .pending_activity_flush
            .iter()
            .map(|item| ToolCallActivityRecord {
                ts_unix_ms: item.ts_unix_ms,
                client: item.client.clone(),
                server_id: item.server_id.clone(),
                tool_name: item.tool_name.clone(),
                duration_ms: item.duration_ms,
                outcome: item.outcome.clone(),
            })
            .collect();
        match self.db.insert_tool_call_batch(&batch) {
            Ok(inserted) => {
                self.pending_activity_flush.clear();
                self.activity_24h_db_cache = None;
                inserted
            }
            Err(e) => {
                tracing::warn!(error = %e, pending = batch.len(), "failed flushing tool_call_activity batch");
                if self.pending_activity_flush.len() > ACTIVITY_RING_CAP {
                    let excess = self.pending_activity_flush.len() - ACTIVITY_RING_CAP;
                    self.pending_activity_flush.drain(..excess);
                }
                0
            }
        }
    }

    fn flush_pending_activity_from_timer(&mut self) {
        if self.flush_pending_activity() == 0 {
            return;
        }
        let fresh = self.get_24h_activity_by_server_readonly();
        let totals_changed = self.latest_full_dto.mcps.iter().any(|m| {
            let Some(ref sid) = m.server_id else {
                return false;
            };
            let (new_calls, new_last) = fresh.get(sid).copied().unwrap_or((0, None));
            new_calls != m.tool_calls_24h || new_last != m.last_tool_call_unix_ms
        });
        if totals_changed {
            self.seq = self.seq.saturating_add(1);
            self.rebuild_dto_snapshot();
            let _ = self
                .event_tx
                .send(DaemonEvent::SnapshotUpdated { seq: self.seq });
        }
    }

    fn ingest_tool_call_batch(&mut self, batch: Vec<ToolCallMetaDto>) -> usize {
        if batch.is_empty() {
            return 0;
        }
        let mut accepted = 0usize;
        for raw_item in batch {
            if !is_valid_tool_call_outcome(&raw_item.outcome)
                || raw_item.server_id.trim().is_empty()
            {
                continue;
            }
            let item = ToolCallMetaDto {
                ts_unix_ms: raw_item.ts_unix_ms,
                client: clamp_str_chars(&raw_item.client, 64),
                server_id: clamp_str_chars(&raw_item.server_id, 128),
                // Broker already emits canonical activity tool keys (`canonical_activity_tool_key`);
                // only bound length here so `~`-prefixed canonical keys are never double-encoded.
                tool_name: clamp_str_chars(&raw_item.tool_name, MAX_ACTIVITY_TOOL_KEY_CHARS),
                duration_ms: raw_item.duration_ms,
                outcome: raw_item.outcome,
            };
            while self.activity_ring.len() >= ACTIVITY_RING_CAP {
                self.activity_ring.pop_front();
            }
            self.activity_ring.push_back(item.clone());
            self.pending_activity_flush.push(item);
            accepted += 1;
        }
        if accepted > 0 && self.pending_activity_flush.len() >= ACTIVITY_FLUSH_THRESHOLD {
            self.flush_pending_activity();
        }
        accepted
    }

    fn queue_auto_pin_reload(&mut self, server_id: String, required_rev: u64) {
        self.pending_auto_pin_reloads
            .entry(server_id)
            .and_modify(|entry| {
                if required_rev > entry.required_rev {
                    entry.required_rev = required_rev;
                    entry.next_retry_after = None;
                    entry.attempts = 0;
                }
            })
            .or_insert(PendingAutoPinReload {
                required_rev,
                next_retry_after: None,
                attempts: 0,
            });
    }

    fn flush_pending_auto_pin_reloads(&mut self) {
        if !self.broker_alive || self.pending_auto_pin_reloads.is_empty() {
            return;
        }
        let Some(sup) = self.broker_supervisor.clone() else {
            return;
        };
        self.pending_auto_pin_reloads
            .retain(|sid, _| match self.db.get_tool_pin(sid) {
                Ok(Some(pin)) => pin.drift_state == "clean",
                Ok(None) => self.db.get_wrapped_server(sid).ok().flatten().is_some(),
                Err(_) => true,
            });
        if self.pending_auto_pin_reloads.is_empty() {
            return;
        }
        let now = Instant::now();
        let due: Vec<(String, u64)> = self
            .pending_auto_pin_reloads
            .iter()
            .filter(|(sid, entry)| {
                !self.in_flight_tool_pin_reloads.contains(*sid)
                    && !self.auto_pin_reloads_in_flight.contains(*sid)
                    && entry.next_retry_after.is_none_or(|t| now >= t)
            })
            .map(|(sid, entry)| (sid.clone(), entry.required_rev))
            .collect();
        for (sid, target_rev) in due {
            self.auto_pin_reloads_in_flight.insert(sid.clone());
            let sup_clone = sup.clone();
            let internal_tx = self.internal_tx.clone();
            tokio::spawn(async move {
                let res = sup_clone
                    .send_control(BrokerControlCommand::ReloadToolPins {
                        server_id: sid.clone(),
                    })
                    .await;
                let (broker_acked, confirmed_version) = match res {
                    Ok(BrokerControlReply::Ack { config_version }) => (true, config_version),
                    _ => (false, None),
                };
                let _ = internal_tx.send(InternalMsg::AutoPinReloadFinished {
                    server_id: sid,
                    requested_rev: target_rev,
                    broker_acked,
                    confirmed_version,
                });
            });
        }
    }

    fn auto_heal_benign_tool_drift_reviews(&mut self) -> Vec<(String, u64)> {
        let items = match self.db.list_review_queue_items_by_kind("tool_drift") {
            Ok(v) if !v.is_empty() => v,
            _ => return Vec::new(),
        };
        let mut healed_revs = Vec::new();
        for item in items {
            let Some(detail) = item
                .drift_detail_json
                .as_deref()
                .and_then(|s| serde_json::from_str::<ToolDriftDetailDto>(s).ok())
            else {
                continue;
            };
            let reason_codes: Vec<String> =
                serde_json::from_str(&item.reason_codes_json).unwrap_or_default();
            let server_id = if !detail.server_id.is_empty() {
                detail.server_id.clone()
            } else if let Some(sid) = item.instance_key.strip_prefix("drift:") {
                sid.to_string()
            } else {
                continue;
            };
            let existing_pin = self.db.get_tool_pin(&server_id).ok().flatten();
            let benign = detail.risk_flags.is_empty()
                && !detail.strict_block
                && reason_codes.iter().all(|c| c == "tool_drift")
                && existing_pin
                    .as_ref()
                    .is_none_or(|p| !p.strict_block && p.drift_state != "blocked")
                && existing_pin
                    .as_ref()
                    .and_then(|p| p.observed_risk_flags_json.as_deref())
                    .is_none_or(|s| s.trim().is_empty() || s.trim() == "[]");
            if !benign {
                continue;
            }
            let resolved_target = load_manifest_matching_tools_sha256(
                &self.paths,
                &self.db,
                &server_id,
                &item.config_hmac,
            )
            .map(|per_tool_json| (item.config_hmac.clone(), per_tool_json))
            .or_else(|| load_latest_clean_manifest_pin(&self.paths, &self.db, &server_id))
            .or_else(|| {
                existing_pin
                    .as_ref()
                    .filter(|p| !p.approved_tools_sha256.is_empty())
                    .map(|p| {
                        (
                            p.approved_tools_sha256.clone(),
                            p.per_tool_hashes_json.clone(),
                        )
                    })
            });
            let Some((healed_sha256, per_tool_hashes_json)) = resolved_target else {
                continue;
            };
            let now_secs = now_epoch_secs();
            let wrapped = match self.db.get_wrapped_server(&server_id) {
                Ok(w) => w,
                Err(e) => {
                    tracing::warn!(server_id = %server_id, error = %e, "skipping startup auto-heal: wrapped server lookup failed");
                    continue;
                }
            };
            if let Some(w) = wrapped {
                let pin_rec = ToolPinRecord {
                    server_id: server_id.clone(),
                    approved_tools_sha256: healed_sha256.clone(),
                    per_tool_hashes_json,
                    strict_block: false,
                    drift_state: "clean".to_string(),
                    observed_tools_sha256: None,
                    observed_risk_flags_json: None,
                    pinned_at: existing_pin
                        .as_ref()
                        .map(|p| p.pinned_at)
                        .unwrap_or(now_secs),
                    updated_at: next_monotonic_pin_updated_at(existing_pin.as_ref(), now_secs),
                };
                if let Err(e) = self.db.upsert_tool_pin(&pin_rec) {
                    tracing::warn!(server_id = %server_id, error = %e, "failed startup auto-heal upsert on tool_pins");
                    continue;
                }
                let _ = self.audit.append_redacted(&AuditEntry {
                    tx_id: format!("tofu-heal-{server_id}-{now_secs}"),
                    timestamp_utc: AuditEntry::format_utc(now_secs),
                    epoch_secs: now_secs,
                    action: AuditAction::ToolPinUpdate,
                    client: Some(w.client),
                    server_name: Some(w.server_name),
                    caller_exe: "mcp-pulsed".to_string(),
                    pid: Some(std::process::id()),
                    freed_bytes: None,
                    outcome: "TOOL_PIN_AUTO_HEALED".to_string(),
                    detail: Some(format!(
                        "startup auto-healed benign tool_drift sha256={healed_sha256}"
                    )),
                });
                healed_revs.push((server_id, pin_rec.updated_at.max(0) as u64));
            }
            let _ = self
                .db
                .delete_review_queue_item_by_kind(&item.instance_key, "tool_drift");
        }
        healed_revs
    }

    fn handle_broker_report(&mut self, report: BrokerReport) -> bool {
        match report {
            BrokerReport::ManifestCaptured {
                server_id,
                config_fingerprint,
                protocol_version,
                capabilities_json,
                tools_json,
                prompts_json,
                resources_json,
                captured_at,
                cache_key_hmac,
                hmac_epoch,
                share_profile,
                binary_sha256,
                client_caps_hash,
                cwd_hash,
                roots_hash,
                client_info_hash,
                server_info_json,
                instructions,
                supports_server_discover,
                list_meta_json,
            } => {
                let prev_mcps = self.latest_full_dto.mcps.clone();
                let prev_tax = self.latest_full_dto.client_token_tax.clone();
                let prev_rq = self.latest_full_dto.review_queue.clone();
                let prev_pool = self.latest_full_dto.shared_pool.clone();
                self.manifest_metrics_cache.clear();
                let parsed_tools_arr: Vec<serde_json::Value> =
                    serde_json::from_str::<serde_json::Value>(&tools_json)
                        .ok()
                        .and_then(|v| v.as_array().cloned())
                        .unwrap_or_default();
                let parsed_tools_count = u32::try_from(parsed_tools_arr.len()).ok();
                let effective_share_profile = if share_profile.is_empty() {
                    "lazy_only".to_string()
                } else {
                    share_profile
                };
                let effective_hmac_epoch = if hmac_epoch > 0 {
                    hmac_epoch
                } else {
                    self.hmac_epoch
                };
                let mut rec = ServerManifestRecord {
                    server_id: server_id.clone(),
                    protocol_version,
                    cache_key_hmac,
                    hmac_epoch: effective_hmac_epoch,
                    share_profile: effective_share_profile,
                    config_hmac: config_fingerprint,
                    binary_sha256,
                    client_caps_hash,
                    cwd_hash,
                    roots_hash,
                    client_info_hash,
                    server_info_json,
                    instructions,
                    capabilities_json,
                    tools_json,
                    prompts_json,
                    resources_json,
                    row_hmac: String::new(),
                    captured_at: captured_at as i64,
                    supports_server_discover,
                    list_meta_json,
                };
                rec.row_hmac = compute_manifest_row_hmac(self.hmac_key.as_bytes(), &rec);
                if let Err(e) = self.db.upsert_manifest(&rec) {
                    tracing::warn!(server_id = %server_id, error = %e, "failed to persist ManifestCaptured");
                }

                // TOFU tool-definition pinning on first capture (plus poisoning check).
                if let Ok(Some(wrapped)) = self.db.get_wrapped_server(&server_id) {
                    if self.db.get_tool_pin(&server_id).ok().flatten().is_none() {
                        if let Ok(pin) = compute_tool_set_hashes(&parsed_tools_arr) {
                            let now_secs = now_epoch_secs();
                            let poison_map = scan_tools_poisoning(&parsed_tools_arr);
                            let mut risk_flag_set = BTreeSet::new();
                            for flags in poison_map.values() {
                                for f in flags {
                                    risk_flag_set.insert(f.clone());
                                }
                            }
                            let risk_flags: Vec<String> = risk_flag_set.into_iter().collect();
                            if risk_flags.is_empty() {
                                let per_tool_json = serde_json::to_string(&pin.per_tool_hashes)
                                    .unwrap_or_else(|_| "{}".to_string());
                                let pin_rec = ToolPinRecord {
                                    server_id: server_id.clone(),
                                    approved_tools_sha256: pin.set_sha256,
                                    per_tool_hashes_json: per_tool_json,
                                    strict_block: false,
                                    drift_state: "clean".to_string(),
                                    observed_tools_sha256: None,
                                    observed_risk_flags_json: None,
                                    pinned_at: captured_at as i64,
                                    updated_at: next_monotonic_pin_updated_at(None, now_secs),
                                };
                                if let Err(e) = self.db.upsert_tool_pin(&pin_rec) {
                                    tracing::warn!(server_id = %server_id, error = %e, "failed TOFU-pinning tool manifest");
                                }
                            } else {
                                let added_tools: Vec<String> =
                                    pin.per_tool_hashes.keys().cloned().collect();
                                let risk_json = serde_json::to_string(&risk_flags)
                                    .unwrap_or_else(|_| "[]".to_string());
                                let pin_rec = ToolPinRecord {
                                    server_id: server_id.clone(),
                                    approved_tools_sha256: String::new(),
                                    per_tool_hashes_json: "{}".to_string(),
                                    strict_block: false,
                                    drift_state: "drifted".to_string(),
                                    observed_tools_sha256: Some(pin.set_sha256.clone()),
                                    observed_risk_flags_json: Some(risk_json),
                                    pinned_at: captured_at as i64,
                                    updated_at: next_monotonic_pin_updated_at(None, now_secs),
                                };
                                if let Err(e) = self.db.upsert_tool_pin(&pin_rec) {
                                    tracing::warn!(server_id = %server_id, error = %e, "failed persisting poisoned initial tool pin");
                                }
                                let drift_detail = ToolDriftDetailDto {
                                    server_id: server_id.clone(),
                                    prev_sha256: String::new(),
                                    observed_sha256: pin.set_sha256.clone(),
                                    added_tools,
                                    modified_tools: Vec::new(),
                                    removed_tools: Vec::new(),
                                    risk_flags: risk_flags.clone(),
                                    strict_block: false,
                                };
                                let mut reason_codes = vec!["tool_drift".to_string()];
                                reason_codes.extend(risk_flags);
                                let rq_key = format!("drift:{server_id}");
                                let created_at = self
                                    .db
                                    .get_review_queue_item(&rq_key)
                                    .ok()
                                    .flatten()
                                    .map(|r| r.created_at)
                                    .unwrap_or(captured_at as i64);
                                let _ = self.db.upsert_review_queue_item(&ReviewQueueRecord {
                                    instance_key: rq_key,
                                    client: wrapped.client,
                                    server_name: wrapped.server_name,
                                    config_path: wrapped.config_source,
                                    config_hmac: pin.set_sha256,
                                    hmac_epoch: self.hmac_epoch,
                                    reason_codes_json: serde_json::to_string(&reason_codes)
                                        .unwrap_or_else(|_| "[\"tool_drift\"]".to_string()),
                                    redacted_preview_json: "{}".to_string(),
                                    created_at,
                                    updated_at: now_secs,
                                    kind: "tool_drift".to_string(),
                                    drift_detail_json: Some(
                                        serde_json::to_string(&drift_detail)
                                            .unwrap_or_else(|_| "{}".to_string()),
                                    ),
                                });
                            }
                        }
                    } else if let Some(existing_pin) =
                        self.db.get_tool_pin(&server_id).ok().flatten()
                    {
                        let pin_observed_clean = existing_pin
                            .observed_risk_flags_json
                            .as_deref()
                            .is_none_or(|s| s.trim().is_empty() || s.trim() == "[]");
                        let rq_is_benign = self
                            .db
                            .get_review_queue_item(&format!("drift:{server_id}"))
                            .ok()
                            .flatten()
                            .is_none_or(|rq| {
                                let reasons: Vec<String> =
                                    serde_json::from_str(&rq.reason_codes_json).unwrap_or_default();
                                let detail_ok = rq
                                    .drift_detail_json
                                    .as_deref()
                                    .and_then(|s| {
                                        serde_json::from_str::<ToolDriftDetailDto>(s).ok()
                                    })
                                    .is_none_or(|d| d.risk_flags.is_empty() && !d.strict_block);
                                detail_ok && reasons.iter().all(|c| c == "tool_drift")
                            });
                        if !existing_pin.strict_block
                            && existing_pin.drift_state != "blocked"
                            && (existing_pin.observed_tools_sha256.is_some()
                                || existing_pin.drift_state == "drifted")
                            && pin_observed_clean
                            && rq_is_benign
                        {
                            if let Ok(pin) = compute_tool_set_hashes(&parsed_tools_arr) {
                                let poison_map = scan_tools_poisoning(&parsed_tools_arr);
                                if poison_map.values().all(Vec::is_empty) {
                                    let now_secs = now_epoch_secs();
                                    let per_tool_json = serde_json::to_string(&pin.per_tool_hashes)
                                        .unwrap_or_else(|_| "{}".to_string());
                                    let pin_rec = ToolPinRecord {
                                        server_id: server_id.clone(),
                                        approved_tools_sha256: pin.set_sha256.clone(),
                                        per_tool_hashes_json: per_tool_json,
                                        strict_block: false,
                                        drift_state: "clean".to_string(),
                                        observed_tools_sha256: None,
                                        observed_risk_flags_json: None,
                                        pinned_at: existing_pin.pinned_at,
                                        updated_at: next_monotonic_pin_updated_at(
                                            Some(&existing_pin),
                                            now_secs,
                                        ),
                                    };
                                    if let Err(e) = self.db.upsert_tool_pin(&pin_rec) {
                                        tracing::warn!(server_id = %server_id, error = %e, "failed finalizing smart-TOFU tool pin on ManifestCaptured");
                                    } else {
                                        let _ = self.db.delete_review_queue_item_by_kind(
                                            &format!("drift:{server_id}"),
                                            "tool_drift",
                                        );
                                        let _ = self.audit.append_redacted(&AuditEntry {
                                            tx_id: format!("tofu-auto-{server_id}-{now_secs}"),
                                            timestamp_utc: AuditEntry::format_utc(now_secs),
                                            epoch_secs: now_secs,
                                            action: AuditAction::ToolPinUpdate,
                                            client: Some(wrapped.client),
                                            server_name: Some(wrapped.server_name.clone()),
                                            caller_exe: "mcp-pulse-broker".to_string(),
                                            pid: self.broker_pid,
                                            freed_bytes: None,
                                            outcome: "TOOL_PIN_AUTO_UPDATED".to_string(),
                                            detail: Some(format!(
                                                "smart_tofu auto-pinned benign tool update sha256={}",
                                                pin.set_sha256
                                            )),
                                        });
                                        let rev = pin_rec.updated_at.max(0) as u64;
                                        self.queue_auto_pin_reload(server_id.clone(), rev);
                                        self.flush_pending_auto_pin_reloads();
                                    }
                                }
                            }
                        }
                    }
                }

                for inst in &mut self.latest_pool_stats.instances {
                    if inst.server_id == server_id {
                        inst.manifest_cached = true;
                        if parsed_tools_count.is_some() {
                            inst.tools_count = parsed_tools_count;
                        }
                    }
                }
                self.rebuild_dto_snapshot();
                let snapshot_changed = self.latest_full_dto.mcps != prev_mcps
                    || self.latest_full_dto.client_token_tax != prev_tax
                    || self.latest_full_dto.review_queue != prev_rq
                    || self.latest_full_dto.shared_pool != prev_pool;
                if snapshot_changed {
                    self.seq = self.seq.saturating_add(1);
                    self.latest_full_dto.seq = self.seq;
                    let _ = self
                        .event_tx
                        .send(DaemonEvent::SnapshotUpdated { seq: self.seq });
                }
                snapshot_changed
            }
            BrokerReport::PoolMetricsSnapshot(stats) => {
                let stats_changed = self.latest_pool_stats != stats
                    || !self.broker_alive
                    || self.broker_pid != Some(stats.broker_pid);
                self.broker_alive = true;
                self.broker_pid = Some(stats.broker_pid);
                self.flush_pending_auto_pin_reloads();
                if !stats_changed && !self.wrapped_restart_sync_dirty {
                    return false;
                }
                let mut restart_cleared = false;
                let mut sync_failed = false;
                for (sid, &stub_ver) in &stats.active_stub_config_versions {
                    match self.db.get_wrapped_server(sid) {
                        Ok(Some(rec)) => {
                            if (rec.host_was_running_at_wrap || !rec.restart_banner_dismissed)
                                && stub_ver >= rec.wrapped_config_version
                            {
                                match self.db.clear_restart_required_for_server(sid) {
                                    Ok(true) => restart_cleared = true,
                                    Ok(false) => {}
                                    Err(_) => sync_failed = true,
                                }
                            }
                            if stub_ver >= rec.wrapped_config_version
                                && !matches!(
                                    rec.restart_state.as_str(),
                                    "stub_active" | "duplicate_active" | "restore_failed"
                                )
                            {
                                let next_state = if rec.legacy_direct_pid.is_some()
                                    && rec.legacy_direct_start_abstime.is_some()
                                    && self.latest_raw_procs.iter().any(|p| {
                                        Some(p.pid) == rec.legacy_direct_pid
                                            && Some(p.start_abstime)
                                                == rec.legacy_direct_start_abstime
                                    }) {
                                    "duplicate_active"
                                } else {
                                    "stub_active"
                                };
                                match self.db.set_wrapped_restart_state(sid, next_state) {
                                    Ok(true) => restart_cleared = true,
                                    Ok(false) => {}
                                    Err(_) => sync_failed = true,
                                }
                            }
                        }
                        Ok(None) => {}
                        Err(_) => sync_failed = true,
                    }
                }
                match self.db.list_wrapped_servers() {
                    Ok(all_wrapped) => {
                        for w in all_wrapped {
                            let stub_count = stats
                                .active_stub_config_versions
                                .get(&w.server_id)
                                .copied()
                                .unwrap_or(0);
                            if w.unwrapping_tombstone && stub_count == 0 {
                                match self
                                    .db
                                    .set_wrapped_unwrapping_tombstone(&w.server_id, false)
                                {
                                    Ok(true) => restart_cleared = true,
                                    Ok(false) => {}
                                    Err(_) => sync_failed = true,
                                }
                            }
                        }
                    }
                    Err(_) => sync_failed = true,
                }
                self.wrapped_restart_sync_dirty = sync_failed;
                let tools_meta_changed = self.latest_pool_stats.instances.len()
                    != stats.instances.len()
                    || self.latest_pool_stats.active_stub_config_versions
                        != stats.active_stub_config_versions
                    || self
                        .latest_pool_stats
                        .instances
                        .iter()
                        .zip(stats.instances.iter())
                        .any(|(a, b)| {
                            a.server_id != b.server_id
                                || a.manifest_cached != b.manifest_cached
                                || a.tools_count != b.tools_count
                        });
                if tools_meta_changed {
                    self.manifest_metrics_cache.clear();
                }
                let changed = restart_cleared || stats_changed;
                self.latest_pool_stats = stats;
                if changed {
                    self.seq = self.seq.saturating_add(1);
                    self.rebuild_dto_snapshot();
                    let _ = self
                        .event_tx
                        .send(DaemonEvent::SnapshotUpdated { seq: self.seq });
                }
                changed
            }
            BrokerReport::DeShareNotice { server_id, reason } => {
                tracing::warn!(server_id = %server_id, reason = %reason, "broker de-shared server");
                if let Ok(Some(mut rec)) = self.db.get_wrapped_server(&server_id) {
                    rec.share_mode = "ISOLATE_PER_CWD".to_string();
                    let _ = self.db.upsert_wrapped_server(&rec);
                }
                let now_secs = now_epoch_secs();
                let _ = self.audit.append_redacted(&AuditEntry {
                    tx_id: format!("deshare-{server_id}-{now_secs}"),
                    timestamp_utc: AuditEntry::format_utc(now_secs),
                    epoch_secs: now_secs,
                    action: AuditAction::FlagIgnoredDetected,
                    client: None,
                    server_name: Some(server_id.clone()),
                    caller_exe: "mcp-pulse-broker".to_string(),
                    pid: self.broker_pid,
                    freed_bytes: None,
                    outcome: "DE_SHARED".to_string(),
                    detail: Some(reason.clone()),
                });
                let _ = self.event_tx.send(DaemonEvent::FlagIgnored {
                    client: "broker".to_string(),
                    server: server_id,
                    reason,
                });
                self.rebuild_dto_snapshot();
                true
            }
            BrokerReport::ServerUnhealthy {
                server_id,
                crash_count,
                retry_after_secs,
            } => {
                tracing::warn!(
                    server_id = %server_id,
                    crash_count,
                    retry_after_secs,
                    "broker tripped server unhealthy circuit breaker"
                );
                let now_secs = now_epoch_secs();
                let _ = self.audit.append_redacted(&AuditEntry {
                    tx_id: format!("unhealthy-{server_id}-{now_secs}"),
                    timestamp_utc: AuditEntry::format_utc(now_secs),
                    epoch_secs: now_secs,
                    action: AuditAction::FlagIgnoredDetected,
                    client: None,
                    server_name: Some(server_id),
                    caller_exe: "mcp-pulse-broker".to_string(),
                    pid: self.broker_pid,
                    freed_bytes: None,
                    outcome: "SERVER_UNHEALTHY".to_string(),
                    detail: Some(format!(
                        "crash_count={crash_count} retry_after_secs={retry_after_secs}"
                    )),
                });
                false
            }
            BrokerReport::StubConnected {
                server_id,
                client: _,
                config_version,
                stub_started_after_wrap,
                stub_pid,
                stub_start_abstime,
                config_hmac,
                broker_epoch,
            } => {
                self.broker_alive = true;
                self.flush_pending_auto_pin_reloads();
                self.wrapped_restart_sync_dirty = true;
                self.manifest_metrics_cache.clear();
                let prev_ver = self
                    .connected_stubs
                    .get(&server_id)
                    .map(|c| c.config_version)
                    .unwrap_or(0);
                if stub_started_after_wrap || config_version >= prev_ver {
                    tracing::debug!(
                        server_id = %server_id,
                        config_version,
                        stub_pid,
                        stub_start_abstime,
                        broker_epoch = %broker_epoch,
                        "tracked connected proxy stub"
                    );
                    self.connected_stubs.insert(
                        server_id.clone(),
                        ConnectedStubRecord {
                            config_version,
                            stub_pid,
                            stub_start_abstime,
                        },
                    );
                }

                let mut state_changed = false;
                if let Ok(Some(rec)) = self.db.get_wrapped_server(&server_id) {
                    if let (Some(expected_hmac), Some(got_hmac)) =
                        (rec.config_hmac.as_deref(), config_hmac.as_deref())
                    {
                        if expected_hmac != got_hmac {
                            tracing::warn!(
                                server_id = %server_id,
                                "stub config_hmac mismatch with DB record"
                            );
                        }
                    }
                    if config_version >= rec.wrapped_config_version
                        && (stub_started_after_wrap || rec.wrapped_at_ms <= 0)
                    {
                        if prev_ver < rec.wrapped_config_version {
                            state_changed = true;
                        }
                        if self
                            .db
                            .clear_restart_required_for_server(&server_id)
                            .unwrap_or(false)
                        {
                            state_changed = true;
                        }
                        if rec.restart_state != "restore_failed" {
                            let has_legacy = rec.legacy_direct_pid.is_some()
                                && rec.legacy_direct_start_abstime.is_some()
                                && self.latest_raw_procs.iter().any(|p| {
                                    Some(p.pid) == rec.legacy_direct_pid
                                        && Some(p.start_abstime) == rec.legacy_direct_start_abstime
                                });
                            let next_state = if has_legacy {
                                "duplicate_active"
                            } else {
                                "stub_active"
                            };
                            if self
                                .db
                                .set_wrapped_restart_state(&server_id, next_state)
                                .unwrap_or(false)
                            {
                                state_changed = true;
                            }
                        }
                    }
                }
                if state_changed {
                    self.seq = self.seq.saturating_add(1);
                    self.rebuild_dto_snapshot();
                    let _ = self
                        .event_tx
                        .send(DaemonEvent::SnapshotUpdated { seq: self.seq });
                }
                true
            }
            BrokerReport::SharedIneligibleDetected { server_id, reason } => {
                tracing::warn!(server_id = %server_id, reason = %reason, "marking server shared_eligible=0");
                let _ = self.db.set_wrapped_shared_eligible(&server_id, false);
                if let Ok(Some(mut rec)) = self.db.get_wrapped_server(&server_id) {
                    if rec.share_mode == "SHARED_GLOBAL" {
                        rec.share_mode = "ISOLATE_PER_CWD".to_string();
                        let _ = self.db.upsert_wrapped_server(&rec);
                    }
                }
                let now_secs = now_epoch_secs();
                let _ = self.audit.append_redacted(&AuditEntry {
                    tx_id: format!("shared-ineligible-{server_id}-{now_secs}"),
                    timestamp_utc: AuditEntry::format_utc(now_secs),
                    epoch_secs: now_secs,
                    action: AuditAction::FlagIgnoredDetected,
                    client: None,
                    server_name: Some(server_id.clone()),
                    caller_exe: "mcp-pulse-broker".to_string(),
                    pid: self.broker_pid,
                    freed_bytes: None,
                    outcome: "SHARED_INELIGIBLE".to_string(),
                    detail: Some(reason.clone()),
                });
                let _ = self.event_tx.send(DaemonEvent::FlagIgnored {
                    client: "broker".to_string(),
                    server: server_id,
                    reason,
                });
                self.seq = self.seq.saturating_add(1);
                self.rebuild_dto_snapshot();
                let _ = self
                    .event_tx
                    .send(DaemonEvent::SnapshotUpdated { seq: self.seq });
                true
            }
            BrokerReport::AutoSleepEligibilityProbed {
                server_id,
                eligible,
            } => {
                tracing::info!(
                    server_id = %server_id,
                    eligible,
                    "persisted auto_sleep_eligible probe result from broker"
                );
                let _ = self
                    .db
                    .set_wrapped_auto_sleep_eligible(&server_id, Some(eligible));
                self.seq = self.seq.saturating_add(1);
                self.rebuild_dto_snapshot();
                let _ = self
                    .event_tx
                    .send(DaemonEvent::SnapshotUpdated { seq: self.seq });
                true
            }
            BrokerReport::ToolDriftDetected {
                server_id,
                prev_sha256,
                observed_sha256,
                added_tools,
                modified_tools,
                removed_tools,
                risk_flags,
                detected_at,
            } => {
                let now_secs = now_epoch_secs();
                let wrapped = self.db.get_wrapped_server(&server_id).ok().flatten();
                let existing_pin = self.db.get_tool_pin(&server_id).ok().flatten();
                // Ignore stale in-flight drift reports whose observed hash matches the
                // currently approved clean pin (broker may have emitted before reload completed).
                if existing_pin.as_ref().is_some_and(|p| {
                    p.drift_state == "clean"
                        && !p.approved_tools_sha256.is_empty()
                        && p.approved_tools_sha256 == observed_sha256
                }) {
                    tracing::debug!(
                        server_id = %server_id,
                        observed_sha256 = %observed_sha256,
                        "ignoring stale ToolDriftDetected matching currently approved clean pin"
                    );
                    return false;
                }
                self.manifest_metrics_cache.clear();
                let strict_block = existing_pin.as_ref().is_some_and(|p| p.strict_block);
                let currently_blocked = existing_pin
                    .as_ref()
                    .is_some_and(|p| p.drift_state == "blocked");
                let pin_has_stored_risk = existing_pin
                    .as_ref()
                    .and_then(|p| p.observed_risk_flags_json.as_deref())
                    .is_some_and(|s| !s.trim().is_empty() && s.trim() != "[]");
                let pending_flagged_review = self
                    .db
                    .get_review_queue_item(&format!("drift:{server_id}"))
                    .ok()
                    .flatten()
                    .is_some_and(|rq| {
                        let reasons: Vec<String> =
                            serde_json::from_str(&rq.reason_codes_json).unwrap_or_default();
                        let detail_flagged = rq
                            .drift_detail_json
                            .as_deref()
                            .and_then(|s| serde_json::from_str::<ToolDriftDetailDto>(s).ok())
                            .is_none_or(|d| !d.risk_flags.is_empty() || d.strict_block);
                        detail_flagged || reasons.iter().any(|c| c != "tool_drift")
                    });
                if !strict_block
                    && !currently_blocked
                    && risk_flags.is_empty()
                    && !pin_has_stored_risk
                    && !pending_flagged_review
                {
                    let approved_clean_sha = existing_pin
                        .as_ref()
                        .filter(|p| p.drift_state == "clean" && !p.approved_tools_sha256.is_empty())
                        .map(|p| p.approved_tools_sha256.as_str());
                    let manifest_match = load_newest_manifest_matching_tools_sha256(
                        &self.paths,
                        &self.db,
                        &server_id,
                        &observed_sha256,
                        approved_clean_sha,
                    );
                    match manifest_match {
                        NewestManifestMatch::MatchedClean(per_tool_hashes_json) => {
                            if let Some(ref w) = wrapped {
                                let pin_rec = ToolPinRecord {
                                    server_id: server_id.clone(),
                                    approved_tools_sha256: observed_sha256.clone(),
                                    per_tool_hashes_json,
                                    strict_block: false,
                                    drift_state: "clean".to_string(),
                                    observed_tools_sha256: None,
                                    observed_risk_flags_json: None,
                                    pinned_at: existing_pin
                                        .as_ref()
                                        .map(|p| p.pinned_at)
                                        .unwrap_or(detected_at as i64),
                                    updated_at: next_monotonic_pin_updated_at(
                                        existing_pin.as_ref(),
                                        now_secs,
                                    ),
                                };
                                match self.db.upsert_tool_pin(&pin_rec) {
                                    Ok(()) => {
                                        let _ = self.db.delete_review_queue_item_by_kind(
                                            &format!("drift:{server_id}"),
                                            "tool_drift",
                                        );
                                        let _ = self.audit.append_redacted(&AuditEntry {
                                            tx_id: format!("tofu-auto-{server_id}-{now_secs}"),
                                            timestamp_utc: AuditEntry::format_utc(now_secs),
                                            epoch_secs: now_secs,
                                            action: AuditAction::ToolPinUpdate,
                                            client: Some(w.client),
                                            server_name: Some(w.server_name.clone()),
                                            caller_exe: "mcp-pulse-broker".to_string(),
                                            pid: self.broker_pid,
                                            freed_bytes: None,
                                            outcome: "TOOL_PIN_AUTO_UPDATED".to_string(),
                                            detail: Some(format!(
                                                "smart_tofu auto-pinned benign tool update sha256={observed_sha256}"
                                            )),
                                        });
                                        let rev = pin_rec.updated_at.max(0) as u64;
                                        self.queue_auto_pin_reload(server_id.clone(), rev);
                                        self.flush_pending_auto_pin_reloads();
                                        self.seq = self.seq.saturating_add(1);
                                        self.rebuild_dto_snapshot();
                                        let _ = self
                                            .event_tx
                                            .send(DaemonEvent::SnapshotUpdated { seq: self.seq });
                                        return true;
                                    }
                                    Err(e) => {
                                        tracing::warn!(server_id = %server_id, error = %e, "failed smart-TOFU auto-pinning tool_pins");
                                    }
                                }
                            }
                        }
                        NewestManifestMatch::SupersededByApprovedClean { newer_sha256 } => {
                            tracing::debug!(
                                server_id = %server_id,
                                observed_sha256 = %observed_sha256,
                                newer_sha256 = %newer_sha256,
                                "ignoring stale out-of-order ToolDriftDetected superseded by newer clean approved pin"
                            );
                            return false;
                        }
                        NewestManifestMatch::MatchedPoisoned => {}
                        NewestManifestMatch::Unmatched => {
                            if wrapped.is_some() {
                                let pin_rec = ToolPinRecord {
                                    server_id: server_id.clone(),
                                    approved_tools_sha256: existing_pin
                                        .as_ref()
                                        .map(|p| p.approved_tools_sha256.clone())
                                        .unwrap_or_else(|| prev_sha256.clone()),
                                    per_tool_hashes_json: existing_pin
                                        .as_ref()
                                        .map(|p| p.per_tool_hashes_json.clone())
                                        .unwrap_or_else(|| "{}".to_string()),
                                    strict_block: false,
                                    drift_state: "clean".to_string(),
                                    observed_tools_sha256: Some(observed_sha256.clone()),
                                    observed_risk_flags_json: None,
                                    pinned_at: existing_pin
                                        .as_ref()
                                        .map(|p| p.pinned_at)
                                        .unwrap_or(detected_at as i64),
                                    updated_at: next_monotonic_pin_updated_at(
                                        existing_pin.as_ref(),
                                        now_secs,
                                    ),
                                };
                                match self.db.upsert_tool_pin(&pin_rec) {
                                    Ok(()) => {
                                        self.seq = self.seq.saturating_add(1);
                                        self.rebuild_dto_snapshot();
                                        let _ = self
                                            .event_tx
                                            .send(DaemonEvent::SnapshotUpdated { seq: self.seq });
                                        return true;
                                    }
                                    Err(e) => {
                                        tracing::warn!(server_id = %server_id, error = %e, "failed recording pending smart-TOFU tool pin");
                                    }
                                }
                            }
                        }
                    }
                }
                let drift_state = if strict_block || currently_blocked {
                    "blocked".to_string()
                } else {
                    "drifted".to_string()
                };
                let risk_flags_json = if risk_flags.is_empty() {
                    None
                } else {
                    Some(serde_json::to_string(&risk_flags).unwrap_or_else(|_| "[]".to_string()))
                };

                if wrapped.is_some() {
                    let pin_rec = ToolPinRecord {
                        server_id: server_id.clone(),
                        approved_tools_sha256: existing_pin
                            .as_ref()
                            .map(|p| p.approved_tools_sha256.clone())
                            .unwrap_or_else(|| prev_sha256.clone()),
                        per_tool_hashes_json: existing_pin
                            .as_ref()
                            .map(|p| p.per_tool_hashes_json.clone())
                            .unwrap_or_else(|| "{}".to_string()),
                        strict_block,
                        drift_state: drift_state.clone(),
                        observed_tools_sha256: Some(observed_sha256.clone()),
                        observed_risk_flags_json: risk_flags_json,
                        pinned_at: existing_pin
                            .as_ref()
                            .map(|p| p.pinned_at)
                            .unwrap_or(detected_at as i64),
                        updated_at: next_monotonic_pin_updated_at(existing_pin.as_ref(), now_secs),
                    };
                    if let Err(e) = self.db.upsert_tool_pin(&pin_rec) {
                        tracing::warn!(server_id = %server_id, error = %e, "failed upserting tool_pins on ToolDriftDetected");
                    }
                }

                let drift_detail = ToolDriftDetailDto {
                    server_id: server_id.clone(),
                    prev_sha256,
                    observed_sha256: observed_sha256.clone(),
                    added_tools,
                    modified_tools,
                    removed_tools,
                    risk_flags: risk_flags.clone(),
                    strict_block,
                };
                let mut reason_codes = vec!["tool_drift".to_string()];
                for flag in &risk_flags {
                    if !reason_codes.contains(flag) {
                        reason_codes.push(flag.clone());
                    }
                }
                let (client, server_name, config_path) = match wrapped {
                    Some(w) => (w.client, w.server_name, w.config_source),
                    None => {
                        let parsed_client = server_id
                            .split_once("__")
                            .and_then(|(slug, _)| ClientId::from_slug(slug))
                            .unwrap_or(ClientId::ClaudeCode);
                        let parsed_srv = server_id
                            .split_once("__")
                            .map(|(_, s)| s.to_string())
                            .unwrap_or_else(|| server_id.clone());
                        (parsed_client, parsed_srv, String::new())
                    }
                };
                let rq_key = format!("drift:{server_id}");
                let created_at = self
                    .db
                    .get_review_queue_item(&rq_key)
                    .ok()
                    .flatten()
                    .map(|r| r.created_at)
                    .unwrap_or(detected_at as i64);
                if let Err(e) = self.db.upsert_review_queue_item(&ReviewQueueRecord {
                    instance_key: rq_key,
                    client,
                    server_name,
                    config_path,
                    config_hmac: observed_sha256,
                    hmac_epoch: self.hmac_epoch,
                    reason_codes_json: serde_json::to_string(&reason_codes)
                        .unwrap_or_else(|_| "[\"tool_drift\"]".to_string()),
                    redacted_preview_json: "{}".to_string(),
                    created_at,
                    updated_at: now_secs,
                    kind: "tool_drift".to_string(),
                    drift_detail_json: Some(
                        serde_json::to_string(&drift_detail).unwrap_or_else(|_| "{}".to_string()),
                    ),
                }) {
                    tracing::warn!(server_id = %server_id, error = %e, "failed upserting tool_drift review queue item");
                }

                self.seq = self.seq.saturating_add(1);
                self.rebuild_dto_snapshot();
                let _ = self
                    .event_tx
                    .send(DaemonEvent::SnapshotUpdated { seq: self.seq });
                true
            }
            BrokerReport::ToolCallBatch(batch) => {
                let prev_mcps = self.latest_full_dto.mcps.clone();
                let accepted = self.ingest_tool_call_batch(batch);
                if accepted == 0 {
                    return false;
                }
                self.rebuild_dto_snapshot();
                if self.latest_full_dto.mcps != prev_mcps {
                    self.seq = self.seq.saturating_add(1);
                    self.latest_full_dto.seq = self.seq;
                    let _ = self
                        .event_tx
                        .send(DaemonEvent::SnapshotUpdated { seq: self.seq });
                    true
                } else {
                    false
                }
            }
        }
    }

    fn handle_opencode_sleep_decision(&mut self, decision: OpenCodeSleepDecision) {
        match decision {
            OpenCodeSleepDecision::Blocked(_) | OpenCodeSleepDecision::PendingConfirm { .. } => {}
            OpenCodeSleepDecision::ReadyDryRun {
                serve_pid,
                serve_start_abstime,
                child_pids,
                time_wait_sockets,
            } => {
                let pre_children = collect_identities_for_pids(&child_pids, &self.latest_raw_procs);
                let dry_report =
                    execute_opencode_sleep(serve_pid, serve_start_abstime, &pre_children, true);
                let note = format!(
                    "Dry-Run: ready to sleep opencode-cli serve (PID {serve_pid}, {} child processes, ~{} MB, TIME_WAIT={time_wait_sockets})",
                    child_pids.len(),
                    dry_report.freed_mb
                );
                let changed = self.opencode_last_dry_run_note.as_deref() != Some(&note);
                self.opencode_last_dry_run_note = Some(note.clone());
                if self.opencode_last_dry_run_logged_key != Some((serve_pid, serve_start_abstime)) {
                    self.opencode_last_dry_run_logged_key = Some((serve_pid, serve_start_abstime));
                    let now_secs = now_epoch_secs();
                    let _ = self.audit.append_redacted(&AuditEntry {
                        tx_id: format!("opencode-dryrun-{serve_pid}-{now_secs}"),
                        timestamp_utc: AuditEntry::format_utc(now_secs),
                        epoch_secs: now_secs,
                        action: AuditAction::AutoIdleKill,
                        client: Some(ClientId::OpenCodeJsonc),
                        server_name: Some("opencode-cli serve".to_string()),
                        caller_exe: "mcp-pulsed".to_string(),
                        pid: Some(serve_pid),
                        freed_bytes: Some(dry_report.freed_bytes),
                        outcome: "SLEEP_DRY_RUN".to_string(),
                        detail: Some(note),
                    });
                }
                if changed {
                    self.rebuild_dto_snapshot();
                }
            }
            OpenCodeSleepDecision::ReadyToSleep {
                serve_pid,
                serve_start_abstime,
                child_pids,
                time_wait_sockets,
            } => {
                if self.opencode_sleep_in_flight {
                    return;
                }
                self.opencode_sleep_in_flight = true;
                let pre_children = collect_identities_for_pids(&child_pids, &self.latest_raw_procs);
                let internal_tx = self.internal_tx.clone();
                tokio::task::spawn_blocking(move || {
                    let report = execute_opencode_sleep(
                        serve_pid,
                        serve_start_abstime,
                        &pre_children,
                        false,
                    );
                    let _ = internal_tx.send(InternalMsg::OpenCodeSleepFinished {
                        report,
                        time_wait_sockets,
                    });
                });
            }
        }
    }

    fn execute_sync_command(
        &mut self,
        req: &RequestEnvelope,
        peer: &PeerContext,
        reap_reason: Option<ReapReason>,
    ) -> ResponsePayload {
        match &req.command {
            Command::Status { compact } => {
                if *compact {
                    ResponsePayload::Ok(
                        serde_json::to_value(self.build_compact_status())
                            .unwrap_or(serde_json::Value::Null),
                    )
                } else {
                    let s = self.build_compact_status();
                    ResponsePayload::Ok(json!({
                        "status": s,
                        "daemon_pid": std::process::id(),
                        "foreground_state_unknown": self.foreground_state_unknown,
                        "active_profile": self.active_profile_name,
                    }))
                }
            }
            Command::ListMcps {
                compact,
                fields,
                since_seq,
                limit,
            } => {
                if let Some(since) = since_seq {
                    if *since >= self.seq {
                        return ResponsePayload::Ok(json!([]));
                    }
                }
                if *compact {
                    let mut items = self.build_compact_mcps(fields.as_deref());
                    let lim = limit.unwrap_or(10);
                    items.truncate(lim);
                    ResponsePayload::Ok(
                        serde_json::to_value(items).unwrap_or(serde_json::Value::Null),
                    )
                } else {
                    let mut items = self.latest_full_dto.mcps.clone();
                    if let Some(lim) = limit {
                        items.truncate(*lim);
                    }
                    ResponsePayload::Ok(
                        serde_json::to_value(items).unwrap_or(serde_json::Value::Null),
                    )
                }
            }
            Command::ListApps {
                compact,
                include_system,
                limit,
            } => {
                let mut apps = self.latest_full_dto.apps.clone();
                if !*include_system {
                    apps.retain(|a| !a.is_system);
                }
                if *compact {
                    let lim = limit.unwrap_or(10);
                    let items: Vec<CompactAppItem> = apps
                        .into_iter()
                        .take(lim)
                        .map(|a| CompactAppItem {
                            name: a.name,
                            bundle_id: a.bundle_id,
                            pid: a.root_pid,
                            procs: a.process_count,
                            self_mb: a.self_phys_footprint_mb,
                            tree_mb: a.tree_upper_bound_mb,
                            protected: a.protected,
                        })
                        .collect();
                    ResponsePayload::Ok(
                        serde_json::to_value(items).unwrap_or(serde_json::Value::Null),
                    )
                } else {
                    if let Some(lim) = limit {
                        apps.truncate(*lim);
                    }
                    ResponsePayload::Ok(
                        serde_json::to_value(apps).unwrap_or(serde_json::Value::Null),
                    )
                }
            }
            Command::GetSnapshot => ResponsePayload::Ok(
                serde_json::to_value(&self.latest_full_dto).unwrap_or(serde_json::Value::Null),
            ),
            Command::RequestUiConfirmNonce {
                pid,
                start_abstime,
                action,
            } => {
                if !peer.is_ui {
                    return ResponsePayload::Error(ApiError::new(
                        ErrorCode::ErrForbiddenProtectedTarget,
                        "only verified MCPPulse UI sessions may mint ui_confirm_nonce",
                    ));
                }
                if let Ok(Some(target)) = self.resolve_kill_target(*pid, *start_abstime) {
                    if self.policy.classify_target(&target) == TargetProtection::AbsoluteHardDeny {
                        return ResponsePayload::Error(ApiError::new(
                            ErrorCode::ErrForbiddenProtectedTarget,
                            "target is on absolute system/self denylist",
                        ));
                    }
                }
                match self
                    .policy
                    .mint_ui_confirm_nonce(*pid, *start_abstime, action, &peer.caller)
                {
                    Ok(nonce) => {
                        let dto = UiConfirmNonceDto {
                            nonce: nonce.nonce,
                            pid: nonce.pid,
                            start_abstime: nonce.start_abstime,
                            action: nonce.action,
                            expires_at_unix_ms: (nonce.expires_at_epoch_secs.max(0) as u64)
                                .saturating_mul(1000),
                        };
                        ResponsePayload::Ok(
                            serde_json::to_value(dto).unwrap_or(serde_json::Value::Null),
                        )
                    }
                    Err(e) => ResponsePayload::Error(map_core_err(e)),
                }
            }
            Command::KillProcess {
                pid,
                start_abstime,
                force,
                dry_run,
                confirm_nonce,
            } => self.handle_kill_process(
                *pid,
                *start_abstime,
                *force,
                *dry_run,
                confirm_nonce.as_deref(),
                peer,
                reap_reason,
            ),
            Command::JobStatus { job_id } => match self.jobs.get(job_id) {
                Some(res) => ResponsePayload::Ok(
                    serde_json::to_value(res).unwrap_or(serde_json::Value::Null),
                ),
                None => ResponsePayload::Error(ApiError::new(
                    ErrorCode::ErrNotFound,
                    format!("kill job {job_id} not found"),
                )),
            },
            Command::Clean {
                orphans,
                idle,
                dry_run,
                apply,
                plan_hash,
            } => self.handle_clean(
                *orphans,
                *idle,
                *dry_run,
                *apply,
                plan_hash.as_deref(),
                peer,
            ),
            Command::SetMcp {
                client,
                server,
                enabled,
                dry_run: true,
            } => self.handle_set_mcp_dry_run(client, server, *enabled),
            Command::ListProfiles => {
                let list = self.build_profile_dtos();
                ResponsePayload::Ok(serde_json::to_value(list).unwrap_or(serde_json::Value::Null))
            }
            Command::ApplyProfile {
                name,
                dry_run: true,
            } => self.handle_apply_profile_dry_run(name),
            Command::SaveCurrentProfile {
                name,
                description,
                overwrite,
            } => self.handle_save_current_profile(name, description, *overwrite),
            Command::DeleteProfile { name } => self.handle_delete_profile(name),
            Command::GetAudit { limit } => {
                let records = self.read_recent_audit(*limit);
                ResponsePayload::Ok(
                    serde_json::to_value(records).unwrap_or(serde_json::Value::Null),
                )
            }
            Command::UpdateAutoReap {
                auto_clean_orphans,
                auto_idle_enabled,
                idle_minutes,
                protected_apps,
            } => {
                self.auto_reap = AutoReapConfigDto {
                    auto_clean_orphans: *auto_clean_orphans,
                    auto_idle_enabled: *auto_idle_enabled,
                    idle_minutes: *idle_minutes,
                    protected_apps: protected_apps.clone(),
                };
                self.policy.set_protected_apps(protected_apps.iter());
                if let Err(e) = save_settings(
                    &self.paths.settings_path,
                    &self.auto_reap,
                    self.lazy_idle_minutes,
                    &self.opencode_sleep_guard.config(),
                ) {
                    return ResponsePayload::Error(ApiError::new(
                        ErrorCode::ErrInternal,
                        e.to_string(),
                    ));
                }
                self.rebuild_dto_snapshot();
                self.sync_live_port_policy_state();
                ResponsePayload::Ok(
                    serde_json::to_value(&self.auto_reap).unwrap_or(serde_json::Value::Null),
                )
            }
            Command::WrapMcp {
                client,
                server,
                share_mode,
                dry_run: true,
            } => self.handle_wrap_mcp_dry_run(client, server, share_mode.as_deref()),
            Command::UnwrapMcp {
                client,
                server,
                dry_run: true,
                cascade_links,
            } => self.handle_unwrap_mcp_dry_run(client, server, *cascade_links),
            Command::UnwrapAll { dry_run: true } => self.handle_unwrap_all_dry_run(),
            Command::WrapAllSafe {
                dry_run: true,
                targets,
            } => self.handle_wrap_all_safe_dry_run(targets.as_deref()),
            Command::SyncServerToClients {
                source_client,
                source_server,
                target_clients,
                conflict_policy,
                allow_stateful_sync,
                dry_run: true,
            } => self.handle_sync_server_dry_run(
                source_client,
                source_server,
                target_clients,
                conflict_policy,
                *allow_stateful_sync,
            ),
            Command::UnsyncServer {
                source_server_id,
                target_client,
                target_server_name,
                dry_run: true,
            } => self.handle_unsync_server_dry_run(
                source_server_id,
                target_client,
                target_server_name,
            ),
            Command::UpdateOpenCodeAutoSleep {
                enabled,
                dry_run,
                idle_minutes,
            } => {
                let cfg = OpenCodeSleepConfig {
                    enabled: *enabled,
                    dry_run: *dry_run,
                    idle_minutes: (*idle_minutes).clamp(1, 120),
                };
                self.opencode_sleep_guard.set_config(cfg);
                if !cfg.enabled {
                    self.opencode_last_dry_run_logged_key = None;
                }
                if let Err(e) = save_settings(
                    &self.paths.settings_path,
                    &self.auto_reap,
                    self.lazy_idle_minutes,
                    &cfg,
                ) {
                    return ResponsePayload::Error(ApiError::new(
                        ErrorCode::ErrInternal,
                        e.to_string(),
                    ));
                }
                self.seq = self.seq.saturating_add(1);
                self.rebuild_dto_snapshot();
                let _ = self
                    .event_tx
                    .send(DaemonEvent::SnapshotUpdated { seq: self.seq });
                ResponsePayload::Ok(
                    serde_json::to_value(&self.latest_full_dto.opencode_auto_sleep)
                        .unwrap_or(serde_json::Value::Null),
                )
            }
            Command::UpdateLazyProxyConfig {
                idle_minutes,
                kill_switch: false,
            } => {
                self.lazy_idle_minutes = (*idle_minutes).clamp(2, 60);
                if self.paths.disable_v2_path().exists() {
                    let _ = fs::remove_file(self.paths.disable_v2_path());
                }
                self.v2_kill_switch_active = check_kill_switch_file(&self.paths);
                if !self.v2_kill_switch_active {
                    self.clear_kill_switch_unwrap_retry();
                }
                self.sync_live_port_policy_state();
                if let Err(e) = save_settings(
                    &self.paths.settings_path,
                    &self.auto_reap,
                    self.lazy_idle_minutes,
                    &self.opencode_sleep_guard.config(),
                ) {
                    return ResponsePayload::Error(ApiError::new(
                        ErrorCode::ErrInternal,
                        e.to_string(),
                    ));
                }
                if let Ok(updated_servers) = self
                    .db
                    .update_all_wrapped_idle_minutes(self.lazy_idle_minutes)
                {
                    if let Some(ref broker) = self.broker_supervisor {
                        for (server_id, new_ver) in updated_servers {
                            broker.trigger_invalidate(server_id, new_ver);
                        }
                    }
                }
                self.seq = self.seq.saturating_add(1);
                self.rebuild_dto_snapshot();
                let _ = self
                    .event_tx
                    .send(DaemonEvent::SnapshotUpdated { seq: self.seq });
                ResponsePayload::Ok(json!({
                    "lazy_idle_minutes": self.lazy_idle_minutes,
                    "kill_switch": self.v2_kill_switch_active,
                }))
            }
            Command::DismissRestartBanner { client } => {
                let Some(cid) = resolve_client_id(client) else {
                    return ResponsePayload::Error(ApiError::new(
                        ErrorCode::ErrNotFound,
                        format!("unknown client '{client}'"),
                    ));
                };
                if let Err(e) = self.db.dismiss_restart_banner_for_client(cid) {
                    return ResponsePayload::Error(ApiError::new(
                        ErrorCode::ErrInternal,
                        e.to_string(),
                    ));
                }
                let _ = self.db.dismiss_pending_unwrap_restart(cid);
                self.seq = self.seq.saturating_add(1);
                self.rebuild_dto_snapshot();
                let _ = self
                    .event_tx
                    .send(DaemonEvent::SnapshotUpdated { seq: self.seq });
                ResponsePayload::Ok(json!({
                    "dismissed": true,
                    "client": cid.slug(),
                }))
            }
            Command::Handshake {
                client_major,
                client_minor,
                client_version: _,
            } => {
                if *client_major != IPC_PROTOCOL_MAJOR {
                    return ResponsePayload::Error(ApiError {
                        code: ErrorCode::ErrUnsupportedVersion,
                        message: format!("unsupported protocol major version {client_major}"),
                        hint: Some(format!("expected protocol major {IPC_PROTOCOL_MAJOR}")),
                        supported_versions: Some(vec![IPC_PROTOCOL_MAJOR as u8]),
                        conflict: None,
                        reconcile_summary: None,
                    });
                }
                let mut capabilities = vec![
                    "auto_wrap_safe_mode".to_string(),
                    "review_queue".to_string(),
                    "path_snapshot".to_string(),
                    "clean_plan_hash_v2".to_string(),
                    "audit_undo".to_string(),
                    "v5_idempotency_binding".to_string(),
                ];
                if *client_minor >= 4 {
                    capabilities.push("dev_ports".to_string());
                }
                if *client_minor >= 5 {
                    capabilities.extend([
                        "token_tax".to_string(),
                        "tool_policies".to_string(),
                        "tool_drift_guard".to_string(),
                        "tool_call_activity".to_string(),
                        "keychain_env".to_string(),
                        "remote_mcp_sync".to_string(),
                        "remote_mcp_probe".to_string(),
                    ]);
                }
                capabilities.push(if STRICT_PEER_AUTH_COMPILE_TIME {
                    "signing_mode:release-codesign".to_string()
                } else {
                    "signing_mode:adhoc-oss".to_string()
                });
                let reply = HandshakeReply {
                    daemon_major: IPC_PROTOCOL_MAJOR,
                    daemon_minor: IPC_PROTOCOL_MINOR,
                    daemon_version: env!("CARGO_PKG_VERSION").to_string(),
                    capabilities,
                };
                ResponsePayload::Ok(serde_json::to_value(reply).unwrap_or(serde_json::Value::Null))
            }
            Command::UpdateAutoWrapPolicy {
                client,
                enabled,
                reset_circuit_breaker,
                clear_opt_out_instance_key,
                ..
            } => {
                let Some(cid) = resolve_client_id(client) else {
                    return ResponsePayload::Error(ApiError::new(
                        ErrorCode::ErrNotFound,
                        format!("unknown client '{client}'"),
                    ));
                };
                if *enabled && cid == ClientId::Hermes {
                    return ResponsePayload::Error(ApiError::new(
                        ErrorCode::ErrUnsupportedWrap,
                        "Hermes uses YAML NO_WRAP_V2 and cannot enable Auto-Wrap",
                    ));
                }
                let now_secs = now_epoch_secs();
                let boot_uuid = read_boot_session_uuid().unwrap_or_default();
                let uptime_secs = clock_uptime_raw_secs();
                let mut rec = self.db.get_auto_wrap_policy(cid).ok().flatten().unwrap_or(
                    AutoWrapPolicyRecord {
                        client: cid,
                        enabled: false,
                        pause_boot_uuid: None,
                        paused_until_uptime_secs: None,
                        pause_set_wall_unix: None,
                        paused_until_wall_unix: None,
                        consecutive_client_failures: 0,
                        circuit_broken_reason: None,
                        updated_at: now_secs,
                    },
                );
                rec.enabled = *enabled;
                if *reset_circuit_breaker {
                    rec.consecutive_client_failures = 0;
                    rec.circuit_broken_reason = None;
                }
                rec.updated_at = now_secs;
                if let Err(e) = self.db.upsert_auto_wrap_policy(&rec) {
                    return ResponsePayload::Error(map_core_err(e));
                }
                if let Some(ref ikey) = clear_opt_out_instance_key {
                    let _ = self.db.delete_auto_wrap_decision(ikey);
                }
                self.seq = self.seq.saturating_add(1);
                self.rebuild_dto_snapshot();
                let _ = self
                    .event_tx
                    .send(DaemonEvent::SnapshotUpdated { seq: self.seq });
                let summary =
                    build_auto_wrap_summary_dto(&self.db, &boot_uuid, uptime_secs, now_secs);
                ResponsePayload::Ok(
                    serde_json::to_value(summary).unwrap_or(serde_json::Value::Null),
                )
            }
            Command::PauseAutoWrap24h { client, resume, .. } => {
                let now_secs = now_epoch_secs();
                let boot_uuid = read_boot_session_uuid().unwrap_or_default();
                let uptime_secs = clock_uptime_raw_secs();
                if let Some(c_str) = client {
                    let Some(cid) = resolve_client_id(c_str) else {
                        return ResponsePayload::Error(ApiError::new(
                            ErrorCode::ErrNotFound,
                            format!("unknown client '{c_str}'"),
                        ));
                    };
                    let mut rec = self.db.get_auto_wrap_policy(cid).ok().flatten().unwrap_or(
                        AutoWrapPolicyRecord {
                            client: cid,
                            enabled: false,
                            pause_boot_uuid: None,
                            paused_until_uptime_secs: None,
                            pause_set_wall_unix: None,
                            paused_until_wall_unix: None,
                            consecutive_client_failures: 0,
                            circuit_broken_reason: None,
                            updated_at: now_secs,
                        },
                    );
                    if *resume {
                        rec.pause_boot_uuid = None;
                        rec.paused_until_uptime_secs = None;
                        rec.pause_set_wall_unix = None;
                        rec.paused_until_wall_unix = None;
                    } else {
                        rec.pause_boot_uuid = Some(boot_uuid.clone());
                        rec.paused_until_uptime_secs = Some(uptime_secs.saturating_add(86_400));
                        rec.pause_set_wall_unix = Some(now_secs);
                        rec.paused_until_wall_unix = Some(now_secs.saturating_add(86_400));
                    }
                    rec.updated_at = now_secs;
                    if let Err(e) = self.db.upsert_auto_wrap_policy(&rec) {
                        return ResponsePayload::Error(map_core_err(e));
                    }
                } else if *resume {
                    if let Err(e) = self.db.delete_daemon_meta("auto_wrap_global_pause") {
                        return ResponsePayload::Error(map_core_err(e));
                    }
                } else {
                    let meta = AutoWrapGlobalPauseMeta {
                        paused_until_boot_uuid: Some(boot_uuid.clone()),
                        paused_until_uptime_secs: Some(uptime_secs.saturating_add(86_400)),
                        paused_until_wall_unix: Some(now_secs.saturating_add(86_400)),
                    };
                    let raw = serde_json::to_string(&meta).unwrap_or_else(|_| "{}".to_string());
                    if let Err(e) =
                        self.db
                            .set_daemon_meta("auto_wrap_global_pause", &raw, now_secs)
                    {
                        return ResponsePayload::Error(map_core_err(e));
                    }
                }
                self.seq = self.seq.saturating_add(1);
                self.rebuild_dto_snapshot();
                let _ = self
                    .event_tx
                    .send(DaemonEvent::SnapshotUpdated { seq: self.seq });
                let summary =
                    build_auto_wrap_summary_dto(&self.db, &boot_uuid, uptime_secs, now_secs);
                ResponsePayload::Ok(
                    serde_json::to_value(summary).unwrap_or(serde_json::Value::Null),
                )
            }
            Command::ResolveReviewItem {
                instance_key,
                approve,
                expected_config_hmac,
                ..
            } => {
                let item = match self.db.get_review_queue_item(instance_key) {
                    Ok(Some(item)) => item,
                    Ok(None) => {
                        return ResponsePayload::Error(ApiError::new(
                            ErrorCode::ErrNotFound,
                            format!("review queue item '{instance_key}' not found"),
                        ));
                    }
                    Err(e) => return ResponsePayload::Error(map_core_err(e)),
                };
                if item.kind == "tool_drift" {
                    return ResponsePayload::Error(ApiError::new(
                        ErrorCode::ErrInternal,
                        "unexpected command routing",
                    ));
                }

                if *approve {
                    return ResponsePayload::Error(ApiError::new(
                        ErrorCode::ErrInternal,
                        "unexpected command routing",
                    ));
                }
                if &item.config_hmac != expected_config_hmac {
                    return ResponsePayload::Error(ApiError::new(
                        ErrorCode::ErrConfigDrift,
                        "expected_config_hmac mismatch for review queue item",
                    ));
                }
                let now_secs = now_epoch_secs();
                if let Err(e) = self.db.upsert_auto_wrap_decision(&AutoWrapDecisionRecord {
                    instance_key: item.instance_key.clone(),
                    client: item.client,
                    server_name: item.server_name.clone(),
                    decision: "rejected".to_string(),
                    config_hmac: item.config_hmac.clone(),
                    hmac_epoch: item.hmac_epoch,
                    binary_sha256: None,
                    approved_arg_hashes_json: None,
                    consecutive_failures: 0,
                    next_retry_boot_uuid: None,
                    next_retry_uptime_secs: None,
                    updated_at: now_secs,
                }) {
                    return ResponsePayload::Error(map_core_err(e));
                }
                let _ = self
                    .db
                    .delete_review_queue_item_by_kind(instance_key, "auto_wrap");
                self.seq = self.seq.saturating_add(1);
                self.rebuild_dto_snapshot();
                let _ = self
                    .event_tx
                    .send(DaemonEvent::SnapshotUpdated { seq: self.seq });
                ResponsePayload::Ok(json!({
                    "resolved": true,
                    "approved": false,
                    "instance_key": instance_key,
                    "client": item.client.slug(),
                    "server": item.server_name,
                }))
            }
            Command::ReResolveWrappedBinary {
                client,
                server_name,
                ..
            } => {
                let Some(cid) = resolve_client_id(client) else {
                    return ResponsePayload::Error(ApiError::new(
                        ErrorCode::ErrNotFound,
                        format!("unknown client '{client}'"),
                    ));
                };
                let rec = match self
                    .db
                    .get_wrapped_server_by_client_server(cid, server_name)
                {
                    Ok(Some(r)) => r,
                    Ok(None) => {
                        return ResponsePayload::Error(ApiError::new(
                            ErrorCode::ErrNotWrapped,
                            format!("server '{server_name}' on {} is not wrapped", cid.slug()),
                        ));
                    }
                    Err(e) => return ResponsePayload::Error(map_core_err(e)),
                };
                let cmd_opt = serde_json::from_str::<Option<String>>(&rec.original_command_json)
                    .ok()
                    .flatten()
                    .or_else(|| {
                        (!rec.original_command_json.is_empty())
                            .then_some(rec.original_command_json.clone())
                    });
                let Some(cmd) = cmd_opt else {
                    return ResponsePayload::Error(ApiError::new(
                        ErrorCode::ErrInvalidJson,
                        "wrapped server missing original command",
                    ));
                };
                let args: Vec<String> =
                    serde_json::from_str(&rec.original_args_json).unwrap_or_default();
                let env_pairs =
                    parse_original_env_json_pairs(rec.original_env_json.expose_secret())
                        .unwrap_or_default();
                let resolved = match resolve_executable_and_interpreter(
                    &cmd,
                    &self.cached_path_snapshot.entries,
                ) {
                    Ok(r) => r,
                    Err(e) => {
                        return ResponsePayload::Error(ApiError::new(
                            ErrorCode::ErrNotFound,
                            format!("failed resolving binary '{cmd}': {e}"),
                        ));
                    }
                };
                let cfg_hmac = self
                    .hmac_key
                    .hmac_config(
                        rec.client.slug(),
                        &rec.server_name,
                        Some(cmd.as_str()),
                        &args,
                        &env_pairs,
                        None,
                    )
                    .unwrap_or_default();
                let arg_hashes_json = compute_approved_arg_hashes_json(&args);
                if let Err(e) = self.db.update_wrapped_binary_metadata(
                    &rec.server_id,
                    Some(resolved.resolved_canonical_path.as_str()),
                    resolved.resolved_interpreter_path.as_deref(),
                    Some(resolved.binary_dev as i64),
                    Some(resolved.binary_ino as i64),
                    Some(resolved.binary_size as i64),
                    Some(resolved.binary_mtime_ns),
                    Some(resolved.binary_sha256.as_str()),
                    Some(arg_hashes_json.as_str()),
                    Some(cfg_hmac.as_str()),
                    Some(self.hmac_epoch),
                ) {
                    return ResponsePayload::Error(map_core_err(e));
                }
                if let Some(ref sup) = self.broker_supervisor {
                    sup.trigger_invalidate(rec.server_id.clone(), rec.wrapped_config_version);
                }
                self.binary_health_cache
                    .retain(|(sid, _, _), _| sid != &rec.server_id);
                self.clear_lineage_path_cache();
                self.seq = self.seq.saturating_add(1);
                self.rebuild_dto_snapshot();
                let _ = self
                    .event_tx
                    .send(DaemonEvent::SnapshotUpdated { seq: self.seq });
                ResponsePayload::Ok(json!({
                    "re_resolved": true,
                    "server_id": rec.server_id,
                    "resolved_command_path": resolved.resolved_canonical_path,
                    "resolved_interpreter_path": resolved.resolved_interpreter_path,
                    "binary_sha256": resolved.binary_sha256,
                    "binary_health": "ok",
                }))
            }
            Command::SetServerAutoSleepEligible {
                client,
                server_name,
                eligible,
                ..
            } => {
                let Some(cid) = resolve_client_id(client) else {
                    return ResponsePayload::Error(ApiError::new(
                        ErrorCode::ErrNotFound,
                        format!("unknown client '{client}'"),
                    ));
                };
                let rec = match self
                    .db
                    .get_wrapped_server_by_client_server(cid, server_name)
                {
                    Ok(Some(r)) => r,
                    Ok(None) => {
                        return ResponsePayload::Error(ApiError::new(
                            ErrorCode::ErrNotWrapped,
                            format!("server '{server_name}' on {} is not wrapped", cid.slug()),
                        ));
                    }
                    Err(e) => return ResponsePayload::Error(map_core_err(e)),
                };
                if let Err(e) = self
                    .db
                    .set_wrapped_auto_sleep_eligible(&rec.server_id, Some(*eligible))
                {
                    return ResponsePayload::Error(map_core_err(e));
                }
                if let Some(ref sup) = self.broker_supervisor {
                    sup.trigger_invalidate(rec.server_id.clone(), rec.wrapped_config_version);
                }
                self.binary_health_cache
                    .retain(|(sid, _, _), _| sid != &rec.server_id);
                self.clear_lineage_path_cache();
                self.seq = self.seq.saturating_add(1);
                self.rebuild_dto_snapshot();
                let _ = self
                    .event_tx
                    .send(DaemonEvent::SnapshotUpdated { seq: self.seq });
                ResponsePayload::Ok(json!({
                    "updated": true,
                    "server_id": rec.server_id,
                    "auto_sleep_eligible": eligible,
                }))
            }
            Command::RefreshPathSnapshot {
                confirm_entries: Some(raw_entries),
                ..
            } => {
                let euid = unsafe { libc::geteuid() };
                let validated = validate_path_entries(raw_entries, euid);
                let now_secs = now_epoch_secs();
                let joined = validated.join(":");
                let sha = hex::encode(Sha256::digest(joined.as_bytes()));
                let dto = PathSnapshotDto {
                    entries: validated,
                    source: "user_confirmed".to_string(),
                    captured_at: now_secs,
                    path_sha256: sha,
                };
                if let Err(e) = persist_path_snapshot(&self.db, &dto, now_secs) {
                    return ResponsePayload::Error(map_core_err(e));
                }
                self.cached_path_snapshot = dto.clone();
                self.binary_health_cache.clear();
                self.clear_lineage_path_cache();
                if let Some(ref sup) = self.broker_supervisor {
                    let sup_c = sup.clone();
                    let path_env = dto.entries.join(":");
                    tokio::spawn(async move {
                        let _ = sup_c
                            .send_control(BrokerControlCommand::UpdatePathSnapshot { path_env })
                            .await;
                    });
                }
                self.seq = self.seq.saturating_add(1);
                self.rebuild_dto_snapshot();
                let _ = self
                    .event_tx
                    .send(DaemonEvent::SnapshotUpdated { seq: self.seq });
                ResponsePayload::Ok(serde_json::to_value(&dto).unwrap_or(serde_json::Value::Null))
            }
            Command::RefreshPathSnapshot {
                probe_shell: false,
                confirm_entries: None,
                ..
            } => {
                let snap = build_deterministic_macos_path(&self.config.home);
                let dto = path_snapshot_to_dto(&snap);
                let now_secs = now_epoch_secs();
                if let Err(e) = persist_path_snapshot(&self.db, &dto, now_secs) {
                    return ResponsePayload::Error(map_core_err(e));
                }
                self.cached_path_snapshot = dto.clone();
                self.binary_health_cache.clear();
                self.clear_lineage_path_cache();
                if let Some(ref sup) = self.broker_supervisor {
                    let sup_c = sup.clone();
                    let path_env = dto.entries.join(":");
                    tokio::spawn(async move {
                        let _ = sup_c
                            .send_control(BrokerControlCommand::UpdatePathSnapshot { path_env })
                            .await;
                    });
                }
                self.seq = self.seq.saturating_add(1);
                self.rebuild_dto_snapshot();
                let _ = self
                    .event_tx
                    .send(DaemonEvent::SnapshotUpdated { seq: self.seq });
                ResponsePayload::Ok(serde_json::to_value(&dto).unwrap_or(serde_json::Value::Null))
            }
            Command::ReconcileLegacyIdempotency {
                key,
                expected_state_hash,
            } => {
                if self.ports_manager.is_port_kill_key_active(key) {
                    return ResponsePayload::Error(ApiError::new(
                        ErrorCode::ErrTxInProgress,
                        format!("port-kill transaction '{key}' is currently active and cannot be reconciled"),
                    ));
                }
                if let Some(exp_hash) = expected_state_hash {
                    match compute_canonical_logical_db_sha256(self.db.conn()) {
                        Ok(live_hash) if &live_hash == exp_hash => {}
                        Ok(live_hash) => {
                            return ResponsePayload::Error(ApiError::new(
                                ErrorCode::ErrConfigConflict,
                                format!(
                                    "state hash mismatch during reconcile: expected {exp_hash}, got {live_hash}"
                                ),
                            ));
                        }
                        Err(e) => return ResponsePayload::Error(map_core_err(e)),
                    }
                }
                let now_secs = now_epoch_secs();
                match self.db.reconcile_idempotency_key(key, true, now_secs) {
                    Ok(true) => ResponsePayload::Ok(json!({
                        "reconciled": true,
                        "key": key,
                    })),
                    Ok(false) => ResponsePayload::Error(ApiError::new(
                        ErrorCode::ErrNotFound,
                        format!("pending legacy/expired idempotency key '{key}' not found"),
                    )),
                    Err(e) => ResponsePayload::Error(map_core_err(e)),
                }
            }
            Command::UndoAuditEntry {
                tx_id,
                expected_sha256,
                dry_run: true,
            } => {
                let Some(entry) =
                    find_audit_entry_by_tx_id(&self.paths.audit_dir, &self.audit, tx_id)
                else {
                    return ResponsePayload::Error(ApiError::new(
                        ErrorCode::ErrNotFound,
                        format!("audit tx_id '{tx_id}' not found"),
                    ));
                };
                if !matches!(
                    entry.action,
                    AuditAction::McpDisable | AuditAction::McpEnable
                ) || is_auto_pin_audit_outcome(&entry.outcome)
                {
                    return ResponsePayload::Error(ApiError::new(
                        ErrorCode::ErrUnsupportedCommand,
                        "only mcp_disable and mcp_enable audit entries support entry-level undo",
                    ));
                }
                let (Some(cid), Some(srv)) = (entry.client, entry.server_name.as_deref()) else {
                    return ResponsePayload::Error(ApiError::new(
                        ErrorCode::ErrNotFound,
                        "audit entry missing client/server",
                    ));
                };
                let (can_undo, stored_sha) = check_audit_entry_can_undo(&self.config.home, &entry);
                let req_sha = expected_sha256.clone().or(stored_sha);
                let cfg_path = cid.default_config_path(&self.config.home);
                let live_matches = match &req_sha {
                    Some(exp) => compute_file_sha256(&cfg_path).is_ok_and(|live| &live == exp),
                    None => can_undo,
                };
                if expected_sha256.is_some() && !live_matches {
                    return ResponsePayload::Error(ApiError::new(
                        ErrorCode::ErrConfigConflict,
                        format!("cannot undo '{tx_id}': live config hash mismatch"),
                    ));
                }
                ResponsePayload::Ok(json!({
                    "dry_run": true,
                    "tx_id": tx_id,
                    "can_undo": live_matches,
                    "client": cid.slug(),
                    "server": srv,
                    "target_enabled": entry.action == AuditAction::McpDisable,
                    "expected_sha256": req_sha,
                }))
            }
            Command::ListServerTools { server_id } => self.handle_list_server_tools(server_id),
            Command::GetToolCallStats { server_id, limit } => {
                self.handle_get_tool_call_stats(server_id.as_deref(), *limit)
            }
            Command::BindKeychainEnv {
                client,
                server_name,
                env_key,
                keychain_ref,
                dry_run: true,
            } => self.handle_bind_keychain_env_dry_run(
                client,
                server_name,
                env_key,
                keychain_ref,
                peer,
            ),
            Command::SubscribeEvents
            | Command::ForegroundHeartbeat { .. }
            | Command::SetMcp { dry_run: false, .. }
            | Command::ApplyProfile { dry_run: false, .. }
            | Command::WrapMcp { dry_run: false, .. }
            | Command::UnwrapMcp { dry_run: false, .. }
            | Command::UnwrapAll { dry_run: false }
            | Command::WrapAllSafe { dry_run: false, .. }
            | Command::SyncServerToClients { dry_run: false, .. }
            | Command::UnsyncServer { dry_run: false, .. }
            | Command::SetServerToolPolicy { .. }
            | Command::SetToolPinStrictBlock { .. }
            | Command::BindKeychainEnv { dry_run: false, .. }
            | Command::BreakServerLock { .. }
            | Command::RefreshPathSnapshot {
                probe_shell: true,
                confirm_entries: None,
                ..
            }
            | Command::UndoAuditEntry { dry_run: false, .. }
            | Command::ProxyList
            | Command::ProxyWake { .. }
            | Command::ProxySleep { .. }
            | Command::ProxyRefresh { .. }
            | Command::ProxySleepAll
            | Command::ProbeRemoteMcp { .. }
            | Command::UpdateLazyProxyConfig {
                kill_switch: true, ..
            }
            | Command::ListDevPorts { .. }
            | Command::PrepareKillPort { .. }
            | Command::KillPort { .. } => ResponsePayload::Error(ApiError::new(
                ErrorCode::ErrInternal,
                "unexpected command routing",
            )),
        }
    }

    fn build_server_tools_response_payload(
        &self,
        server_id: &str,
        broker_applied: Option<bool>,
    ) -> ResponsePayload {
        let parts = load_raw_manifest_parts(&self.paths, &self.db, server_id);
        let mode = self
            .db
            .get_tool_policy_mode(server_id)
            .ok()
            .flatten()
            .filter(|m| matches!(m.as_str(), "denylist" | "allowlist"))
            .unwrap_or_else(|| "denylist".to_string());
        let policies: HashMap<String, bool> = self
            .db
            .list_tool_policies(server_id)
            .unwrap_or_default()
            .into_iter()
            .map(|p| (p.tool_name, p.enabled))
            .collect();
        let pin = self.db.get_tool_pin(server_id).ok().flatten();
        let strict_block = pin.as_ref().is_some_and(|p| p.strict_block);
        let drift_state = pin
            .as_ref()
            .map(|p| p.drift_state.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "clean".to_string());
        let approved_hashes: BTreeMap<String, String> = pin
            .as_ref()
            .and_then(|p| serde_json::from_str(&p.per_tool_hashes_json).ok())
            .unwrap_or_default();

        let since_ms = now_unix_ms().saturating_sub(86_400_000);
        let mut per_tool_calls: HashMap<String, (u32, Option<u64>)> = self
            .db
            .query_per_tool_call_counts(server_id, since_ms)
            .unwrap_or_default()
            .into_iter()
            .map(|(name, cnt, last)| (name, (cnt, last)))
            .collect();
        for item in &self.pending_activity_flush {
            if item.server_id == server_id && item.ts_unix_ms >= since_ms {
                let entry = per_tool_calls
                    .entry(item.tool_name.clone())
                    .or_insert((0, None));
                entry.0 = entry.0.saturating_add(1);
                entry.1 = Some(
                    entry
                        .1
                        .map_or(item.ts_unix_ms, |prev| prev.max(item.ts_unix_ms)),
                );
            }
        }

        let Some(parts) = parts else {
            let empty_dto = ServerToolsResponseDto {
                server_id: server_id.to_string(),
                mode,
                strict_block,
                drift_state,
                raw_tokens: 0,
                enabled_tokens: 0,
                saved_tokens: 0,
                token_grade: "A".to_string(),
                tools: Vec::new(),
                broker_applied,
            };
            return ResponsePayload::Ok(
                serde_json::to_value(empty_dto).unwrap_or(serde_json::Value::Null),
            );
        };

        let enabled_mask = compute_tool_enabled_mask(&parts.tools, &mode, &policies);
        let breakdown = estimate_manifest_tokens(
            &parts.tools,
            Some(&enabled_mask),
            parts.instructions.as_deref(),
            &parts.prompts,
            &parts.resources,
        );
        let poison_map = scan_tools_poisoning(&parts.tools);

        const SERVER_TOOLS_MAX_SERIALIZED_BYTES: usize = 768 * 1024;
        // Include ALL tools that fit in the 768 KiB IPC frame budget (never silently dropping
        // tools at an arbitrary 512-item cliff). Progressively shorten/omit descriptions first
        // so the full catalog stays selectable in CLI and macOS policy sheets.
        let mut tools = Vec::with_capacity(parts.tools.len());
        for (idx, tool) in parts.tools.iter().enumerate() {
            let name = tool
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let raw_description = tool
                .get("description")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let description =
                sanitize_tool_description_display(raw_description, MAX_TOOL_DESCRIPTION_CHARS);
            let estimated_tokens = breakdown
                .per_tool_tokens
                .get(idx)
                .map(|(_, t)| *t)
                .unwrap_or(0);
            let enabled = enabled_mask.get(idx).copied().unwrap_or(true);
            let pin_status = if pin.is_some() {
                match approved_hashes.get(&name) {
                    None => "added".to_string(),
                    Some(prev_hash) => match compute_tool_definition_hash(tool) {
                        Ok(curr_hash) if &curr_hash == prev_hash => "pinned".to_string(),
                        Ok(_) => "modified".to_string(),
                        Err(_) => "modified".to_string(),
                    },
                }
            } else {
                "clean".to_string()
            };
            let risk_flags = poison_map.get(&name).cloned().unwrap_or_default();
            let activity_key = canonical_activity_tool_key(&name);
            let (calls_24h, last_called_unix_ms) = per_tool_calls
                .get(&activity_key)
                .copied()
                .unwrap_or((0, None));
            tools.push(ServerToolInfoDto {
                name,
                description,
                estimated_tokens,
                enabled,
                pin_status,
                risk_flags,
                calls_24h,
                last_called_unix_ms,
            });
        }

        let mut dto = ServerToolsResponseDto {
            server_id: server_id.to_string(),
            mode,
            strict_block,
            drift_state,
            raw_tokens: breakdown.raw_tokens,
            enabled_tokens: breakdown.enabled_tokens,
            saved_tokens: breakdown.saved_tokens,
            token_grade: breakdown.server_grade.to_string(),
            tools,
            broker_applied,
        };

        let envelope_len_for_dto = |candidate: &ServerToolsResponseDto| {
            serde_json::to_value(candidate)
                .map(response_ok_envelope_len)
                .unwrap_or(usize::MAX)
        };

        // Compact descriptions when above the 768 KiB soft budget so typical responses stay lean.
        if envelope_len_for_dto(&dto) > SERVER_TOOLS_MAX_SERIALIZED_BYTES {
            for t in &mut dto.tools {
                if t.description.chars().count() > 80 {
                    t.description = sanitize_tool_description_display(&t.description, 80);
                }
            }
        }
        if envelope_len_for_dto(&dto) > SERVER_TOOLS_MAX_SERIALIZED_BYTES {
            for t in &mut dto.tools {
                t.description.clear();
            }
        }

        // Check actual serialized ResponseEnvelope against the real 1 MiB IPC frame limit
        // BEFORE truncating, so any description-free catalog fitting within MAX_FRAME_SIZE
        // returns every single tool intact.
        let full_val = serde_json::to_value(&dto).unwrap_or(serde_json::Value::Null);
        if response_ok_envelope_len(full_val.clone()) <= MAX_FRAME_SIZE {
            return ResponsePayload::Ok(full_val);
        }

        // Bounded retrieval fallback when even the description-free catalog exceeds MAX_FRAME_SIZE:
        // binary-search the largest prefix whose full serialized ResponseEnvelope fits in 1 MiB.
        let total_tools = parts.tools.len();
        let make_truncated_val = |count: usize| {
            let mut val = json!({
                "server_id": dto.server_id,
                "mode": dto.mode,
                "strict_block": dto.strict_block,
                "drift_state": dto.drift_state,
                "raw_tokens": dto.raw_tokens,
                "enabled_tokens": dto.enabled_tokens,
                "saved_tokens": dto.saved_tokens,
                "token_grade": dto.token_grade,
                "total_tools": total_tools,
                "returned_tools": count,
                "tools_truncated": true,
                "tools": &dto.tools[..count],
            });
            if let Some(applied) = dto.broker_applied {
                if let Some(obj) = val.as_object_mut() {
                    obj.insert("broker_applied".to_string(), json!(applied));
                }
            }
            val
        };
        let mut lo = 0usize;
        let mut hi = dto.tools.len();
        while lo < hi {
            let mid = lo + (hi - lo).div_ceil(2);
            if response_ok_envelope_len(make_truncated_val(mid)) <= MAX_FRAME_SIZE {
                lo = mid;
            } else {
                hi = mid - 1;
            }
        }
        ResponsePayload::Ok(make_truncated_val(lo))
    }

    fn build_server_tools_policy_reply(
        &self,
        server_id: &str,
        broker_applied: bool,
    ) -> ResponsePayload {
        self.build_server_tools_response_payload(server_id, Some(broker_applied))
    }

    fn handle_list_server_tools(&self, raw_server_id: &str) -> ResponsePayload {
        let resolved_id = match resolve_wrapped_server_id(&self.db, raw_server_id) {
            Ok(id) => id,
            Err(err) => {
                let trimmed = raw_server_id.trim();
                if !trimmed.is_empty()
                    && load_raw_manifest_parts(&self.paths, &self.db, trimmed).is_some()
                {
                    trimmed.to_string()
                } else {
                    return ResponsePayload::Error(err);
                }
            }
        };
        self.build_server_tools_response_payload(&resolved_id, None)
    }

    #[allow(clippy::too_many_arguments)]
    fn finalize_tool_drift_review_queue_delete(
        &mut self,
        instance_key: &str,
        server_id: &str,
        approve: bool,
        expected_config_hmac: &str,
        expected_rowid: i64,
        client_slug: &str,
        server_name: &str,
        broker_applied: bool,
    ) -> ResponsePayload {
        let deleted = match self.db.delete_review_queue_item_by_kind_hmac_and_rowid(
            instance_key,
            "tool_drift",
            expected_config_hmac,
            expected_rowid,
        ) {
            Ok(d) => d,
            Err(e) => {
                self.manifest_metrics_cache.clear();
                self.seq = self.seq.saturating_add(1);
                self.rebuild_dto_snapshot();
                let _ = self
                    .event_tx
                    .send(DaemonEvent::SnapshotUpdated { seq: self.seq });
                return ResponsePayload::Error(
                    ApiError::new(
                        ErrorCode::ErrBusy,
                        format!(
                            "tool drift decision saved in tool_pins (broker_applied={broker_applied}), but failed clearing review_queue item '{instance_key}': {e}"
                        ),
                    )
                    .with_hint(
                        "Tool pin state was persisted; retry ResolveReviewItem to finalize review queue cleanup.",
                    ),
                );
            }
        };

        self.manifest_metrics_cache.clear();
        self.seq = self.seq.saturating_add(1);
        self.rebuild_dto_snapshot();
        let _ = self
            .event_tx
            .send(DaemonEvent::SnapshotUpdated { seq: self.seq });

        if !deleted {
            let current_drift_state = self
                .db
                .get_tool_pin(server_id)
                .ok()
                .flatten()
                .map(|p| p.drift_state)
                .unwrap_or_else(|| if approve { "clean" } else { "blocked" }.to_string());
            return ResponsePayload::Ok(json!({
                "resolved": false,
                "approved": approve,
                "kind": "tool_drift",
                "instance_key": instance_key,
                "server_id": server_id,
                "reviewed_sha256": expected_config_hmac,
                "superseded_by_newer_drift": true,
                "drift_state": current_drift_state,
                "broker_applied": broker_applied,
                "client": client_slug,
                "server": server_name,
            }));
        }

        if approve {
            ResponsePayload::Ok(json!({
                "resolved": true,
                "approved": true,
                "kind": "tool_drift",
                "instance_key": instance_key,
                "server_id": server_id,
                "reviewed_sha256": expected_config_hmac,
                "superseded_by_newer_drift": false,
                "drift_state": "clean",
                "broker_applied": broker_applied,
                "client": client_slug,
                "server": server_name,
            }))
        } else {
            ResponsePayload::Ok(json!({
                "resolved": true,
                "approved": false,
                "kind": "tool_drift",
                "instance_key": instance_key,
                "server_id": server_id,
                "reviewed_sha256": expected_config_hmac,
                "superseded_by_newer_drift": false,
                "drift_state": "blocked",
                "strict_block": true,
                "broker_applied": broker_applied,
                "client": client_slug,
                "server": server_name,
            }))
        }
    }

    fn finish_sync_mutation_reply(
        &self,
        req_id: Uuid,
        idem_key: &Option<String>,
        idem_binding: Option<&IdemBinding>,
        reply_tx: Option<oneshot::Sender<ActorReply>>,
        payload: ResponsePayload,
    ) {
        if let Some(ref key) = idem_key {
            self.finalize_v5_idempotency(key, idem_binding, &payload, now_epoch_secs());
        }
        if let Some(tx) = reply_tx {
            let _ = tx.send(ActorReply::Immediate(ResponseEnvelope {
                request_id: req_id,
                replayed: false,
                payload,
            }));
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn dispatch_governance_broker_reload(
        &mut self,
        req_id: Uuid,
        idem_key: Option<String>,
        idem_binding: Option<IdemBinding>,
        reply_tx: Option<oneshot::Sender<ActorReply>>,
        sup: BrokerSupervisorHandle,
        cmd: BrokerControlCommand,
        kind: GovernanceReloadKind,
    ) {
        let coalesce_tx = self.prepare_coalesce_tx(&idem_key);
        let internal_tx = self.internal_tx.clone();
        tokio::spawn(async move {
            let broker_result = match sup.send_control(cmd).await {
                Ok(BrokerControlReply::Ack { config_version }) => Ok(config_version),
                Ok(BrokerControlReply::Error(err)) => Err(err.message),
                Ok(_) => Err("unexpected broker control reply".to_string()),
                Err(err) => Err(err.message),
            };
            let _ = internal_tx.send(InternalMsg::GovernanceReloadFinished {
                idempotency_key: idem_key,
                idem_binding,
                request_id: req_id,
                reply_tx,
                coalesce_tx,
                kind,
                broker_result,
            });
        });
    }

    fn start_async_resolve_tool_drift_review_item(
        &mut self,
        ctrl: ControlEnvelope,
        instance_key: String,
        approve: bool,
        expected_config_hmac: String,
        idem_binding: Option<IdemBinding>,
    ) {
        let req_id = ctrl.request.request_id;
        let idem_key = ctrl.request.idempotency_key.clone();
        let reply_tx = ctrl.reply_tx;

        let key_recovery = idem_key
            .as_deref()
            .and_then(|k| self.drift_review_recovery_by_key.get(k))
            .filter(|d| {
                d.instance_key == instance_key
                    && d.approve == approve
                    && d.expected_config_hmac == expected_config_hmac
            })
            .cloned();

        let (item, expected_rowid) = match self.db.get_review_queue_item_with_rowid(&instance_key) {
            Ok(Some(pair)) => pair,
            Ok(None) => {
                if let Some(saved) = key_recovery {
                    self.clear_pending_drift_review_decision(
                        &saved.instance_key,
                        saved.expected_rowid,
                        idem_key.as_deref(),
                    );
                    let current_pin = self.db.get_tool_pin(&saved.server_id).ok().flatten();
                    let current_drift_state = current_pin
                        .as_ref()
                        .map(|p| p.drift_state.clone())
                        .unwrap_or_else(|| if approve { "clean" } else { "blocked" }.to_string());
                    let current_strict_block = current_pin
                        .as_ref()
                        .map(|p| p.strict_block)
                        .unwrap_or(!approve);
                    self.finish_sync_mutation_reply(
                        req_id,
                        &idem_key,
                        idem_binding.as_ref(),
                        reply_tx,
                        ResponsePayload::Ok(json!({
                            "resolved": false,
                            "approved": approve,
                            "kind": "tool_drift",
                            "instance_key": saved.instance_key,
                            "server_id": saved.server_id,
                            "reviewed_sha256": expected_config_hmac,
                            "superseded": true,
                            "superseded_by_newer_drift": true,
                            "drift_state": current_drift_state,
                            "strict_block": current_strict_block,
                            "broker_applied": false,
                            "client": saved.client_slug,
                            "server": saved.server_name,
                        })),
                    );
                    return;
                }
                self.finish_sync_mutation_reply(
                    req_id,
                    &idem_key,
                    idem_binding.as_ref(),
                    reply_tx,
                    ResponsePayload::Error(ApiError::new(
                        ErrorCode::ErrNotFound,
                        format!("review queue item '{instance_key}' not found"),
                    )),
                );
                return;
            }
            Err(e) => {
                self.finish_sync_mutation_reply(
                    req_id,
                    &idem_key,
                    idem_binding.as_ref(),
                    reply_tx,
                    ResponsePayload::Error(map_core_err(e)),
                );
                return;
            }
        };

        // Require IPC minor >= 5 for approving tool_drift items so legacy v2.4 UIs
        // that ignore `kind`/`drift_detail` cannot blindly approve tool changes.
        // Rejection (`approve == false`) remains available to older clients.
        if approve && u32::from(ctrl.peer.negotiated_minor) < TOOL_DRIFT_APPROVAL_MIN_IPC_MINOR {
            self.finish_sync_mutation_reply(
                req_id,
                &idem_key,
                idem_binding.as_ref(),
                reply_tx,
                ResponsePayload::Error(
                    ApiError::new(
                        ErrorCode::ErrUnsupportedVersion,
                        format!(
                            "approving tool_drift review items requires IPC minor >= {} (peer negotiated {})",
                            TOOL_DRIFT_APPROVAL_MIN_IPC_MINOR, ctrl.peer.negotiated_minor
                        ),
                    )
                    .with_hint(
                        "Upgrade MCP Pulse UI/CLI to v2.5.0+ to review changed tool definitions before approving, or reject/block the item.",
                    ),
                ),
            );
            return;
        }

        let server_id = item
            .drift_detail_json
            .as_deref()
            .and_then(|s| serde_json::from_str::<ToolDriftDetailDto>(s).ok())
            .map(|d| d.server_id)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                instance_key
                    .strip_prefix("drift:")
                    .unwrap_or(instance_key.as_str())
                    .to_string()
            });
        if self.in_flight_tool_pin_reloads.contains(&server_id) {
            self.finish_sync_mutation_reply(
                req_id,
                &idem_key,
                idem_binding.as_ref(),
                reply_tx,
                ResponsePayload::Error(
                    ApiError::new(
                        ErrorCode::ErrBusy,
                        format!(
                            "a tool pin reload is already in flight for server '{server_id}'; retry shortly"
                        ),
                    )
                    .with_hint("Wait for the active broker pin reload to settle before submitting another drift decision."),
                ),
            );
            return;
        }
        let existing_pin = match self.db.get_tool_pin(&server_id) {
            Ok(p) => p,
            Err(e) => {
                self.finish_sync_mutation_reply(
                    req_id,
                    &idem_key,
                    idem_binding.as_ref(),
                    reply_tx,
                    ResponsePayload::Error(map_core_err(e)),
                );
                return;
            }
        };

        // Recovery path for a previously-saved drift decision whose broker ReloadToolPins failed:
        // verify the retained pin revision BEFORE mutating anything. If another caller changed the
        // pin (e.g. disabled strict_block while observed_tools_sha256 stayed identical) or a newer
        // review row replaced it, report superseded WITHOUT rewriting the old pin.
        let pending_recovery = key_recovery.or_else(|| {
            self.pending_drift_review_decisions
                .get(&instance_key)
                .filter(|d| {
                    d.expected_rowid == expected_rowid
                        && d.approve == approve
                        && d.expected_config_hmac == expected_config_hmac
                })
                .cloned()
        });
        if let Some(saved) = pending_recovery {
            let row_superseded =
                item.config_hmac != expected_config_hmac || expected_rowid != saved.expected_rowid;
            let pin_superseded = saved.saved_pin_updated_at.is_some_and(|saved_rev| {
                existing_pin
                    .as_ref()
                    .is_none_or(|p| p.updated_at.max(0) as u64 != saved_rev)
            });
            if row_superseded || pin_superseded {
                self.clear_pending_drift_review_decision(
                    &saved.instance_key,
                    saved.expected_rowid,
                    idem_key.as_deref(),
                );
                let current_drift_state = existing_pin
                    .as_ref()
                    .map(|p| p.drift_state.clone())
                    .unwrap_or_else(|| if approve { "clean" } else { "blocked" }.to_string());
                let current_strict_block = existing_pin
                    .as_ref()
                    .map(|p| p.strict_block)
                    .unwrap_or(!approve);
                self.finish_sync_mutation_reply(
                    req_id,
                    &idem_key,
                    idem_binding.as_ref(),
                    reply_tx,
                    ResponsePayload::Ok(json!({
                        "resolved": false,
                        "approved": approve,
                        "kind": "tool_drift",
                        "instance_key": instance_key,
                        "server_id": server_id,
                        "reviewed_sha256": expected_config_hmac,
                        "superseded": true,
                        "superseded_by_newer_drift": row_superseded,
                        "drift_state": current_drift_state,
                        "strict_block": current_strict_block,
                        "broker_applied": false,
                        "client": item.client.slug(),
                        "server": item.server_name,
                    })),
                );
                return;
            }

            // Retained pin revision is still current: confirm broker reload and finalize WITHOUT
            // rewriting `tool_pins`.
            if self.broker_alive {
                if let Some(sup) = self.broker_supervisor.clone() {
                    self.in_flight_tool_pin_reloads.insert(server_id.clone());
                    self.dispatch_governance_broker_reload(
                        req_id,
                        idem_key,
                        idem_binding,
                        reply_tx,
                        sup,
                        BrokerControlCommand::ReloadToolPins {
                            server_id: server_id.clone(),
                        },
                        GovernanceReloadKind::ToolDriftReview {
                            instance_key,
                            server_id,
                            approve,
                            expected_config_hmac,
                            expected_rowid,
                            expected_pin_updated_at: saved.saved_pin_updated_at,
                            client_slug: item.client.slug().to_string(),
                            server_name: item.server_name,
                        },
                    );
                    return;
                }
            }

            self.clear_pending_drift_review_decision(
                &saved.instance_key,
                saved.expected_rowid,
                idem_key.as_deref(),
            );
            let payload = self.finalize_tool_drift_review_queue_delete(
                &instance_key,
                &server_id,
                approve,
                &expected_config_hmac,
                expected_rowid,
                item.client.slug(),
                &item.server_name,
                false,
            );
            self.finish_sync_mutation_reply(
                req_id,
                &idem_key,
                idem_binding.as_ref(),
                reply_tx,
                payload,
            );
            return;
        }

        // Different decision on the same review row replaces any prior unconfirmed decision entry.
        self.pending_drift_review_decisions.remove(&instance_key);

        // Allow retry when a prior approval saved the pin as clean for the same hash
        // but connected-broker ReloadToolPins did not yet acknowledge.
        let pin_matches = existing_pin.as_ref().is_none_or(|p| {
            p.observed_tools_sha256.as_deref() == Some(expected_config_hmac.as_str())
                || (approve
                    && p.drift_state == "clean"
                    && p.approved_tools_sha256 == expected_config_hmac)
        });
        if item.config_hmac != expected_config_hmac || !pin_matches {
            self.finish_sync_mutation_reply(
                req_id,
                &idem_key,
                idem_binding.as_ref(),
                reply_tx,
                ResponsePayload::Error(ApiError::new(
                    ErrorCode::ErrCasMismatch,
                    "expected_config_hmac does not match current observed tool drift hash",
                )),
            );
            return;
        }

        let now_secs = now_epoch_secs();
        let has_wrapped = self
            .db
            .get_wrapped_server(&server_id)
            .ok()
            .flatten()
            .is_some();
        let mut expected_pin_updated_at: Option<u64> = None;

        if approve {
            let Some(per_tool_hashes_json) = load_manifest_matching_tools_sha256(
                &self.paths,
                &self.db,
                &server_id,
                &expected_config_hmac,
            ) else {
                self.finish_sync_mutation_reply(
                    req_id,
                    &idem_key,
                    idem_binding.as_ref(),
                    reply_tx,
                    ResponsePayload::Error(ApiError::new(
                        ErrorCode::ErrCasMismatch,
                        "cached manifest tools hash does not match expected_config_hmac; refresh manifest and retry",
                    )),
                );
                return;
            };
            if has_wrapped {
                let pin_updated_at = next_monotonic_pin_updated_at(existing_pin.as_ref(), now_secs);
                let updated_pin = ToolPinRecord {
                    server_id: server_id.clone(),
                    approved_tools_sha256: expected_config_hmac.clone(),
                    per_tool_hashes_json,
                    strict_block: existing_pin.as_ref().is_some_and(|p| p.strict_block),
                    drift_state: "clean".to_string(),
                    observed_tools_sha256: None,
                    observed_risk_flags_json: None,
                    pinned_at: existing_pin
                        .as_ref()
                        .map(|p| p.pinned_at)
                        .unwrap_or(now_secs),
                    updated_at: pin_updated_at,
                };
                if let Err(e) = self.db.upsert_tool_pin(&updated_pin) {
                    self.finish_sync_mutation_reply(
                        req_id,
                        &idem_key,
                        idem_binding.as_ref(),
                        reply_tx,
                        ResponsePayload::Error(map_core_err(e)),
                    );
                    return;
                }
                expected_pin_updated_at = Some(pin_updated_at.max(0) as u64);
            }
        } else if has_wrapped {
            let pin_updated_at = next_monotonic_pin_updated_at(existing_pin.as_ref(), now_secs);
            let updated_pin = ToolPinRecord {
                server_id: server_id.clone(),
                approved_tools_sha256: existing_pin
                    .as_ref()
                    .map(|p| p.approved_tools_sha256.clone())
                    .unwrap_or_default(),
                per_tool_hashes_json: existing_pin
                    .as_ref()
                    .map(|p| p.per_tool_hashes_json.clone())
                    .unwrap_or_else(|| "{}".to_string()),
                strict_block: true,
                drift_state: "blocked".to_string(),
                observed_tools_sha256: existing_pin
                    .as_ref()
                    .and_then(|p| p.observed_tools_sha256.clone())
                    .or_else(|| Some(expected_config_hmac.clone())),
                observed_risk_flags_json: existing_pin
                    .as_ref()
                    .and_then(|p| p.observed_risk_flags_json.clone()),
                pinned_at: existing_pin
                    .as_ref()
                    .map(|p| p.pinned_at)
                    .unwrap_or(now_secs),
                updated_at: pin_updated_at,
            };
            if let Err(e) = self.db.upsert_tool_pin(&updated_pin) {
                self.finish_sync_mutation_reply(
                    req_id,
                    &idem_key,
                    idem_binding.as_ref(),
                    reply_tx,
                    ResponsePayload::Error(map_core_err(e)),
                );
                return;
            }
            expected_pin_updated_at = Some(pin_updated_at.max(0) as u64);
        }

        self.manifest_metrics_cache.clear();
        if self.broker_alive {
            if let Some(sup) = self.broker_supervisor.clone() {
                let pending_rec = PendingDriftReviewDecision {
                    instance_key: instance_key.clone(),
                    expected_rowid,
                    server_id: server_id.clone(),
                    approve,
                    expected_config_hmac: expected_config_hmac.clone(),
                    saved_pin_updated_at: expected_pin_updated_at,
                    client_slug: item.client.slug().to_string(),
                    server_name: item.server_name.clone(),
                };
                self.pending_drift_review_decisions
                    .insert(instance_key.clone(), pending_rec.clone());
                if let Some(ref key) = idem_key {
                    if self.drift_review_recovery_by_key.len() >= MAX_DRIFT_REVIEW_RECOVERY_KEYS {
                        self.drift_review_recovery_by_key.clear();
                    }
                    self.drift_review_recovery_by_key
                        .insert(key.clone(), pending_rec);
                }
                self.in_flight_tool_pin_reloads.insert(server_id.clone());
                self.seq = self.seq.saturating_add(1);
                self.rebuild_dto_snapshot();
                let _ = self
                    .event_tx
                    .send(DaemonEvent::SnapshotUpdated { seq: self.seq });
                self.dispatch_governance_broker_reload(
                    req_id,
                    idem_key,
                    idem_binding,
                    reply_tx,
                    sup,
                    BrokerControlCommand::ReloadToolPins {
                        server_id: server_id.clone(),
                    },
                    GovernanceReloadKind::ToolDriftReview {
                        instance_key,
                        server_id,
                        approve,
                        expected_config_hmac,
                        expected_rowid,
                        expected_pin_updated_at,
                        client_slug: item.client.slug().to_string(),
                        server_name: item.server_name,
                    },
                );
                return;
            }
        }

        let payload = self.finalize_tool_drift_review_queue_delete(
            &instance_key,
            &server_id,
            approve,
            &expected_config_hmac,
            expected_rowid,
            item.client.slug(),
            &item.server_name,
            false,
        );
        self.finish_sync_mutation_reply(
            req_id,
            &idem_key,
            idem_binding.as_ref(),
            reply_tx,
            payload,
        );
    }

    fn start_async_set_server_tool_policy(
        &mut self,
        ctrl: ControlEnvelope,
        raw_server_id: String,
        mode: Option<String>,
        set_tools: Vec<ToolPolicyEntryDto>,
        reset: bool,
        idem_binding: Option<IdemBinding>,
    ) {
        let req_id = ctrl.request.request_id;
        let idem_key = ctrl.request.idempotency_key.clone();
        let reply_tx = ctrl.reply_tx;

        let resolved_id = match resolve_wrapped_server_id(&self.db, &raw_server_id) {
            Ok(id) => id,
            Err(err) => {
                self.finish_sync_mutation_reply(
                    req_id,
                    &idem_key,
                    idem_binding.as_ref(),
                    reply_tx,
                    ResponsePayload::Error(err),
                );
                return;
            }
        };
        if let Some(ref m) = mode {
            if !matches!(m.as_str(), "denylist" | "allowlist") {
                self.finish_sync_mutation_reply(
                    req_id,
                    &idem_key,
                    idem_binding.as_ref(),
                    reply_tx,
                    ResponsePayload::Error(ApiError::new(
                        ErrorCode::ErrInvalidArgument,
                        format!(
                            "invalid tool policy mode '{m}' (expected 'denylist' or 'allowlist')"
                        ),
                    )),
                );
                return;
            }
        }
        for entry in &set_tools {
            let trimmed = entry.tool_name.trim();
            if trimmed.is_empty() || trimmed.len() > 256 {
                self.finish_sync_mutation_reply(
                    req_id,
                    &idem_key,
                    idem_binding.as_ref(),
                    reply_tx,
                    ResponsePayload::Error(ApiError::new(
                        ErrorCode::ErrInvalidArgument,
                        "tool_name must be non-empty and at most 256 bytes",
                    )),
                );
                return;
            }
        }

        if self.in_flight_tool_policy_reloads.contains(&resolved_id) {
            self.finish_sync_mutation_reply(
                req_id,
                &idem_key,
                idem_binding.as_ref(),
                reply_tx,
                ResponsePayload::Error(
                    ApiError::new(
                        ErrorCode::ErrBusy,
                        format!(
                            "a tool policy reload is already in flight for server '{resolved_id}'; retry shortly"
                        ),
                    )
                    .with_hint(
                        "Wait for the active broker policy reload to settle before updating tool policies.",
                    ),
                ),
            );
            return;
        }

        let now_secs = now_epoch_secs();
        let trimmed_entries: Vec<(String, bool)> = set_tools
            .iter()
            .map(|e| (e.tool_name.trim().to_string(), e.enabled))
            .collect();
        let has_db_mutation = reset || mode.is_some() || !trimmed_entries.is_empty();
        if has_db_mutation {
            if let Err(e) = self.db.apply_tool_policy_update_atomic(
                &resolved_id,
                reset,
                mode.as_deref(),
                &trimmed_entries,
                now_secs,
            ) {
                self.finish_sync_mutation_reply(
                    req_id,
                    &idem_key,
                    idem_binding.as_ref(),
                    reply_tx,
                    ResponsePayload::Error(map_core_err(e)),
                );
                return;
            }
        }

        self.manifest_metrics_cache.clear();
        if has_db_mutation {
            self.seq = self.seq.saturating_add(1);
            self.rebuild_dto_snapshot();
            let _ = self
                .event_tx
                .send(DaemonEvent::SnapshotUpdated { seq: self.seq });
        }

        if self.broker_alive {
            if let Some(sup) = self.broker_supervisor.clone() {
                self.in_flight_tool_policy_reloads
                    .insert(resolved_id.clone());
                self.dispatch_governance_broker_reload(
                    req_id,
                    idem_key,
                    idem_binding,
                    reply_tx,
                    sup,
                    BrokerControlCommand::ReloadToolPolicies {
                        server_id: resolved_id.clone(),
                    },
                    GovernanceReloadKind::ToolPolicy {
                        server_id: resolved_id,
                    },
                );
                return;
            }
        }

        let payload = self.build_server_tools_policy_reply(&resolved_id, false);
        self.finish_sync_mutation_reply(
            req_id,
            &idem_key,
            idem_binding.as_ref(),
            reply_tx,
            payload,
        );
    }

    fn start_async_set_tool_pin_strict_block(
        &mut self,
        ctrl: ControlEnvelope,
        raw_server_id: String,
        strict_block: bool,
        reload_only: bool,
        idem_binding: Option<IdemBinding>,
    ) {
        let req_id = ctrl.request.request_id;
        let idem_key = ctrl.request.idempotency_key.clone();
        let reply_tx = ctrl.reply_tx;

        let resolved_id = match resolve_wrapped_server_id(&self.db, &raw_server_id) {
            Ok(id) => id,
            Err(err) => {
                self.finish_sync_mutation_reply(
                    req_id,
                    &idem_key,
                    idem_binding.as_ref(),
                    reply_tx,
                    ResponsePayload::Error(err),
                );
                return;
            }
        };
        if self.in_flight_tool_pin_reloads.contains(&resolved_id) {
            self.finish_sync_mutation_reply(
                req_id,
                &idem_key,
                idem_binding.as_ref(),
                reply_tx,
                ResponsePayload::Error(
                    ApiError::new(
                        ErrorCode::ErrBusy,
                        format!(
                            "a tool pin reload is already in flight for server '{resolved_id}'; retry shortly"
                        ),
                    )
                    .with_hint("Wait for the active broker pin reload to settle before updating strict_block."),
                ),
            );
            return;
        }
        let now_secs = now_epoch_secs();
        let (effective_strict_block, drift_state, pin_updated_at) = if reload_only {
            match self.db.get_tool_pin(&resolved_id) {
                Ok(Some(existing)) => (
                    existing.strict_block,
                    existing.drift_state,
                    existing.updated_at.max(0) as u64,
                ),
                Ok(None) => {
                    self.finish_sync_mutation_reply(
                        req_id,
                        &idem_key,
                        idem_binding.as_ref(),
                        reply_tx,
                        ResponsePayload::Error(ApiError::new(
                            ErrorCode::ErrNotFound,
                            format!("no tool pin found for server '{resolved_id}'"),
                        )),
                    );
                    return;
                }
                Err(e) => {
                    self.finish_sync_mutation_reply(
                        req_id,
                        &idem_key,
                        idem_binding.as_ref(),
                        reply_tx,
                        ResponsePayload::Error(map_core_err(e)),
                    );
                    return;
                }
            }
        } else {
            match self.db.get_tool_pin(&resolved_id) {
                Ok(Some(mut existing)) => {
                    // Keep drift_state aligned with strict_block when toggling:
                    // disabling strict blocking transitions "blocked" -> "drifted" (preserving observed hash)
                    // so the broker stops blocking unapproved tools; enabling transitions "drifted" -> "blocked".
                    let next_drift_state = match (strict_block, existing.drift_state.as_str()) {
                        (false, "blocked") => "drifted".to_string(),
                        (true, "drifted") => "blocked".to_string(),
                        _ => existing.drift_state.clone(),
                    };
                    let next_updated = next_monotonic_pin_updated_at(Some(&existing), now_secs);
                    existing.strict_block = strict_block;
                    existing.drift_state = next_drift_state.clone();
                    existing.updated_at = next_updated;
                    if let Err(e) = self.db.upsert_tool_pin(&existing) {
                        self.finish_sync_mutation_reply(
                            req_id,
                            &idem_key,
                            idem_binding.as_ref(),
                            reply_tx,
                            ResponsePayload::Error(map_core_err(e)),
                        );
                        return;
                    }
                    (strict_block, next_drift_state, next_updated.max(0) as u64)
                }
                Ok(None) => {
                    let Some(parts) = load_raw_manifest_parts(&self.paths, &self.db, &resolved_id)
                    else {
                        self.finish_sync_mutation_reply(
                            req_id,
                            &idem_key,
                            idem_binding.as_ref(),
                            reply_tx,
                            ResponsePayload::Error(ApiError::new(
                                ErrorCode::ErrNotFound,
                                format!(
                                    "no tool pin or cached manifest found for server '{resolved_id}'"
                                ),
                            )),
                        );
                        return;
                    };
                    let pin = match compute_tool_set_hashes(&parts.tools) {
                        Ok(p) => p,
                        Err(e) => {
                            self.finish_sync_mutation_reply(
                                req_id,
                                &idem_key,
                                idem_binding.as_ref(),
                                reply_tx,
                                ResponsePayload::Error(map_core_err(e)),
                            );
                            return;
                        }
                    };
                    let per_tool_json = serde_json::to_string(&pin.per_tool_hashes)
                        .unwrap_or_else(|_| "{}".to_string());
                    let next_updated = next_monotonic_pin_updated_at(None, now_secs);
                    let rec = ToolPinRecord {
                        server_id: resolved_id.clone(),
                        approved_tools_sha256: pin.set_sha256,
                        per_tool_hashes_json: per_tool_json,
                        strict_block,
                        drift_state: "clean".to_string(),
                        observed_tools_sha256: None,
                        observed_risk_flags_json: None,
                        pinned_at: now_secs,
                        updated_at: next_updated,
                    };
                    if let Err(e) = self.db.upsert_tool_pin(&rec) {
                        self.finish_sync_mutation_reply(
                            req_id,
                            &idem_key,
                            idem_binding.as_ref(),
                            reply_tx,
                            ResponsePayload::Error(map_core_err(e)),
                        );
                        return;
                    }
                    (strict_block, rec.drift_state, next_updated.max(0) as u64)
                }
                Err(e) => {
                    self.finish_sync_mutation_reply(
                        req_id,
                        &idem_key,
                        idem_binding.as_ref(),
                        reply_tx,
                        ResponsePayload::Error(map_core_err(e)),
                    );
                    return;
                }
            }
        };

        if !reload_only {
            self.manifest_metrics_cache.clear();
            self.seq = self.seq.saturating_add(1);
            self.rebuild_dto_snapshot();
            let _ = self
                .event_tx
                .send(DaemonEvent::SnapshotUpdated { seq: self.seq });
        }

        if self.broker_alive {
            if let Some(sup) = self.broker_supervisor.clone() {
                self.in_flight_tool_pin_reloads.insert(resolved_id.clone());
                self.dispatch_governance_broker_reload(
                    req_id,
                    idem_key,
                    idem_binding,
                    reply_tx,
                    sup,
                    BrokerControlCommand::ReloadToolPins {
                        server_id: resolved_id.clone(),
                    },
                    GovernanceReloadKind::ToolPinStrictBlock {
                        server_id: resolved_id,
                        strict_block: effective_strict_block,
                        drift_state,
                        expected_pin_updated_at: pin_updated_at,
                    },
                );
                return;
            }
        }

        let payload = ResponsePayload::Ok(json!({
            "ok": true,
            "server_id": resolved_id,
            "strict_block": effective_strict_block,
            "drift_state": drift_state,
            "broker_applied": false,
        }));
        self.finish_sync_mutation_reply(
            req_id,
            &idem_key,
            idem_binding.as_ref(),
            reply_tx,
            payload,
        );
    }

    fn handle_get_tool_call_stats(
        &self,
        raw_server_id: Option<&str>,
        limit: Option<u32>,
    ) -> ResponsePayload {
        let resolved_sid = raw_server_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| resolve_wrapped_server_id(&self.db, s).unwrap_or_else(|_| s.to_string()));
        let eff_limit = (limit.unwrap_or(50) as usize).min(ACTIVITY_RING_CAP);
        let since_ms = now_unix_ms().saturating_sub(86_400_000);

        let db_res =
            match self
                .db
                .query_tool_call_stats(resolved_sid.as_deref(), since_ms, eff_limit)
            {
                Ok(r) => r,
                Err(e) => return ResponsePayload::Error(map_core_err(e)),
            };

        // Aggregate DB summaries + unflushed in-memory pending batch so stats are immediately live.
        struct Acc {
            calls: u32,
            errors: u32,
            blocked: u32,
            last_ts: Option<u64>,
            dur_sum: u64,
        }
        let mut agg: HashMap<String, Acc> = HashMap::new();
        for row in db_res.by_server {
            agg.insert(
                row.server_id,
                Acc {
                    calls: row.calls_count,
                    errors: row.error_calls_count,
                    blocked: row.blocked_calls_count,
                    last_ts: row.last_call_unix_ms,
                    dur_sum: row.total_duration_ms,
                },
            );
        }

        let mut recent: Vec<ToolCallMetaDto> = db_res
            .recent
            .into_iter()
            .map(|r| ToolCallMetaDto {
                ts_unix_ms: r.ts_unix_ms,
                client: r.client,
                server_id: r.server_id,
                tool_name: r.tool_name,
                duration_ms: r.duration_ms,
                outcome: r.outcome,
            })
            .collect();

        for item in &self.pending_activity_flush {
            if item.ts_unix_ms < since_ms {
                continue;
            }
            if let Some(ref filter_sid) = resolved_sid {
                if &item.server_id != filter_sid {
                    continue;
                }
            }
            let acc = agg.entry(item.server_id.clone()).or_insert(Acc {
                calls: 0,
                errors: 0,
                blocked: 0,
                last_ts: None,
                dur_sum: 0,
            });
            acc.calls = acc.calls.saturating_add(1);
            if matches!(
                item.outcome.as_str(),
                "tool_error" | "rpc_error" | "timeout" | "upstream_error"
            ) {
                acc.errors = acc.errors.saturating_add(1);
            }
            if matches!(item.outcome.as_str(), "blocked_policy" | "blocked_drift") {
                acc.blocked = acc.blocked.saturating_add(1);
            }
            acc.last_ts = Some(
                acc.last_ts
                    .map_or(item.ts_unix_ms, |prev| prev.max(item.ts_unix_ms)),
            );
            acc.dur_sum = acc.dur_sum.saturating_add(u64::from(item.duration_ms));
            if eff_limit > 0 {
                recent.push(item.clone());
            }
        }

        let mut by_server: Vec<ServerCallSummaryDto> = agg
            .into_iter()
            .map(|(sid, a)| {
                let avg = if a.calls > 0 {
                    u32::try_from(
                        a.dur_sum.saturating_add(u64::from(a.calls) / 2) / u64::from(a.calls),
                    )
                    .unwrap_or(u32::MAX)
                } else {
                    0
                };
                ServerCallSummaryDto {
                    server_id: sid,
                    calls_24h: a.calls,
                    error_calls_24h: a.errors,
                    blocked_calls_24h: a.blocked,
                    last_call_unix_ms: a.last_ts,
                    avg_duration_ms: avg,
                }
            })
            .collect();
        by_server.sort_by(|a, b| {
            b.calls_24h
                .cmp(&a.calls_24h)
                .then_with(|| a.server_id.cmp(&b.server_id))
        });

        let total_calls_24h = by_server
            .iter()
            .fold(0u32, |acc, s| acc.saturating_add(s.calls_24h));

        recent.sort_by(|a, b| {
            b.ts_unix_ms
                .cmp(&a.ts_unix_ms)
                .then_with(|| a.server_id.cmp(&b.server_id))
                .then_with(|| a.tool_name.cmp(&b.tool_name))
        });
        recent.truncate(eff_limit);

        let dto = ToolCallStatsResponseDto {
            total_calls_24h,
            by_server,
            recent,
        };
        ResponsePayload::Ok(serde_json::to_value(dto).unwrap_or(serde_json::Value::Null))
    }

    #[allow(clippy::result_large_err)]
    fn validate_bind_keychain_env_inputs(
        &self,
        client_str: &str,
        server_name: &str,
        env_key: &str,
        keychain_ref: &str,
    ) -> Result<(ClientId, String, String), ApiError> {
        let (cid, _warn) = resolve_target_client(&self.config.home, client_str, Some(server_name))?;
        if cid == ClientId::Hermes {
            return Err(ApiError::new(
                ErrorCode::ErrUnsupportedWrap,
                "Hermes uses YAML (NO_WRAP_V2) and does not support Keychain env binding",
            ));
        }

        let trimmed_key = env_key.trim();
        let valid_env_key = !trimmed_key.is_empty()
            && trimmed_key.len() <= 128
            && trimmed_key.bytes().enumerate().all(|(idx, b)| match idx {
                0 => b.is_ascii_alphabetic() || b == b'_',
                _ => b.is_ascii_alphanumeric() || b == b'_',
            });
        if !valid_env_key {
            return Err(ApiError::new(
                ErrorCode::ErrInvalidArgument,
                "env_key must be a valid ASCII identifier (1..=128 chars, [A-Za-z_][A-Za-z0-9_]*)",
            ));
        }
        if matches!(trimmed_key, "PATH" | "MCP_PULSE_BROKER_EPOCH") {
            return Err(ApiError::new(
                ErrorCode::ErrInvalidArgument,
                format!(
                    "env_key '{trimmed_key}' is reserved and managed by mcp-pulse-broker and cannot be bound to Keychain"
                ),
            ));
        }

        // Validate URI syntax strictly; NEVER read or touch the macOS Keychain secret value.
        let parsed_ref = match parse_keychain_uri(keychain_ref) {
            Ok(Some(r)) => r,
            Ok(None) => {
                return Err(ApiError::new(
                    ErrorCode::ErrInvalidArgument,
                    "keychain_ref must start with 'keychain://' (e.g. keychain://account or keychain://service/account)",
                ));
            }
            Err(e) => {
                return Err(ApiError::new(
                    ErrorCode::ErrInvalidArgument,
                    format!("invalid keychain_ref URI: {e}"),
                ));
            }
        };
        Ok((
            cid,
            trimmed_key.to_string(),
            parsed_ref.format_keychain_uri(),
        ))
    }

    #[allow(clippy::result_large_err)]
    fn build_wrapped_keychain_patch(
        cid: ClientId,
        rec: &WrappedServerRecord,
        trimmed_key: &str,
        canonical_uri: &str,
    ) -> Result<(String, String), ApiError> {
        let mut env_map: serde_json::Map<String, serde_json::Value> =
            if rec.original_env_json.expose_secret().trim().is_empty() {
                serde_json::Map::new()
            } else {
                serde_json::from_str(rec.original_env_json.expose_secret()).map_err(|e| {
                    ApiError::new(
                        ErrorCode::ErrConfigParse,
                        format!(
                            "corrupt stored original_env_json for '{}': {e}",
                            rec.server_id
                        ),
                    )
                })?
            };
        env_map.insert(
            trimmed_key.to_string(),
            serde_json::Value::String(canonical_uri.to_string()),
        );
        let new_env_json = serde_json::to_string(&env_map).map_err(|e| {
            ApiError::new(
                ErrorCode::ErrInternal,
                format!("failed serializing updated original_env_json: {e}"),
            )
        })?;

        // Patch the stored original_raw_node with comment-preserving CST / TOML edits;
        // fail closed if either representation cannot be updated cleanly.
        let updated_raw_node = if cid == ClientId::Codex {
            patch_toml_env_key_core(
                rec.original_raw_node.expose_secret(),
                &rec.server_name,
                trimmed_key,
                canonical_uri,
            )
            .map_err(map_core_err)?
        } else {
            patch_jsonc_raw_server_node_env_key(
                cid,
                rec.original_raw_node.expose_secret(),
                trimmed_key,
                canonical_uri,
            )
            .map_err(map_core_err)?
        };
        Ok((new_env_json, updated_raw_node))
    }

    fn handle_bind_keychain_env_dry_run(
        &self,
        client_str: &str,
        server_name: &str,
        env_key: &str,
        keychain_ref: &str,
        peer: &PeerContext,
    ) -> ResponsePayload {
        let (cid, trimmed_key, canonical_uri) = match self.validate_bind_keychain_env_inputs(
            client_str,
            server_name,
            env_key,
            keychain_ref,
        ) {
            Ok(v) => v,
            Err(err) => return ResponsePayload::Error(err),
        };

        // Case 1: wrapped server -> validate both original_env_json & original_raw_node without writing.
        if let Ok(Some(rec)) = self
            .db
            .get_wrapped_server_by_client_server(cid, server_name)
        {
            if let Err(err) =
                Self::build_wrapped_keychain_patch(cid, &rec, &trimmed_key, &canonical_uri)
            {
                return ResponsePayload::Error(err);
            }
            return ResponsePayload::Ok(json!({
                "ok": true,
                "dry_run": true,
                "client": cid.slug(),
                "server_name": server_name,
                "env_key": trimmed_key,
                "keychain_ref": canonical_uri,
                "wrapped": true,
                "config_path": rec.config_source,
                "valid": true,
            }));
        }

        // Case 2: unwrapped server -> read-only WAL dry-run preview (resolves symlinks, validates syntax).
        let cfg_path = cid.default_config_path(&self.config.home);
        let wal = WalEngine::new(&self.paths.journal_path, &self.stash, &self.db, &self.audit);
        let caller_exe = peer
            .peer_exe
            .clone()
            .unwrap_or_else(|| format!("pid:{}", peer.peer_pid));
        let key_c = trimmed_key.clone();
        let uri_c = canonical_uri.clone();
        let srv_c = server_name.to_string();
        match wal.execute_config_patch(
            &format!("dryrun-keychain-{}", Uuid::new_v4()),
            cid,
            server_name,
            &cfg_path,
            true,
            &caller_exe,
            now_epoch_secs(),
            move |raw| {
                if cid == ClientId::Codex {
                    patch_toml_env_key_core(raw, &srv_c, &key_c, &uri_c)
                } else {
                    patch_jsonc_file_server_env_key_preserving_comments(
                        cid, raw, &srv_c, &key_c, &uri_c,
                    )
                }
            },
        ) {
            Ok(out) => ResponsePayload::Ok(json!({
                "ok": true,
                "dry_run": true,
                "client": cid.slug(),
                "server_name": server_name,
                "env_key": trimmed_key,
                "keychain_ref": canonical_uri,
                "wrapped": false,
                "config_path": cfg_path.display().to_string(),
                "resolved_path": out.resolved_path.display().to_string(),
                "valid": true,
            })),
            Err(e) => ResponsePayload::Error(map_core_err(e)),
        }
    }

    fn start_async_bind_keychain_env(
        &mut self,
        mut ctrl: ControlEnvelope,
        client_str: String,
        server_name: String,
        env_key: String,
        keychain_ref: String,
        idem_binding: Option<IdemBinding>,
    ) {
        let req_id = ctrl.request.request_id;
        let idem_key = ctrl.request.idempotency_key.clone();

        let (cid, trimmed_key, canonical_uri) = match self.validate_bind_keychain_env_inputs(
            &client_str,
            &server_name,
            &env_key,
            &keychain_ref,
        ) {
            Ok(v) => v,
            Err(err) => {
                self.finish_sync_mutation_reply(
                    req_id,
                    &idem_key,
                    idem_binding.as_ref(),
                    ctrl.reply_tx,
                    ResponsePayload::Error(err),
                );
                return;
            }
        };

        // Case 1: server is currently wrapped -> patch wrapped_servers DB record (original_env_json + original_raw_node).
        if let Ok(Some(mut rec)) = self
            .db
            .get_wrapped_server_by_client_server(cid, &server_name)
        {
            let (new_env_json, updated_raw_node) =
                match Self::build_wrapped_keychain_patch(cid, &rec, &trimmed_key, &canonical_uri) {
                    Ok(v) => v,
                    Err(err) => {
                        self.finish_sync_mutation_reply(
                            req_id,
                            &idem_key,
                            idem_binding.as_ref(),
                            ctrl.reply_tx,
                            ResponsePayload::Error(err),
                        );
                        return;
                    }
                };

            rec.original_env_json = SecretString::from(new_env_json.clone());
            rec.original_raw_node = SecretString::from(updated_raw_node);
            rec.config_version = rec.config_version.saturating_add(1);
            if rec.config_hmac.is_some() {
                let cmd_opt = serde_json::from_str::<Option<String>>(&rec.original_command_json)
                    .ok()
                    .flatten()
                    .or_else(|| {
                        (!rec.original_command_json.is_empty())
                            .then_some(rec.original_command_json.clone())
                    });
                let args: Vec<String> =
                    serde_json::from_str(&rec.original_args_json).unwrap_or_default();
                let env_pairs = parse_original_env_json_pairs(&new_env_json).unwrap_or_default();
                rec.config_hmac = self
                    .hmac_key
                    .hmac_config(
                        rec.client.slug(),
                        &rec.server_name,
                        cmd_opt.as_deref(),
                        &args,
                        &env_pairs,
                        None,
                    )
                    .ok();
            }
            if let Err(e) = self.db.upsert_wrapped_server(&rec) {
                self.finish_sync_mutation_reply(
                    req_id,
                    &idem_key,
                    idem_binding.as_ref(),
                    ctrl.reply_tx,
                    ResponsePayload::Error(map_core_err(e)),
                );
                return;
            }
            tracing::info!(
                client = cid.slug(),
                server = %server_name,
                env_key = %trimmed_key,
                keychain_ref = %canonical_uri,
                caller_pid = ctrl.peer.peer_pid,
                wrapped = true,
                "bound keychain env reference on wrapped server"
            );
            self.invalidate_snapshot_caches();
            self.reload_configured_servers();
            self.seq = self.seq.saturating_add(1);
            self.rebuild_dto_snapshot();
            let _ = self
                .event_tx
                .send(DaemonEvent::SnapshotUpdated { seq: self.seq });

            if self.broker_alive {
                if let Some(sup) = self.broker_supervisor.clone() {
                    self.dispatch_governance_broker_reload(
                        req_id,
                        idem_key,
                        idem_binding,
                        ctrl.reply_tx,
                        sup,
                        BrokerControlCommand::InvalidateConfig {
                            server_id: rec.server_id.clone(),
                            config_version: u64::from(rec.config_version),
                        },
                        GovernanceReloadKind::WrappedKeychainBind {
                            server_id: rec.server_id,
                            saved_config_version: rec.config_version,
                            client_slug: cid.slug().to_string(),
                            server_name,
                            env_key: trimmed_key,
                            keychain_ref: canonical_uri,
                            config_path: rec.config_source,
                        },
                    );
                    return;
                }
            }

            let payload = ResponsePayload::Ok(json!({
                "ok": true,
                "committed": true,
                "dry_run": false,
                "client": cid.slug(),
                "server_name": server_name,
                "env_key": trimmed_key,
                "keychain_ref": canonical_uri,
                "wrapped": true,
                "broker_invalidated": false,
                "broker_applied": false,
                "superseded": false,
                "config_path": rec.config_source,
            }));
            self.finish_sync_mutation_reply(
                req_id,
                &idem_key,
                idem_binding.as_ref(),
                ctrl.reply_tx,
                payload,
            );
            return;
        }

        // Case 2: unwrapped server -> execute via recoverable WAL transaction (preserving symlinks).
        if !self.check_tx_ready(req_id, &mut ctrl.reply_tx) {
            if let Some(ref key) = idem_key {
                self.clear_in_progress_idempotency(key);
            }
            return;
        }

        let tx_id = format!("tx-keychain-{}", Uuid::new_v4());
        let coalesce_tx = self.prepare_coalesce_tx(&idem_key);
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let blocking_in_flight = Arc::new(AtomicBool::new(true));
        let (test_delay, ignore_cancel) = self.take_test_tx_delay();

        let paths = self.paths.clone();
        let cfg_path = cid.default_config_path(&self.config.home);
        let recent_writes = self.recent_writes.clone();
        let caller_exe = ctrl
            .peer
            .peer_exe
            .clone()
            .unwrap_or_else(|| format!("pid:{}", ctrl.peer.peer_pid));
        let caller_pid = ctrl.peer.peer_pid;
        let now_secs = now_epoch_secs();
        let internal_tx = self.internal_tx.clone();
        let reply_tx = ctrl.reply_tx;

        let tx_id_w = tx_id.clone();
        let cancel_w = cancel_flag.clone();
        let blocking_done_guard = BlockingDoneGuard::new(
            Arc::clone(&blocking_in_flight),
            tx_id_w.clone(),
            internal_tx.clone(),
        );

        let handle = tokio::task::spawn_blocking(move || {
            let _blocking_done_guard = blocking_done_guard;
            if sleep_test_delay(test_delay, ignore_cancel, &cancel_w) {
                return;
            }
            let _in_flight = recent_writes.record_in_flight(&cfg_path);
            let resolved_pre = fs::canonicalize(&cfg_path).ok();
            let _in_flight_resolved = resolved_pre
                .as_ref()
                .filter(|p| p.as_path() != cfg_path.as_path())
                .map(|p| recent_writes.record_in_flight(p));

            let outcome = match StateDb::open(&paths.state_db_path) {
                Ok(db) => {
                    let audit = AuditLog::new(paths.audit_dir.clone());
                    let stash =
                        Plaintext0600Stash::new(paths.stash_dir.clone(), paths.backups_dir.clone());
                    let wal = WalEngine::new(&paths.journal_path, &stash, &db, &audit);
                    let key_c = trimmed_key.clone();
                    let uri_c = canonical_uri.clone();
                    let srv_c = server_name.clone();
                    match wal.execute_config_patch_cancellable(
                        &tx_id_w,
                        cid,
                        &server_name,
                        &cfg_path,
                        false,
                        &caller_exe,
                        now_secs,
                        Some(&cancel_w),
                        move |raw| {
                            if cid == ClientId::Codex {
                                patch_toml_env_key_core(raw, &srv_c, &key_c, &uri_c)
                            } else {
                                patch_jsonc_file_server_env_key_preserving_comments(
                                    cid, raw, &srv_c, &key_c, &uri_c,
                                )
                            }
                        },
                    ) {
                        Ok(out) => {
                            recent_writes.record(&cfg_path, out.sha256_after.clone());
                            if out.resolved_path != cfg_path {
                                recent_writes.record(&out.resolved_path, out.sha256_after.clone());
                            }
                            Ok(out)
                        }
                        Err(CoreError::NeedsManualReview { tx_id, detail }) => Err(ApiError::new(
                            ErrorCode::ErrNeedsManualReview,
                            format!("WAL halted on NEEDS_MANUAL_REVIEW ({tx_id}): {detail}"),
                        )),
                        Err(e) => Err(map_core_err(e)),
                    }
                }
                Err(e) => Err(map_core_err(e)),
            };

            let _ = internal_tx.send(InternalMsg::WalFinished {
                tx_id: tx_id_w,
                result: WalWorkResult::BindKeychainEnv {
                    client: cid,
                    server_name,
                    env_key: trimmed_key,
                    keychain_ref: canonical_uri,
                    config_path: cfg_path,
                    caller_pid,
                    outcome,
                },
            });
        });

        let now = Instant::now();
        self.active_tx = Some(ActiveTx {
            tx_id,
            started_at: now,
            deadline: now + self.config.tx_watchdog_timeout,
            handle,
            cancel_flag,
            blocking_in_flight,
            timed_out_waiting_for_worker: false,
            late_outcome_recorded: false,
            progress: None,
            idempotency_key: idem_key,
            idem_binding,
            request_id: req_id,
            reply_tx,
            coalesce_tx,
        });
    }

    /// Read-only helper returning 24h per-server `(calls_24h, last_call_unix_ms)` combining
    /// a 15s cached SQLite read with any unflushed in-memory `pending_activity_flush` entries.
    /// NEVER writes to SQLite!
    fn get_24h_activity_by_server_readonly(&mut self) -> HashMap<String, (u32, Option<u64>)> {
        let now = Instant::now();
        let since_ms = now_unix_ms().saturating_sub(86_400_000);
        let base_map = match &self.activity_24h_db_cache {
            Some((cached_at, map))
                if now.duration_since(*cached_at) < ACTIVITY_24H_DB_CACHE_TTL =>
            {
                map.clone()
            }
            _ => {
                let mut fresh = HashMap::new();
                if let Ok(stats) = self.db.query_tool_call_stats(None, since_ms, 0) {
                    for row in stats.by_server {
                        fresh.insert(row.server_id, (row.calls_count, row.last_call_unix_ms));
                    }
                }
                self.activity_24h_db_cache = Some((now, fresh.clone()));
                fresh
            }
        };

        let mut merged = base_map;
        for item in &self.pending_activity_flush {
            if item.ts_unix_ms < since_ms {
                continue;
            }
            let entry = merged.entry(item.server_id.clone()).or_insert((0, None));
            entry.0 = entry.0.saturating_add(1);
            entry.1 = Some(
                entry
                    .1
                    .map_or(item.ts_unix_ms, |prev| prev.max(item.ts_unix_ms)),
            );
        }
        merged
    }

    fn build_profile_dtos(&self) -> Vec<ProfileDto> {
        let active = self.active_profile_name.as_str();
        let mut out: Vec<ProfileDto> = self
            .profiles
            .list()
            .iter()
            .map(|p| {
                let mut total = 0usize;
                let mut matched = 0usize;
                for spec in &p.enabled_servers {
                    for cfg in &self.latest_configured {
                        if server_spec_matches(spec, cfg) {
                            total += 1;
                            if cfg.enabled {
                                matched += 1;
                            }
                        }
                    }
                }
                for spec in &p.disabled_servers {
                    for cfg in &self.latest_configured {
                        if server_spec_matches(spec, cfg) {
                            total += 1;
                            if !cfg.enabled {
                                matched += 1;
                            }
                        }
                    }
                }
                let match_state = if total == 0 {
                    if p.name == active {
                        "exact"
                    } else {
                        "empty"
                    }
                } else if matched == total {
                    "exact"
                } else if matched > 0 {
                    "partial"
                } else {
                    "mismatch"
                }
                .to_string();
                ProfileDto {
                    name: p.name.clone(),
                    display_name_vi: p.display_name_vi.clone(),
                    description_vi: p.description_vi.clone(),
                    display_name_en: p.display_name_en.clone(),
                    description_en: p.description_en.clone(),
                    builtin: p.builtin,
                    active: p.name == active,
                    enabled_servers: p.enabled_servers.clone(),
                    disabled_servers: p.disabled_servers.clone(),
                    created_at_unix: None,
                    entry_count: total,
                    is_user_snapshot: false,
                    match_state,
                }
            })
            .collect();

        for up in self.user_profiles.list() {
            let mut dto = Self::user_profile_to_dto(up, up.name == active);
            let mut total = 0usize;
            let mut matched = 0usize;
            for entry in &up.entries {
                if let Some(cid) = resolve_client_id(&entry.client) {
                    if let Some(cfg) = self
                        .latest_configured
                        .iter()
                        .find(|c| c.client == cid && c.server_name == entry.server_name)
                    {
                        total += 1;
                        if cfg.enabled == entry.enabled {
                            matched += 1;
                        }
                    }
                }
            }
            dto.match_state = if total == 0 {
                "empty".to_string()
            } else if matched == total {
                "exact".to_string()
            } else if matched > 0 {
                "partial".to_string()
            } else {
                "mismatch".to_string()
            };
            out.push(dto);
        }
        out
    }

    fn user_profile_to_dto(up: &UserProfileConfig, active: bool) -> ProfileDto {
        ProfileDto {
            name: up.name.clone(),
            display_name_vi: up.display_name.clone(),
            description_vi: up.description.clone(),
            display_name_en: up.display_name.clone(),
            description_en: up.description.clone(),
            builtin: false,
            active,
            enabled_servers: up
                .entries
                .iter()
                .filter(|e| e.enabled)
                .map(|e| format!("{}:{}", e.client, e.server_name))
                .collect(),
            disabled_servers: up
                .entries
                .iter()
                .filter(|e| !e.enabled)
                .map(|e| format!("{}:{}", e.client, e.server_name))
                .collect(),
            created_at_unix: Some(up.created_at_unix),
            entry_count: up.entries.len(),
            is_user_snapshot: true,
            ..Default::default()
        }
    }

    fn handle_save_current_profile(
        &mut self,
        name: &str,
        description: &str,
        overwrite: bool,
    ) -> ResponsePayload {
        let mut entries = Vec::new();
        for cfg in &self.latest_configured {
            let is_synced_stub = self
                .db
                .find_synced_link_at_target(cfg.client, &cfg.server_name)
                .ok()
                .flatten()
                .is_some();
            if is_synced_stub {
                continue;
            }
            let wrapped = self
                .db
                .get_wrapped_server_by_client_server(cfg.client, &cfg.server_name)
                .ok()
                .flatten()
                .is_some();
            entries.push(UserProfileEntry {
                client: cfg.client.slug().to_string(),
                server_name: cfg.server_name.clone(),
                enabled: cfg.enabled,
                wrapped,
            });
        }
        let now_secs = now_epoch_secs();
        if let Err(err) =
            self.user_profiles
                .save_snapshot(name, description, entries, overwrite, now_secs)
        {
            return ResponsePayload::Error(map_core_err(err));
        }
        if let Err(err) = self.user_profiles.save(&self.paths.user_profiles_path) {
            return ResponsePayload::Error(map_core_err(err));
        }

        let trimmed = name.trim().to_string();
        let entry_count = self
            .user_profiles
            .get(&trimmed)
            .map(|p| p.entries.len())
            .unwrap_or(0);
        let _ = self.audit.append_redacted(&AuditEntry {
            tx_id: format!("profile-save-{trimmed}-{now_secs}"),
            timestamp_utc: AuditEntry::format_utc(now_secs),
            epoch_secs: now_secs,
            action: AuditAction::ProfileSave,
            client: None,
            server_name: Some(trimmed.clone()),
            caller_exe: "mcp-pulsed".to_string(),
            pid: None,
            freed_bytes: None,
            outcome: "SAVED".to_string(),
            detail: Some(format!("entries={entry_count}; overwrite={overwrite}")),
        });

        self.seq = self.seq.saturating_add(1);
        self.rebuild_dto_snapshot();
        let _ = self
            .event_tx
            .send(DaemonEvent::SnapshotUpdated { seq: self.seq });

        let Some(saved) = self.user_profiles.get(&trimmed) else {
            return ResponsePayload::Error(ApiError::new(
                ErrorCode::ErrInternal,
                "saved user profile missing immediately after store",
            ));
        };
        let dto = Self::user_profile_to_dto(saved, saved.name == self.active_profile_name);
        ResponsePayload::Ok(serde_json::to_value(dto).unwrap_or(serde_json::Value::Null))
    }

    fn handle_delete_profile(&mut self, name: &str) -> ResponsePayload {
        match self.user_profiles.delete_profile(name) {
            Ok(true) => {}
            Ok(false) => {
                return ResponsePayload::Error(ApiError::new(
                    ErrorCode::ErrNotFound,
                    format!("profile '{name}' not found"),
                ));
            }
            Err(err) => return ResponsePayload::Error(map_core_err(err)),
        }
        if let Err(err) = self.user_profiles.save(&self.paths.user_profiles_path) {
            return ResponsePayload::Error(map_core_err(err));
        }

        let trimmed = name.trim().to_string();
        if self.active_profile_name == trimmed {
            self.active_profile_name = self.profiles.active_profile().to_string();
        }
        let now_secs = now_epoch_secs();
        let _ = self.audit.append_redacted(&AuditEntry {
            tx_id: format!("profile-delete-{trimmed}-{now_secs}"),
            timestamp_utc: AuditEntry::format_utc(now_secs),
            epoch_secs: now_secs,
            action: AuditAction::ProfileDelete,
            client: None,
            server_name: Some(trimmed.clone()),
            caller_exe: "mcp-pulsed".to_string(),
            pid: None,
            freed_bytes: None,
            outcome: "DELETED".to_string(),
            detail: None,
        });

        self.seq = self.seq.saturating_add(1);
        self.rebuild_dto_snapshot();
        let _ = self
            .event_tx
            .send(DaemonEvent::SnapshotUpdated { seq: self.seq });

        ResponsePayload::Ok(json!({ "deleted": trimmed }))
    }

    fn handle_apply_profile_dry_run(&self, name: &str) -> ResponsePayload {
        if let Some(profile) = self.profiles.get(name) {
            let ops = self.plan_profile_ops(profile);
            let mut warnings = Vec::new();
            if name == "memory_saver" && ops.is_empty() {
                warnings.push("No heavy browser MCPs detected (0 changes)".to_string());
            }
            let dto = ApplyProfileResult {
                profile: name.to_string(),
                applied_count: ops.len(),
                dry_run: true,
                skipped_missing: Vec::new(),
                warnings,
            };
            return ResponsePayload::Ok(
                serde_json::to_value(dto).unwrap_or(serde_json::Value::Null),
            );
        }

        if let Some(snapshot) = self.user_profiles.get(name) {
            let mut applied_count = 0usize;
            let mut skipped_missing = Vec::new();
            let mut warnings = Vec::new();
            for entry in &snapshot.entries {
                let Some(client) =
                    ClientId::from_slug(&entry.client).or_else(|| resolve_client_id(&entry.client))
                else {
                    skipped_missing.push((entry.client.clone(), entry.server_name.clone()));
                    warnings.push(format!(
                        "Skipped missing server {}:{}",
                        entry.client, entry.server_name
                    ));
                    continue;
                };
                let existing = self
                    .latest_configured
                    .iter()
                    .find(|c| c.client == client && c.server_name == entry.server_name);
                let cur_wrapped = self
                    .db
                    .get_wrapped_server_by_client_server(client, &entry.server_name)
                    .ok()
                    .flatten()
                    .is_some();
                let is_stashed = self
                    .stash
                    .read_stash(client, &entry.server_name)
                    .ok()
                    .flatten()
                    .is_some();
                if existing.is_none() && !cur_wrapped && !is_stashed {
                    skipped_missing.push((client.slug().to_string(), entry.server_name.clone()));
                    warnings.push(format!(
                        "Skipped missing server {}:{}",
                        client.slug(),
                        entry.server_name
                    ));
                    continue;
                }
                let cur_enabled = existing.is_some_and(|c| c.enabled);
                if cur_enabled != entry.enabled || cur_wrapped != entry.wrapped {
                    applied_count += 1;
                }
            }
            let dto = ApplyProfileResult {
                profile: name.to_string(),
                applied_count,
                dry_run: true,
                skipped_missing,
                warnings,
            };
            return ResponsePayload::Ok(
                serde_json::to_value(dto).unwrap_or(serde_json::Value::Null),
            );
        }

        ResponsePayload::Error(ApiError::new(
            ErrorCode::ErrNotFound,
            format!("unknown profile '{name}'"),
        ))
    }

    fn plan_wrap_all_safe(&self, targets: Option<&[(String, String)]>) -> WrapAllSafePlan {
        let mut plan = WrapAllSafePlan::default();
        let synced_targets: HashSet<(ClientId, String)> = self
            .db
            .list_synced_links()
            .unwrap_or_default()
            .into_iter()
            .map(|l| (l.target_client, l.target_server_name))
            .collect();
        let kill_switch = self.v2_kill_switch_active || check_kill_switch_file(&self.paths);

        if let Some(target_pairs) = targets {
            let mut seen = HashSet::new();
            for (raw_client, raw_server) in target_pairs {
                let Ok((client, _warn)) =
                    resolve_target_client(&self.config.home, raw_client, Some(raw_server))
                else {
                    plan.initial_failures.push(WrapAllSafeFailureDto {
                        client: raw_client.clone(),
                        server_name: raw_server.clone(),
                        error: format!("invalid or ambiguous client '{raw_client}'"),
                    });
                    plan.preview_excluded.push(WrapAllSafeCandidateDto {
                        client: raw_client.clone(),
                        server_name: raw_server.clone(),
                        safety_class: "stateless".to_string(),
                        has_env: false,
                        excluded_reason: Some(format!("Invalid client '{raw_client}'")),
                    });
                    continue;
                };
                if client == ClientId::Hermes {
                    plan.preview_excluded.push(WrapAllSafeCandidateDto {
                        client: client.slug().to_string(),
                        server_name: raw_server.clone(),
                        safety_class: "stateless".to_string(),
                        has_env: false,
                        excluded_reason: Some(
                            "Hermes uses YAML (NO_WRAP_V2 — safe toggle only)".to_string(),
                        ),
                    });
                    continue;
                }
                let path = client.default_config_path(&self.config.home);
                let parsed_list = if path.is_file() {
                    match fs::read_to_string(&path)
                        .map_err(CoreError::Io)
                        .and_then(|raw| adapter_for(client).list_servers(&raw))
                    {
                        Ok(list) => list,
                        Err(e) => {
                            let msg = map_core_err(e).message;
                            plan.initial_failures.push(WrapAllSafeFailureDto {
                                client: client.slug().to_string(),
                                server_name: raw_server.clone(),
                                error: msg.clone(),
                            });
                            plan.preview_excluded.push(WrapAllSafeCandidateDto {
                                client: client.slug().to_string(),
                                server_name: raw_server.clone(),
                                safety_class: "stateless".to_string(),
                                has_env: false,
                                excluded_reason: Some(msg),
                            });
                            continue;
                        }
                    }
                } else {
                    Vec::new()
                };

                let matched: Vec<ParsedServer> = if raw_server == "*" {
                    parsed_list
                } else {
                    parsed_list
                        .into_iter()
                        .filter(|p| &p.name == raw_server)
                        .collect()
                };
                if matched.is_empty() && raw_server != "*" {
                    plan.initial_failures.push(WrapAllSafeFailureDto {
                        client: client.slug().to_string(),
                        server_name: raw_server.clone(),
                        error: format!("server '{raw_server}' not found in {}", client.slug()),
                    });
                    continue;
                }

                for p in matched {
                    if !seen.insert((client, p.name.clone())) {
                        continue;
                    }
                    self.classify_wrap_all_parsed(
                        client,
                        &p,
                        &synced_targets,
                        kill_switch,
                        &mut plan,
                    );
                }
            }
            return plan;
        }

        // Default scan across latest_configured plus any currently broken config files.
        let mut seen_clients_broken: HashSet<ClientId> = HashSet::new();
        for loc in discover_client_configs(&self.config.home) {
            if loc.client == ClientId::Hermes || !loc.exists {
                continue;
            }
            let parse_res = fs::read_to_string(&loc.path)
                .map_err(CoreError::Io)
                .and_then(|raw| adapter_for(loc.client).list_servers(&raw));
            if let Err(err) = parse_res {
                seen_clients_broken.insert(loc.client);
                let msg = map_core_err(err).message;
                let known_names: Vec<String> = self
                    .last_known_servers_by_client
                    .get(&loc.client)
                    .map(|list| list.iter().map(|s| s.server_name.clone()).collect())
                    .filter(|v: &Vec<String>| !v.is_empty())
                    .unwrap_or_else(|| vec!["*".to_string()]);
                for sname in known_names {
                    plan.initial_failures.push(WrapAllSafeFailureDto {
                        client: loc.client.slug().to_string(),
                        server_name: sname.clone(),
                        error: msg.clone(),
                    });
                    plan.preview_excluded.push(WrapAllSafeCandidateDto {
                        client: loc.client.slug().to_string(),
                        server_name: sname,
                        safety_class: "stateless".to_string(),
                        has_env: false,
                        excluded_reason: Some(msg.clone()),
                    });
                }
            }
        }

        for cfg in &self.latest_configured {
            if seen_clients_broken.contains(&cfg.client) {
                continue;
            }
            let meta = self
                .latest_parsed_meta
                .get(&(cfg.client, cfg.server_name.clone()));
            let pseudo = ParsedServer {
                name: cfg.server_name.clone(),
                enabled: cfg.enabled,
                command: cfg.command.clone(),
                args: cfg.args.clone(),
                url: cfg.url.clone(),
                has_env: meta.is_some_and(|m| m.has_env),
                env_refs: meta.map(|m| m.env_refs.clone()).unwrap_or_default(),
                transport: meta.map(|m| m.transport).unwrap_or(TransportKind::Stdio),
                wrappable: meta.is_some_and(|m| m.wrappable)
                    || (cfg.command.is_some() && cfg.url.is_none()),
                warning: None,
                ambiguous: false,
                project_scoped: false,
                blocked_reason_code: None,
                wrap_blocked_reason: None,
                remote_transport: None,
                remote_url_display: None,
                remote_has_headers: false,
            };
            self.classify_wrap_all_parsed(
                cfg.client,
                &pseudo,
                &synced_targets,
                kill_switch,
                &mut plan,
            );
        }

        plan
    }

    fn classify_wrap_all_parsed(
        &self,
        client: ClientId,
        parsed: &ParsedServer,
        synced_targets: &HashSet<(ClientId, String)>,
        kill_switch: bool,
        plan: &mut WrapAllSafePlan,
    ) {
        let safety_class = classify_safety_class(
            &parsed.name,
            parsed.command.as_deref(),
            &parsed.args,
            &parsed.env_refs,
        )
        .as_str()
        .to_string();

        if synced_targets.contains(&(client, parsed.name.clone())) {
            plan.preview_excluded.push(WrapAllSafeCandidateDto {
                client: client.slug().to_string(),
                server_name: parsed.name.clone(),
                safety_class,
                has_env: parsed.has_env,
                excluded_reason: Some("Synced proxy stub (cross-app link)".to_string()),
            });
            return;
        }
        if self
            .db
            .get_wrapped_server_by_client_server(client, &parsed.name)
            .ok()
            .flatten()
            .is_some()
        {
            plan.skipped
                .push((client.slug().to_string(), parsed.name.clone()));
            return;
        }
        if kill_switch {
            plan.preview_excluded.push(WrapAllSafeCandidateDto {
                client: client.slug().to_string(),
                server_name: parsed.name.clone(),
                safety_class,
                has_env: parsed.has_env,
                excluded_reason: Some("Kill-Switch v2 is active".to_string()),
            });
            return;
        }
        if client == ClientId::Hermes {
            plan.preview_excluded.push(WrapAllSafeCandidateDto {
                client: client.slug().to_string(),
                server_name: parsed.name.clone(),
                safety_class,
                has_env: parsed.has_env,
                excluded_reason: Some(
                    "Hermes uses YAML (NO_WRAP_V2 — safe toggle only)".to_string(),
                ),
            });
            return;
        }
        if !parsed.enabled {
            plan.preview_excluded.push(WrapAllSafeCandidateDto {
                client: client.slug().to_string(),
                server_name: parsed.name.clone(),
                safety_class,
                has_env: parsed.has_env,
                excluded_reason: Some("Enable server before wrapping".to_string()),
            });
            return;
        }
        if parsed.transport == TransportKind::Remote {
            plan.preview_excluded.push(WrapAllSafeCandidateDto {
                client: client.slug().to_string(),
                server_name: parsed.name.clone(),
                safety_class,
                has_env: parsed.has_env,
                excluded_reason: Some(
                    "Remote HTTP/SSE server — no local process to wrap".to_string(),
                ),
            });
            return;
        }
        if !parsed.wrappable {
            plan.preview_excluded.push(WrapAllSafeCandidateDto {
                client: client.slug().to_string(),
                server_name: parsed.name.clone(),
                safety_class,
                has_env: parsed.has_env,
                excluded_reason: Some(
                    "Non-standard server entry cannot be wrapped safely".to_string(),
                ),
            });
            return;
        }
        if let Some(reason) = wrap_denylist_reason(parsed) {
            plan.preview_excluded.push(WrapAllSafeCandidateDto {
                client: client.slug().to_string(),
                server_name: parsed.name.clone(),
                safety_class,
                has_env: parsed.has_env,
                excluded_reason: Some(format!("Skipped by denylist: {reason}")),
            });
            return;
        }

        plan.wrap_targets.push((client, parsed.name.clone()));
        plan.preview_candidates.push(WrapAllSafeCandidateDto {
            client: client.slug().to_string(),
            server_name: parsed.name.clone(),
            safety_class,
            has_env: parsed.has_env,
            excluded_reason: None,
        });
    }

    fn handle_wrap_all_safe_dry_run(
        &self,
        targets: Option<&[(String, String)]>,
    ) -> ResponsePayload {
        let plan = self.plan_wrap_all_safe(targets);
        let dto = WrapAllSafeResult {
            dry_run: true,
            wrapped: Vec::new(),
            skipped: plan.skipped,
            failed: Vec::new(),
            candidates: plan.preview_candidates,
            excluded: plan.preview_excluded,
        };
        ResponsePayload::Ok(serde_json::to_value(dto).unwrap_or(serde_json::Value::Null))
    }

    #[allow(clippy::result_large_err)]
    fn prepare_sync_plan(
        &self,
        source_client_str: &str,
        source_server: &str,
        target_client_strs: &[String],
        conflict_policy: &str,
        allow_stateful_sync: bool,
    ) -> Result<SyncPlan, ApiError> {
        if !matches!(conflict_policy, "skip" | "alias") {
            return Err(ApiError::new(
                ErrorCode::ErrConfigConflict,
                format!("invalid conflict_policy '{conflict_policy}' (expected 'skip' or 'alias')"),
            ));
        }

        let (source_client, src_warn) =
            resolve_target_client(&self.config.home, source_client_str, Some(source_server))?;
        if source_client == ClientId::Hermes {
            return Err(ApiError::new(
                ErrorCode::ErrUnsupportedWrap,
                "Hermes YAML is NO_WRAP_V2 and cannot be synced",
            ));
        }

        let mut warnings = Vec::new();
        if let Some(w) = src_warn {
            warnings.push(w);
        }

        let wrapped_rec = self
            .db
            .get_wrapped_server_by_client_server(source_client, source_server)
            .map_err(map_core_err)?;
        let (source_server_id, already_wrapped, safety_class, is_remote) =
            if let Some(rec) = wrapped_rec {
                (rec.server_id, true, rec.safety_class, false)
            } else {
                let src_path = source_client.default_config_path(&self.config.home);
                let raw = fs::read_to_string(&src_path).map_err(|_| {
                    ApiError::new(
                        ErrorCode::ErrNotFound,
                        format!(
                            "server '{source_server}' not found in {} (config missing)",
                            source_client.slug()
                        ),
                    )
                })?;
                let list = adapter_for(source_client)
                    .list_servers(&raw)
                    .map_err(map_core_err)?;
                let sibling_names: Vec<&str> = list.iter().map(|s| s.name.as_str()).collect();
                let parsed = list
                    .iter()
                    .find(|s| s.name == source_server)
                    .cloned()
                    .ok_or_else(|| {
                        ApiError::new(
                            ErrorCode::ErrNotFound,
                            format!(
                                "server '{source_server}' not found in {}",
                                source_client.slug()
                            ),
                        )
                    })?;
                if parsed.transport == TransportKind::Remote {
                    if !parsed.enabled {
                        return Err(ApiError::new(
                            ErrorCode::ErrUnsupportedWrap,
                            "Remote MCP server must be enabled before syncing",
                        ));
                    }
                    let spec_opt = adapter_for(source_client)
                        .extract_remote_server_spec(&raw, source_server)
                        .map_err(map_core_err)?;
                    if spec_opt.is_none() {
                        return Err(ApiError::new(
                            ErrorCode::ErrUnsupportedWrap,
                            "Remote MCP server is missing a syncable URL definition",
                        ));
                    }
                    (
                        format!("remote:{}:{}", source_client.slug(), source_server),
                        true,
                        "remote".to_string(),
                        true,
                    )
                } else {
                    let sid = resolve_server_id_collision_free(
                        &self.db,
                        source_client,
                        source_server,
                        &sibling_names,
                    )
                    .map_err(map_wrap_err)?;
                    if !parsed.enabled || !parsed.wrappable {
                        return Err(ApiError::new(
                            ErrorCode::ErrUnsupportedWrap,
                            "Server must be enabled and wrappable before syncing",
                        ));
                    }
                    if let Some(reason) = wrap_denylist_reason(&parsed) {
                        return Err(ApiError::new(
                            ErrorCode::ErrUnsupportedWrap,
                            format!("Server denied from proxy wrap/sync: {reason}"),
                        ));
                    }
                    let sc = classify_safety_class(
                        &parsed.name,
                        parsed.command.as_deref(),
                        &parsed.args,
                        &parsed.env_refs,
                    )
                    .as_str()
                    .to_string();
                    (sid, false, sc, false)
                }
            };

        if !is_remote
            && SafetyClass::from_str_lossy(&safety_class).requires_single_consumer_lock()
            && !allow_stateful_sync
        {
            return Err(ApiError::new(
                ErrorCode::ErrConfigConflict,
                "Browser/stateful MCP requires explicit confirmation (allow_stateful_sync = true) for Single-Consumer Lock",
            ));
        }

        let mut targets = Vec::new();
        let mut seen = HashSet::new();
        for raw_t in target_client_strs {
            let (t_client, t_warn) =
                resolve_target_client(&self.config.home, raw_t, Some(source_server))?;
            if t_client == ClientId::Hermes {
                return Err(ApiError::new(
                    ErrorCode::ErrUnsupportedWrap,
                    "Hermes YAML is NO_WRAP_V2 and cannot be a sync target",
                ));
            }
            if let Some(w) = t_warn {
                if !warnings.contains(&w) {
                    warnings.push(w);
                }
            }
            if t_client == source_client {
                continue;
            }
            if is_remote && t_client == ClientId::ClaudeDesktop {
                let warn = "Skipped Claude Desktop: claude_desktop_config.json is stdio-only and does not support remote MCP servers".to_string();
                if !warnings.contains(&warn) {
                    warnings.push(warn);
                }
                continue;
            }
            if seen.insert(t_client) {
                targets.push(t_client);
            }
        }

        Ok(SyncPlan {
            source_client,
            source_server_id,
            safety_class,
            already_wrapped,
            is_remote,
            targets,
            warnings,
        })
    }

    fn handle_sync_server_dry_run(
        &self,
        source_client_str: &str,
        source_server: &str,
        target_client_strs: &[String],
        conflict_policy: &str,
        allow_stateful_sync: bool,
    ) -> ResponsePayload {
        let plan = match self.prepare_sync_plan(
            source_client_str,
            source_server,
            target_client_strs,
            conflict_policy,
            allow_stateful_sync,
        ) {
            Ok(p) => p,
            Err(e) => return ResponsePayload::Error(e),
        };
        if !plan.is_remote && (self.v2_kill_switch_active || check_kill_switch_file(&self.paths)) {
            return ResponsePayload::Error(ApiError::new(
                ErrorCode::ErrUnsupportedWrap,
                "v2 kill-switch (disable-v2) is active; disable kill-switch before syncing",
            ));
        }

        let proxy_bin = resolve_binary_for_daemon(
            &self.config.home,
            self.config.proxy_bin.as_deref(),
            "mcp-pulse",
        )
        .unwrap_or_else(|| self.config.home.join(".local/bin/mcp-pulse"));
        let engine = WrapEngine::new(
            &self.paths.journal_path,
            &self.stash,
            &self.db,
            &self.audit,
            proxy_bin,
        );
        let now_secs = now_epoch_secs();
        let mut synced = Vec::new();
        let mut skipped_conflicts = Vec::new();
        let src_path = plan.source_client.default_config_path(&self.config.home);

        for t_client in &plan.targets {
            let t_path = t_client.default_config_path(&self.config.home);
            if let Err(err) = validate_sync_target_path(&t_path) {
                return ResponsePayload::Error(err);
            }
            if plan.is_remote {
                match engine.sync_remote_server_to_client(
                    "dry-run",
                    plan.source_client,
                    source_server,
                    &src_path,
                    *t_client,
                    &t_path,
                    conflict_policy,
                    true,
                    "mcp-pulsed",
                    now_secs,
                ) {
                    Ok(Ok(r_out)) => synced.push(remote_synced_link_to_dto(&r_out.link)),
                    Ok(Err(cinfo)) => skipped_conflicts.push(sync_conflict_to_detail(&cinfo)),
                    Err(e) => return ResponsePayload::Error(map_wrap_err(e)),
                }
            } else {
                match engine.sync_server_to_client(
                    "dry-run",
                    &plan.source_server_id,
                    source_server,
                    *t_client,
                    &t_path,
                    conflict_policy,
                    true,
                    "mcp-pulsed",
                    now_secs,
                ) {
                    Ok(Ok(s_out)) => synced.push(synced_link_to_dto(&s_out.link)),
                    Ok(Err(cinfo)) => skipped_conflicts.push(sync_conflict_to_detail(&cinfo)),
                    Err(e) => return ResponsePayload::Error(map_wrap_err(e)),
                }
            }
        }

        let dto = SyncServerResult {
            dry_run: true,
            source_server_id: plan.source_server_id,
            safety_class: plan.safety_class,
            synced,
            skipped_conflicts,
            warnings: plan.warnings,
        };
        ResponsePayload::Ok(serde_json::to_value(dto).unwrap_or(serde_json::Value::Null))
    }

    fn handle_unsync_server_dry_run(
        &self,
        source_server_id: &str,
        target_client_str: &str,
        target_server_name: &str,
    ) -> ResponsePayload {
        let (target_client, _warn) = match resolve_target_client(
            &self.config.home,
            target_client_str,
            Some(target_server_name),
        ) {
            Ok(p) => p,
            Err(e) => return ResponsePayload::Error(e),
        };
        if target_client == ClientId::Hermes {
            return ResponsePayload::Error(ApiError::new(
                ErrorCode::ErrUnsupportedWrap,
                "Hermes YAML is NO_SYNC_V2",
            ));
        }
        let proxy_bin = resolve_binary_for_daemon(
            &self.config.home,
            self.config.proxy_bin.as_deref(),
            "mcp-pulse",
        )
        .unwrap_or_else(|| self.config.home.join(".local/bin/mcp-pulse"));
        let engine = WrapEngine::new(
            &self.paths.journal_path,
            &self.stash,
            &self.db,
            &self.audit,
            proxy_bin,
        );
        let t_path = target_client.default_config_path(&self.config.home);
        if let Some((src_client, src_server)) = resolve_remote_unsync_source(
            &self.db,
            source_server_id,
            target_client,
            target_server_name,
        ) {
            return match engine.unsync_remote_server(
                "dry-run",
                src_client,
                &src_server,
                target_client,
                target_server_name,
                &t_path,
                true,
                "mcp-pulsed",
                now_epoch_secs(),
            ) {
                Ok(out) => ResponsePayload::Ok(json!({
                    "dry_run": true,
                    "removed": out.removed_from_config,
                    "user_modified_skipped": out.skipped_user_modified,
                    "skipped_not_found": out.skipped_not_found,
                    "warning": out.detail,
                    "source_server_id": format!("remote:{}:{}", out.source_client.slug(), out.source_server_name),
                    "target_client": out.target_client.slug(),
                    "target_server_name": out.target_server_name,
                })),
                Err(e) => ResponsePayload::Error(map_wrap_err(e)),
            };
        }
        match engine.unsync_server(
            "dry-run",
            source_server_id,
            target_client,
            target_server_name,
            &t_path,
            true,
            "mcp-pulsed",
            now_epoch_secs(),
        ) {
            Ok(out) => ResponsePayload::Ok(json!({
                "dry_run": true,
                "removed": out.removed_from_config,
                "user_modified_skipped": out.skipped_user_modified,
                "skipped_not_found": out.skipped_not_found,
                "warning": out.detail,
                "source_server_id": out.source_server_id,
                "target_client": out.target_client.slug(),
                "target_server_name": out.target_server_name,
            })),
            Err(e) => ResponsePayload::Error(map_wrap_err(e)),
        }
    }

    fn handle_wrap_mcp_dry_run(
        &self,
        client_str: &str,
        server: &str,
        share_mode: Option<&str>,
    ) -> ResponsePayload {
        if self.v2_kill_switch_active || check_kill_switch_file(&self.paths) {
            return ResponsePayload::Error(ApiError::new(
                ErrorCode::ErrUnsupportedWrap,
                "v2 kill-switch (disable-v2) is active; disable kill-switch before wrapping",
            ));
        }
        let (client, _sibling_warn) =
            match resolve_target_client(&self.config.home, client_str, Some(server)) {
                Ok(pair) => pair,
                Err(api_err) => return ResponsePayload::Error(api_err),
            };
        if client == ClientId::Hermes {
            return ResponsePayload::Error(ApiError::new(
                ErrorCode::ErrUnsupportedWrap,
                "Hermes YAML is NO_WRAP_V2",
            ));
        }
        let target_path = client.default_config_path(&self.config.home);
        let proxy_bin = resolve_binary_for_daemon(
            &self.config.home,
            self.config.proxy_bin.as_deref(),
            "mcp-pulse",
        )
        .unwrap_or_else(|| self.config.home.join(".local/bin/mcp-pulse"));
        let engine = WrapEngine::new(
            &self.paths.journal_path,
            &self.stash,
            &self.db,
            &self.audit,
            proxy_bin,
        );
        match engine.wrap_server_with_options(
            client,
            server,
            &target_path,
            share_mode,
            Some(self.lazy_idle_minutes),
            true,
        ) {
            Ok(out) => ResponsePayload::Ok(json!({
                "dry_run": true,
                "wrapped": false,
                "would_wrap": !out.already_wrapped,
                "already_wrapped": out.already_wrapped,
                "server_id": out.server_id,
                "client": client.slug(),
                "server": out.server_name,
                "sha256_before": out.sha256_before,
                "sha256_after": out.sha256_after,
                "wrapped_node_sha256": out.wrapped_node_sha256,
                "valid": true,
            })),
            Err(e) => ResponsePayload::Error(map_wrap_err(e)),
        }
    }

    fn handle_unwrap_mcp_dry_run(
        &self,
        client_str: &str,
        server: &str,
        cascade_links: bool,
    ) -> ResponsePayload {
        let (client, _sibling_warn) =
            match resolve_target_client(&self.config.home, client_str, Some(server)) {
                Ok(pair) => pair,
                Err(api_err) => return ResponsePayload::Error(api_err),
            };
        if client == ClientId::Hermes {
            return ResponsePayload::Error(ApiError::new(
                ErrorCode::ErrUnsupportedWrap,
                "Hermes YAML is NO_WRAP_V2",
            ));
        }
        let server_id = match self.db.get_wrapped_server_by_client_server(client, server) {
            Ok(Some(r)) => r.server_id,
            Ok(None) => {
                return ResponsePayload::Error(ApiError::new(
                    ErrorCode::ErrNotWrapped,
                    format!("server '{server}' in {} is not wrapped", client.slug()),
                ));
            }
            Err(e) => return ResponsePayload::Error(map_core_err(e)),
        };
        let links = self
            .db
            .list_synced_links_for_source(&server_id)
            .unwrap_or_default();
        if !links.is_empty() && !cascade_links {
            let target_list: Vec<String> = links
                .iter()
                .map(|l| format!("{}:{}", l.target_client.slug(), l.target_server_name))
                .collect();
            return ResponsePayload::Error(
                ApiError::new(
                    ErrorCode::ErrConfigConflict,
                    format!(
                        "Server '{}' is synced to {} other app(s): {}. Pass cascade_links=true to remove synced links first.",
                        server,
                        links.len(),
                        target_list.join(", ")
                    ),
                )
                .with_hint("Confirm cascade unwrap to remove linked proxy stubs first."),
            );
        }
        let target_path = client.default_config_path(&self.config.home);
        let proxy_bin = resolve_binary_for_daemon(
            &self.config.home,
            self.config.proxy_bin.as_deref(),
            "mcp-pulse",
        )
        .unwrap_or_else(|| self.config.home.join(".local/bin/mcp-pulse"));
        let engine = WrapEngine::new(
            &self.paths.journal_path,
            &self.stash,
            &self.db,
            &self.audit,
            proxy_bin,
        );
        match engine.unwrap_server(client, server, &target_path, true) {
            Ok(out) => ResponsePayload::Ok(json!({
                "dry_run": true,
                "unwrapped": false,
                "would_unwrap": true,
                "status": out.status,
                "server_id": out.server_id,
                "client": client.slug(),
                "server": out.server_name,
                "cascade_links_count": links.len(),
                "sha256_before": out.sha256_before,
                "sha256_after": out.sha256_after,
                "valid": true,
            })),
            Err(e) => ResponsePayload::Error(map_wrap_err(e)),
        }
    }

    fn handle_unwrap_all_dry_run(&self) -> ResponsePayload {
        let proxy_bin = resolve_binary_for_daemon(
            &self.config.home,
            self.config.proxy_bin.as_deref(),
            "mcp-pulse",
        )
        .unwrap_or_else(|| self.config.home.join(".local/bin/mcp-pulse"));
        let engine = WrapEngine::new(
            &self.paths.journal_path,
            &self.stash,
            &self.db,
            &self.audit,
            proxy_bin,
        );
        let links_count = self.db.list_synced_links().map(|v| v.len()).unwrap_or(0);
        match engine.unwrap_all(true) {
            Ok(outcomes) => {
                let server_ids: Vec<&str> = outcomes.iter().map(|o| o.server_id.as_str()).collect();
                ResponsePayload::Ok(json!({
                    "dry_run": true,
                    "unwrapped": outcomes.len(),
                    "removed_links": links_count,
                    "server_ids": server_ids,
                }))
            }
            Err(e) => ResponsePayload::Error(map_wrap_err(e)),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_kill_process(
        &mut self,
        pid: u32,
        start_abstime: u64,
        force: bool,
        dry_run: bool,
        confirm_nonce: Option<&str>,
        peer: &PeerContext,
        reap_reason: Option<ReapReason>,
    ) -> ResponsePayload {
        let target = match self.resolve_kill_target(pid, start_abstime) {
            Ok(Some(t)) => t,
            Ok(None) => {
                return ResponsePayload::Error(ApiError::new(
                    ErrorCode::ErrNotFound,
                    format!("process pid {pid} not found"),
                ));
            }
            Err(api_err) => return ResponsePayload::Error(api_err),
        };

        let subtree = self.build_subtree_identities(pid, &target.identity);

        for desc in &subtree {
            let desc_target = if desc.pid == pid {
                target.clone()
            } else {
                self.build_kill_target_for_identity(desc)
            };
            let protection = self.policy.classify_target(&desc_target);
            if protection == TargetProtection::AbsoluteHardDeny
                || (desc.pid != pid && protection == TargetProtection::ProtectedOverrideableByUi)
            {
                return ResponsePayload::Error(ApiError::new(
                    ErrorCode::ErrForbiddenProtectedTarget,
                    format!(
                        "process '{}' (pid {}) in subtree is protected",
                        desc_target.comm, desc.pid
                    ),
                ));
            }
        }

        if dry_run {
            let preview = execute_leaf_first_kill(&subtree, force, true);
            let job_id = Uuid::new_v4();
            self.jobs.insert(
                job_id,
                KillJobResult {
                    job_id,
                    state: KillJobState::DryRun,
                    pid,
                    start_abstime,
                    killed_pids: Vec::new(),
                    freed_mb: preview.freed_mb,
                    error: None,
                },
            );
            return ResponsePayload::Ok(
                serde_json::to_value(KillJobAccepted {
                    job_id,
                    status: "DRY_RUN".to_string(),
                    pid,
                    start_abstime,
                    dry_run: true,
                    target_pids: preview.planned_pids,
                    estimated_free_mb: Some(preview.freed_mb),
                })
                .unwrap_or(serde_json::Value::Null),
            );
        }

        if let Err(e) = self
            .policy
            .check_kill_allowed(&target, &peer.caller, confirm_nonce)
        {
            return ResponsePayload::Error(map_core_err(e));
        }

        if self.in_flight_kills.contains(&(pid, start_abstime)) {
            return ResponsePayload::Error(ApiError::new(
                ErrorCode::ErrKillInProgress,
                format!("kill already in progress for pid {pid}"),
            ));
        }

        let target_pids: Vec<u32> = subtree.iter().map(|i| i.pid).collect();
        let est_bytes: u64 = target_pids
            .iter()
            .filter_map(|&p| read_process_footprint_bytes(p))
            .sum();
        let estimated_free_mb = bytes_to_mb_round(est_bytes);

        self.in_flight_kills.insert((pid, start_abstime));
        let job_id = Uuid::new_v4();
        self.jobs.insert(
            job_id,
            KillJobResult {
                job_id,
                state: KillJobState::Pending,
                pid,
                start_abstime,
                killed_pids: Vec::new(),
                freed_mb: 0,
                error: None,
            },
        );

        let server_key = self
            .latest_snapshot
            .mcps
            .iter()
            .find(|m| m.root_pid == pid && m.start_abstime == start_abstime)
            .map(|m| {
                format!(
                    "{}:{}",
                    m.client.map(|c| c.slug()).unwrap_or("unmanaged"),
                    m.server_name
                )
            });
        if let Some(ref sk) = server_key {
            self.kill_server_keys
                .insert((pid, start_abstime), sk.clone());
        }

        let sem = Arc::clone(&self.kill_semaphore);
        let internal_tx = self.internal_tx.clone();
        let caller_exe = peer
            .peer_exe
            .clone()
            .unwrap_or_else(|| format!("pid:{}", peer.peer_pid));

        tokio::spawn(async move {
            let Ok(_permit) = sem.acquire_owned().await else {
                return;
            };
            let report = tokio::task::spawn_blocking(move || {
                execute_leaf_first_kill(&subtree, force, false)
            })
            .await
            .unwrap_or(KillReport {
                dry_run: false,
                planned_pids: Vec::new(),
                killed_pids: Vec::new(),
                freed_bytes: 0,
                freed_mb: 0,
                outcomes: HashMap::new(),
            });

            let _ = internal_tx.send(InternalMsg::KillFinished {
                job_id,
                pid,
                start_abstime,
                server_key,
                caller_exe,
                reap_reason,
                report,
            });
        });

        ResponsePayload::Ok(
            serde_json::to_value(KillJobAccepted {
                job_id,
                status: "ACCEPTED".to_string(),
                pid,
                start_abstime,
                dry_run: false,
                target_pids,
                estimated_free_mb: Some(estimated_free_mb),
            })
            .unwrap_or(serde_json::Value::Null),
        )
    }

    fn handle_clean(
        &mut self,
        orphans: bool,
        idle: bool,
        dry_run: bool,
        apply: bool,
        plan_hash: Option<&str>,
        peer: &PeerContext,
    ) -> ResponsePayload {
        let mut cfg = self.auto_reap.clone();
        cfg.auto_clean_orphans = orphans || !idle;
        cfg.auto_idle_enabled = idle;

        // Manual clean with `--idle` isn't blocked by foreground heartbeat guard.
        let fg_unknown = if idle {
            false
        } else {
            self.foreground_state_unknown
        };

        let mut candidates = evaluate_reap_candidates(
            &self.latest_snapshot,
            &cfg,
            fg_unknown,
            self.sleep_wake.is_post_wake_grace_active(),
            self.foreground_bundle_id.as_deref(),
            &self.breaker,
            &self.latest_idle_verdicts,
        );

        // Also include Duplicate MCPs when cleaning orphans/trash unless already selected.
        if cfg.auto_clean_orphans {
            let mut seen_fp = HashSet::new();
            let mut seen_pids: HashSet<u32> = candidates.iter().map(|c| c.pid).collect();
            for mcp in &self.latest_snapshot.mcps {
                if mcp.status == McpStatus::Duplicate && !mcp.is_shared_daemon {
                    if seen_fp.insert(mcp.fingerprint.clone()) {
                        // Keep the first duplicate instance running; only mark extras.
                        continue;
                    }
                    if seen_pids.insert(mcp.root_pid) {
                        candidates.push(crate::reaper::ReapCandidate {
                            pid: mcp.root_pid,
                            start_abstime: mcp.start_abstime,
                            server_key: format!(
                                "{}:{}",
                                mcp.client.map(|c| c.slug()).unwrap_or("unmanaged"),
                                mcp.server_name
                            ),
                            reason: ReapReason::AutoOrphan,
                            estimated_free_mb: bytes_to_mb_round(mcp.self_phys_footprint_bytes),
                        });
                    }
                }
            }
        }

        let plan_items: Vec<(u32, u64, &str, &ReapReason)> = candidates
            .iter()
            .map(|c| (c.pid, c.start_abstime, c.server_key.as_str(), &c.reason))
            .collect();
        let computed_plan_hash = compute_clean_plan_hash_v2(&plan_items);
        let pids: Vec<u32> = candidates.iter().map(|c| c.pid).collect();
        let freed_mb: u64 = candidates.iter().map(|c| c.estimated_free_mb).sum();

        if dry_run || !apply {
            let dto = CleanPlanDto {
                dry_run: true,
                pids,
                freed_mb,
                count: candidates.len(),
                accepted_jobs: Vec::new(),
                plan_hash: Some(computed_plan_hash),
            };
            return ResponsePayload::Ok(
                serde_json::to_value(dto).unwrap_or(serde_json::Value::Null),
            );
        }

        let Some(expected_hash) = plan_hash else {
            return ResponsePayload::Error(ApiError::new(
                ErrorCode::ErrPlanMismatch,
                "clean --apply requires plan_hash from a prior dry-run plan",
            ));
        };
        if expected_hash != computed_plan_hash {
            return ResponsePayload::Error(ApiError::new(
                ErrorCode::ErrPlanMismatch,
                format!(
                    "clean plan drift detected: expected {expected_hash}, current plan is {computed_plan_hash}"
                ),
            ));
        }

        if self.sleep_wake.is_post_wake_grace_active() {
            return ResponsePayload::Error(ApiError::new(
                ErrorCode::ErrPlanMismatch,
                "post-wake grace period active; refusing clean --apply",
            ));
        }

        let live_fg_bundle: Option<String> = if !self.config.test_disable_native_foreground {
            match query_frontmost_foreground_app() {
                ForegroundResult::Active { bundle_id, .. } => bundle_id,
                ForegroundResult::Unknown | ForegroundResult::LockedOrOffConsole => {
                    self.foreground_bundle_id.clone()
                }
            }
        } else {
            self.foreground_bundle_id.clone()
        };

        let selected_set: HashSet<(u32, u64)> = candidates
            .iter()
            .map(|cand| (cand.pid, cand.start_abstime))
            .collect();

        // Revalidate every candidate right before sending any SIGTERM.
        for c in &candidates {
            match verify_pid_identity(c.pid) {
                Ok(Some(id)) if id.start_abstime == c.start_abstime => {}
                _ => {
                    return ResponsePayload::Error(ApiError::new(
                        ErrorCode::ErrPlanMismatch,
                        format!(
                            "candidate PID {} ({}) exited or reused before apply",
                            c.pid, c.start_abstime
                        ),
                    ));
                }
            }

            let mcp_opt = self
                .latest_snapshot
                .mcps
                .iter()
                .find(|m| m.root_pid == c.pid && m.start_abstime == c.start_abstime);

            if let (Some(fg_bid), Some(mcp)) = (live_fg_bundle.as_deref(), mcp_opt) {
                let matches_fg = compute_restart_action(mcp.client)
                    .1
                    .as_deref()
                    .is_some_and(|hb| hb.eq_ignore_ascii_case(fg_bid));
                if matches_fg {
                    return ResponsePayload::Error(ApiError::new(
                        ErrorCode::ErrPlanMismatch,
                        format!(
                            "candidate PID {} host app '{}' is now foreground active",
                            c.pid, fg_bid
                        ),
                    ));
                }
            }

            match c.reason {
                ReapReason::AutoOrphan => {
                    if self.fd_caps.pipe_eof_supported
                        && mcp_opt.is_some_and(|m| {
                            m.status == McpStatus::Orphan && m.transport == McpTransport::Stdio
                        })
                        && check_stdin_pipe_peer_closed(c.pid) == StdinPipeState::OpenPeer
                    {
                        return ResponsePayload::Error(ApiError::new(
                            ErrorCode::ErrPlanMismatch,
                            format!(
                                "candidate PID {} stdin pipe peer reopened before apply",
                                c.pid
                            ),
                        ));
                    }
                    if let Some(mcp) = mcp_opt.filter(|m| m.status == McpStatus::Duplicate) {
                        let has_live_keeper = self.latest_snapshot.mcps.iter().any(|other| {
                            other.status == McpStatus::Duplicate
                                && other.fingerprint == mcp.fingerprint
                                && !selected_set.contains(&(other.root_pid, other.start_abstime))
                                && matches!(
                                    verify_pid_identity(other.root_pid),
                                    Ok(Some(id)) if id.start_abstime == other.start_abstime
                                )
                        });
                        if !has_live_keeper {
                            return ResponsePayload::Error(ApiError::new(
                                ErrorCode::ErrPlanMismatch,
                                format!(
                                    "candidate PID {} duplicate group no longer has a live keeper instance before apply",
                                    c.pid
                                ),
                            ));
                        }
                    }
                }
                ReapReason::AutoIdle => {
                    let child_pids = self
                        .latest_tree_probes
                        .get(&(c.pid, c.start_abstime))
                        .map(|p| p.child_pids.clone())
                        .unwrap_or_default();
                    if tree_has_established_non_loopback_tcp(c.pid, &child_pids) {
                        return ResponsePayload::Error(ApiError::new(
                            ErrorCode::ErrPlanMismatch,
                            format!(
                                "candidate PID {} has established non-loopback TCP activity",
                                c.pid
                            ),
                        ));
                    }
                    if let Some(prev_probe) = self.latest_tree_probes.get(&(c.pid, c.start_abstime))
                    {
                        let live_totals = collect_tree_rusage_totals(c.pid, &child_pids);
                        let cpu_delta_ns = live_totals
                            .total_cpu_ns
                            .saturating_sub(prev_probe.tree_totals.total_cpu_ns);
                        if cpu_delta_ns > 100_000_000 {
                            return ResponsePayload::Error(ApiError::new(
                                ErrorCode::ErrPlanMismatch,
                                format!(
                                    "candidate PID {} resumed CPU activity before apply",
                                    c.pid
                                ),
                            ));
                        }
                    }
                }
            }
        }

        let mut accepted_jobs = Vec::new();
        for c in candidates {
            if let ResponsePayload::Ok(val) = self.handle_kill_process(
                c.pid,
                c.start_abstime,
                false,
                false,
                None,
                peer,
                Some(c.reason),
            ) {
                if let Some(jid) = val.get("job_id").and_then(|v| v.as_str()) {
                    accepted_jobs.push(jid.to_string());
                }
            }
        }

        let dto = CleanPlanDto {
            dry_run: false,
            pids,
            freed_mb,
            count: accepted_jobs.len(),
            accepted_jobs,
            plan_hash: Some(computed_plan_hash),
        };
        ResponsePayload::Ok(serde_json::to_value(dto).unwrap_or(serde_json::Value::Null))
    }

    fn handle_set_mcp_dry_run(
        &self,
        client_str: &str,
        server: &str,
        enabled: bool,
    ) -> ResponsePayload {
        let (client, warning) =
            match resolve_target_client(&self.config.home, client_str, Some(server)) {
                Ok(v) => v,
                Err(e) => return ResponsePayload::Error(e),
            };
        let path = client.default_config_path(&self.config.home);
        let raw = match fs::read_to_string(&path) {
            Ok(s) => s,
            Err(e) => {
                return ResponsePayload::Error(ApiError::new(
                    ErrorCode::ErrNotFound,
                    format!("failed to read {} config: {e}", client.slug()),
                ));
            }
        };

        let adapter = adapter_for(client);
        let strategy = self
            .db
            .get_strategy_override(client, server)
            .ok()
            .flatten()
            .unwrap_or_else(|| client.default_strategy());

        let preview_res = if enabled {
            match self.stash.read_stash(client, server) {
                Ok(Some(block)) => adapter
                    .patch_restore_from_stash(&raw, server, &block)
                    .and_then(|patched| adapter.validate_syntax(&patched)),
                Ok(None) => adapter
                    .patch_toggle_flag(&raw, server, true)
                    .and_then(|patched| adapter.validate_syntax(&patched)),
                Err(e) => Err(e),
            }
        } else {
            match strategy {
                DisableStrategy::StashAndRemove => adapter
                    .patch_remove_for_stash(&raw, server)
                    .and_then(|(patched, _)| adapter.validate_syntax(&patched)),
                DisableStrategy::ToggleFlag => adapter
                    .patch_toggle_flag(&raw, server, false)
                    .and_then(|patched| adapter.validate_syntax(&patched)),
            }
        };

        match preview_res {
            Ok(()) => {
                let mut val = json!({
                    "dry_run": true,
                    "client": client.slug(),
                    "server": server,
                    "enabled": enabled,
                    "strategy": strategy.as_str(),
                    "valid": true,
                });
                if let Some(w) = warning {
                    val["warning"] = json!(w);
                }
                ResponsePayload::Ok(val)
            }
            Err(e) => ResponsePayload::Error(map_core_err(e)),
        }
    }

    #[allow(clippy::result_large_err)]
    fn resolve_kill_target(
        &mut self,
        pid: u32,
        expected_start_abstime: u64,
    ) -> Result<Option<KillTarget>, ApiError> {
        let live_meta = collect_process_identity_with_meta(pid).map_err(map_core_err)?;
        if let Some((identity, comm, args)) = live_meta {
            if identity.start_abstime != expected_start_abstime {
                return Err(ApiError::new(
                    ErrorCode::ErrPidReused,
                    format!(
                        "PID {pid} start_abstime mismatch (expected {expected_start_abstime}, got {})",
                        identity.start_abstime
                    ),
                ));
            }
            let target = self.attach_app_meta(KillTarget::from_identity(identity, comm, args));
            return Ok(Some(target));
        }

        if let Some(raw) = self.latest_raw_procs.iter().find(|p| p.pid == pid).cloned() {
            if raw.start_abstime != expected_start_abstime {
                return Err(ApiError::new(
                    ErrorCode::ErrPidReused,
                    format!("PID {pid} start_abstime mismatch"),
                ));
            }
            return Ok(Some(self.attach_app_meta(KillTarget::from_raw(&raw))));
        }

        Ok(None)
    }

    fn attach_app_meta(&mut self, target: KillTarget) -> KillTarget {
        let pid = target.identity.pid;
        let start_abstime = target.identity.start_abstime;
        if let Some((app_name, mut bundle_id, bundle_path)) = self
            .latest_full_dto
            .apps
            .iter()
            .find(|a| {
                (a.root_pid == pid && a.root_start_abstime == start_abstime)
                    || a.children
                        .iter()
                        .any(|c| c.pid == pid && c.start_abstime == start_abstime)
            })
            .map(|a| (a.name.clone(), a.bundle_id.clone(), a.bundle_path.clone()))
        {
            if bundle_id.is_none() {
                if let Some(bp) = bundle_path.as_deref() {
                    bundle_id = resolve_bundle_id_cached(&mut self.bundle_id_cache, Path::new(bp));
                }
            }
            return target.with_app_meta(Some(app_name), bundle_id);
        }

        if let Some((app_name, bundle_path)) =
            extract_outermost_app_bundle(&target.identity.exe_path)
        {
            let bundle_id =
                resolve_bundle_id_cached(&mut self.bundle_id_cache, Path::new(&bundle_path));
            return target.with_app_meta(Some(app_name), bundle_id);
        }

        target
    }

    fn build_kill_target_for_identity(&mut self, ident: &ProcessIdentity) -> KillTarget {
        if let Ok(Some((live_id, comm, args))) = collect_process_identity_with_meta(ident.pid) {
            if live_id.start_abstime == ident.start_abstime {
                return self.attach_app_meta(KillTarget::from_identity(live_id, comm, args));
            }
        }
        if let Some(raw) = self
            .latest_raw_procs
            .iter()
            .find(|p| p.pid == ident.pid && p.start_abstime == ident.start_abstime)
        {
            return self.attach_app_meta(KillTarget::from_raw(raw));
        }
        if let Some(ch) = self
            .latest_snapshot
            .mcps
            .iter()
            .flat_map(|m| m.children.iter())
            .find(|c| c.pid == ident.pid && c.start_abstime == ident.start_abstime)
        {
            return self.attach_app_meta(KillTarget::from_identity(
                ident.clone(),
                ch.comm.clone(),
                ch.args.clone(),
            ));
        }
        let comm = Path::new(&ident.exe_path)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_string();
        self.attach_app_meta(KillTarget::from_identity(ident.clone(), comm, Vec::new()))
    }

    fn build_subtree_identities(
        &self,
        root_pid: u32,
        root_identity: &ProcessIdentity,
    ) -> Vec<ProcessIdentity> {
        // Prefer cached classified MCP children if matching root_pid.
        if let Some(mcp) = self
            .latest_snapshot
            .mcps
            .iter()
            .find(|m| m.root_pid == root_pid && m.start_abstime == root_identity.start_abstime)
        {
            let mut out = Vec::with_capacity(1 + mcp.children.len());
            out.push(root_identity.clone());
            for ch in &mcp.children {
                out.push(ProcessIdentity {
                    pid: ch.pid,
                    ppid: ch.ppid,
                    pgid: ch.pgid,
                    uid: ch.uid,
                    start_abstime: ch.start_abstime,
                    exe_path: ch.exe_path.clone(),
                    args_sha256: hash_args(&ch.args),
                });
            }
            return out;
        }

        // Otherwise walk live processes to collect any direct/indirect children of root_pid.
        let mut out = vec![root_identity.clone()];
        if let Ok(all) = collect_all_processes() {
            let mut queue = VecDeque::new();
            let mut seen = HashSet::new();
            seen.insert(root_pid);
            queue.push_back(root_pid);
            while let Some(cur) = queue.pop_front() {
                for p in &all {
                    if p.ppid == cur && seen.insert(p.pid) {
                        out.push(ProcessIdentity {
                            pid: p.pid,
                            ppid: p.ppid,
                            pgid: p.pgid,
                            uid: p.uid,
                            start_abstime: p.start_abstime,
                            exe_path: p.exe_path.clone(),
                            args_sha256: hash_args(&p.args),
                        });
                        queue.push_back(p.pid);
                    }
                }
            }
        }
        out
    }

    fn refresh_snapshot_from_raw(
        &mut self,
        procs: Vec<RawProcess>,
        fds_by_pid: &HashMap<u32, FdSummary>,
        tree_probes: &HashMap<(u32, u64), ProcessTreeProbe>,
        sys_mem: SystemMemory,
        collected_at: Instant,
    ) {
        let _ = self.refresh_snapshot_with_preclassified(
            procs,
            fds_by_pid,
            tree_probes,
            sys_mem,
            collected_at,
            None,
            true,
            true,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn refresh_snapshot_with_preclassified(
        &mut self,
        procs: Vec<RawProcess>,
        fds_by_pid: &HashMap<u32, FdSummary>,
        tree_probes: &HashMap<(u32, u64), ProcessTreeProbe>,
        sys_mem: SystemMemory,
        collected_at: Instant,
        preclassified: Option<ClassifiedSnapshot>,
        native_foreground_is_fresh: bool,
        refresh_kill_switch: bool,
    ) -> Result<Vec<WrappedServerRecord>, ()> {
        let elapsed_ns = self
            .prev_collected_at
            .map(|prev| collected_at.duration_since(prev).as_nanos() as u64)
            .unwrap_or(2_000_000_000)
            .max(1);

        let mut next_prev_map = HashMap::with_capacity(procs.len());
        let mut live_pids: HashSet<u32> = HashSet::with_capacity(procs.len());
        let mut live_keys: HashSet<(u32, u64)> = HashSet::with_capacity(procs.len());
        let mut live_key_vec: Vec<(u32, u64)> = Vec::with_capacity(procs.len());

        self.latest_activity.clear();
        for p in &procs {
            let key = (p.pid, p.start_abstime);
            live_pids.insert(p.pid);
            live_keys.insert(key);
            live_key_vec.push(key);
            if let Some(prev) = self.prev_proc_counters.get(&key) {
                let sample = ActivitySample::from_counters(
                    prev.user_time_ns,
                    prev.sys_time_ns,
                    prev.disk_read_bytes,
                    prev.disk_write_bytes,
                    p,
                    elapsed_ns,
                );
                self.latest_activity.insert(key, sample);
            }
            next_prev_map.insert(
                key,
                PrevProcCounters {
                    user_time_ns: p.user_time_ns,
                    sys_time_ns: p.sys_time_ns,
                    disk_read_bytes: p.disk_read_bytes,
                    disk_write_bytes: p.disk_write_bytes,
                },
            );
        }
        self.prev_proc_counters = next_prev_map;
        self.prev_collected_at = Some(collected_at);
        self.idle_tracker.retain_live(&live_key_vec);
        self.latest_idle_verdicts
            .retain(|k, _| live_keys.contains(k));
        self.latest_tree_probes = tree_probes.clone();

        let cfg_cache = self.load_configured_servers();
        for (client, list) in cfg_cache.parsed_by_client {
            self.last_known_servers_by_client.insert(client, list);
        }
        self.latest_configured = cfg_cache.all;
        self.latest_parsed_meta = cfg_cache.parsed_meta;
        self.latest_claude_project_servers = cfg_cache.claude_project_servers;

        let mut wrapped_records_res: Result<Vec<WrappedServerRecord>, ()> =
            self.db.list_wrapped_servers().map_err(|_| ());
        if let Ok(ref records) = wrapped_records_res {
            if self.reconcile_post_wrap_restarts_with_records(&procs, records) {
                wrapped_records_res = self.db.list_wrapped_servers().map_err(|_| ());
            }
        }

        let mut snap = preclassified.unwrap_or_else(|| {
            classify_snapshot_with_options(
                &procs,
                &self.latest_configured,
                &mut self.lineage,
                self.fd_caps,
                ClassifyOptions {
                    salt: self.salt,
                    include_system: true,
                },
            )
        });

        let proc_by_pid: HashMap<u32, &RawProcess> = procs.iter().map(|p| (p.pid, p)).collect();
        self.latest_project_hints = Self::compute_project_hints_with_cache(
            &mut self.project_hints_cache,
            &proc_by_pid,
            &snap,
        );
        let mut host_pids_map: HashMap<u32, u64> = HashMap::new();
        let mut host_pids: Vec<u32> = Vec::new();
        let mut host_bundle_ids: Vec<String> = Vec::new();
        for host in &snap.ai_hosts {
            host_pids_map.insert(host.root_pid, host.start_abstime);
            host_pids.push(host.root_pid);
            for p in &host.processes {
                host_pids_map.insert(p.pid, p.start_abstime);
                if let Some((_, bp)) = extract_outermost_app_bundle(&p.exe_path) {
                    if let Some(bid) =
                        resolve_bundle_id_cached(&mut self.bundle_id_cache, Path::new(&bp))
                    {
                        if !host_bundle_ids.contains(&bid) {
                            host_bundle_ids.push(bid);
                        }
                    }
                }
            }
        }

        let boot_uuid = self.sleep_wake.boot_uuid.clone();
        let uptime_secs = clock_uptime_raw_secs();
        let fg_for_idle = if self.foreground_state_unknown {
            ForegroundResult::Unknown
        } else {
            ForegroundResult::Active {
                pid: self.foreground_pid,
                bundle_id: self.foreground_bundle_id.clone(),
            }
        };

        let has_unattributed = snap.mcps.iter().any(|m| m.client.is_none());
        let corr_candidates: Vec<CorrelationConfigCandidate> = if has_unattributed {
            let mut checked_stamps: HashMap<ClientId, Option<FileMetaStamp>> = HashMap::new();
            let configured_snapshot = self.latest_configured.clone();
            configured_snapshot
                .iter()
                .map(|cfg| {
                    let mut cand = CorrelationConfigCandidate::from(cfg);
                    let env_pairs = self.get_config_env_pairs_cached(
                        cfg.client,
                        &cfg.server_name,
                        &mut checked_stamps,
                    );
                    cand.has_non_tier1_env = env_pairs
                        .iter()
                        .any(|(k, v)| !mcp_pulse_core::policy::auto_wrap::is_tier1_env_kv(k, v));
                    cand.env_pairs = env_pairs;
                    cand
                })
                .collect()
        } else {
            Vec::new()
        };
        let mut next_corr_cache = HashMap::new();

        let mut live_obs = Vec::with_capacity(snap.mcps.len());
        let mut dirty_orphan_upserts = Vec::new();

        for mcp in &mut snap.mcps {
            let key = (mcp.root_pid, mcp.start_abstime);
            if let Some(&raw_proc) = proc_by_pid.get(&mcp.root_pid) {
                let parent_alive = raw_proc.ppid > 1 && live_pids.contains(&raw_proc.ppid);
                let fds = fds_by_pid.get(&mcp.root_pid).cloned().unwrap_or(FdSummary {
                    pipes: Vec::new(),
                    sockets: Vec::new(),
                    vnodes: Vec::new(),
                    total_fds: 0,
                });

                let (tree_totals, child_pids, has_established_non_loopback_tcp, stdin_pipe_state) =
                    if let Some(probe) = tree_probes.get(&key) {
                        (
                            probe.tree_totals,
                            probe.child_pids.clone(),
                            probe.has_non_loopback_tcp,
                            probe.stdin_pipe_state,
                        )
                    } else {
                        let c_pids: Vec<u32> = procs
                            .iter()
                            .filter(|p| p.ppid == mcp.root_pid)
                            .map(|p| p.pid)
                            .collect();
                        let stdin_st = check_stdin_pipe_peer_closed(mcp.root_pid);
                        (TreeRusageTotals::default(), c_pids, false, stdin_st)
                    };

                let sampled_child_set: HashSet<u32> = child_pids.iter().copied().collect();
                let mut idle_verdict = self.idle_tracker.observe_tick(
                    mcp.root_pid,
                    mcp.start_abstime,
                    self.auto_reap.idle_minutes,
                    &UnmanagedIdleSampleInput {
                        boot_uuid: boot_uuid.clone(),
                        uptime_secs,
                        post_wake_grace_until_uptime_secs: self
                            .sleep_wake
                            .post_wake_grace_until_uptime_secs,
                        tree_totals,
                        child_pids,
                        has_established_non_loopback_tcp,
                        foreground: fg_for_idle.clone(),
                        host_bundle_ids: host_bundle_ids.clone(),
                        host_pids: host_pids.clone(),
                    },
                );
                if let UnmanagedIdleVerdict::IdleReady {
                    idle_since_uptime_secs,
                    idle_elapsed_secs,
                    required_secs,
                } = idle_verdict
                {
                    if !native_foreground_is_fresh {
                        // Never accept IdleReady on a stale cached foreground observation;
                        // force a fresh foreground query on the very next poll.
                        self.last_native_fg_at = None;
                        idle_verdict = UnmanagedIdleVerdict::Warming {
                            idle_since_uptime_secs: Some(idle_since_uptime_secs),
                            idle_elapsed_secs,
                            required_secs,
                        };
                    } else {
                        // Re-verify live descendants right before accepting IdleReady so a
                        // child spawned after `collect_all_processes()` cannot be missed.
                        let live_children =
                            collect_descendants_via_proc_listchildpids(mcp.root_pid);
                        let has_new_child = live_children
                            .iter()
                            .any(|pid| !sampled_child_set.contains(pid));
                        if has_new_child
                            || (!live_children.is_empty()
                                && tree_has_established_non_loopback_tcp(
                                    mcp.root_pid,
                                    &live_children,
                                ))
                        {
                            self.idle_tracker
                                .reset_idle_window(mcp.root_pid, mcp.start_abstime);
                            idle_verdict = UnmanagedIdleVerdict::Vetoed {
                                reason: "descendant_changed_before_idle_ready",
                            };
                        }
                    }
                }
                self.latest_idle_verdicts.insert(key, idle_verdict);

                let mut live_host = None;
                let mut cur_pid = raw_proc.pid;
                for _ in 0..32 {
                    let Some(rp) = proc_by_pid.get(&cur_pid) else {
                        break;
                    };
                    if rp.ppid <= 1 || rp.ppid == cur_pid {
                        break;
                    }
                    if let Some(&hst) = host_pids_map.get(&rp.ppid) {
                        live_host = Some((rp.ppid, hst));
                        break;
                    }
                    cur_pid = rp.ppid;
                }

                let obs_opt = self
                    .orphan_tracker
                    .observe_process(
                        mcp.root_pid,
                        mcp.start_abstime,
                        live_host,
                        &boot_uuid,
                        uptime_secs,
                    )
                    .cloned();
                if let Some(ref obs_rec) = obs_opt {
                    self.maybe_record_orphan_persistence(key, obs_rec, &mut dirty_orphan_upserts);
                }
                let host_alive = obs_opt
                    .as_ref()
                    .map(|obs| {
                        live_keys.contains(&(obs.known_host_pid, obs.known_host_start_abstime))
                    })
                    .unwrap_or_else(|| live_host.is_some());

                let is_idle = self.latest_activity.get(&key).is_none_or(|s| s.is_idle())
                    && !has_established_non_loopback_tcp;

                let verdict = evaluate_orphan_with_provenance(&ProvenanceOrphanInput {
                    proc: raw_proc,
                    transport: mcp.transport,
                    parent_alive,
                    host_alive,
                    stdin_pipe_state,
                    fds: &fds,
                    is_idle,
                    is_shared_daemon: mcp.is_shared_daemon,
                    caps: self.fd_caps,
                    observation: obs_opt.as_ref(),
                    current_boot_uuid: &boot_uuid,
                });
                mcp.orphan_verdict = verdict;
                if !matches!(mcp.status, McpStatus::Protected | McpStatus::HostManaged) {
                    match verdict {
                        OrphanVerdict::VerifiedOrphan => mcp.status = McpStatus::Orphan,
                        OrphanVerdict::SuspectedOrphan => mcp.status = McpStatus::SuspectedOrphan,
                        OrphanVerdict::NotOrphan => {}
                    }
                }

                if mcp.client.is_none() && !corr_candidates.is_empty() {
                    let framework_interp =
                        resolve_macos_framework_trampoline_exe(&raw_proc.exe_path);
                    let decision = score_process_to_config_with_lineage(
                        &ProcessCorrelationInput {
                            proc: raw_proc,
                            real_host: &mcp.real_host,
                            resolved_exe_path: (!raw_proc.exe_path.is_empty())
                                .then_some(raw_proc.exe_path.as_str()),
                            resolved_interpreter_path: framework_interp.as_deref(),
                            path_entries: &self.cached_path_snapshot.entries,
                            env_readable: !raw_proc.env_pairs_redacted_handle.is_empty(),
                            process_fingerprint: None,
                        },
                        &corr_candidates,
                        &mut self.lineage,
                    );
                    let score = decision.winner.as_ref().map(|w| w.clamped_score);
                    let w_client = decision.winner.as_ref().map(|w| w.client);
                    let w_srv = decision.winner.as_ref().map(|w| w.server_name.clone());
                    let notes: Vec<String> = decision
                        .scores
                        .iter()
                        .take(3)
                        .map(|s| {
                            format!("{}:{}:{}", s.client.slug(), s.server_name, s.clamped_score)
                        })
                        .collect();
                    next_corr_cache.insert(key, (decision.status, score, w_client, w_srv, notes));
                }
            }

            let skey = format!(
                "{}:{}",
                mcp.client.map(|c| c.slug()).unwrap_or("unmanaged"),
                mcp.server_name
            );
            if self.breaker.is_locked(&skey) {
                mcp.status = McpStatus::HostManaged;
            }

            live_obs.push(LiveMcpObservation {
                client: mcp.client,
                server_name: mcp.server_name.clone(),
                pid: mcp.root_pid,
                start_abstime: mcp.start_abstime,
            });
        }
        self.latest_correlation_cache = next_corr_cache;

        let dead_orphan_keys: Vec<(u32, u64)> = self
            .persisted_orphan_uptimes
            .keys()
            .filter(|k| !live_keys.contains(k))
            .copied()
            .collect();
        for &(pid, st) in &dead_orphan_keys {
            self.persisted_orphan_uptimes.remove(&(pid, st));
            self.orphan_tracker.remove(pid, st);
        }
        if !dirty_orphan_upserts.is_empty() || !dead_orphan_keys.is_empty() {
            let in_tx = self.db.conn().execute_batch("BEGIN IMMEDIATE;").is_ok();
            for rec in &dirty_orphan_upserts {
                let _ = self.db.upsert_orphan_observation(rec);
            }
            for (pid, st) in &dead_orphan_keys {
                let _ = self.db.delete_orphan_observation(*pid, *st);
            }
            if in_tx {
                let _ = self.db.conn().execute_batch("COMMIT;");
            }
        }

        let now_secs = now_epoch_secs();
        if self.flag_pending_has_entries {
            if let Ok(flag_events) = self.flag_verifier.on_live_snapshot(
                &self.db,
                Some(&self.audit),
                &live_obs,
                now_secs,
            ) {
                let cleared_any = !flag_events.is_empty();
                for ev in flag_events {
                    let _ = self.event_tx.send(DaemonEvent::FlagIgnored {
                        client: ev.client.slug().to_string(),
                        server: ev.server_name,
                        reason: "FLAG_IGNORED".to_string(),
                    });
                }
                if cleared_any {
                    self.flag_pending_has_entries = self
                        .db
                        .list_flag_pending()
                        .map(|v| !v.is_empty())
                        .unwrap_or(true);
                }
            }
        }
        self.maybe_tick_flag_verifier(now_secs);

        self.latest_raw_procs = procs;
        self.latest_sys_mem = sys_mem;
        self.latest_snapshot = snap;
        self.seq = self.seq.saturating_add(1);
        let wrapped_slice = wrapped_records_res.as_deref().ok();
        self.rebuild_dto_snapshot_inner(wrapped_slice, refresh_kill_switch);
        let _ = self
            .event_tx
            .send(DaemonEvent::SnapshotUpdated { seq: self.seq });
        wrapped_records_res
    }

    fn maybe_record_orphan_persistence(
        &mut self,
        key: (u32, u64),
        obs_rec: &OrphanObservationRecord,
        dirty_orphan_upserts: &mut Vec<OrphanObservationRecord>,
    ) -> bool {
        let prev = self.persisted_orphan_uptimes.get(&key).copied();
        if !should_persist_orphan_observation(prev, obs_rec) {
            return false;
        }
        self.persisted_orphan_uptimes.insert(
            key,
            PersistedOrphanState {
                last_seen_uptime_secs: obs_rec.last_seen_uptime_secs,
                known_host_pid: obs_rec.known_host_pid,
                known_host_start_abstime: obs_rec.known_host_start_abstime,
            },
        );
        dirty_orphan_upserts.push(obs_rec.clone());
        true
    }

    fn reload_configured_servers(&mut self) {
        self.invalidate_snapshot_caches();
        let cfg_cache = self.load_configured_servers();
        for (client, list) in cfg_cache.parsed_by_client {
            self.last_known_servers_by_client.insert(client, list);
        }
        self.latest_configured = cfg_cache.all;
        self.latest_parsed_meta = cfg_cache.parsed_meta;
        self.latest_claude_project_servers = cfg_cache.claude_project_servers;
        let proc_by_pid: HashMap<u32, &RawProcess> =
            self.latest_raw_procs.iter().map(|p| (p.pid, p)).collect();
        self.latest_project_hints = Self::compute_project_hints_with_cache(
            &mut self.project_hints_cache,
            &proc_by_pid,
            &self.latest_snapshot,
        );
    }

    fn reconcile_post_wrap_restarts_with_records(
        &self,
        procs: &[RawProcess],
        records: &[WrappedServerRecord],
    ) -> bool {
        let mut cleared_any = false;
        for rec in records {
            if !rec.host_was_running_at_wrap {
                continue;
            }
            if let (Some(pid), Some(start_abstime)) = (
                rec.host_main_pid_at_wrap,
                rec.host_main_start_abstime_at_wrap,
            ) {
                let still_alive = procs
                    .iter()
                    .any(|p| p.pid == pid && p.start_abstime == start_abstime);
                if !still_alive
                    && self
                        .db
                        .clear_restart_required_for_server(&rec.server_id)
                        .unwrap_or(false)
                {
                    cleared_any = true;
                }
            }
        }
        cleared_any
    }

    fn clear_lineage_path_cache(&mut self) {
        self.path_cache_epoch = self.path_cache_epoch.wrapping_add(1);
        self.lineage.clear_path_cache();
    }

    fn invalidate_snapshot_caches(&mut self) {
        self.config_env_cache.clear();
        self.parsed_client_configs_cache.clear();
        self.stashed_servers_cache = None;
        self.project_hints_cache = None;
        self.binary_health_cache.clear();
        self.manifest_metrics_cache.clear();
        self.wrapped_restart_sync_dirty = true;
        self.clear_lineage_path_cache();
    }

    fn read_file_meta_stamp(path: &Path) -> Option<FileMetaStamp> {
        use std::os::unix::fs::MetadataExt;
        let meta = fs::metadata(path).ok()?;
        Some((
            meta.dev(),
            meta.ino(),
            meta.size(),
            meta.mtime(),
            meta.mtime_nsec(),
            meta.ctime(),
            meta.ctime_nsec(),
        ))
    }

    fn get_config_env_pairs_with_cache(
        home: &Path,
        cache: &mut HashMap<ClientId, ConfigEnvFileCache>,
        client: ClientId,
        server_name: &str,
        checked_stamps: &mut HashMap<ClientId, Option<FileMetaStamp>>,
    ) -> Vec<(String, String)> {
        if client == ClientId::Hermes {
            return Vec::new();
        }
        let stamp = *checked_stamps.entry(client).or_insert_with(|| {
            let path = client.default_config_path(home);
            Self::read_file_meta_stamp(&path)
        });
        let entry = cache.entry(client).or_default();
        if entry.stamp != stamp {
            entry.stamp = stamp;
            entry.by_server.clear();
        }
        if stamp.is_none() {
            return Vec::new();
        }
        if let Some(cached) = entry.by_server.get(server_name) {
            return cached.clone();
        }
        let Ok(parsed) = extract_config_env_pairs_checked(home, client, server_name) else {
            return Vec::new();
        };
        if entry.by_server.len() >= SNAPSHOT_HELPER_CACHE_MAX_ENTRIES {
            entry.by_server.clear();
        }
        entry
            .by_server
            .insert(server_name.to_string(), parsed.clone());
        parsed
    }

    fn get_config_env_pairs_cached(
        &mut self,
        client: ClientId,
        server_name: &str,
        checked_stamps: &mut HashMap<ClientId, Option<FileMetaStamp>>,
    ) -> Vec<(String, String)> {
        Self::get_config_env_pairs_with_cache(
            &self.config.home,
            &mut self.config_env_cache,
            client,
            server_name,
            checked_stamps,
        )
    }

    fn compute_binary_health_with_cache(
        cache: &mut HashMap<(String, String, Option<String>), (Instant, String)>,
        wrapped: Option<&WrappedServerRecord>,
        path_entries: &[String],
    ) -> String {
        let Some(rec) = wrapped else {
            return "ok".to_string();
        };
        if rec.binary_sha256.is_none() {
            return "ok".to_string();
        }
        let key = (
            rec.server_id.clone(),
            rec.original_command_json.clone(),
            rec.binary_sha256.clone(),
        );
        let now = Instant::now();
        if let Some((ts, cached)) = cache.get(&key) {
            if now.duration_since(*ts) < BINARY_HEALTH_CACHE_TTL {
                return cached.clone();
            }
        }
        let health = compute_binary_health(Some(rec), path_entries);
        if !cache.contains_key(&key) && cache.len() >= SNAPSHOT_HELPER_CACHE_MAX_ENTRIES {
            cache.retain(|_, (ts, _)| now.duration_since(*ts) < BINARY_HEALTH_CACHE_TTL);
            if cache.len() >= SNAPSHOT_HELPER_CACHE_MAX_ENTRIES {
                cache.clear();
            }
        }
        cache.insert(key, (now, health.clone()));
        health
    }

    fn resolve_manifest_metrics_with_cache(
        paths: &AppPaths,
        db: &StateDb,
        cache: &mut HashMap<String, (Instant, Option<CachedManifestMetrics>)>,
        server_id: Option<&str>,
    ) -> Option<CachedManifestMetrics> {
        let sid = server_id?;
        let now = Instant::now();
        if let Some((ts, cached)) = cache.get(sid) {
            if now.duration_since(*ts) < MANIFEST_METRICS_CACHE_TTL {
                return cached.clone();
            }
        }
        let metrics = Self::resolve_manifest_metrics_uncached(paths, db, sid);
        if !cache.contains_key(sid) && cache.len() >= SNAPSHOT_HELPER_CACHE_MAX_ENTRIES {
            cache.retain(|_, (ts, _)| now.duration_since(*ts) < MANIFEST_METRICS_CACHE_TTL);
            if cache.len() >= SNAPSHOT_HELPER_CACHE_MAX_ENTRIES {
                cache.clear();
            }
        }
        cache.insert(sid.to_string(), (now, metrics.clone()));
        metrics
    }

    fn resolve_manifest_metrics_uncached(
        paths: &AppPaths,
        db: &StateDb,
        sid: &str,
    ) -> Option<CachedManifestMetrics> {
        let parts = load_raw_manifest_parts(paths, db, sid)?;
        let mode = db
            .get_tool_policy_mode(sid)
            .ok()
            .flatten()
            .filter(|m| matches!(m.as_str(), "denylist" | "allowlist"))
            .unwrap_or_else(|| "denylist".to_string());
        let policies: HashMap<String, bool> = db
            .list_tool_policies(sid)
            .unwrap_or_default()
            .into_iter()
            .map(|p| (p.tool_name, p.enabled))
            .collect();
        let enabled_mask = compute_tool_enabled_mask(&parts.tools, &mode, &policies);
        let disabled_tools_count = enabled_mask.iter().filter(|&&en| !en).count() as u32;
        let breakdown = estimate_manifest_tokens(
            &parts.tools,
            Some(&enabled_mask),
            parts.instructions.as_deref(),
            &parts.prompts,
            &parts.resources,
        );
        Some(CachedManifestMetrics {
            tools_count: u32::try_from(parts.tools.len()).unwrap_or(u32::MAX),
            disabled_tools_count,
            estimated_tokens: breakdown.enabled_tokens,
            saved_tokens: breakdown.saved_tokens,
            token_grade: breakdown.server_grade.to_string(),
        })
    }

    fn maybe_tick_flag_verifier(&mut self, now_secs: i64) {
        let now_inst = Instant::now();
        let should_run = self
            .last_flag_rearm_at
            .is_none_or(|prev| now_inst.duration_since(prev) >= Duration::from_secs(60));
        if !should_run {
            return;
        }
        self.last_flag_rearm_at = Some(now_inst);

        // Sync pending-flag presence once per 60s (and on initial/forced tick) so hot 2s ticks
        // skip `list_flag_pending()` when empty while still noticing external reload/rearm state.
        let pending = match self.db.list_flag_pending() {
            Ok(list) => list,
            Err(err) => {
                tracing::warn!(error = %err, "flag_verifier list_flag_pending failed");
                return;
            }
        };
        if pending.is_empty() {
            self.flag_pending_has_entries = false;
            return;
        }
        self.flag_pending_has_entries = true;

        let mut by_client: HashMap<ClientId, Vec<ParsedServer>> = HashMap::new();
        for cfg in &self.latest_configured {
            let meta = self
                .latest_parsed_meta
                .get(&(cfg.client, cfg.server_name.clone()));
            let (transport, wrappable, has_env, env_refs) = match meta {
                Some(m) => (m.transport, m.wrappable, m.has_env, m.env_refs.clone()),
                None => {
                    let (t, w) = if cfg.command.is_none() && cfg.url.is_some() {
                        (TransportKind::Remote, false)
                    } else if cfg.command.is_some() {
                        (TransportKind::Stdio, true)
                    } else {
                        (TransportKind::InvalidOrEmpty, false)
                    };
                    (t, w, false, Vec::new())
                }
            };
            by_client.entry(cfg.client).or_default().push(ParsedServer {
                name: cfg.server_name.clone(),
                enabled: cfg.enabled,
                command: cfg.command.clone(),
                args: cfg.args.clone(),
                url: cfg.url.clone(),
                has_env,
                env_refs,
                transport,
                wrappable,
                warning: None,
                ambiguous: false,
                project_scoped: false,
                blocked_reason_code: None,
                wrap_blocked_reason: None,
                remote_transport: None,
                remote_url_display: None,
                remote_has_headers: false,
            });
        }
        let client_configs: Vec<(ClientId, Vec<ParsedServer>)> = by_client.into_iter().collect();
        match self
            .flag_verifier
            .tick_rearm_or_expire(&self.db, &client_configs, now_secs)
        {
            Ok(summary) => {
                if summary.expired > 0 {
                    self.flag_pending_has_entries = self
                        .db
                        .list_flag_pending()
                        .map(|v| !v.is_empty())
                        .unwrap_or(true);
                }
            }
            Err(err) => {
                tracing::warn!(error = %err, "flag_verifier tick_rearm_or_expire failed");
            }
        }
    }

    fn compute_project_hints_with_cache(
        cache: &mut Option<(Instant, Vec<String>, Vec<ProjectLevelConfigHint>)>,
        proc_by_pid: &HashMap<u32, &RawProcess>,
        snap: &ClassifiedSnapshot,
    ) -> Vec<ProjectLevelConfigHint> {
        let mut unique_cwds: Vec<String> = Vec::new();
        for mcp in &snap.mcps {
            if let Some(cwd) = mcp.cwd.as_deref().filter(|c| !c.is_empty()) {
                unique_cwds.push(cwd.to_string());
            } else if let Some(cwd) = proc_by_pid
                .get(&mcp.root_pid)
                .and_then(|p| p.cwd.as_deref())
                .filter(|c| !c.is_empty())
            {
                unique_cwds.push(cwd.to_string());
            }
            for child in &mcp.children {
                if let Some(cwd) = proc_by_pid
                    .get(&child.pid)
                    .and_then(|p| p.cwd.as_deref())
                    .filter(|c| !c.is_empty())
                {
                    unique_cwds.push(cwd.to_string());
                }
            }
        }
        for host in &snap.ai_hosts {
            if let Some(cwd) = proc_by_pid
                .get(&host.root_pid)
                .and_then(|p| p.cwd.as_deref())
                .filter(|c| !c.is_empty())
            {
                unique_cwds.push(cwd.to_string());
            }
            for p in &host.processes {
                if let Some(cwd) = proc_by_pid
                    .get(&p.pid)
                    .and_then(|rp| rp.cwd.as_deref())
                    .filter(|c| !c.is_empty())
                {
                    unique_cwds.push(cwd.to_string());
                }
            }
        }
        unique_cwds.sort_unstable();
        unique_cwds.dedup();
        match cache {
            Some((cached_at, cached_cwds, hints))
                if cached_at.elapsed() < PROJECT_HINTS_CACHE_TTL && *cached_cwds == unique_cwds =>
            {
                hints.clone()
            }
            _ => {
                let live_hints: Vec<LiveMcpHint> = unique_cwds
                    .iter()
                    .map(|cwd| LiveMcpHint {
                        server_name: String::new(),
                        cwd: Some(cwd.clone()),
                    })
                    .collect();
                let fresh = detect_project_level_configs(&live_hints);
                *cache = Some((Instant::now(), unique_cwds, fresh.clone()));
                fresh
            }
        }
    }

    fn load_configured_servers(&mut self) -> ConfiguredCache {
        let mut all = Vec::new();
        let mut parsed_meta: HashMap<(ClientId, String), ParsedServerMeta> = HashMap::new();
        let mut parsed_by_client: HashMap<ClientId, Vec<ConfiguredServer>> = HashMap::new();
        let mut claude_project_servers: Vec<ClaudeProjectServer> = Vec::new();

        for loc in discover_client_configs(&self.config.home) {
            if !loc.exists {
                self.parsed_client_configs_cache.remove(&loc.client);
                continue;
            }
            let stamp = Self::read_file_meta_stamp(&loc.path);
            let cache_hit = self
                .parsed_client_configs_cache
                .get(&loc.client)
                .is_some_and(|c| c.path == loc.path && c.stamp == stamp && stamp.is_some());
            if !cache_hit {
                let Ok(raw) = fs::read_to_string(&loc.path) else {
                    self.parsed_client_configs_cache.remove(&loc.client);
                    continue;
                };
                let adapter = adapter_for(loc.client);
                let Ok(parsed) = adapter.list_servers(&raw) else {
                    self.parsed_client_configs_cache.remove(&loc.client);
                    continue;
                };
                let cc_projects = if loc.client == ClientId::ClaudeCode {
                    list_claude_code_project_servers_from_str(&raw)
                } else {
                    Vec::new()
                };
                let mut servers = Vec::with_capacity(parsed.len());
                let mut metas = Vec::with_capacity(parsed.len());
                for s in parsed {
                    let mut env_refs = s.env_refs.clone();
                    env_refs.sort();
                    let safety_class =
                        classify_safety_class(&s.name, s.command.as_deref(), &s.args, &env_refs);
                    let keychain_env_keys = if s.has_env {
                        extract_keychain_env_keys_from_raw(loc.client, &raw, &s.name)
                    } else {
                        Vec::new()
                    };
                    metas.push((
                        s.name.clone(),
                        ParsedServerMeta {
                            transport: s.transport,
                            wrappable: s.wrappable,
                            has_env: s.has_env,
                            env_refs,
                            safety_class,
                            blocked_reason_code: s.blocked_reason_code,
                            wrap_blocked_reason: s.wrap_blocked_reason,
                            remote_transport: s.remote_transport,
                            remote_url_display: s.remote_url_display,
                            remote_has_headers: s.remote_has_headers,
                            keychain_env_keys,
                        },
                    ));
                    servers.push(ConfiguredServer {
                        client: loc.client,
                        server_name: s.name,
                        command: s.command,
                        args: s.args,
                        url: s.url,
                        enabled: s.enabled,
                        project_level: false,
                        expected_fingerprint: None,
                    });
                }
                self.parsed_client_configs_cache.insert(
                    loc.client,
                    CachedClientServers {
                        path: loc.path,
                        stamp,
                        servers,
                        parsed_meta: metas,
                        claude_project_servers: cc_projects,
                    },
                );
            }

            if let Some(cached) = self.parsed_client_configs_cache.get(&loc.client) {
                if !cached.claude_project_servers.is_empty() {
                    claude_project_servers.extend(cached.claude_project_servers.iter().cloned());
                }
                let client_entries = parsed_by_client.entry(loc.client).or_default();
                for (name, meta) in &cached.parsed_meta {
                    parsed_meta.insert((loc.client, name.clone()), meta.clone());
                }
                for cfg in &cached.servers {
                    let mut entry = cfg.clone();
                    entry.expected_fingerprint = entry.command.as_ref().map(|cmd| {
                        let canon_cmd = self.lineage.canonicalize_path_cached(cmd);
                        compute_fingerprint_precanonical(
                            &canon_cmd,
                            &entry.args,
                            None,
                            &[],
                            &self.salt,
                        )
                    });
                    client_entries.push(entry.clone());
                    all.push(entry);
                }
            }
        }

        // Also include stashed disabled servers so UI can toggle them back ON!
        let stash_stamp = Self::read_file_meta_stamp(self.stash.stash_dir_path());
        let stashed_list = match &self.stashed_servers_cache {
            Some((cached_at, cached_stamp, entries))
                if cached_at.elapsed() < PROJECT_HINTS_CACHE_TTL
                    && *cached_stamp == stash_stamp =>
            {
                entries.clone()
            }
            _ => {
                let fresh = self.stash.list_stashed().unwrap_or_default();
                self.stashed_servers_cache = Some((Instant::now(), stash_stamp, fresh.clone()));
                fresh
            }
        };
        for (client, server_name) in stashed_list {
            if !all
                .iter()
                .any(|c| c.client == client && c.server_name == server_name)
            {
                all.push(ConfiguredServer {
                    client,
                    server_name,
                    command: None,
                    args: Vec::new(),
                    url: None,
                    enabled: false,
                    project_level: false,
                    expected_fingerprint: None,
                });
            }
        }

        ConfiguredCache {
            all,
            parsed_meta,
            parsed_by_client,
            claude_project_servers,
        }
    }

    fn resolve_running_attribution(
        m: &mcp_pulse_core::model::McpGroup,
        pool_match: Option<&SharedPoolEntryDto>,
        wrapped_by_id: &HashMap<&str, &WrappedServerRecord>,
    ) -> (Option<ClientId>, String, String) {
        if let Some(c) = m.client {
            (Some(c), m.server_name.clone(), m.real_host.clone())
        } else if let Some(pe) = pool_match {
            if let Some(w) = wrapped_by_id.get(pe.server_id.as_str()) {
                let host = if m.real_host.is_empty() || m.real_host == "Unknown" {
                    client_real_host_name(w.client).to_string()
                } else {
                    m.real_host.clone()
                };
                (Some(w.client), w.server_name.clone(), host)
            } else {
                (None, m.server_name.clone(), m.real_host.clone())
            }
        } else {
            (None, m.server_name.clone(), m.real_host.clone())
        }
    }

    fn is_pending_first_launch(&self, w: &WrappedServerRecord) -> bool {
        if w.host_was_running_at_wrap {
            return false;
        }
        let stub_connected_at_version = self
            .connected_stubs
            .get(&w.server_id)
            .is_some_and(|s| s.config_version >= w.wrapped_config_version)
            || self
                .latest_pool_stats
                .active_stub_config_versions
                .get(&w.server_id)
                .is_some_and(|&ver| ver >= w.wrapped_config_version);
        !stub_connected_at_version
    }

    fn rebuild_dto_snapshot(&mut self) {
        self.rebuild_dto_snapshot_inner(None, true);
    }

    fn rebuild_dto_snapshot_inner(
        &mut self,
        wrapped_override: Option<&[WrappedServerRecord]>,
        refresh_kill_switch: bool,
    ) {
        let mut mcps = Vec::new();
        let mut matched_configured = HashSet::new();
        let kill_switch_active = if refresh_kill_switch {
            let active = check_kill_switch_file(&self.paths);
            self.v2_kill_switch_active = active;
            active
        } else {
            self.v2_kill_switch_active
        };

        let owned_wrapped: Vec<WrappedServerRecord>;
        let wrapped_records: &[WrappedServerRecord] = match wrapped_override {
            Some(slice) => slice,
            None => {
                owned_wrapped = self.db.list_wrapped_servers().unwrap_or_default();
                &owned_wrapped
            }
        };
        let mut wrapped_by_id: HashMap<&str, &WrappedServerRecord> =
            HashMap::with_capacity(wrapped_records.len());
        let mut wrapped_by_client_server: HashMap<(ClientId, &str), &WrappedServerRecord> =
            HashMap::with_capacity(wrapped_records.len());
        for r in wrapped_records {
            wrapped_by_id.insert(r.server_id.as_str(), r);
            wrapped_by_client_server.insert((r.client, r.server_name.as_str()), r);
        }
        let all_synced_links = self.db.list_synced_links().unwrap_or_default();
        let mut links_by_source: HashMap<String, Vec<SyncedLinkDto>> = HashMap::new();
        let mut synced_targets: HashSet<(ClientId, String)> = HashSet::new();
        for link in &all_synced_links {
            synced_targets.insert((link.target_client, link.target_server_name.clone()));
            links_by_source
                .entry(link.source_server_id.clone())
                .or_default()
                .push(synced_link_to_dto(link));
        }

        let all_remote_links = self.db.list_remote_synced_links().unwrap_or_default();
        let mut remote_links_by_source: HashMap<(ClientId, String), Vec<SyncedLinkDto>> =
            HashMap::new();
        for rlink in &all_remote_links {
            remote_links_by_source
                .entry((rlink.source_client, rlink.source_server_name.clone()))
                .or_default()
                .push(remote_synced_link_to_dto(rlink));
        }

        let tool_pins_by_id: HashMap<String, ToolPinRecord> = self
            .db
            .list_tool_pins()
            .unwrap_or_default()
            .into_iter()
            .map(|p| (p.server_id.clone(), p))
            .collect();

        // Read-only 24h activity lookup (NEVER triggers SQLite writes).
        let activity_by_server = self.get_24h_activity_by_server_readonly();

        let mut pool_by_pid: HashMap<u32, &SharedPoolEntryDto> = HashMap::new();
        let mut pool_by_server_id: HashMap<&str, Vec<&SharedPoolEntryDto>> = HashMap::new();
        for inst in &self.latest_pool_stats.instances {
            if let Some(pid) = inst.pid {
                pool_by_pid.insert(pid, inst);
            }
            pool_by_server_id
                .entry(inst.server_id.as_str())
                .or_default()
                .push(inst);
        }

        let boot_uuid = self.sleep_wake.boot_uuid.clone();
        let uptime_secs = clock_uptime_raw_secs();
        let now_secs = now_epoch_secs();
        let now_ms = now_unix_ms() as i64;
        let mut checked_env_stamps: HashMap<ClientId, Option<FileMetaStamp>> = HashMap::new();

        for m in &self.latest_snapshot.mcps {
            let pool_match = pool_by_pid.get(&m.root_pid).copied();
            let (mut effective_client, mut effective_server_name, mut effective_real_host) =
                Self::resolve_running_attribution(m, pool_match, &wrapped_by_id);
            let mut correlation_status = if effective_client.is_some() {
                "exact".to_string()
            } else {
                "unmanaged".to_string()
            };
            if effective_client.is_none() {
                if let Some((status, _score, corr_client, corr_srv, _notes)) = self
                    .latest_correlation_cache
                    .get(&(m.root_pid, m.start_abstime))
                {
                    match status {
                        CorrelationStatus::Exact => {
                            correlation_status = "exact".to_string();
                            if let (Some(c), Some(s)) = (corr_client, corr_srv) {
                                effective_client = Some(*c);
                                effective_server_name = s.clone();
                                if effective_real_host.is_empty()
                                    || effective_real_host == "Unknown"
                                {
                                    effective_real_host = client_real_host_name(*c).to_string();
                                }
                            }
                        }
                        CorrelationStatus::Strong => {
                            correlation_status = "strong".to_string();
                            if let (Some(c), Some(s)) = (corr_client, corr_srv) {
                                effective_client = Some(*c);
                                effective_server_name = s.clone();
                                if effective_real_host.is_empty()
                                    || effective_real_host == "Unknown"
                                {
                                    effective_real_host = client_real_host_name(*c).to_string();
                                }
                            }
                        }
                        CorrelationStatus::Ambiguous => {
                            correlation_status = "ambiguous".to_string();
                        }
                        CorrelationStatus::Unmatched => {
                            correlation_status = "unmanaged".to_string();
                        }
                    }
                }
            }

            let client_slug = effective_client
                .map(|c| c.slug().to_string())
                .unwrap_or_else(|| "unmanaged".to_string());
            let matched_cfg = if let Some(c) = effective_client {
                matched_configured.insert((c, effective_server_name.clone()));
                self.latest_configured
                    .iter()
                    .find(|cfg| cfg.client == c && cfg.server_name == effective_server_name)
            } else {
                None
            };
            let configured_enabled = matched_cfg.map(|cfg| cfg.enabled).unwrap_or(true);

            let fp_prefix =
                (!m.fingerprint.is_empty()).then(|| m.fingerprint.chars().take(12).collect());
            let protected = m.status == McpStatus::Protected
                || self
                    .auto_reap
                    .protected_apps
                    .iter()
                    .any(|p| p.eq_ignore_ascii_case(&effective_server_name));

            let wrapped_rec = effective_client.and_then(|c| {
                wrapped_by_client_server
                    .get(&(c, effective_server_name.as_str()))
                    .copied()
            });
            let server_id = wrapped_rec
                .map(|w| w.server_id.clone())
                .or_else(|| pool_match.map(|pe| pe.server_id.clone()));
            let proxy_state = if let Some(pe) = pool_match {
                pe.state
            } else if let Some(sid) = server_id.as_deref() {
                if wrapped_rec.is_some() {
                    pool_by_server_id
                        .get(sid)
                        .map(|entries| aggregate_proxy_state(entries))
                        .unwrap_or(ProxyInstanceStateDto::Sleeping)
                } else {
                    ProxyInstanceStateDto::Direct
                }
            } else {
                ProxyInstanceStateDto::Direct
            };
            let share_mode = wrapped_rec
                .map(|w| w.share_mode.clone())
                .or_else(|| pool_match.map(|pe| pe.share_mode.clone()))
                .unwrap_or_default();
            let meta = effective_client.and_then(|c| {
                self.latest_parsed_meta
                    .get(&(c, effective_server_name.clone()))
            });
            let is_remote = meta.is_some_and(|mt| mt.transport == TransportKind::Remote)
                || matched_cfg.is_some_and(|c| c.command.is_none() && c.url.is_some());
            let is_synced_stub = effective_client
                .is_some_and(|c| synced_targets.contains(&(c, effective_server_name.clone())));
            let (can_wrap, mut blocked_reason_code, mut wrap_blocked_reason) =
                compute_wrap_eligibility_v2_3(
                    effective_client,
                    matched_cfg,
                    is_remote,
                    meta.is_none_or(|mt| mt.wrappable),
                    wrapped_rec.is_some(),
                    is_synced_stub,
                    kill_switch_active,
                );
            if blocked_reason_code.as_deref() == Some("non_wrappable_entry") {
                if let Some(code) = meta.and_then(|mt| mt.blocked_reason_code.as_deref()) {
                    blocked_reason_code = Some(code.to_string());
                    wrap_blocked_reason = meta
                        .and_then(|mt| mt.wrap_blocked_reason.clone())
                        .or_else(|| Some(wrap_block_reason_message(code).to_string()));
                }
            }
            let desc_en = describe_server_en(
                &effective_server_name,
                matched_cfg.and_then(|c| c.command.as_deref()).unwrap_or(""),
                matched_cfg.map(|c| c.args.as_slice()).unwrap_or(&[]),
            );
            let manifest_metrics = Self::resolve_manifest_metrics_with_cache(
                &self.paths,
                &self.db,
                &mut self.manifest_metrics_cache,
                server_id.as_deref(),
            );
            let tools_count = manifest_metrics.as_ref().map(|mm| mm.tools_count);
            let estimated_tokens = manifest_metrics.as_ref().map(|mm| mm.estimated_tokens);
            let token_grade = manifest_metrics.as_ref().map(|mm| mm.token_grade.clone());
            let disabled_tools_count = manifest_metrics
                .as_ref()
                .map(|mm| mm.disabled_tools_count)
                .unwrap_or(0);
            let saved_tokens = manifest_metrics
                .as_ref()
                .map(|mm| mm.saved_tokens)
                .unwrap_or(0);
            let (tool_calls_24h, last_tool_call_unix_ms) = server_id
                .as_deref()
                .and_then(|sid| activity_by_server.get(sid).copied())
                .unwrap_or((0, None));
            let drift_status = server_id
                .as_deref()
                .and_then(|sid| tool_pins_by_id.get(sid))
                .map(|p| p.drift_state.clone());
            let config_path = effective_client.map(|c| {
                c.default_config_path(&self.config.home)
                    .display()
                    .to_string()
            });
            let keychain_env_keys = if let Some(w) = wrapped_rec {
                extract_keychain_env_keys_from_wrapped(w)
            } else {
                meta.map(|mt| mt.keychain_env_keys.clone())
                    .unwrap_or_default()
            };
            let remote_transport = meta
                .and_then(|mt| mt.remote_transport)
                .map(|rt| rt.as_str().to_string());
            let remote_url_display =
                meta.and_then(|mt| mt.remote_url_display.clone())
                    .or_else(|| {
                        if is_remote {
                            matched_cfg
                                .and_then(|c| c.url.as_deref())
                                .map(sanitize_remote_url_display)
                                .filter(|s| !s.is_empty())
                        } else {
                            None
                        }
                    });
            let remote_has_headers = meta.is_some_and(|mt| mt.remote_has_headers);
            let tools_cached =
                tools_count.is_some() && proxy_state != ProxyInstanceStateDto::Active;
            let restart_required = wrapped_rec.is_some_and(|w| w.host_was_running_at_wrap);
            let env_refs = meta.map(|mt| mt.env_refs.clone()).unwrap_or_default();
            let safety_class = wrapped_rec
                .map(|w| w.safety_class.clone())
                .or_else(|| meta.map(|mt| mt.safety_class.as_str().to_string()))
                .unwrap_or_else(|| {
                    classify_safety_class(
                        &effective_server_name,
                        matched_cfg.and_then(|c| c.command.as_deref()),
                        matched_cfg.map(|c| c.args.as_slice()).unwrap_or(&[]),
                        &env_refs,
                    )
                    .as_str()
                    .to_string()
                });
            let synced_links = if wrapped_rec.is_some() {
                server_id
                    .as_deref()
                    .and_then(|sid| links_by_source.get(sid))
                    .cloned()
                    .unwrap_or_default()
            } else if is_remote {
                effective_client
                    .and_then(|c| remote_links_by_source.get(&(c, effective_server_name.clone())))
                    .cloned()
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            let lock_owner = pool_match.and_then(|pe| pe.lock_owner.clone()).or_else(|| {
                server_id.as_deref().and_then(|sid| {
                    pool_by_server_id
                        .get(sid)
                        .and_then(|entries| entries.iter().find_map(|e| e.lock_owner.clone()))
                })
            });
            let pending_first_launch = wrapped_rec.is_some_and(|w| self.is_pending_first_launch(w));

            let env_pairs = effective_client
                .map(|c| {
                    Self::get_config_env_pairs_with_cache(
                        &self.config.home,
                        &mut self.config_env_cache,
                        c,
                        &effective_server_name,
                        &mut checked_env_stamps,
                    )
                })
                .unwrap_or_default();
            let cwd_state = matched_cfg.map(config_cwd_state).unwrap_or_else(|| {
                m.cwd
                    .clone()
                    .map(CwdState::Known)
                    .unwrap_or(CwdState::Global)
            });
            let (logical_id, cross_client_group) = compute_logical_and_group_cached(
                &self.hmac_key,
                &mut self.lineage,
                effective_client,
                &effective_server_name,
                matched_cfg.and_then(|c| c.command.as_deref()),
                matched_cfg.map(|c| c.args.as_slice()).unwrap_or(&[]),
                &cwd_state,
                &env_pairs,
            );
            let (restart_action_kind, restart_target_bundle_id) =
                compute_restart_action(effective_client);
            let binary_health = Self::compute_binary_health_with_cache(
                &mut self.binary_health_cache,
                wrapped_rec,
                &self.cached_path_snapshot.entries,
            );
            let active_stub_count: u32 = server_id
                .as_deref()
                .map(|sid| {
                    let from_pool: usize = pool_by_server_id
                        .get(sid)
                        .map(|entries| {
                            entries
                                .iter()
                                .map(|e| e.attached_clients.len().max(usize::from(e.pid.is_some())))
                                .sum()
                        })
                        .unwrap_or(0);
                    let from_stubs = usize::from(
                        self.latest_pool_stats
                            .active_stub_config_versions
                            .contains_key(sid)
                            || self.connected_stubs.contains_key(sid),
                    );
                    from_pool.max(from_stubs) as u32
                })
                .unwrap_or(0);
            let legacy_direct_pid = if wrapped_rec.is_some() && pool_match.is_none() {
                Some(m.root_pid)
            } else {
                wrapped_rec.and_then(|w| w.legacy_direct_pid)
            };
            let restart_state = wrapped_rec
                .map(|w| {
                    compute_effective_restart_state(
                        w,
                        configured_enabled,
                        active_stub_count,
                        legacy_direct_pid,
                        &self.latest_raw_procs,
                        &boot_uuid,
                        uptime_secs,
                    )
                })
                .unwrap_or_else(|| "none".to_string());
            let idle_sleep_deadline_unix_ms = pool_match
                .and_then(|pe| pe.idle_seconds_remaining)
                .map(|rem| now_ms.saturating_add((rem as i64).saturating_mul(1000)))
                .or_else(|| {
                    self.latest_idle_verdicts
                        .get(&(m.root_pid, m.start_abstime))
                        .and_then(|v| match v {
                            UnmanagedIdleVerdict::Warming {
                                idle_elapsed_secs,
                                required_secs,
                                ..
                            } => Some(
                                now_ms.saturating_add(
                                    (required_secs.saturating_sub(*idle_elapsed_secs) as i64)
                                        .saturating_mul(1000),
                                ),
                            ),
                            UnmanagedIdleVerdict::IdleReady { .. } => Some(now_ms),
                            UnmanagedIdleVerdict::Vetoed { .. } => None,
                        })
                });
            let auto_sleep_eligible = wrapped_rec.and_then(|w| w.auto_sleep_eligible);
            let can_lock = !protected;
            let can_quit = !protected && !is_remote && m.root_pid != 0;
            let instance_id = server_id.clone();

            mcps.push(McpEntryDto {
                name: effective_server_name,
                client: client_slug,
                description_vi: format!(
                    "{} — {}",
                    m.description_vi.short_title, m.description_vi.summary
                ),
                description_en: format!("{} — {}", desc_en.short_title, desc_en.summary),
                status: map_mcp_status(m.status),
                configured_enabled,
                project_scoped: false,
                project_config_path: None,
                pid: Some(m.root_pid),
                start_abstime: Some(m.start_abstime),
                self_phys_footprint_mb: if is_remote {
                    0
                } else {
                    bytes_to_mb_round(m.self_phys_footprint_bytes)
                },
                tree_upper_bound_mb: if is_remote {
                    0
                } else {
                    bytes_to_mb_round(m.tree_upper_bound_bytes)
                },
                fingerprint_prefix: fp_prefix,
                child_pids: m.children.iter().map(|c| c.pid).collect(),
                protected,
                can_toggle: effective_client.is_some(),
                can_kill: !protected && !is_remote,
                real_host: effective_real_host,
                logical_fingerprint: m.logical_fingerprint.clone(),
                logical_duplicate_count: m.logical_duplicate_count,
                stale_cwd: m.stale_cwd,
                proxy_state,
                share_mode,
                can_wrap: can_wrap && !is_remote,
                wrap_blocked_reason,
                server_id,
                is_remote,
                tools_count,
                tools_cached,
                restart_required,
                env_refs,
                safety_class,
                synced_links,
                lock_owner,
                pending_first_launch,
                logical_id,
                instance_id,
                cross_client_group,
                correlation_status,
                can_lock,
                can_quit,
                restart_action_kind,
                restart_target_bundle_id,
                blocked_reason_code,
                binary_health,
                restart_state,
                active_stub_count,
                idle_sleep_deadline_unix_ms,
                legacy_direct_pid,
                auto_sleep_eligible,
                estimated_tokens,
                token_grade,
                disabled_tools_count,
                saved_tokens,
                last_tool_call_unix_ms,
                tool_calls_24h,
                drift_status,
                config_path,
                keychain_env_keys,
                remote_transport,
                remote_url_display,
                remote_has_headers,
            });
        }

        // Add configured-but-not-running (or stashed / sleeping proxy) servers so UI can control them.
        for cfg in &self.latest_configured {
            if matched_configured.contains(&(cfg.client, cfg.server_name.clone())) {
                continue;
            }
            let desc = describe_server(
                &cfg.server_name,
                cfg.command.as_deref().unwrap_or(""),
                &cfg.args,
            );
            let desc_en = describe_server_en(
                &cfg.server_name,
                cfg.command.as_deref().unwrap_or(""),
                &cfg.args,
            );
            let wrapped_rec = wrapped_by_client_server
                .get(&(cfg.client, cfg.server_name.as_str()))
                .copied();
            let sid = wrapped_rec.map(|w| w.server_id.clone());
            let proxy_state = if let Some(sid_str) = sid.as_deref() {
                pool_by_server_id
                    .get(sid_str)
                    .map(|entries| aggregate_proxy_state(entries))
                    .unwrap_or(ProxyInstanceStateDto::Sleeping)
            } else {
                ProxyInstanceStateDto::Direct
            };
            let share_mode = wrapped_rec
                .map(|w| w.share_mode.clone())
                .unwrap_or_default();
            let meta = self
                .latest_parsed_meta
                .get(&(cfg.client, cfg.server_name.clone()));
            let is_remote = meta.is_some_and(|mt| mt.transport == TransportKind::Remote)
                || (cfg.command.is_none() && cfg.url.is_some());
            let is_synced_stub = synced_targets.contains(&(cfg.client, cfg.server_name.clone()));
            let (can_wrap, mut blocked_reason_code, mut wrap_blocked_reason) =
                compute_wrap_eligibility_v2_3(
                    Some(cfg.client),
                    Some(cfg),
                    is_remote,
                    meta.is_none_or(|mt| mt.wrappable),
                    wrapped_rec.is_some(),
                    is_synced_stub,
                    kill_switch_active,
                );
            if blocked_reason_code.as_deref() == Some("non_wrappable_entry") {
                if let Some(code) = meta.and_then(|mt| mt.blocked_reason_code.as_deref()) {
                    blocked_reason_code = Some(code.to_string());
                    wrap_blocked_reason = meta
                        .and_then(|mt| mt.wrap_blocked_reason.clone())
                        .or_else(|| Some(wrap_block_reason_message(code).to_string()));
                }
            }
            let logical_fingerprint = cfg
                .command
                .as_deref()
                .map(|cmd| {
                    let canon_cmd = self.lineage.canonicalize_path_cached(cmd);
                    let stripped_args = strip_cwd_flags(&cfg.args);
                    compute_fingerprint_precanonical(
                        &canon_cmd,
                        &stripped_args,
                        None,
                        &[],
                        &self.salt,
                    )
                })
                .unwrap_or_default();
            let manifest_metrics = Self::resolve_manifest_metrics_with_cache(
                &self.paths,
                &self.db,
                &mut self.manifest_metrics_cache,
                sid.as_deref(),
            );
            let tools_count = manifest_metrics.as_ref().map(|mm| mm.tools_count);
            let estimated_tokens = manifest_metrics.as_ref().map(|mm| mm.estimated_tokens);
            let token_grade = manifest_metrics.as_ref().map(|mm| mm.token_grade.clone());
            let disabled_tools_count = manifest_metrics
                .as_ref()
                .map(|mm| mm.disabled_tools_count)
                .unwrap_or(0);
            let saved_tokens = manifest_metrics
                .as_ref()
                .map(|mm| mm.saved_tokens)
                .unwrap_or(0);
            let (tool_calls_24h, last_tool_call_unix_ms) = sid
                .as_deref()
                .and_then(|s| activity_by_server.get(s).copied())
                .unwrap_or((0, None));
            let drift_status = sid
                .as_deref()
                .and_then(|s| tool_pins_by_id.get(s))
                .map(|p| p.drift_state.clone());
            let config_path = Some(
                cfg.client
                    .default_config_path(&self.config.home)
                    .display()
                    .to_string(),
            );
            let keychain_env_keys = if let Some(w) = wrapped_rec {
                extract_keychain_env_keys_from_wrapped(w)
            } else {
                meta.map(|mt| mt.keychain_env_keys.clone())
                    .unwrap_or_default()
            };
            let remote_transport = meta
                .and_then(|mt| mt.remote_transport)
                .map(|rt| rt.as_str().to_string());
            let remote_url_display =
                meta.and_then(|mt| mt.remote_url_display.clone())
                    .or_else(|| {
                        if is_remote {
                            cfg.url
                                .as_deref()
                                .map(sanitize_remote_url_display)
                                .filter(|s| !s.is_empty())
                        } else {
                            None
                        }
                    });
            let remote_has_headers = meta.is_some_and(|mt| mt.remote_has_headers);
            let tools_cached =
                tools_count.is_some() && proxy_state != ProxyInstanceStateDto::Active;
            let restart_required = wrapped_rec.is_some_and(|w| w.host_was_running_at_wrap);
            let env_refs = meta.map(|mt| mt.env_refs.clone()).unwrap_or_default();
            let safety_class = wrapped_rec
                .map(|w| w.safety_class.clone())
                .or_else(|| meta.map(|mt| mt.safety_class.as_str().to_string()))
                .unwrap_or_else(|| {
                    classify_safety_class(
                        &cfg.server_name,
                        cfg.command.as_deref(),
                        &cfg.args,
                        &env_refs,
                    )
                    .as_str()
                    .to_string()
                });
            let synced_links = if wrapped_rec.is_some() {
                sid.as_deref()
                    .and_then(|s| links_by_source.get(s))
                    .cloned()
                    .unwrap_or_default()
            } else if is_remote {
                remote_links_by_source
                    .get(&(cfg.client, cfg.server_name.clone()))
                    .cloned()
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            let lock_owner = sid.as_deref().and_then(|s| {
                pool_by_server_id
                    .get(s)
                    .and_then(|entries| entries.iter().find_map(|e| e.lock_owner.clone()))
            });
            let pending_first_launch = wrapped_rec.is_some_and(|w| self.is_pending_first_launch(w));
            let env_pairs = Self::get_config_env_pairs_with_cache(
                &self.config.home,
                &mut self.config_env_cache,
                cfg.client,
                &cfg.server_name,
                &mut checked_env_stamps,
            );
            let cwd_state = config_cwd_state(cfg);
            let (logical_id, cross_client_group) = compute_logical_and_group_cached(
                &self.hmac_key,
                &mut self.lineage,
                Some(cfg.client),
                &cfg.server_name,
                cfg.command.as_deref(),
                &cfg.args,
                &cwd_state,
                &env_pairs,
            );
            let (restart_action_kind, restart_target_bundle_id) =
                compute_restart_action(Some(cfg.client));
            let binary_health = Self::compute_binary_health_with_cache(
                &mut self.binary_health_cache,
                wrapped_rec,
                &self.cached_path_snapshot.entries,
            );
            let active_stub_count: u32 = sid
                .as_deref()
                .map(|s| {
                    let from_pool: usize = pool_by_server_id
                        .get(s)
                        .map(|entries| {
                            entries
                                .iter()
                                .map(|e| e.attached_clients.len().max(usize::from(e.pid.is_some())))
                                .sum()
                        })
                        .unwrap_or(0);
                    let from_stubs = usize::from(
                        self.latest_pool_stats
                            .active_stub_config_versions
                            .contains_key(s)
                            || self.connected_stubs.contains_key(s),
                    );
                    from_pool.max(from_stubs) as u32
                })
                .unwrap_or(0);
            let legacy_direct_pid = wrapped_rec.and_then(|w| w.legacy_direct_pid);
            let restart_state = wrapped_rec
                .map(|w| {
                    compute_effective_restart_state(
                        w,
                        cfg.enabled,
                        active_stub_count,
                        legacy_direct_pid,
                        &self.latest_raw_procs,
                        &boot_uuid,
                        uptime_secs,
                    )
                })
                .unwrap_or_else(|| "none".to_string());
            let auto_sleep_eligible = wrapped_rec.and_then(|w| w.auto_sleep_eligible);

            mcps.push(McpEntryDto {
                name: cfg.server_name.clone(),
                client: cfg.client.slug().to_string(),
                description_vi: format!("{} — {}", desc.short_title, desc.summary),
                description_en: format!("{} — {}", desc_en.short_title, desc_en.summary),
                status: McpStatusDto::Stopped,
                configured_enabled: cfg.enabled,
                project_scoped: false,
                project_config_path: None,
                pid: None,
                start_abstime: None,
                self_phys_footprint_mb: 0,
                tree_upper_bound_mb: 0,
                fingerprint_prefix: cfg
                    .expected_fingerprint
                    .as_ref()
                    .map(|f| f.chars().take(12).collect()),
                child_pids: Vec::new(),
                protected: false,
                can_toggle: true,
                can_kill: false,
                real_host: client_real_host_name(cfg.client).to_string(),
                logical_fingerprint,
                logical_duplicate_count: 1,
                stale_cwd: false,
                proxy_state,
                share_mode,
                can_wrap: can_wrap && !is_remote,
                wrap_blocked_reason,
                server_id: sid.clone(),
                is_remote,
                tools_count,
                tools_cached,
                restart_required,
                env_refs,
                safety_class,
                synced_links,
                lock_owner,
                pending_first_launch,
                logical_id,
                instance_id: sid,
                cross_client_group,
                correlation_status: "configured_stopped".to_string(),
                can_lock: true,
                can_quit: false,
                restart_action_kind,
                restart_target_bundle_id,
                blocked_reason_code,
                binary_health,
                restart_state,
                active_stub_count,
                idle_sleep_deadline_unix_ms: None,
                legacy_direct_pid,
                auto_sleep_eligible,
                estimated_tokens,
                token_grade,
                disabled_tools_count,
                saved_tokens,
                last_tool_call_unix_ms,
                tool_calls_24h,
                drift_status,
                config_path,
                keychain_env_keys,
                remote_transport,
                remote_url_display,
                remote_has_headers,
            });
        }

        // Add read-only project-level hints (CWD-discovered project configs + ~/.claude.json projects),
        // deduplicated by canonical `(client, project_root, server_name)` so independent clients
        // (e.g., `.mcp.json` vs `.cursor/mcp.json`) in the same project root never drop each other,
        // while `.mcp.json` and `~/.claude.json` projects still merge cleanly for Claude Code.
        let mut seen_project_entries: HashSet<(ClientId, String, String)> = HashSet::new();
        for hint in &self.latest_project_hints {
            let proj_root = compute_project_root_for_dedup(&hint.path, hint.kind);
            let hint_client = project_hint_client_for_kind(hint.kind);
            let hint_real_host = client_real_host_name(hint_client).to_string();
            let hint_path_str = hint.path.display().to_string();

            if !hint.parsed_servers.is_empty() {
                for ps in &hint.parsed_servers {
                    if !seen_project_entries.insert((
                        hint_client,
                        proj_root.clone(),
                        ps.name.clone(),
                    )) {
                        continue;
                    }
                    let desc = describe_server(&ps.name, "", &[]);
                    let desc_en = describe_server_en(&ps.name, "", &[]);
                    mcps.push(McpEntryDto {
                        name: ps.name.clone(),
                        client: hint.kind.to_string(),
                        description_vi: format!("{} — {}", desc.short_title, hint.badge_vi),
                        description_en: format!(
                            "{} — Project config (read-only)",
                            desc_en.short_title
                        ),
                        status: McpStatusDto::Stopped,
                        configured_enabled: ps.enabled,
                        project_scoped: true,
                        project_config_path: Some(hint_path_str.clone()),
                        pid: None,
                        start_abstime: None,
                        self_phys_footprint_mb: 0,
                        tree_upper_bound_mb: 0,
                        fingerprint_prefix: None,
                        child_pids: Vec::new(),
                        protected: false,
                        can_toggle: false,
                        can_kill: false,
                        real_host: hint_real_host.clone(),
                        logical_fingerprint: String::new(),
                        logical_duplicate_count: 1,
                        stale_cwd: false,
                        proxy_state: ProxyInstanceStateDto::Direct,
                        share_mode: String::new(),
                        can_wrap: false,
                        wrap_blocked_reason: Some("Project-scoped config (read-only)".to_string()),
                        server_id: None,
                        is_remote: ps.is_remote,
                        tools_count: None,
                        tools_cached: false,
                        restart_required: false,
                        env_refs: ps.env_refs.clone(),
                        safety_class: classify_safety_class(&ps.name, None, &[], &ps.env_refs)
                            .as_str()
                            .to_string(),
                        synced_links: Vec::new(),
                        lock_owner: None,
                        pending_first_launch: false,
                        logical_id: format!("project:{}:{}", hint.kind, ps.name),
                        instance_id: None,
                        cross_client_group: None,
                        correlation_status: "project_scoped".to_string(),
                        can_lock: false,
                        can_quit: false,
                        restart_action_kind: "cli_reload_hint".to_string(),
                        restart_target_bundle_id: None,
                        blocked_reason_code: Some("project_scoped_read_only".to_string()),
                        binary_health: "ok".to_string(),
                        restart_state: "none".to_string(),
                        active_stub_count: 0,
                        idle_sleep_deadline_unix_ms: None,
                        legacy_direct_pid: None,
                        auto_sleep_eligible: None,
                        estimated_tokens: None,
                        token_grade: None,
                        disabled_tools_count: 0,
                        saved_tokens: 0,
                        last_tool_call_unix_ms: None,
                        tool_calls_24h: 0,
                        drift_status: None,
                        config_path: Some(hint_path_str.clone()),
                        keychain_env_keys: Vec::new(),
                        remote_transport: None,
                        remote_url_display: None,
                        remote_has_headers: false,
                    });
                }
            } else {
                for sname in &hint.server_names {
                    if !seen_project_entries.insert((hint_client, proj_root.clone(), sname.clone()))
                    {
                        continue;
                    }
                    let desc = describe_server(sname, "", &[]);
                    let desc_en = describe_server_en(sname, "", &[]);
                    mcps.push(McpEntryDto {
                        name: sname.clone(),
                        client: hint.kind.to_string(),
                        description_vi: format!("{} — {}", desc.short_title, hint.badge_vi),
                        description_en: format!(
                            "{} — Project config (read-only)",
                            desc_en.short_title
                        ),
                        status: McpStatusDto::Stopped,
                        configured_enabled: true,
                        project_scoped: true,
                        project_config_path: Some(hint_path_str.clone()),
                        pid: None,
                        start_abstime: None,
                        self_phys_footprint_mb: 0,
                        tree_upper_bound_mb: 0,
                        fingerprint_prefix: None,
                        child_pids: Vec::new(),
                        protected: false,
                        can_toggle: false,
                        can_kill: false,
                        real_host: hint_real_host.clone(),
                        logical_fingerprint: String::new(),
                        logical_duplicate_count: 1,
                        stale_cwd: false,
                        proxy_state: ProxyInstanceStateDto::Direct,
                        share_mode: String::new(),
                        can_wrap: false,
                        wrap_blocked_reason: Some("Project-scoped config (read-only)".to_string()),
                        server_id: None,
                        is_remote: false,
                        tools_count: None,
                        tools_cached: false,
                        restart_required: false,
                        env_refs: Vec::new(),
                        safety_class: classify_safety_class(sname, None, &[], &[])
                            .as_str()
                            .to_string(),
                        synced_links: Vec::new(),
                        lock_owner: None,
                        pending_first_launch: false,
                        logical_id: format!("project:{}:{}", hint.kind, sname),
                        instance_id: None,
                        cross_client_group: None,
                        correlation_status: "project_scoped".to_string(),
                        can_lock: false,
                        can_quit: false,
                        restart_action_kind: "cli_reload_hint".to_string(),
                        restart_target_bundle_id: None,
                        blocked_reason_code: Some("project_scoped_read_only".to_string()),
                        binary_health: "ok".to_string(),
                        restart_state: "none".to_string(),
                        active_stub_count: 0,
                        idle_sleep_deadline_unix_ms: None,
                        legacy_direct_pid: None,
                        auto_sleep_eligible: None,
                        estimated_tokens: None,
                        token_grade: None,
                        disabled_tools_count: 0,
                        saved_tokens: 0,
                        last_tool_call_unix_ms: None,
                        tool_calls_24h: 0,
                        drift_status: None,
                        config_path: Some(hint_path_str.clone()),
                        keychain_env_keys: Vec::new(),
                        remote_transport: None,
                        remote_url_display: None,
                        remote_has_headers: false,
                    });
                }
            }
        }

        let cc_cfg_path = ClientId::ClaudeCode
            .default_config_path(&self.config.home)
            .display()
            .to_string();
        for cps in &self.latest_claude_project_servers {
            let norm_proj = cps.project_path.trim_end_matches('/').to_string();
            if !seen_project_entries.insert((ClientId::ClaudeCode, norm_proj, cps.name.clone())) {
                continue;
            }
            let parsed = cps.to_parsed_server();
            let desc = describe_server(&cps.name, cps.command.as_deref().unwrap_or(""), &cps.args);
            let desc_en =
                describe_server_en(&cps.name, cps.command.as_deref().unwrap_or(""), &cps.args);
            let is_remote = cps.transport == TransportKind::Remote;
            mcps.push(McpEntryDto {
                name: cps.name.clone(),
                client: "claude_code_project".to_string(),
                description_vi: format!("{} — Cấu hình theo dự án", desc.short_title),
                description_en: format!("{} — Project config (read-only)", desc_en.short_title),
                status: McpStatusDto::Stopped,
                configured_enabled: cps.enabled,
                project_scoped: true,
                project_config_path: Some(cps.project_path.clone()),
                pid: None,
                start_abstime: None,
                self_phys_footprint_mb: 0,
                tree_upper_bound_mb: 0,
                fingerprint_prefix: None,
                child_pids: Vec::new(),
                protected: false,
                can_toggle: false,
                can_kill: false,
                real_host: "Claude".to_string(),
                logical_fingerprint: String::new(),
                logical_duplicate_count: 1,
                stale_cwd: false,
                proxy_state: ProxyInstanceStateDto::Direct,
                share_mode: String::new(),
                can_wrap: false,
                wrap_blocked_reason: Some("Project-scoped config (read-only)".to_string()),
                server_id: None,
                is_remote,
                tools_count: None,
                tools_cached: false,
                restart_required: false,
                env_refs: cps.env_refs.clone(),
                safety_class: classify_safety_class(
                    &cps.name,
                    cps.command.as_deref(),
                    &cps.args,
                    &cps.env_refs,
                )
                .as_str()
                .to_string(),
                synced_links: Vec::new(),
                lock_owner: None,
                pending_first_launch: false,
                logical_id: format!(
                    "project:claude_code_project:{}:{}",
                    cps.project_path, cps.name
                ),
                instance_id: None,
                cross_client_group: None,
                correlation_status: "project_scoped".to_string(),
                can_lock: false,
                can_quit: false,
                restart_action_kind: "cli_reload_hint".to_string(),
                restart_target_bundle_id: None,
                blocked_reason_code: Some(cps.blocked_reason_code.clone()),
                binary_health: "ok".to_string(),
                restart_state: "none".to_string(),
                active_stub_count: 0,
                idle_sleep_deadline_unix_ms: None,
                legacy_direct_pid: None,
                auto_sleep_eligible: None,
                estimated_tokens: None,
                token_grade: None,
                disabled_tools_count: 0,
                saved_tokens: 0,
                last_tool_call_unix_ms: None,
                tool_calls_24h: 0,
                drift_status: None,
                config_path: Some(cc_cfg_path.clone()),
                keychain_env_keys: Vec::new(),
                remote_transport: parsed.remote_transport.map(|rt| rt.as_str().to_string()),
                remote_url_display: parsed.remote_url_display,
                remote_has_headers: parsed.remote_has_headers,
            });
        }

        let protected_set: HashSet<String> = self
            .auto_reap
            .protected_apps
            .iter()
            .map(|s| s.to_ascii_lowercase())
            .collect();

        let mut apps = Vec::new();
        for host in &self.latest_snapshot.ai_hosts {
            let bundle_path = host
                .processes
                .iter()
                .find_map(|p| extract_outermost_app_bundle(&p.exe_path).map(|(_, bp)| bp));
            let bundle_id = bundle_path
                .as_deref()
                .and_then(|bp| resolve_bundle_id_cached(&mut self.bundle_id_cache, Path::new(bp)));
            let user_prot = protected_set.contains(&host.name.to_ascii_lowercase())
                || bundle_path
                    .as_deref()
                    .is_some_and(|bp| protected_set.contains(&bp.to_ascii_lowercase()))
                || bundle_id
                    .as_deref()
                    .is_some_and(|bid| protected_set.contains(&bid.to_ascii_lowercase()));
            apps.push(AppGroupDto {
                name: host.name.clone(),
                bundle_id,
                bundle_path,
                root_pid: host.root_pid,
                root_start_abstime: host.start_abstime,
                process_count: host.processes.len(),
                self_phys_footprint_mb: bytes_to_mb_round(host.self_phys_footprint_bytes),
                tree_upper_bound_mb: bytes_to_mb_round(host.tree_upper_bound_bytes),
                is_system: false,
                is_ai_host: true,
                protected: host.protected || user_prot,
                can_lock: true,
                can_quit: !(host.protected || user_prot),
                system_group_kind: None,
                children: host
                    .processes
                    .iter()
                    .map(|p| AppChildProcDto {
                        pid: p.pid,
                        start_abstime: p.start_abstime,
                        name: p.comm.clone(),
                        self_phys_footprint_mb: bytes_to_mb_round(p.self_phys_footprint_bytes),
                    })
                    .collect(),
            });
        }
        for app in &self.latest_snapshot.user_apps {
            let Some(primary) = app.processes.first() else {
                continue;
            };
            let bundle_id = app
                .bundle_path
                .as_deref()
                .and_then(|bp| resolve_bundle_id_cached(&mut self.bundle_id_cache, Path::new(bp)));
            let prot = protected_set.contains(&app.app_name.to_ascii_lowercase())
                || app
                    .bundle_path
                    .as_deref()
                    .is_some_and(|bp| protected_set.contains(&bp.to_ascii_lowercase()))
                || bundle_id
                    .as_deref()
                    .is_some_and(|bid| protected_set.contains(&bid.to_ascii_lowercase()));
            apps.push(AppGroupDto {
                name: app.app_name.clone(),
                bundle_id,
                bundle_path: app.bundle_path.clone(),
                root_pid: primary.pid,
                root_start_abstime: primary.start_abstime,
                process_count: app.processes.len(),
                self_phys_footprint_mb: bytes_to_mb_round(app.self_phys_footprint_bytes),
                tree_upper_bound_mb: bytes_to_mb_round(app.tree_upper_bound_bytes),
                is_system: false,
                is_ai_host: false,
                protected: prot,
                can_lock: true,
                can_quit: !prot,
                system_group_kind: None,
                children: app
                    .processes
                    .iter()
                    .map(|p| AppChildProcDto {
                        pid: p.pid,
                        start_abstime: p.start_abstime,
                        name: p.comm.clone(),
                        self_phys_footprint_mb: bytes_to_mb_round(p.self_phys_footprint_bytes),
                    })
                    .collect(),
            });
        }
        if !self.latest_snapshot.system_processes.is_empty() {
            let sys_procs = &self.latest_snapshot.system_processes;
            let total_bytes: u64 = sys_procs.iter().fold(0u64, |acc, p| {
                acc.saturating_add(p.self_phys_footprint_bytes)
            });
            let first = &sys_procs[0];
            apps.push(AppGroupDto {
                name: "macOS System".to_string(),
                bundle_id: Some("com.apple.system".to_string()),
                bundle_path: Some("/System".to_string()),
                root_pid: first.pid,
                root_start_abstime: first.start_abstime,
                process_count: sys_procs.len(),
                self_phys_footprint_mb: bytes_to_mb_round(first.self_phys_footprint_bytes),
                tree_upper_bound_mb: bytes_to_mb_round(total_bytes),
                is_system: true,
                is_ai_host: false,
                protected: true,
                can_lock: false,
                can_quit: false,
                system_group_kind: Some("macos_system".to_string()),
                children: sys_procs
                    .iter()
                    .map(|p| AppChildProcDto {
                        pid: p.pid,
                        start_abstime: p.start_abstime,
                        name: p.comm.clone(),
                        self_phys_footprint_mb: bytes_to_mb_round(p.self_phys_footprint_bytes),
                    })
                    .collect(),
            });
        }
        apps.sort_by_key(|a| std::cmp::Reverse(a.tree_upper_bound_mb));

        let profiles = self.build_profile_dtos();

        let daemon_pid = std::process::id();
        let daemon_self_mb = read_process_footprint_bytes(daemon_pid)
            .map(bytes_to_mb_round)
            .unwrap_or(0);

        let mut pending_by_client: HashMap<ClientId, (usize, bool, bool, bool)> = HashMap::new();
        for w in wrapped_by_id.values() {
            if !w.host_was_running_at_wrap {
                continue;
            }
            let still_running = match (w.host_main_pid_at_wrap, w.host_main_start_abstime_at_wrap) {
                (Some(pid), Some(st)) => self
                    .latest_raw_procs
                    .iter()
                    .any(|p| p.pid == pid && p.start_abstime == st),
                _ => false,
            };
            let entry = pending_by_client
                .entry(w.client)
                .or_insert((0, true, false, true));
            entry.0 += 1;
            entry.2 |= still_running;
            entry.3 &= w.restart_banner_dismissed;
        }
        let mut pending_restarts: Vec<PendingClientRestartDto> = pending_by_client
            .into_iter()
            .map(
                |(
                    client,
                    (server_count, host_was_running, host_still_running, banner_dismissed),
                )| {
                    PendingClientRestartDto {
                        client: client.slug().to_string(),
                        client_display_name: client.display_name().to_string(),
                        server_count,
                        host_was_running,
                        host_still_running,
                        banner_dismissed,
                    }
                },
            )
            .collect();
        pending_restarts.sort_by(|a, b| a.client.cmp(&b.client));

        let opencode_detected = find_opencode_serve_pid(&self.latest_raw_procs).is_some()
            || self
                .latest_configured
                .iter()
                .any(|c| matches!(c.client, ClientId::OpenCodeJsonc | ClientId::OpenCodeJson))
            || discover_client_configs(&self.config.home)
                .iter()
                .any(|loc| {
                    loc.exists
                        && matches!(loc.client, ClientId::OpenCodeJsonc | ClientId::OpenCodeJson)
                });

        let review_queue = build_review_queue_dtos(&self.db);
        let auto_wrap = Some(build_auto_wrap_summary_dto(
            &self.db,
            &boot_uuid,
            uptime_secs,
            now_secs,
        ));
        let path_snapshot = Some(self.cached_path_snapshot.clone());
        let pending_unwrap_restarts = self
            .db
            .list_pending_unwrap_restarts()
            .unwrap_or_default()
            .into_iter()
            .map(|r| PendingUnwrapRestartDto {
                client: r.client.slug().to_string(),
                server_name: r.server_name,
                unwrapped_wall_unix: r.unwrapped_wall_unix,
                dismissed: r.dismissed,
            })
            .collect();

        // Deduplicate by configured server identity `(client, name)` so multiple live process
        // instances of one configured server contribute tools, tokens, and savings only once.
        struct ServerTaxEntry {
            tools_count: u32,
            disabled_tools_count: u32,
            estimated_tokens: u32,
            saved_tokens: u32,
        }
        let mut unique_server_tax: BTreeMap<(String, String), ServerTaxEntry> = BTreeMap::new();
        for entry in &mcps {
            if !entry.configured_enabled
                || entry.project_scoped
                || entry.client.is_empty()
                || entry.client == "unmanaged"
            {
                continue;
            }
            let key = (entry.client.clone(), entry.name.clone());
            let tools = entry.tools_count.unwrap_or(0);
            let disabled = entry.disabled_tools_count;
            let est = entry.estimated_tokens.unwrap_or(0);
            let saved = entry.saved_tokens;
            unique_server_tax
                .entry(key)
                .and_modify(|e| {
                    e.tools_count = e.tools_count.max(tools);
                    e.disabled_tools_count = e.disabled_tools_count.max(disabled);
                    e.estimated_tokens = e.estimated_tokens.max(est);
                    e.saved_tokens = e.saved_tokens.max(saved);
                })
                .or_insert(ServerTaxEntry {
                    tools_count: tools,
                    disabled_tools_count: disabled,
                    estimated_tokens: est,
                    saved_tokens: saved,
                });
        }
        let mut token_tax_by_client: BTreeMap<String, ClientTokenTaxDto> = BTreeMap::new();
        for ((client, _name), srv) in unique_server_tax {
            let agg = token_tax_by_client
                .entry(client.clone())
                .or_insert_with(|| ClientTokenTaxDto {
                    client,
                    enabled_servers: 0,
                    total_tools: 0,
                    disabled_tools: 0,
                    estimated_tokens: 0,
                    saved_tokens: 0,
                    grade: "A".to_string(),
                });
            agg.enabled_servers = agg.enabled_servers.saturating_add(1);
            agg.total_tools = agg.total_tools.saturating_add(srv.tools_count);
            agg.disabled_tools = agg.disabled_tools.saturating_add(srv.disabled_tools_count);
            agg.estimated_tokens = agg.estimated_tokens.saturating_add(srv.estimated_tokens);
            agg.saved_tokens = agg.saved_tokens.saturating_add(srv.saved_tokens);
        }
        let client_token_tax: Vec<ClientTokenTaxDto> = token_tax_by_client
            .into_values()
            .map(|mut agg| {
                agg.grade = grade_client_tokens(agg.estimated_tokens).to_string();
                agg
            })
            .collect();

        let opencode_cfg = self.opencode_sleep_guard.config();
        self.latest_full_dto = FullSnapshotDto {
            seq: self.seq,
            timestamp_unix_ms: now_unix_ms(),
            system_memory: to_sys_mem_dto(&self.latest_sys_mem),
            mcps,
            apps,
            profiles,
            auto_reap_settings: self.auto_reap.clone(),
            daemon_pid,
            daemon_self_mb,
            foreground_state_unknown: self.foreground_state_unknown,
            shared_pool: self.latest_pool_stats.instances.clone(),
            opencode_auto_sleep: OpenCodeAutoSleepConfigDto {
                enabled: opencode_cfg.enabled,
                dry_run: opencode_cfg.dry_run,
                idle_minutes: opencode_cfg.idle_minutes,
                last_dry_run_note: self.opencode_last_dry_run_note.clone(),
                last_sleep_freed_mb: self.opencode_last_sleep_freed_mb,
            },
            v2_kill_switch_active: kill_switch_active,
            broker_alive: self.broker_alive,
            lazy_idle_minutes: self.lazy_idle_minutes,
            pending_restarts,
            opencode_detected,
            daemon_version: env!("CARGO_PKG_VERSION").to_string(),
            review_queue,
            auto_wrap,
            path_snapshot,
            post_wake_grace_until_unix_ms: self.sleep_wake.post_wake_grace_until_unix_ms,
            pending_unwrap_restarts,
            client_token_tax,
        };
    }

    fn build_compact_status(&self) -> CompactStatus {
        let used_gb = self.latest_sys_mem.used_bytes as f64 / 1_073_741_824.0;
        let total_gb = (self.latest_sys_mem.total_bytes as f64 / 1_073_741_824.0).round() as u64;
        let ram = format!("{used_gb:.1}/{total_gb}GB");

        let pressure = match self.latest_sys_mem.pressure {
            MemoryPressure::Normal => "green",
            MemoryPressure::Warn => "yellow",
            MemoryPressure::Critical => "red",
            MemoryPressure::Unknown(_) => "unknown",
        }
        .to_string();

        let mcp_on = self.latest_snapshot.mcps.len();
        let mut dup = 0usize;
        let mut dup_mb = 0u64;
        let mut orphan = 0usize;
        let mut orphan_mb = 0u64;

        for m in &self.latest_snapshot.mcps {
            let mb = bytes_to_mb_round(m.self_phys_footprint_bytes);
            match m.status {
                McpStatus::Duplicate => {
                    dup += 1;
                    dup_mb += mb;
                }
                McpStatus::Orphan | McpStatus::SuspectedOrphan => {
                    orphan += 1;
                    orphan_mb += mb;
                }
                _ => {}
            }
        }
        let can_free_mb = dup_mb.saturating_add(orphan_mb);
        let summary = if dup == 0 && orphan == 0 {
            format!("{mcp_on} MCP running; system healthy")
        } else {
            format!("{dup} duplicate MCP (~{dup_mb}MB), {orphan} orphan (~{orphan_mb}MB)")
        };

        let pool_server_ids: HashSet<&str> = self
            .latest_pool_stats
            .instances
            .iter()
            .map(|e| e.server_id.as_str())
            .collect();
        let sleeping_in_pool = self
            .latest_pool_stats
            .instances
            .iter()
            .filter(|e| e.state == ProxyInstanceStateDto::Sleeping)
            .count();
        let extra_sleeping = self
            .latest_full_dto
            .mcps
            .iter()
            .filter(|e| {
                e.proxy_state == ProxyInstanceStateDto::Sleeping
                    && !e
                        .server_id
                        .as_deref()
                        .is_some_and(|sid| pool_server_ids.contains(sid))
            })
            .count();

        let tok_total: u32 = self
            .latest_full_dto
            .client_token_tax
            .iter()
            .fold(0u32, |acc, c| acc.saturating_add(c.estimated_tokens));
        let tok_grade = if tok_total > 0 {
            grade_client_tokens(tok_total).to_string()
        } else {
            String::new()
        };

        CompactStatus {
            ram,
            pressure,
            mcp_on,
            dup,
            dup_mb,
            orphan,
            can_free_mb,
            seq: self.seq,
            summary,
            sleeping: sleeping_in_pool + extra_sleeping,
            saved_mb: self.latest_pool_stats.estimated_saved_mb,
            broker_alive: self.broker_alive,
            tok_total,
            tok_grade,
        }
    }

    fn build_compact_mcps(&self, fields: Option<&[String]>) -> Vec<CompactMcpItem> {
        let want = |name: &str| -> bool {
            fields.is_none_or(|f| f.is_empty() || f.iter().any(|x| x == name))
        };
        let wrapped_records = self.db.list_wrapped_servers().unwrap_or_default();
        let wrapped_by_id: HashMap<&str, &WrappedServerRecord> = wrapped_records
            .iter()
            .map(|r| (r.server_id.as_str(), r))
            .collect();
        let pool_by_pid: HashMap<u32, &SharedPoolEntryDto> = self
            .latest_pool_stats
            .instances
            .iter()
            .filter_map(|e| e.pid.map(|p| (p, e)))
            .collect();
        let full_dto_by_pid: HashMap<(u32, u64), &McpEntryDto> = self
            .latest_full_dto
            .mcps
            .iter()
            .filter_map(|e| Some(((e.pid?, e.start_abstime?), e)))
            .collect();

        let mut items: Vec<CompactMcpItem> = self
            .latest_snapshot
            .mcps
            .iter()
            .map(|m| {
                let pool_match = pool_by_pid.get(&m.root_pid).copied();
                let full_dto = full_dto_by_pid.get(&(m.root_pid, m.start_abstime)).copied();
                let (effective_client, effective_server_name, effective_real_host) =
                    Self::resolve_running_attribution(m, pool_match, &wrapped_by_id);
                let proxy_str = pool_match
                    .map(|pe| pe.state)
                    .filter(|st| *st != ProxyInstanceStateDto::Direct)
                    .map(proxy_state_label);
                let desc_en = describe_server_en(&effective_server_name, "", &[]);
                CompactMcpItem {
                    n: effective_server_name,
                    client: want("client")
                        .then(|| effective_client.map(|c| c.slug().to_string()))
                        .flatten(),
                    pid: want("pid").then_some(m.root_pid),
                    start: want("start").then_some(m.start_abstime),
                    mb: want("mb").then_some(bytes_to_mb_round(m.self_phys_footprint_bytes)),
                    tree_mb: want("tree_mb").then_some(bytes_to_mb_round(m.tree_upper_bound_bytes)),
                    st: want("st").then(|| format!("{:?}", m.status).to_uppercase()),
                    vi: want("vi").then(|| m.description_vi.short_title.clone()),
                    en: want("en").then_some(desc_en.short_title),
                    host: want("host")
                        .then(|| (!effective_real_host.is_empty()).then_some(effective_real_host))
                        .flatten(),
                    dup_group: want("dup_group")
                        .then(|| {
                            (m.logical_duplicate_count > 1).then_some(m.logical_duplicate_count)
                        })
                        .flatten(),
                    stale_cwd: want("stale_cwd")
                        .then(|| m.stale_cwd.then_some(true))
                        .flatten(),
                    proxy: want("proxy").then_some(proxy_str).flatten(),
                    remote: want("remote")
                        .then(|| full_dto.filter(|d| d.is_remote).map(|_| true))
                        .flatten(),
                    tok: want("tok")
                        .then(|| full_dto.and_then(|d| d.estimated_tokens))
                        .flatten(),
                    grade: want("grade")
                        .then(|| full_dto.and_then(|d| d.token_grade.clone()))
                        .flatten(),
                    calls: want("calls")
                        .then(|| full_dto.map(|d| d.tool_calls_24h).filter(|&c| c > 0))
                        .flatten(),
                    remote_type: want("remote_type")
                        .then(|| full_dto.and_then(|d| d.remote_transport.clone()))
                        .flatten(),
                    project: want("project") && full_dto.is_some_and(|d| d.project_scoped),
                }
            })
            .collect();

        // Include non-running entries that carry v2.5 governance/remote/project metadata
        // (sleeping/warming/draining/unhealthy wrapped servers, remote MCPs, project-scoped MCPs,
        // or any server with cached token tax) with `pid: None` omitted on the wire.
        for dto in &self.latest_full_dto.mcps {
            if dto.pid.is_some() {
                continue;
            }
            let include = dto.proxy_state != ProxyInstanceStateDto::Direct
                || dto.is_remote
                || dto.project_scoped
                || dto.estimated_tokens.is_some();
            if !include {
                continue;
            }
            let proxy_str = (dto.proxy_state != ProxyInstanceStateDto::Direct)
                .then(|| proxy_state_label(dto.proxy_state));
            let short_vi = dto
                .description_vi
                .split(" — ")
                .next()
                .unwrap_or(&dto.description_vi)
                .to_string();
            let short_en = dto
                .description_en
                .split(" — ")
                .next()
                .unwrap_or(&dto.description_en)
                .to_string();
            items.push(CompactMcpItem {
                n: dto.name.clone(),
                client: want("client")
                    .then(|| (!dto.client.is_empty()).then(|| dto.client.clone()))
                    .flatten(),
                pid: None,
                start: None,
                mb: None,
                tree_mb: None,
                st: want("st").then(|| format!("{:?}", dto.status).to_uppercase()),
                vi: want("vi").then_some(short_vi),
                en: want("en").then_some(short_en),
                host: want("host")
                    .then(|| (!dto.real_host.is_empty()).then(|| dto.real_host.clone()))
                    .flatten(),
                dup_group: want("dup_group")
                    .then(|| {
                        (dto.logical_duplicate_count > 1).then_some(dto.logical_duplicate_count)
                    })
                    .flatten(),
                stale_cwd: want("stale_cwd")
                    .then(|| dto.stale_cwd.then_some(true))
                    .flatten(),
                proxy: want("proxy").then_some(proxy_str).flatten(),
                remote: want("remote")
                    .then(|| dto.is_remote.then_some(true))
                    .flatten(),
                tok: want("tok").then_some(dto.estimated_tokens).flatten(),
                grade: want("grade").then(|| dto.token_grade.clone()).flatten(),
                calls: want("calls")
                    .then(|| (dto.tool_calls_24h > 0).then_some(dto.tool_calls_24h))
                    .flatten(),
                remote_type: want("remote_type")
                    .then(|| dto.remote_transport.clone())
                    .flatten(),
                project: want("project") && dto.project_scoped,
            });
        }

        items
    }

    fn plan_profile_ops(
        &self,
        profile: &mcp_pulse_core::policy::profiles::ProfileConfig,
    ) -> Vec<(ClientId, String, bool)> {
        let mut ops = Vec::new();
        let mut seen = HashSet::new();

        for spec in &profile.disabled_servers {
            for cfg in &self.latest_configured {
                if server_spec_matches(spec, cfg)
                    && cfg.enabled
                    && seen.insert((cfg.client, cfg.server_name.clone()))
                {
                    ops.push((cfg.client, cfg.server_name.clone(), false));
                }
            }
        }

        for spec in &profile.enabled_servers {
            for cfg in &self.latest_configured {
                if server_spec_matches(spec, cfg)
                    && !cfg.enabled
                    && seen.insert((cfg.client, cfg.server_name.clone()))
                {
                    ops.push((cfg.client, cfg.server_name.clone(), true));
                }
            }
        }

        ops
    }

    fn read_recent_audit(&self, limit: usize) -> Vec<AuditRecordDto> {
        let mut all_entries = Vec::new();
        if let Ok(read_dir) = fs::read_dir(&self.paths.audit_dir) {
            let mut dates: Vec<String> = read_dir
                .filter_map(|e| e.ok())
                .filter_map(|e| {
                    e.file_name()
                        .to_str()
                        .and_then(|s| s.strip_prefix("audit-"))
                        .and_then(|s| s.strip_suffix(".jsonl"))
                        .filter(|d| NaiveDate::parse_from_str(d, "%Y-%m-%d").is_ok())
                        .map(String::from)
                })
                .collect();
            dates.sort();
            dates.reverse();

            for date in dates {
                if let Ok(mut entries) = self.audit.read_entries_for_date(&date) {
                    entries.reverse();
                    all_entries.extend(entries);
                }
                if all_entries.len() >= limit {
                    break;
                }
            }
        }

        all_entries.truncate(limit);
        all_entries
            .into_iter()
            .map(|e| {
                let action_str = match e.action {
                    AuditAction::McpDisable => "mcp_disable",
                    AuditAction::McpEnable => "mcp_enable",
                    AuditAction::ProcessKill => "process_kill",
                    AuditAction::AutoOrphanKill => "auto_orphan_kill",
                    AuditAction::AutoIdleKill => "auto_idle_kill",
                    AuditAction::ProfileApply => "profile_apply",
                    AuditAction::FlagIgnoredDetected => "flag_ignored_detected",
                    AuditAction::WalRecovered => "wal_recovered",
                    AuditAction::WalManualReviewRequired => "wal_manual_review_required",
                    AuditAction::BreakLock => "break_lock",
                    AuditAction::TxTimeout => "tx_timeout",
                    AuditAction::CrossAppSync => "cross_app_sync",
                    AuditAction::CrossAppUnsync => "cross_app_unsync",
                    AuditAction::ProfileSave => "profile_save",
                    AuditAction::ProfileDelete => "profile_delete",
                    AuditAction::ToolPinUpdate => "tool_pin_update",
                }
                .to_string();
                let undoable = matches!(e.action, AuditAction::McpDisable | AuditAction::McpEnable)
                    && !is_auto_pin_audit_outcome(&e.outcome)
                    && e.client.is_some()
                    && e.server_name.is_some();
                let target = match (&e.client, &e.server_name, e.pid) {
                    (Some(c), Some(s), _) => format!("{}:{s}", c.slug()),
                    (_, Some(s), _) => s.clone(),
                    (_, _, Some(p)) => format!("pid:{p}"),
                    _ => "system".to_string(),
                };
                let summary = match (&e.action, e.detail.as_deref()) {
                    (AuditAction::BreakLock, Some(d)) => {
                        format!("Force-released single-consumer lock on {target} ({d})")
                    }
                    (AuditAction::BreakLock, None) => {
                        format!("Force-released single-consumer lock on {target}")
                    }
                    (AuditAction::TxTimeout, Some(d)) => d.to_string(),
                    (AuditAction::TxTimeout, None) => {
                        format!("Config transaction {} timed out and rolled back", e.tx_id)
                    }
                    (AuditAction::CrossAppSync, Some(d)) => {
                        format!("Cross-app sync to {target} ({d})")
                    }
                    (AuditAction::CrossAppSync, None) => {
                        format!("Cross-app sync to {target}: {}", e.outcome)
                    }
                    (AuditAction::CrossAppUnsync, Some(d)) => {
                        format!("Cross-app unsync from {target} ({d})")
                    }
                    (AuditAction::CrossAppUnsync, None) => {
                        format!("Cross-app unsync from {target}: {}", e.outcome)
                    }
                    (AuditAction::ProfileSave, Some(d)) => {
                        format!("Saved profile snapshot '{target}' ({d})")
                    }
                    (AuditAction::ProfileSave, None) => {
                        format!("Saved profile snapshot '{target}'")
                    }
                    (AuditAction::ProfileDelete, _) => format!("Deleted profile '{target}'"),
                    (AuditAction::ToolPinUpdate, Some(d)) => {
                        format!("Auto-updated tool pin on {target} ({d})")
                    }
                    (AuditAction::ToolPinUpdate, None) => {
                        format!("Auto-updated tool pin on {target}: {}", e.outcome)
                    }
                    (_, Some(d)) => d.to_string(),
                    (_, None) => e.outcome.clone(),
                };
                let (mut can_undo, mut undo_target_sha256) =
                    check_audit_entry_can_undo(&self.config.home, &e);
                let meta_json = self
                    .db
                    .get_daemon_meta(&format!("audit_meta:{}", e.tx_id))
                    .ok()
                    .flatten()
                    .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok());
                let meta_caller_kind = meta_json
                    .as_ref()
                    .and_then(|v| v.get("caller_kind"))
                    .and_then(|v| v.as_str())
                    .map(String::from);
                if undoable && undo_target_sha256.is_none() {
                    if let Some(sha) = meta_json
                        .as_ref()
                        .and_then(|v| v.get("sha256_after"))
                        .and_then(|v| v.as_str())
                    {
                        if let Some(c) = e.client {
                            let cfg_path = c.default_config_path(&self.config.home);
                            can_undo = compute_file_sha256(&cfg_path).is_ok_and(|live| live == sha);
                        }
                        undo_target_sha256 = Some(sha.to_string());
                    }
                }
                let caller_kind = meta_caller_kind
                    .map(|k| normalize_audit_caller_kind(&k).to_string())
                    .unwrap_or_else(|| derive_caller_kind_from_exe(&e.caller_exe).to_string());
                AuditRecordDto {
                    tx_id: e.tx_id,
                    timestamp_unix_ms: (e.epoch_secs.max(0) as u64).saturating_mul(1000),
                    caller: if e.caller_exe == "mcp-pulsed" {
                        "auto_reaper".to_string()
                    } else {
                        "client".to_string()
                    },
                    caller_exe: Some(e.caller_exe),
                    action: action_str,
                    target,
                    client: e.client.map(|c| c.slug().to_string()),
                    server: e.server_name,
                    freed_mb: e.freed_bytes.map(bytes_to_mb_round).unwrap_or(0),
                    dry_run: false,
                    undoable,
                    summary,
                    caller_kind,
                    can_undo,
                    undo_target_sha256,
                }
            })
            .collect()
    }
}

fn server_spec_matches(spec: &str, cfg: &mcp_pulse_core::model::ConfiguredServer) -> bool {
    if spec == "*" {
        return true;
    }
    if let Some((c_spec, s_spec)) = spec.split_once(':') {
        return resolve_client_id(c_spec) == Some(cfg.client)
            && (s_spec == "*" || s_spec == cfg.server_name);
    }
    if spec == cfg.server_name {
        return true;
    }
    // Built-in `memory_saver` matches standard heavy browser automation MCPs
    // by server name, command, or package argument.
    const HEAVY_BROWSER_SPECS: [&str; 4] =
        ["playwright", "puppeteer", "chrome-devtools", "browser-use"];
    let spec_lower = spec.to_ascii_lowercase();
    if HEAVY_BROWSER_SPECS.contains(&spec_lower.as_str()) {
        if cfg.server_name.to_ascii_lowercase().contains(&spec_lower) {
            return true;
        }
        if cfg
            .command
            .as_deref()
            .is_some_and(|c| c.to_ascii_lowercase().contains(&spec_lower))
        {
            return true;
        }
        if cfg
            .args
            .iter()
            .any(|a| a.to_ascii_lowercase().contains(&spec_lower))
        {
            return true;
        }
    }
    false
}

pub fn resolve_client_id(raw: &str) -> Option<ClientId> {
    let trimmed = raw.trim();
    if let Some(c) = ClientId::from_slug(trimmed) {
        return Some(c);
    }
    let lower = trimmed.to_ascii_lowercase();
    ClientId::all().iter().copied().find(|c| {
        c.slug() == lower
            || c.display_name().eq_ignore_ascii_case(trimmed)
            || match c {
                ClientId::ClaudeDesktop => lower == "claude-desktop" || lower == "claude desktop",
                ClientId::ClaudeCode => lower == "claude-code" || lower == "claude code",
                ClientId::OpenCodeJsonc => lower == "opencode-jsonc" || lower == "opencode",
                ClientId::OpenCodeJson => lower == "opencode-json",
                ClientId::VsCode => lower == "vs-code" || lower == "vs code",
                ClientId::VsCodeInsiders => {
                    lower == "vscode-insiders"
                        || lower == "vs-code-insiders"
                        || lower == "vs code insiders"
                        || lower == "code-insiders"
                }
                ClientId::GeminiCli => {
                    lower == "gemini-cli" || lower == "gemini cli" || lower == "gemini"
                }
                ClientId::Cline => lower == "claude-dev",
                ClientId::RooCode => {
                    lower == "roo-code" || lower == "roo code" || lower == "roo-cline"
                }
                _ => false,
            }
    })
}

enum ProxyServerAction {
    Wake,
    Sleep,
    Refresh,
}

#[allow(clippy::result_large_err)]
fn resolve_wrapped_server_id(db: &StateDb, raw: &str) -> Result<String, ApiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ApiError::new(
            ErrorCode::ErrNotWrapped,
            "server_id cannot be empty",
        ));
    }
    if let Ok(Some(rec)) = db.get_wrapped_server(trimmed) {
        return Ok(rec.server_id);
    }
    if let Some((c_str, s_name)) = trimmed.split_once(':') {
        if let Some(client) = resolve_client_id(c_str) {
            if let Ok(Some(rec)) = db.get_wrapped_server_by_client_server(client, s_name) {
                return Ok(rec.server_id);
            }
        }
    }
    Err(ApiError::new(
        ErrorCode::ErrNotWrapped,
        format!("server '{raw}' is not wrapped"),
    ))
}

fn clamp_str_chars(s: &str, max_chars: usize) -> String {
    match s.char_indices().nth(max_chars) {
        Some((idx, _)) => s[..idx].to_string(),
        None => s.to_string(),
    }
}

fn extract_keychain_env_keys_from_wrapped(w: &WrappedServerRecord) -> Vec<String> {
    let mut keys: Vec<String> = parse_original_env_json_pairs(w.original_env_json.expose_secret())
        .unwrap_or_default()
        .into_iter()
        .filter(|(_, v)| v.trim().starts_with("keychain://"))
        .map(|(k, _)| k)
        .collect();
    keys.sort();
    keys.dedup();
    keys
}

fn compute_project_root_for_dedup(path: &Path, kind: &str) -> String {
    let root = if kind == "claude_code_project" {
        path.parent().unwrap_or(path)
    } else {
        path.parent()
            .and_then(|p| p.parent())
            .unwrap_or_else(|| path.parent().unwrap_or(path))
    };
    root.display().to_string().trim_end_matches('/').to_string()
}

fn remote_synced_link_to_dto(link: &RemoteSyncedLinkRecord) -> SyncedLinkDto {
    SyncedLinkDto {
        link_id: link.link_id.clone(),
        source_server_id: format!(
            "remote:{}:{}",
            link.source_client.slug(),
            link.source_server_name
        ),
        target_client: link.target_client.slug().to_string(),
        target_server_name: link.target_server_name.clone(),
        created_at: link.created_at,
    }
}

fn resolve_remote_unsync_source(
    db: &StateDb,
    source_server_id: &str,
    target_client: ClientId,
    target_server_name: &str,
) -> Option<(ClientId, String)> {
    let trimmed = source_server_id.trim();
    if let Some(rest) = trimmed.strip_prefix("remote:") {
        if let Some((c_str, s_name)) = rest.split_once(':') {
            if let Some(cid) = resolve_client_id(c_str) {
                if !s_name.is_empty() {
                    return Some((cid, s_name.to_string()));
                }
            }
        }
    }
    if let Ok(links) = db.list_remote_synced_links() {
        for link in links {
            if link.target_client == target_client && link.target_server_name == target_server_name
            {
                let remote_id = format!(
                    "remote:{}:{}",
                    link.source_client.slug(),
                    link.source_server_name
                );
                let short_id = format!("{}:{}", link.source_client.slug(), link.source_server_name);
                if trimmed == remote_id || trimmed == short_id || trimmed == link.link_id {
                    return Some((link.source_client, link.source_server_name));
                }
            }
        }
    }
    None
}

fn load_raw_manifest_parts(paths: &AppPaths, db: &StateDb, sid: &str) -> Option<RawManifestParts> {
    // Prefer SQLite `server_manifests` FIRST so `instructions`, `prompts`, `resources`, and `tools`
    // are all available for deterministic Token Tax calculation; fall back to `DiskManifest`.
    if let Ok(Some(rec)) = db.get_manifest(sid, None) {
        let tools = serde_json::from_str::<serde_json::Value>(&rec.tools_json)
            .ok()
            .and_then(|v| v.as_array().cloned())
            .unwrap_or_default();
        let prompts = serde_json::from_str::<serde_json::Value>(&rec.prompts_json)
            .ok()
            .and_then(|v| v.as_array().cloned())
            .unwrap_or_default();
        let resources = serde_json::from_str::<serde_json::Value>(&rec.resources_json)
            .ok()
            .and_then(|v| v.as_array().cloned())
            .unwrap_or_default();
        return Some(RawManifestParts {
            tools,
            prompts,
            resources,
            instructions: rec.instructions,
        });
    }
    if let Ok(cache_path) = paths.manifest_cache_path(sid) {
        if let Ok(Some(disk)) = read_manifest_validated(&cache_path, None, None) {
            let tools = disk.tools.as_array().cloned().unwrap_or_default();
            let prompts = disk.prompts.as_array().cloned().unwrap_or_default();
            let resources = disk.resources.as_array().cloned().unwrap_or_default();
            return Some(RawManifestParts {
                tools,
                prompts,
                resources,
                instructions: disk.instructions,
            });
        }
    }
    None
}

struct ManifestPinCandidate {
    captured_at: i64,
    from_sqlite: bool,
    set_sha256: String,
    per_tool_hashes_json: String,
    clean: bool,
}

enum NewestManifestMatch {
    MatchedClean(String),
    MatchedPoisoned,
    SupersededByApprovedClean { newer_sha256: String },
    Unmatched,
}

fn load_manifest_pin_candidates(
    paths: &AppPaths,
    db: &StateDb,
    sid: &str,
) -> Vec<ManifestPinCandidate> {
    let mut out = Vec::new();
    if let Ok(records) = db.list_manifests(sid) {
        for rec in records {
            let Some(tools) = serde_json::from_str::<serde_json::Value>(&rec.tools_json)
                .ok()
                .and_then(|v| v.as_array().cloned())
            else {
                continue;
            };
            let clean = scan_tools_poisoning(&tools).values().all(Vec::is_empty);
            if let Ok(pin) = compute_tool_set_hashes(&tools) {
                if let Ok(json) = serde_json::to_string(&pin.per_tool_hashes) {
                    out.push(ManifestPinCandidate {
                        captured_at: rec.captured_at,
                        from_sqlite: true,
                        set_sha256: pin.set_sha256,
                        per_tool_hashes_json: json,
                        clean,
                    });
                }
            }
        }
    }
    if let Ok(cache_path) = paths.manifest_cache_path(sid) {
        if let Ok(Some(disk)) = read_manifest_validated(&cache_path, None, None) {
            if let Some(tools) = disk.tools.as_array().cloned() {
                let clean = scan_tools_poisoning(&tools).values().all(Vec::is_empty);
                if let Ok(pin) = compute_tool_set_hashes(&tools) {
                    if let Ok(json) = serde_json::to_string(&pin.per_tool_hashes) {
                        out.push(ManifestPinCandidate {
                            captured_at: disk.captured_at,
                            from_sqlite: false,
                            set_sha256: pin.set_sha256,
                            per_tool_hashes_json: json,
                            clean,
                        });
                    }
                }
            }
        }
    }
    out
}

fn load_latest_clean_manifest_pin(
    paths: &AppPaths,
    db: &StateDb,
    sid: &str,
) -> Option<(String, String)> {
    load_manifest_pin_candidates(paths, db, sid)
        .into_iter()
        .filter(|c| c.clean)
        .max_by_key(|c| (c.captured_at, c.from_sqlite))
        .map(|c| (c.set_sha256, c.per_tool_hashes_json))
}

fn load_newest_manifest_matching_tools_sha256(
    paths: &AppPaths,
    db: &StateDb,
    sid: &str,
    observed_sha256: &str,
    approved_clean_sha256: Option<&str>,
) -> NewestManifestMatch {
    let candidates = load_manifest_pin_candidates(paths, db, sid);
    let Some(max_captured_at) = candidates.iter().map(|c| c.captured_at).max() else {
        return NewestManifestMatch::Unmatched;
    };
    if let Some(newest_match) = candidates
        .iter()
        .find(|c| c.captured_at == max_captured_at && c.set_sha256 == observed_sha256 && c.clean)
    {
        return NewestManifestMatch::MatchedClean(newest_match.per_tool_hashes_json.clone());
    }
    if candidates
        .iter()
        .any(|c| c.captured_at == max_captured_at && c.set_sha256 == observed_sha256 && !c.clean)
    {
        return NewestManifestMatch::MatchedPoisoned;
    }
    if let Some(approved_sha) = approved_clean_sha256 {
        let observed_is_older = candidates
            .iter()
            .any(|c| c.captured_at < max_captured_at && c.set_sha256 == observed_sha256);
        let newest_matches_approved_clean = candidates
            .iter()
            .any(|c| c.captured_at == max_captured_at && c.clean && c.set_sha256 == approved_sha);
        if observed_is_older && newest_matches_approved_clean {
            return NewestManifestMatch::SupersededByApprovedClean {
                newer_sha256: approved_sha.to_string(),
            };
        }
    }
    NewestManifestMatch::Unmatched
}

fn load_manifest_matching_tools_sha256(
    paths: &AppPaths,
    db: &StateDb,
    sid: &str,
    expected_sha256: &str,
) -> Option<String> {
    if let Ok(records) = db.list_manifests(sid) {
        for rec in records {
            let tools = serde_json::from_str::<serde_json::Value>(&rec.tools_json)
                .ok()
                .and_then(|v| v.as_array().cloned())
                .unwrap_or_default();
            if let Ok(pin) = compute_tool_set_hashes(&tools) {
                if pin.set_sha256 == expected_sha256 {
                    if let Ok(json) = serde_json::to_string(&pin.per_tool_hashes) {
                        return Some(json);
                    }
                }
            }
        }
    }
    if let Ok(cache_path) = paths.manifest_cache_path(sid) {
        if let Ok(Some(disk)) = read_manifest_validated(&cache_path, None, None) {
            let tools = disk.tools.as_array().cloned().unwrap_or_default();
            if let Ok(pin) = compute_tool_set_hashes(&tools) {
                if pin.set_sha256 == expected_sha256 {
                    if let Ok(json) = serde_json::to_string(&pin.per_tool_hashes) {
                        return Some(json);
                    }
                }
            }
        }
    }
    None
}

fn compute_tool_enabled_mask(
    tools: &[serde_json::Value],
    mode: &str,
    policies: &HashMap<String, bool>,
) -> Vec<bool> {
    let default_enabled = mode != "allowlist";
    tools
        .iter()
        .map(|tool| {
            let name = tool.get("name").and_then(|v| v.as_str()).unwrap_or("");
            policies.get(name).copied().unwrap_or(default_enabled)
        })
        .collect()
}

fn extract_keychain_env_keys_from_raw(
    client: ClientId,
    raw: &str,
    server_name: &str,
) -> Vec<String> {
    let mut keys = Vec::new();
    match client {
        ClientId::Hermes => {}
        ClientId::Codex => {
            if let Ok(doc) = raw.parse::<DocumentMut>() {
                if let Some(env_tbl) = doc
                    .get("mcp_servers")
                    .and_then(|i| i.as_table_like())
                    .and_then(|t| t.get(server_name))
                    .and_then(|i| i.as_table_like())
                    .and_then(|t| t.get("env"))
                    .and_then(|i| i.as_table_like())
                {
                    for (k, item) in env_tbl.iter() {
                        if item
                            .as_str()
                            .is_some_and(|v| v.trim().starts_with("keychain://"))
                        {
                            keys.push(k.to_string());
                        }
                    }
                }
            }
        }
        _ => {
            if let Ok((_, block)) = adapter_for(client).patch_remove_for_stash(raw, server_name) {
                if let Ok(payload) =
                    serde_json::from_str::<serde_json::Value>(block.payload.expose_secret())
                {
                    if let Some(obj) = payload.get("value").and_then(|v| v.as_object()) {
                        for field in ["env", "environment"] {
                            if let Some(env_map) = obj.get(field).and_then(|v| v.as_object()) {
                                for (k, v) in env_map {
                                    if v.as_str()
                                        .is_some_and(|s| s.trim().starts_with("keychain://"))
                                        && !keys.contains(k)
                                    {
                                        keys.push(k.clone());
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    keys.sort();
    keys
}

fn patch_toml_env_key_core(
    raw: &str,
    server_name: &str,
    env_key: &str,
    keychain_uri: &str,
) -> mcp_pulse_core::Result<String> {
    let mut doc = raw
        .parse::<DocumentMut>()
        .map_err(|e| CoreError::ConfigParse {
            client: ClientId::Codex.slug().to_string(),
            detail: format!("invalid Codex TOML config: {e}"),
        })?;
    let Some(server_tbl) = doc
        .get_mut("mcp_servers")
        .and_then(|i| i.as_table_mut())
        .and_then(|t| t.get_mut(server_name))
        .and_then(|i| i.as_table_mut())
    else {
        return Err(CoreError::ServerNotFound {
            client: ClientId::Codex.slug().to_string(),
            server: server_name.to_string(),
        });
    };

    if !server_tbl.contains_key("env") {
        let mut t = Table::new();
        t.insert(env_key, value(keychain_uri));
        server_tbl.insert("env", Item::Table(t));
    } else if let Some(env_tbl) = server_tbl.get_mut("env").and_then(|i| i.as_table_mut()) {
        env_tbl.insert(env_key, value(keychain_uri));
    } else if let Some(inline_tbl) = server_tbl
        .get_mut("env")
        .and_then(|i| i.as_inline_table_mut())
    {
        inline_tbl.insert(env_key, toml_edit::Value::from(keychain_uri));
    } else {
        let mut t = Table::new();
        t.insert(env_key, value(keychain_uri));
        server_tbl.insert("env", Item::Table(t));
    }

    Ok(doc.to_string())
}

fn strip_cwd_flags(args: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len());
    let mut i = 0usize;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--path" || arg == "--cwd" || arg == "--workspace" {
            i += if i + 1 < args.len() { 2 } else { 1 };
            continue;
        }
        if arg.starts_with("--path=")
            || arg.starts_with("--cwd=")
            || arg.starts_with("--workspace=")
        {
            i += 1;
            continue;
        }
        out.push(arg.clone());
        i += 1;
    }
    out
}

fn map_wrap_err(err: CoreError) -> ApiError {
    match err {
        CoreError::UnsupportedOperation { client, detail } => {
            ApiError::new(ErrorCode::ErrUnsupportedWrap, format!("{client}: {detail}"))
        }
        CoreError::StashMissing { client, server } => ApiError::new(
            ErrorCode::ErrNotWrapped,
            format!("server '{server}' in {client} is not wrapped"),
        ),
        CoreError::InvalidState(msg) if msg.contains("already") => {
            ApiError::new(ErrorCode::ErrAlreadyWrapped, msg)
        }
        other => map_core_err(other),
    }
}

fn find_opencode_serve_pid(procs: &[RawProcess]) -> Option<u32> {
    procs
        .iter()
        .find(|p| {
            let exe_lower = p.exe_path.to_ascii_lowercase();
            let comm_lower = p.comm.to_ascii_lowercase();
            if exe_lower.contains("/opencode.app/")
                || (comm_lower == "opencode" && exe_lower.contains(".app/"))
            {
                return false;
            }
            let exe_base = Path::new(&p.exe_path)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            let arg0_base = p
                .args
                .first()
                .and_then(|a| Path::new(a).file_name())
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            let is_cli = exe_base == "opencode-cli"
                || comm_lower == "opencode-cli"
                || arg0_base == "opencode-cli";
            is_cli && p.args.iter().any(|a| a == "serve") && p.args.iter().any(|a| a == "--service")
        })
        .map(|p| p.pid)
}

fn collect_identities_for_pids(pids: &[u32], procs: &[RawProcess]) -> Vec<ProcessIdentity> {
    let wanted: HashSet<u32> = pids.iter().copied().collect();
    procs
        .iter()
        .filter(|p| wanted.contains(&p.pid))
        .map(|p| ProcessIdentity {
            pid: p.pid,
            ppid: p.ppid,
            pgid: p.pgid,
            uid: p.uid,
            start_abstime: p.start_abstime,
            exe_path: p.exe_path.clone(),
            args_sha256: hash_args(&p.args),
        })
        .collect()
}

fn client_real_host_name(client: ClientId) -> &'static str {
    match client {
        ClientId::OpenCodeJsonc | ClientId::OpenCodeJson => "OpenCode",
        ClientId::Antigravity => "Antigravity",
        ClientId::Hermes => "Hermes",
        ClientId::ClaudeDesktop | ClientId::ClaudeCode => "Claude",
        ClientId::Codex => "Codex",
        ClientId::VsCode | ClientId::Cline | ClientId::RooCode => "VS Code",
        ClientId::VsCodeInsiders => "VS Code Insiders",
        ClientId::GeminiCli => "Gemini CLI",
        ClientId::Cursor => "Cursor",
        ClientId::Windsurf => "Windsurf",
    }
}

/// Selects the main-app process for a client at wrap time (C4 + Binding Footnote #5):
/// lowest depth inside the client's `.app` bundle (never a Helper renderer),
/// tie-broken by matching `CFBundleExecutable` from `Info.plist`, then oldest `start_abstime`.
fn select_client_main_app_process(client: ClientId, procs: &[RawProcess]) -> Option<(u32, u64)> {
    let target_host = client_real_host_name(client);
    let by_pid: HashMap<u32, &RawProcess> = procs.iter().map(|p| (p.pid, p)).collect();

    let depth_of = |pid: u32| -> usize {
        let mut depth = 0usize;
        let mut cur = pid;
        let mut seen = HashSet::new();
        while depth < 32 {
            let Some(p) = by_pid.get(&cur) else {
                break;
            };
            if p.ppid <= 1 || !seen.insert(p.ppid) {
                break;
            }
            cur = p.ppid;
            depth += 1;
        }
        depth
    };

    let mut bundle_candidates: Vec<(usize, bool, u64, u32)> = Vec::new();
    let mut cli_candidates: Vec<(usize, u64, u32)> = Vec::new();

    for p in procs {
        let exe_l = p.exe_path.to_ascii_lowercase();
        let comm_l = p.comm.to_ascii_lowercase();

        if let Some(host) = identify_bundled_ai_host(&p.exe_path) {
            if host == target_host {
                let is_helper = exe_l.contains("helper.app")
                    || exe_l.contains(" helper (")
                    || comm_l.contains("helper");
                if is_helper {
                    continue;
                }
                let exe_base = Path::new(&p.exe_path)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("");
                let bundle_exec_match = extract_outermost_app_bundle(&p.exe_path)
                    .and_then(|(_, bp)| resolve_bundle_executable(Path::new(&bp)))
                    .is_some_and(|bexec| bexec == exe_base);
                bundle_candidates.push((
                    depth_of(p.pid),
                    !bundle_exec_match,
                    p.start_abstime,
                    p.pid,
                ));
                continue;
            }
        }

        if match_host_signature(p) == Some(target_host) {
            let is_helper = exe_l.contains("helper.app")
                || exe_l.contains(" helper (")
                || comm_l.contains("helper");
            if !is_helper {
                cli_candidates.push((depth_of(p.pid), p.start_abstime, p.pid));
            }
        }
    }

    if !bundle_candidates.is_empty() {
        bundle_candidates.sort();
        let (_, _, st, pid) = bundle_candidates[0];
        return Some((pid, st));
    }
    if !cli_candidates.is_empty() {
        cli_candidates.sort();
        let (_, st, pid) = cli_candidates[0];
        return Some((pid, st));
    }
    None
}

fn aggregate_proxy_state(entries: &[&SharedPoolEntryDto]) -> ProxyInstanceStateDto {
    if entries
        .iter()
        .any(|e| e.state == ProxyInstanceStateDto::Active)
    {
        ProxyInstanceStateDto::Active
    } else if entries
        .iter()
        .any(|e| e.state == ProxyInstanceStateDto::DirtyDraining)
    {
        ProxyInstanceStateDto::DirtyDraining
    } else if entries
        .iter()
        .any(|e| e.state == ProxyInstanceStateDto::Warming)
    {
        ProxyInstanceStateDto::Warming
    } else if entries
        .iter()
        .any(|e| e.state == ProxyInstanceStateDto::Unhealthy)
    {
        ProxyInstanceStateDto::Unhealthy
    } else {
        ProxyInstanceStateDto::Sleeping
    }
}

fn sleep_test_delay(
    delay: Option<Duration>,
    ignore_cancel: bool,
    cancel_flag: &AtomicBool,
) -> bool {
    if ignore_cancel {
        if let Some(d) = delay {
            std::thread::sleep(d);
        }
        return cancel_flag.load(Ordering::SeqCst);
    }
    sleep_cancellable(delay, cancel_flag)
}

fn sleep_cancellable(delay: Option<Duration>, cancel_flag: &AtomicBool) -> bool {
    if let Some(d) = delay {
        let step = Duration::from_millis(20);
        let start = Instant::now();
        while start.elapsed() < d {
            if cancel_flag.load(Ordering::SeqCst) {
                return true;
            }
            let remaining = d.saturating_sub(start.elapsed());
            std::thread::sleep(remaining.min(step));
        }
    }
    cancel_flag.load(Ordering::SeqCst)
}

#[allow(clippy::result_large_err)]
fn resolve_target_client(
    home: &Path,
    raw: &str,
    server_name: Option<&str>,
) -> Result<(ClientId, Option<String>), ApiError> {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "opencode"
            | "opencode_jsonc"
            | "opencode-jsonc"
            | "opencode (jsonc)"
            | "opencode_json"
            | "opencode-json"
            | "opencode (json)"
    ) {
        let canonical_req = match lower.as_str() {
            "opencode" => "opencode",
            "opencode_jsonc" | "opencode-jsonc" | "opencode (jsonc)" => "opencode_jsonc",
            _ => "opencode_json",
        };
        return resolve_opencode_target(home, canonical_req, server_name).map_err(map_core_err);
    }

    resolve_client_id(trimmed)
        .map(|c| (c, None))
        .ok_or_else(|| ApiError::new(ErrorCode::ErrNotFound, format!("unknown client '{raw}'")))
}

fn synced_link_to_dto(r: &SyncedLinkRecord) -> SyncedLinkDto {
    SyncedLinkDto {
        link_id: r.link_id.clone(),
        source_server_id: r.source_server_id.clone(),
        target_client: r.target_client.slug().to_string(),
        target_server_name: r.target_server_name.clone(),
        created_at: r.created_at,
    }
}

fn sync_conflict_to_detail(info: &SyncConflictInfo) -> ConflictDetail {
    ConflictDetail {
        target_client: info.target_client.slug().to_string(),
        target_server_name: info.target_server_name.clone(),
        existing_kind: info.existing_kind.clone(),
        existing_source_id: info.existing_source_id.clone(),
    }
}

fn proxy_state_label(st: ProxyInstanceStateDto) -> String {
    match st {
        ProxyInstanceStateDto::Sleeping => "SLEEPING",
        ProxyInstanceStateDto::Warming => "WARMING",
        ProxyInstanceStateDto::Active => "ACTIVE",
        ProxyInstanceStateDto::DirtyDraining => "DRAINING",
        ProxyInstanceStateDto::Unhealthy => "UNHEALTHY",
        ProxyInstanceStateDto::Direct => "DIRECT",
    }
    .to_string()
}

fn api_err_requires_committed_journal_reconcile(err: &ApiError) -> bool {
    err.reconcile_summary
        .as_ref()
        .and_then(|s| s.get("reconcile_required"))
        .and_then(|v| v.as_bool())
        == Some(true)
}

fn map_core_err(err: CoreError) -> ApiError {
    match err {
        CoreError::ForbiddenProtectedTarget(m) => {
            ApiError::new(ErrorCode::ErrForbiddenProtectedTarget, m)
        }
        CoreError::NonceExpired => {
            ApiError::new(ErrorCode::ErrNonceExpired, "UI confirmation nonce expired")
        }
        CoreError::CasMismatch {
            path,
            expected,
            actual,
        } => ApiError::new(
            ErrorCode::ErrCasMismatch,
            format!("CAS mismatch at {path}: expected {expected}, found {actual}"),
        ),
        CoreError::TxInProgress(tx) => {
            ApiError::new(ErrorCode::ErrTxInProgress, format!("tx {tx} in progress"))
        }
        CoreError::NeedsManualReview { tx_id, detail } => ApiError::new(
            ErrorCode::ErrNeedsManualReview,
            format!("manual review required for {tx_id}: {detail}"),
        ),
        CoreError::CommitDurabilityUncertain { tx_id, detail } => ApiError::new(
            ErrorCode::ErrBusy,
            format!("WAL commit durability uncertain for {tx_id}: {detail}"),
        )
        .with_hint(
            "The Committed WAL journal was retained on disk until directory fsync succeeds; retry once filesystem sync recovers to reconcile cleanly.",
        )
        .with_reconcile_summary(json!({
            "tx_id": tx_id,
            "outcome": "commit_durability_uncertain",
            "reconcile_required": true,
        })),
        CoreError::ServerNotFound { client, server } => ApiError::new(
            ErrorCode::ErrNotFound,
            format!("server '{server}' not found in {client}"),
        ),
        CoreError::ServerAlreadyExists { client, server } => ApiError::new(
            ErrorCode::ErrConfigConflict,
            format!("server '{server}' already exists in {client}"),
        ),
        CoreError::ConfigConflict { detail } => ApiError::new(ErrorCode::ErrConfigConflict, detail),
        CoreError::UnsupportedOperation { client, detail } => {
            ApiError::new(ErrorCode::ErrConfigConflict, format!("{client}: {detail}"))
        }
        CoreError::ConfigParse { client, detail } => {
            ApiError::new(ErrorCode::ErrConfigParse, format!("{client}: {detail}"))
        }
        CoreError::StashMissing { client, server } => ApiError::new(
            ErrorCode::ErrNotFound,
            format!("stash missing for ({client}, {server})"),
        ),
        other => ApiError::new(ErrorCode::ErrInternal, other.to_string()),
    }
}

fn map_mcp_status(st: McpStatus) -> McpStatusDto {
    match st {
        McpStatus::Active => McpStatusDto::Active,
        McpStatus::Idle => McpStatusDto::Idle,
        McpStatus::Duplicate => McpStatusDto::Duplicate,
        McpStatus::Orphan => McpStatusDto::Orphan,
        McpStatus::SuspectedOrphan => McpStatusDto::SuspectedOrphan,
        McpStatus::Indexing => McpStatusDto::Indexing,
        McpStatus::Protected => McpStatusDto::Protected,
        McpStatus::HostManaged => McpStatusDto::HostManaged,
    }
}

fn to_sys_mem_dto(m: &SystemMemory) -> SystemMemoryDto {
    let (pressure, pressure_raw) = match m.pressure {
        MemoryPressure::Normal => (MemoryPressureDto::Normal, Some(1)),
        MemoryPressure::Warn => (MemoryPressureDto::Warn, Some(2)),
        MemoryPressure::Critical => (MemoryPressureDto::Critical, Some(4)),
        MemoryPressure::Unknown(r) => (MemoryPressureDto::Unknown, Some(r)),
    };
    SystemMemoryDto {
        total_bytes: m.total_bytes,
        used_bytes: m.used_bytes,
        wired_bytes: m.wired_bytes,
        compressed_bytes: m.compressed_bytes,
        active_bytes: m.active_bytes,
        inactive_bytes: m.inactive_bytes,
        free_bytes: m.free_bytes,
        swap_total_bytes: m.swap_total_bytes,
        swap_used_bytes: m.swap_used_bytes,
        pressure,
        pressure_raw,
    }
}

struct LoadedSettings {
    auto_reap: AutoReapConfigDto,
    lazy_idle_minutes: u32,
    opencode_auto_sleep: OpenCodeSleepConfig,
}

fn load_or_default_settings(path: &Path) -> LoadedSettings {
    let default = LoadedSettings {
        auto_reap: AutoReapConfigDto {
            auto_clean_orphans: false,
            auto_idle_enabled: false,
            idle_minutes: 15,
            protected_apps: Vec::new(),
        },
        lazy_idle_minutes: 10,
        opencode_auto_sleep: OpenCodeSleepConfig::default(),
    };
    let Ok(raw) = fs::read_to_string(path) else {
        return default;
    };
    let Ok(doc) = raw.parse::<DocumentMut>() else {
        return default;
    };
    let auto_reap = AutoReapConfigDto {
        auto_clean_orphans: doc
            .get("auto_clean_orphans")
            .and_then(|i| i.as_bool())
            .unwrap_or(false),
        auto_idle_enabled: doc
            .get("auto_idle_enabled")
            .and_then(|i| i.as_bool())
            .unwrap_or(false),
        idle_minutes: doc
            .get("idle_minutes")
            .and_then(|i| i.as_integer())
            .map(|n| n.clamp(5, 120) as u32)
            .unwrap_or(15),
        protected_apps: doc
            .get("protected_apps")
            .and_then(|i| i.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default(),
    };
    let lazy_idle_minutes = doc
        .get("lazy_idle_minutes")
        .and_then(|i| i.as_integer())
        .map(|n| n.clamp(2, 60) as u32)
        .unwrap_or(10);
    let opencode_auto_sleep = if let Some(tbl) = doc
        .get("opencode_auto_sleep")
        .and_then(|i| i.as_table_like())
    {
        OpenCodeSleepConfig {
            enabled: tbl
                .get("enabled")
                .and_then(|i| i.as_bool())
                .unwrap_or(false),
            dry_run: tbl.get("dry_run").and_then(|i| i.as_bool()).unwrap_or(true),
            idle_minutes: tbl
                .get("idle_minutes")
                .and_then(|i| i.as_integer())
                .map(|n| n.clamp(1, 120) as u32)
                .unwrap_or(15),
        }
    } else {
        OpenCodeSleepConfig::default()
    };

    LoadedSettings {
        auto_reap,
        lazy_idle_minutes,
        opencode_auto_sleep,
    }
}

fn save_settings(
    path: &Path,
    cfg: &AutoReapConfigDto,
    lazy_idle_minutes: u32,
    opencode_sleep: &OpenCodeSleepConfig,
) -> std::io::Result<()> {
    let mut doc = DocumentMut::new();
    doc["schema_version"] = value(1i64);
    doc["auto_clean_orphans"] = value(cfg.auto_clean_orphans);
    doc["auto_idle_enabled"] = value(cfg.auto_idle_enabled);
    doc["idle_minutes"] = value(cfg.idle_minutes as i64);
    let mut arr = Array::new();
    for app in &cfg.protected_apps {
        arr.push(app.as_str());
    }
    doc["protected_apps"] = Item::Value(toml_edit::Value::Array(arr));
    doc["lazy_idle_minutes"] = value(lazy_idle_minutes as i64);

    let mut oc_tbl = Table::new();
    oc_tbl["enabled"] = value(opencode_sleep.enabled);
    oc_tbl["dry_run"] = value(opencode_sleep.dry_run);
    oc_tbl["idle_minutes"] = value(opencode_sleep.idle_minutes as i64);
    doc["opencode_auto_sleep"] = Item::Table(oc_tbl);

    atomic_write_0600(path, doc.to_string().as_bytes())
}

fn next_monotonic_pin_updated_at(existing: Option<&ToolPinRecord>, now_secs: i64) -> i64 {
    existing.map_or(now_secs.max(1), |p| {
        now_secs.max(p.updated_at.saturating_add(1)).max(1)
    })
}

fn response_ok_envelope_len(val: serde_json::Value) -> usize {
    let env = ResponseEnvelope {
        request_id: Uuid::nil(),
        replayed: false,
        payload: ResponsePayload::Ok(val),
    };
    serde_json::to_vec(&env)
        .map(|b| b.len())
        .unwrap_or(usize::MAX)
}

fn should_cache_idempotency_payload(payload: &ResponsePayload) -> bool {
    match payload {
        ResponsePayload::Ok(_) => true,
        ResponsePayload::Error(e) => !matches!(
            e.code,
            ErrorCode::ErrBusy
                | ErrorCode::ErrTxInProgress
                | ErrorCode::ErrKillInProgress
                | ErrorCode::ErrNonceExpired
                | ErrorCode::ErrCasMismatch
                | ErrorCode::ErrForbiddenProtectedTarget
                | ErrorCode::ErrTxTimeout
                | ErrorCode::ErrBrokerUnavailable
                | ErrorCode::ErrUnsupportedVersion
        ),
    }
}

fn resolve_macos_framework_trampoline_exe(exe_path: &str) -> Option<String> {
    let (ver_root, _) = exe_path.split_once("/Resources/Python.app/Contents/MacOS/Python")?;
    for rel in ["bin/python3", "bin/python"] {
        let cand = Path::new(ver_root).join(rel);
        if let Ok(canon) = fs::canonicalize(&cand) {
            let canon_str = canon.to_string_lossy().into_owned();
            if canon_str.starts_with(ver_root) {
                return Some(canon_str);
            }
        }
    }
    None
}

fn resolve_bundle_id_cached(
    cache: &mut HashMap<PathBuf, Option<String>>,
    bundle_path: &Path,
) -> Option<String> {
    if let Some(cached) = cache.get(bundle_path) {
        return cached.clone();
    }
    if cache.len() >= 2048 {
        cache.clear();
    }
    let resolved = resolve_bundle_id(bundle_path);
    cache.insert(bundle_path.to_path_buf(), resolved.clone());
    resolved
}

pub fn resolve_bundle_id(bundle_or_plist: &Path) -> Option<String> {
    let plist_path = if bundle_or_plist.file_name().and_then(|s| s.to_str()) == Some("Info.plist")
        || bundle_or_plist.is_file()
    {
        bundle_or_plist.to_path_buf()
    } else {
        bundle_or_plist.join("Contents").join("Info.plist")
    };

    let bytes = fs::read(&plist_path).ok()?;
    if bytes.starts_with(b"bplist") {
        if let Some(id) = parse_bundle_id_from_bplist00(&bytes) {
            return Some(id);
        }
        let out = spawn_clean(
            &CleanSpawnSpec {
                program: PathBuf::from("/usr/bin/plutil"),
                args: vec![
                    "-convert".into(),
                    "xml1".into(),
                    "-o".into(),
                    "-".into(),
                    plist_path.to_string_lossy().into_owned(),
                ],
                cwd: None,
                env: Vec::new(),
                clear_env: true,
                path_env: None,
                stdin: CleanStdio::Null,
                stdout: CleanStdio::Piped,
                stderr: CleanStdio::Null,
                new_process_group: false,
            },
            &[],
        )
        .ok()?
        .wait_with_output()
        .ok()?;
        if !out.status.success() {
            return None;
        }
        let xml = String::from_utf8(out.stdout).ok()?;
        return parse_bundle_id_from_xml_plist(&xml);
    }

    let xml = std::str::from_utf8(&bytes).ok()?;
    parse_bundle_id_from_xml_plist(xml)
}

fn parse_bundle_id_from_bplist00(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 40 || !bytes.starts_with(b"bplist00") {
        return None;
    }
    let trailer = &bytes[bytes.len() - 32..];
    let offset_int_size = trailer[6] as usize;
    let object_ref_size = trailer[7] as usize;
    if !matches!(offset_int_size, 1 | 2 | 4 | 8) || !matches!(object_ref_size, 1 | 2 | 4 | 8) {
        return None;
    }
    let num_objects = u64::from_be_bytes(trailer[8..16].try_into().ok()?) as usize;
    let top_object = u64::from_be_bytes(trailer[16..24].try_into().ok()?) as usize;
    let offset_table_offset = u64::from_be_bytes(trailer[24..32].try_into().ok()?) as usize;
    let table_bytes = num_objects.checked_mul(offset_int_size)?;
    let table_end = offset_table_offset.checked_add(table_bytes)?;
    if table_end > bytes.len() - 32 || top_object >= num_objects {
        return None;
    }

    let read_be_uint = |slice: &[u8], width: usize| -> Option<usize> {
        if slice.len() < width {
            return None;
        }
        let mut acc = 0usize;
        for &b in &slice[..width] {
            acc = (acc << 8) | (b as usize);
        }
        Some(acc)
    };

    let obj_offset = |idx: usize| -> Option<usize> {
        if idx >= num_objects {
            return None;
        }
        let pos = offset_table_offset + idx * offset_int_size;
        let off = read_be_uint(&bytes[pos..], offset_int_size)?;
        (off < offset_table_offset).then_some(off)
    };

    let read_size = |mut pos: usize, low_nibble: u8| -> Option<(usize, usize)> {
        if low_nibble < 0x0f {
            return Some((low_nibble as usize, pos));
        }
        let marker = *bytes.get(pos)?;
        pos += 1;
        if marker & 0xf0 != 0x10 {
            return None;
        }
        let width = 1usize << (marker & 0x0f);
        if width > 8 || pos.checked_add(width)? > offset_table_offset {
            return None;
        }
        let val = read_be_uint(&bytes[pos..], width)?;
        Some((val, pos + width))
    };

    let read_string = |idx: usize| -> Option<String> {
        let off = obj_offset(idx)?;
        let marker = *bytes.get(off)?;
        let kind = marker & 0xf0;
        let (len, start) = read_size(off + 1, marker & 0x0f)?;
        match kind {
            0x50 => {
                let end = start.checked_add(len)?;
                if end > offset_table_offset {
                    return None;
                }
                std::str::from_utf8(&bytes[start..end])
                    .ok()
                    .map(String::from)
            }
            0x60 => {
                let byte_len = len.checked_mul(2)?;
                let end = start.checked_add(byte_len)?;
                if end > offset_table_offset {
                    return None;
                }
                let (chunks, _) = bytes[start..end].as_chunks::<2>();
                let units: Vec<u16> = chunks.iter().map(|c| u16::from_be_bytes(*c)).collect();
                String::from_utf16(&units).ok()
            }
            _ => None,
        }
    };

    let top_off = obj_offset(top_object)?;
    let top_marker = *bytes.get(top_off)?;
    if top_marker & 0xf0 != 0xd0 {
        return None;
    }
    let (count, body_start) = read_size(top_off + 1, top_marker & 0x0f)?;
    let refs_bytes = count.checked_mul(2)?.checked_mul(object_ref_size)?;
    if body_start.checked_add(refs_bytes)? > offset_table_offset {
        return None;
    }
    for i in 0..count {
        let k_pos = body_start + i * object_ref_size;
        let k_ref = read_be_uint(&bytes[k_pos..], object_ref_size)?;
        if read_string(k_ref).as_deref() == Some("CFBundleIdentifier") {
            let v_pos = body_start + (count + i) * object_ref_size;
            let v_ref = read_be_uint(&bytes[v_pos..], object_ref_size)?;
            return read_string(v_ref).and_then(|s| {
                let trimmed = s.trim();
                (!trimmed.is_empty()).then(|| trimmed.to_string())
            });
        }
    }
    None
}

fn parse_bundle_id_from_xml_plist(xml: &str) -> Option<String> {
    let key_tag = "<key>CFBundleIdentifier</key>";
    let key_pos = xml.find(key_tag)?;
    let mut rest = xml[key_pos + key_tag.len()..].trim_start();
    while let Some(after_comment_open) = rest.strip_prefix("<!--") {
        let end_comment = after_comment_open.find("-->")?;
        rest = after_comment_open[end_comment + 3..].trim_start();
    }
    let after_open = rest.strip_prefix("<string>")?;
    let end_idx = after_open.find("</string>")?;
    let val = after_open[..end_idx].trim();
    if val.is_empty() {
        None
    } else {
        Some(val.to_string())
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use mcp_pulse_core::macos::proc_collect::verify_pid_identity;
    use mcp_pulse_core::model::catalog_vi::ServerDescriptionVi;
    use mcp_pulse_core::model::orphan::OrphanVerdict;
    use mcp_pulse_core::model::{
        AiHostGroup, ClassifiedProcess, McpGroup, McpTransport, UserAppGroup,
    };
    use mcp_pulse_core::storage::state_db::FlagPendingRecord;
    use tempfile::TempDir;

    fn make_test_state(home: &Path) -> ManagerState {
        let paths = AppPaths::resolve_with_home(home).unwrap();
        let db = StateDb::open(&paths.state_db_path).unwrap();
        let audit = AuditLog::new(paths.audit_dir.clone());
        let stash = Plaintext0600Stash::new(paths.stash_dir.clone(), paths.backups_dir.clone());
        let (control_tx, _control_rx) = mpsc::channel(16);
        let (internal_tx, _internal_rx) = mpsc::unbounded_channel();
        let (event_tx, _) = broadcast::channel(16);
        let sys_mem = SystemMemory {
            total_bytes: 16_000_000_000,
            used_bytes: 8_000_000_000,
            wired_bytes: 0,
            compressed_bytes: 0,
            active_bytes: 0,
            inactive_bytes: 0,
            free_bytes: 8_000_000_000,
            swap_total_bytes: 0,
            swap_used_bytes: 0,
            pressure: MemoryPressure::Normal,
        };
        let empty_snap = ClassifiedSnapshot {
            mcps: Vec::new(),
            ai_hosts: Vec::new(),
            user_apps: Vec::new(),
            hidden_system_count: 0,
            system_processes: Vec::new(),
        };
        let salt = [1u8; 32];
        let hmac_key = HmacKey::from_bytes(salt);
        let cached_path_snapshot = load_or_default_path_snapshot(home, &db);
        let sleep_wake = SleepWakeTracker::load(&db);
        let flag_pending_has_entries = db
            .list_flag_pending()
            .map(|v| !v.is_empty())
            .unwrap_or(true);
        let live_port_policy_state = Arc::new(RwLock::new(LivePortPolicyState::default()));
        ManagerState {
            config: DaemonConfig::for_home(home),
            paths,
            db,
            audit,
            stash,
            recent_writes: RecentWrites::new(),
            salt,
            hmac_key,
            hmac_epoch: 1,
            policy: PolicyEngine::new(),
            breaker: CircuitBreaker::new(),
            profiles: ProfileStore::defaults(),
            user_profiles: UserProfileStore::defaults(),
            active_profile_name: "all_enabled".to_string(),
            flag_verifier: FlagVerifier::new(),
            flag_pending_has_entries,
            lineage: LineageTracker::new(),
            idle_tracker: UnmanagedIdleTracker::new(),
            latest_idle_verdicts: HashMap::new(),
            orphan_tracker: OrphanObservationTracker::new(),
            persisted_orphan_uptimes: HashMap::new(),
            sleep_wake,
            cached_path_snapshot,
            pending_auto_wrap: HashMap::new(),
            latest_correlation_cache: HashMap::new(),
            fd_caps: FdProbeCapabilities {
                pipe_eof_supported: true,
                socket_state_supported: true,
            },
            auto_reap: AutoReapConfigDto {
                auto_clean_orphans: false,
                auto_idle_enabled: false,
                idle_minutes: 15,
                protected_apps: Vec::new(),
            },
            active_tx: None,
            pending_test_tx_delay: None,
            pending_test_tx_ignore_cancel: false,
            needs_manual_review: None,
            pending_committed_journal_reconcile: false,
            in_flight_tool_pin_reloads: HashSet::new(),
            pending_auto_pin_reloads: HashMap::new(),
            auto_pin_reloads_in_flight: HashSet::new(),
            in_flight_tool_policy_reloads: HashSet::new(),
            pending_drift_review_decisions: HashMap::new(),
            drift_review_recovery_by_key: HashMap::new(),
            in_flight_idempotency: HashMap::new(),
            in_flight_kills: HashSet::new(),
            jobs: HashMap::new(),
            kill_server_keys: HashMap::new(),
            kill_semaphore: Arc::new(Semaphore::new(KILL_CONCURRENCY_LIMIT)),
            seq: 0,
            prev_proc_counters: HashMap::new(),
            prev_collected_at: None,
            latest_raw_procs: Vec::new(),
            latest_activity: HashMap::new(),
            latest_tree_probes: HashMap::new(),
            latest_snapshot: empty_snap,
            latest_sys_mem: sys_mem,
            latest_configured: Vec::new(),
            latest_parsed_meta: HashMap::new(),
            last_known_servers_by_client: HashMap::new(),
            latest_project_hints: Vec::new(),
            latest_claude_project_servers: Vec::new(),
            latest_full_dto: FullSnapshotDto {
                seq: 0,
                timestamp_unix_ms: 0,
                system_memory: to_sys_mem_dto(&sys_mem),
                mcps: Vec::new(),
                apps: Vec::new(),
                profiles: Vec::new(),
                auto_reap_settings: AutoReapConfigDto {
                    auto_clean_orphans: false,
                    auto_idle_enabled: false,
                    idle_minutes: 15,
                    protected_apps: Vec::new(),
                },
                daemon_pid: std::process::id(),
                daemon_self_mb: 0,
                foreground_state_unknown: true,
                shared_pool: Vec::new(),
                opencode_auto_sleep: OpenCodeAutoSleepConfigDto::default(),
                v2_kill_switch_active: false,
                broker_alive: false,
                lazy_idle_minutes: 10,
                pending_restarts: Vec::new(),
                opencode_detected: false,
                daemon_version: env!("CARGO_PKG_VERSION").to_string(),
                review_queue: Vec::new(),
                auto_wrap: None,
                path_snapshot: None,
                post_wake_grace_until_unix_ms: None,
                pending_unwrap_restarts: Vec::new(),
                client_token_tax: Vec::new(),
            },
            bundle_id_cache: HashMap::new(),
            config_env_cache: HashMap::new(),
            parsed_client_configs_cache: HashMap::new(),
            stashed_servers_cache: None,
            project_hints_cache: None,
            binary_health_cache: HashMap::new(),
            manifest_metrics_cache: HashMap::new(),
            activity_ring: VecDeque::new(),
            pending_activity_flush: Vec::new(),
            activity_24h_db_cache: None,
            wrapped_restart_sync_dirty: true,
            path_cache_epoch: 0,
            last_flag_rearm_at: None,
            last_heartbeat_at: None,
            last_native_fg_at: None,
            last_native_fg_result: ForegroundResult::Unknown,
            foreground_bundle_id: None,
            foreground_pid: None,
            ui_event_connected_count: 0,
            ui_disconnected_since: None,
            foreground_state_unknown: true,
            telemetry_in_flight: false,
            broker_supervisor: None,
            broker_alive: false,
            broker_pid: None,
            latest_pool_stats: BrokerPoolStatsDto::default(),
            connected_stubs: HashMap::new(),
            lazy_idle_minutes: 10,
            v2_kill_switch_active: false,
            pending_kill_switch_unwrap: false,
            kill_switch_retry_at: None,
            kill_switch_retry_backoff: KILL_SWITCH_RETRY_INITIAL_BACKOFF,
            opencode_sleep_guard: OpenCodeSleepGuard::new(OpenCodeSleepConfig::default()),
            opencode_sleep_in_flight: false,
            opencode_last_dry_run_note: None,
            opencode_last_sleep_freed_mb: None,
            opencode_last_dry_run_logged_key: None,
            ports_manager: PortsManager::with_home_and_live_state(
                home.to_path_buf(),
                Arc::clone(&live_port_policy_state),
                None,
            ),
            live_port_policy_state,
            connected_ui_peers: HashMap::new(),
            control_tx,
            internal_tx,
            event_tx,
        }
    }

    #[tokio::test]
    async fn test_actor_subtree_kill_blocks_hard_deny_and_protected_descendant() {
        let tmp = TempDir::new().unwrap();
        let mut state = make_test_state(tmp.path());

        let mut child = spawn_clean(
            &CleanSpawnSpec {
                program: PathBuf::from("/bin/sleep"),
                args: vec!["30".into()],
                cwd: None,
                env: Vec::new(),
                clear_env: true,
                path_env: None,
                stdin: CleanStdio::Null,
                stdout: CleanStdio::Null,
                stderr: CleanStdio::Null,
                new_process_group: false,
            },
            &[],
        )
        .unwrap();
        let root_pid = child.id();
        let root_id = verify_pid_identity(root_pid).unwrap().unwrap();

        let ui_session = Uuid::new_v4();
        let ui_caller = CallerKind::UiSession {
            session_id: ui_session,
            bundle_id: "dev.mcppulse.app".into(),
        };
        let ui_peer = PeerContext::with_test_defaults(
            ui_caller.clone(),
            4242,
            Some("/Applications/MCPPulse.app/Contents/MacOS/MCPPulse".into()),
            true,
            "ui",
        );

        // Case 1: unprotected MCP root whose cached subtree contains an AbsoluteHardDeny descendant (`mcp-pulsed`).
        state.latest_snapshot.mcps = vec![McpGroup {
            server_name: "rogue-mcp".into(),
            client: None,
            real_host: "Unknown".into(),
            description_vi: ServerDescriptionVi {
                short_title: "t".into(),
                summary: "s".into(),
            },
            fingerprint: "fp1".into(),
            logical_fingerprint: "lfp1".into(),
            logical_duplicate_count: 1,
            stale_cwd: false,
            status: McpStatus::Active,
            is_shared_daemon: false,
            root_pid,
            start_abstime: root_id.start_abstime,
            self_phys_footprint_bytes: 1_000_000,
            tree_upper_bound_bytes: 2_000_000,
            children: vec![ClassifiedProcess {
                pid: 999_001,
                ppid: root_pid,
                pgid: 999_001,
                uid: 501,
                start_abstime: 12_345,
                comm: "mcp-pulsed".into(),
                exe_path: "/usr/local/bin/mcp-pulsed".into(),
                args: vec!["mcp-pulsed".into()],
                self_phys_footprint_bytes: 1_000_000,
                resident_bytes: 1_000_000,
            }],
            cwd: None,
            transport: McpTransport::Stdio,
            orphan_verdict: OrphanVerdict::NotOrphan,
        }];

        for dry_run in [true, false] {
            let nonce = if dry_run {
                None
            } else {
                Some(
                    state
                        .policy
                        .mint_ui_confirm_nonce(
                            root_pid,
                            root_id.start_abstime,
                            "kill_protected",
                            &ui_caller,
                        )
                        .unwrap()
                        .nonce,
                )
            };
            let resp = state.handle_kill_process(
                root_pid,
                root_id.start_abstime,
                false,
                dry_run,
                nonce.as_deref(),
                &ui_peer,
                None,
            );
            match resp {
                ResponsePayload::Error(e) => {
                    assert_eq!(e.code, ErrorCode::ErrForbiddenProtectedTarget);
                }
                other => panic!("hard-deny descendant dry_run={dry_run} must fail, got {other:?}"),
            }
        }

        // Case 2: unprotected MCP root whose subtree contains ProtectedOverrideableByUi (`opencode-cli serve`).
        state.latest_snapshot.mcps[0].children = vec![ClassifiedProcess {
            pid: 999_002,
            ppid: root_pid,
            pgid: 999_002,
            uid: 501,
            start_abstime: 12_346,
            comm: "opencode-cli".into(),
            exe_path: "/opt/homebrew/bin/opencode-cli".into(),
            args: vec!["opencode-cli".into(), "serve".into()],
            self_phys_footprint_bytes: 1_000_000,
            resident_bytes: 1_000_000,
        }];

        for dry_run in [true, false] {
            let nonce = if dry_run {
                None
            } else {
                Some(
                    state
                        .policy
                        .mint_ui_confirm_nonce(
                            root_pid,
                            root_id.start_abstime,
                            "kill_protected",
                            &ui_caller,
                        )
                        .unwrap()
                        .nonce,
                )
            };
            let resp = state.handle_kill_process(
                root_pid,
                root_id.start_abstime,
                false,
                dry_run,
                nonce.as_deref(),
                &ui_peer,
                None,
            );
            match resp {
                ResponsePayload::Error(e) => {
                    assert_eq!(e.code, ErrorCode::ErrForbiddenProtectedTarget);
                }
                other => panic!("protected descendant dry_run={dry_run} must fail, got {other:?}"),
            }
        }

        let _ = child.kill();
        let _ = child.wait();
    }

    #[tokio::test]
    async fn test_actor_err_nonce_expired_not_cached_and_fresh_nonce_succeeds() {
        let tmp = TempDir::new().unwrap();
        let mut state = make_test_state(tmp.path());
        state.policy.set_protected_apps(["sleep"]);

        let mut child = spawn_clean(
            &CleanSpawnSpec {
                program: PathBuf::from("/bin/sleep"),
                args: vec!["30".into()],
                cwd: None,
                env: Vec::new(),
                clear_env: true,
                path_env: None,
                stdin: CleanStdio::Null,
                stdout: CleanStdio::Null,
                stderr: CleanStdio::Null,
                new_process_group: false,
            },
            &[],
        )
        .unwrap();
        let pid = child.id();
        let ident = verify_pid_identity(pid).unwrap().unwrap();

        let ui_caller = CallerKind::UiSession {
            session_id: Uuid::new_v4(),
            bundle_id: "dev.mcppulse.app".into(),
        };
        let ui_peer = PeerContext::with_test_defaults(
            ui_caller.clone(),
            5555,
            Some("/Applications/MCPPulse.app/Contents/MacOS/MCPPulse".into()),
            true,
            "ui",
        );

        // Mint an expired nonce (issued at t=1_000, expired at t=1_060).
        let expired = state
            .policy
            .mint_ui_confirm_nonce_at(
                pid,
                ident.start_abstime,
                "kill_protected",
                &ui_caller,
                1_000,
            )
            .unwrap();

        let idem_key = "idem-kill-expired-nonce";
        let (tx1, rx1) = oneshot::channel();
        state.handle_control(ControlEnvelope {
            request: RequestEnvelope {
                request_id: Uuid::new_v4(),
                idempotency_key: Some(idem_key.into()),
                command: Command::KillProcess {
                    pid,
                    start_abstime: ident.start_abstime,
                    force: false,
                    dry_run: false,
                    confirm_nonce: Some(expired.nonce),
                },
            },
            peer: ui_peer.clone(),
            reap_reason: None,
            reply_tx: Some(tx1),
        });
        let ActorReply::Immediate(resp1) = rx1.await.unwrap() else {
            panic!("expected immediate reply");
        };
        match resp1.payload {
            ResponsePayload::Error(e) => assert_eq!(e.code, ErrorCode::ErrNonceExpired),
            other => panic!("expected ErrNonceExpired, got {other:?}"),
        }
        assert!(
            state
                .db
                .get_idempotency(idem_key, now_epoch_secs())
                .unwrap()
                .is_none(),
            "ERR_NONCE_EXPIRED must NEVER be persisted into idempotency_cache"
        );

        // Retry with the SAME idempotency_key and a freshly minted nonce -> MUST succeed!
        let fresh = state
            .policy
            .mint_ui_confirm_nonce(pid, ident.start_abstime, "kill_protected", &ui_caller)
            .unwrap();
        let (tx2, rx2) = oneshot::channel();
        state.handle_control(ControlEnvelope {
            request: RequestEnvelope {
                request_id: Uuid::new_v4(),
                idempotency_key: Some(idem_key.into()),
                command: Command::KillProcess {
                    pid,
                    start_abstime: ident.start_abstime,
                    force: false,
                    dry_run: false,
                    confirm_nonce: Some(fresh.nonce),
                },
            },
            peer: ui_peer,
            reap_reason: None,
            reply_tx: Some(tx2),
        });
        let ActorReply::Immediate(resp2) = rx2.await.unwrap() else {
            panic!("expected immediate reply");
        };
        assert!(!resp2.replayed);
        assert!(
            matches!(resp2.payload, ResponsePayload::Ok(_)),
            "retry with fresh nonce must succeed, got {:?}",
            resp2.payload
        );

        let _ = tokio::time::timeout(
            Duration::from_secs(5),
            tokio::task::spawn_blocking(move || {
                let _ = child.wait();
            }),
        )
        .await;
    }

    #[test]
    fn test_resolve_bundle_id_xml_binary_cache_and_snapshot_population() {
        let tmp = TempDir::new().unwrap();
        let app_dir = tmp.path().join("Applications/MockApp.app");
        let contents_dir = app_dir.join("Contents");
        fs::create_dir_all(&contents_dir).unwrap();
        let plist_path = contents_dir.join("Info.plist");
        fs::write(
            &plist_path,
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleName</key>
    <string>MockApp</string>
    <key>CFBundleIdentifier</key>
    <string>com.example.App</string>
</dict>
</plist>
"#,
        )
        .unwrap();
        assert_eq!(
            resolve_bundle_id(&app_dir),
            Some("com.example.App".to_string())
        );

        // Also verify binary plist fallback via macOS plutil if available.
        let bin_app_dir = tmp.path().join("Applications/BinApp.app");
        let bin_contents = bin_app_dir.join("Contents");
        fs::create_dir_all(&bin_contents).unwrap();
        let bin_plist = bin_contents.join("Info.plist");
        fs::copy(&plist_path, &bin_plist).unwrap();
        if Path::new("/usr/bin/plutil").exists() {
            let status = spawn_clean(
                &CleanSpawnSpec {
                    program: PathBuf::from("/usr/bin/plutil"),
                    args: vec![
                        "-convert".into(),
                        "binary1".into(),
                        bin_plist.to_string_lossy().into_owned(),
                    ],
                    cwd: None,
                    env: Vec::new(),
                    clear_env: true,
                    path_env: None,
                    stdin: CleanStdio::Null,
                    stdout: CleanStdio::Null,
                    stderr: CleanStdio::Null,
                    new_process_group: false,
                },
                &[],
            )
            .unwrap()
            .wait()
            .unwrap();
            assert!(status.success());
            assert_eq!(
                resolve_bundle_id(&bin_app_dir),
                Some("com.example.App".to_string())
            );
        }

        // Verify AI Host + UserApp bundle_id population, cache reuse, and protected_apps matching.
        let ai_app_dir = tmp.path().join("Applications/Claude.app");
        let ai_contents = ai_app_dir.join("Contents");
        fs::create_dir_all(&ai_contents).unwrap();
        fs::write(
            ai_contents.join("Info.plist"),
            r#"<plist version="1.0"><dict><key>CFBundleIdentifier</key><string>com.anthropic.claudefordesktop</string></dict></plist>"#,
        )
        .unwrap();

        let mut state = make_test_state(tmp.path());
        state.auto_reap.protected_apps = vec!["com.example.App".to_string()];
        state
            .policy
            .set_protected_apps(state.auto_reap.protected_apps.iter());

        state.latest_snapshot = ClassifiedSnapshot {
            mcps: Vec::new(),
            ai_hosts: vec![AiHostGroup {
                name: "Claude".into(),
                protected: true,
                root_pid: 2001,
                start_abstime: 5000,
                self_phys_footprint_bytes: 100_000_000,
                tree_upper_bound_bytes: 100_000_000,
                processes: vec![ClassifiedProcess {
                    pid: 2001,
                    ppid: 1,
                    pgid: 2001,
                    uid: 501,
                    start_abstime: 5000,
                    comm: "Claude".into(),
                    exe_path: format!("{}/Contents/MacOS/Claude", ai_app_dir.display()),
                    args: vec![],
                    self_phys_footprint_bytes: 100_000_000,
                    resident_bytes: 100_000_000,
                }],
            }],
            user_apps: vec![UserAppGroup {
                app_name: "MockApp".into(),
                bundle_path: Some(app_dir.display().to_string()),
                self_phys_footprint_bytes: 50_000_000,
                tree_upper_bound_bytes: 50_000_000,
                processes: vec![ClassifiedProcess {
                    pid: 3001,
                    ppid: 1,
                    pgid: 3001,
                    uid: 501,
                    start_abstime: 6000,
                    comm: "MockApp".into(),
                    exe_path: format!("{}/Contents/MacOS/MockApp", app_dir.display()),
                    args: vec![],
                    self_phys_footprint_bytes: 50_000_000,
                    resident_bytes: 50_000_000,
                }],
            }],
            hidden_system_count: 0,
            system_processes: Vec::new(),
        };

        state.rebuild_dto_snapshot();
        let claude_dto = state
            .latest_full_dto
            .apps
            .iter()
            .find(|a| a.name == "Claude")
            .unwrap();
        assert_eq!(
            claude_dto.bundle_id.as_deref(),
            Some("com.anthropic.claudefordesktop")
        );
        let mock_dto = state
            .latest_full_dto
            .apps
            .iter()
            .find(|a| a.name == "MockApp")
            .unwrap();
        assert_eq!(mock_dto.bundle_id.as_deref(), Some("com.example.App"));
        assert!(
            mock_dto.protected,
            "user_app matched via bundle_id in protected_apps must be marked protected"
        );

        // Delete Info.plist on disk and rebuild again -> cache MUST still provide bundle_id without re-reading disk.
        fs::remove_file(&plist_path).unwrap();
        state.rebuild_dto_snapshot();
        let mock_dto_cached = state
            .latest_full_dto
            .apps
            .iter()
            .find(|a| a.name == "MockApp")
            .unwrap();
        assert_eq!(
            mock_dto_cached.bundle_id.as_deref(),
            Some("com.example.App")
        );

        // Verify attach_app_meta feeds bundle_id into KillTarget for PolicyEngine protected_apps matching.
        let target = state.attach_app_meta(KillTarget::from_identity(
            ProcessIdentity {
                pid: 3001,
                ppid: 1,
                pgid: 3001,
                uid: 501,
                start_abstime: 6000,
                exe_path: format!("{}/Contents/MacOS/MockApp", app_dir.display()),
                args_sha256: [0u8; 32],
            },
            "MockApp",
            vec![],
        ));
        assert_eq!(target.bundle_id.as_deref(), Some("com.example.App"));
        assert_eq!(
            state.policy.classify_target(&target),
            TargetProtection::ProtectedOverrideableByUi
        );
    }

    #[test]
    fn test_actor_external_config_changed_reloads_latest_configured_immediately() {
        let tmp = TempDir::new().unwrap();
        let cfg_dir = tmp.path().join(".gemini/config");
        fs::create_dir_all(&cfg_dir).unwrap();
        let cfg_path = cfg_dir.join("mcp_config.json");
        fs::write(
            &cfg_path,
            r#"{"mcpServers":{"context7":{"command":"npx","args":["context7"]}}}"#,
        )
        .unwrap();

        let mut state = make_test_state(tmp.path());
        state.reload_configured_servers();
        assert_eq!(state.latest_configured.len(), 1);

        fs::write(
            &cfg_path,
            r#"{"mcpServers":{"context7":{"command":"npx","args":["context7"]},"codegraph":{"command":"codegraph-mcp","args":["--stdio"]}}}"#,
        )
        .unwrap();

        state.handle_internal(InternalMsg::ExternalConfigChanged(ExternalConfigChange {
            client: ClientId::Antigravity,
            path: cfg_path,
        }));
        assert!(state
            .latest_configured
            .iter()
            .any(|c| c.server_name == "codegraph"));
        assert!(state
            .latest_full_dto
            .mcps
            .iter()
            .any(|m| m.name == "codegraph" && m.client == "antigravity"));
    }

    #[test]
    fn test_actor_telemetry_refresh_ticks_flag_verifier_rearm_or_expire() {
        let tmp = TempDir::new().unwrap();
        let oc_dir = tmp.path().join(".config/opencode");
        fs::create_dir_all(&oc_dir).unwrap();
        fs::write(
            oc_dir.join("opencode.jsonc"),
            r#"{"mcp":{"servers":{"context7":{"type":"remote","url":"https://ctx.example/mcp","enabled":false}}}}"#,
        )
        .unwrap();

        let mut state = make_test_state(tmp.path());
        let now = now_epoch_secs();
        state
            .db
            .upsert_flag_pending(&FlagPendingRecord {
                client: ClientId::OpenCodeJsonc,
                server_name: "context7".into(),
                edited_at_epoch_secs: now - 86_500,
                edited_at_abstime: 100,
                expires_at_epoch_secs: now - 10,
                first_armed_at_epoch_secs: now - 86_500,
                config_sha256: "abc".into(),
            })
            .unwrap();

        state.last_flag_rearm_at = None;
        state.refresh_snapshot_from_raw(
            Vec::new(),
            &HashMap::new(),
            &HashMap::new(),
            state.latest_sys_mem,
            Instant::now(),
        );

        let updated = state
            .db
            .get_flag_pending(ClientId::OpenCodeJsonc, "context7")
            .unwrap()
            .expect("pending record must be rearmed, not deleted");
        assert!(
            updated.expires_at_epoch_secs > now,
            "tick_rearm_or_expire must extend expires_at_epoch_secs past now"
        );
    }

    #[test]
    fn test_actor_v2_dto_fields_compact_and_hermes_no_wrap() {
        let tmp = TempDir::new().unwrap();
        let mut state = make_test_state(tmp.path());

        // Seed a wrapped server record owned by Codex CLI whose live child has `client: None`.
        state
            .db
            .upsert_wrapped_server(&WrappedServerRecord {
                server_id: "codex__demo".to_string(),
                client: ClientId::Codex,
                config_source: tmp.path().join(".codex/config.toml").display().to_string(),
                server_name: "demo".to_string(),
                original_raw_node: secrecy::SecretString::from("raw".to_string()),
                original_command_json: "\"node\"".to_string(),
                original_args_json: "[\"demo.js\"]".to_string(),
                original_env_json: secrecy::SecretString::from("{}".to_string()),
                wrapped_node_sha256: "abc".to_string(),
                config_version: 1,
                share_mode: "lazy_only".to_string(),
                idle_minutes: 10,
                call_timeout_secs: 60,
                wrapped_at: 1_700_000_000,
                wrapped_at_ms: 1_700_000_000_000,
                wrapped_config_version: 1,
                host_was_running_at_wrap: false,
                host_main_pid_at_wrap: None,
                host_main_start_abstime_at_wrap: None,
                restart_banner_dismissed: false,
                safety_class: "stateless".to_string(),
                resolved_command_path: None,
                resolved_interpreter_path: None,
                binary_dev: None,
                binary_ino: None,
                binary_size: None,
                binary_mtime_ns: None,
                binary_sha256: None,
                approved_arg_hashes_json: None,
                was_enabled_before_wrap: Some(true),
                auto_sleep_eligible: Some(false),
                shared_eligible: true,
                config_hmac: None,
                hmac_epoch: None,
                restart_state: "none".to_string(),
                unwrapping_tombstone: false,
                legacy_direct_pid: None,
                legacy_direct_start_abstime: None,
                pending_since_boot_uuid: None,
                pending_since_uptime_secs: None,
                pending_since_wall_unix: None,
                awaiting_since_boot_uuid: None,
                awaiting_since_uptime_secs: None,
                awaiting_since_wall_unix: None,
                host_instances_json: None,
            })
            .unwrap();

        state.latest_configured = vec![
            ConfiguredServer {
                client: ClientId::Codex,
                server_name: "demo".to_string(),
                command: Some("mcp-pulse".into()),
                args: vec!["proxy".into()],
                url: None,
                enabled: true,
                project_level: false,
                expected_fingerprint: None,
            },
            ConfiguredServer {
                client: ClientId::Hermes,
                server_name: "notes".to_string(),
                command: Some("python3".into()),
                args: vec!["notes.py".into()],
                url: None,
                enabled: true,
                project_level: false,
                expected_fingerprint: None,
            },
        ];

        state.latest_snapshot = ClassifiedSnapshot {
            mcps: vec![McpGroup {
                server_name: "node".to_string(),
                client: None,
                real_host: "Unknown".to_string(),
                description_vi: describe_server("demo", "node", &["demo.js".into()]),
                fingerprint: "fp-demo-123456".to_string(),
                logical_fingerprint: "lfp-demo".to_string(),
                logical_duplicate_count: 2,
                stale_cwd: true,
                status: McpStatus::Active,
                is_shared_daemon: false,
                root_pid: 4401,
                start_abstime: 999,
                self_phys_footprint_bytes: 50_000_000,
                tree_upper_bound_bytes: 50_000_000,
                children: Vec::new(),
                cwd: Some("/tmp".into()),
                transport: McpTransport::Stdio,
                orphan_verdict: mcp_pulse_core::model::orphan::OrphanVerdict::NotOrphan,
            }],
            ai_hosts: Vec::new(),
            user_apps: Vec::new(),
            hidden_system_count: 0,
            system_processes: Vec::new(),
        };

        state.handle_internal(InternalMsg::BrokerReportReceived(
            BrokerReport::PoolMetricsSnapshot(BrokerPoolStatsDto {
                broker_pid: 9001,
                broker_epoch: "epoch-1".to_string(),
                broker_self_mb: 5,
                active_sessions: 1,
                sleeping_servers: 1,
                warming_servers: 0,
                active_servers: 1,
                estimated_saved_mb: 420,
                instances: vec![
                    SharedPoolEntryDto {
                        server_id: "codex__demo".to_string(),
                        server_name: "demo".to_string(),
                        share_mode: "lazy_only".to_string(),
                        state: ProxyInstanceStateDto::Active,
                        attached_clients: vec!["codex".into()],
                        cwd: Some("/tmp".into()),
                        pid: Some(4401),
                        phys_footprint_mb: 50,
                        saved_mb: 0,
                        in_flight_calls: 0,
                        last_call_unix_ms: Some(1_700_000_000_000),
                        idle_seconds_remaining: Some(600),
                        manifest_cached: false,
                        tools_count: None,
                        unhealthy_reason: None,
                        safety_class: "stateless".to_string(),
                        lock_owner: None,
                    },
                    SharedPoolEntryDto {
                        server_id: "claude_code__idle".to_string(),
                        server_name: "idle".to_string(),
                        share_mode: "share_per_cwd_or_global".to_string(),
                        state: ProxyInstanceStateDto::Sleeping,
                        attached_clients: Vec::new(),
                        cwd: None,
                        pid: None,
                        phys_footprint_mb: 0,
                        saved_mb: 420,
                        in_flight_calls: 0,
                        last_call_unix_ms: None,
                        idle_seconds_remaining: None,
                        manifest_cached: true,
                        tools_count: Some(4),
                        unhealthy_reason: None,
                        safety_class: "stateless".to_string(),
                        lock_owner: None,
                    },
                ],
                active_stub_config_versions: std::collections::BTreeMap::new(),
            }),
        ));

        let expected_codex_host = client_real_host_name(ClientId::Codex);
        let running_entry = state
            .latest_full_dto
            .mcps
            .iter()
            .find(|e| e.pid == Some(4401))
            .expect("running wrapped entry in FullSnapshotDto");
        assert_eq!(running_entry.name, "demo");
        assert_eq!(running_entry.client, "codex");
        assert_eq!(running_entry.real_host, expected_codex_host);
        assert_eq!(running_entry.logical_fingerprint, "lfp-demo");
        assert_eq!(running_entry.logical_duplicate_count, 2);
        assert!(running_entry.stale_cwd);
        assert_eq!(running_entry.proxy_state, ProxyInstanceStateDto::Active);
        assert_eq!(running_entry.share_mode, "lazy_only");
        assert_eq!(running_entry.server_id.as_deref(), Some("codex__demo"));
        assert!(!running_entry.can_wrap);

        let hermes_entry = state
            .latest_full_dto
            .mcps
            .iter()
            .find(|e| e.client == "hermes" && e.name == "notes")
            .expect("Hermes entry in FullSnapshotDto");
        assert!(!hermes_entry.can_wrap);
        assert!(hermes_entry
            .wrap_blocked_reason
            .as_deref()
            .is_some_and(|r| r.contains("NO_WRAP_V2")));

        assert_eq!(state.latest_full_dto.shared_pool.len(), 2);
        assert!(state.latest_full_dto.broker_alive);

        let compact_status = state.build_compact_status();
        assert!(compact_status.broker_alive);
        assert_eq!(compact_status.sleeping, 1);
        assert_eq!(compact_status.saved_mb, 420);

        let compact_items = state.build_compact_mcps(None);
        assert_eq!(compact_items.len(), 1);
        assert_eq!(compact_items[0].n, "demo");
        assert_eq!(compact_items[0].client.as_deref(), Some("codex"));
        assert_eq!(compact_items[0].host.as_deref(), Some(expected_codex_host));
        assert_eq!(compact_items[0].dup_group, Some(2));
        assert_eq!(compact_items[0].stale_cwd, Some(true));
        assert_eq!(compact_items[0].proxy.as_deref(), Some("ACTIVE"));
    }

    #[test]
    fn test_actor_broker_reports_manifest_pool_deshare_unhealthy() {
        let tmp = TempDir::new().unwrap();
        let mut state = make_test_state(tmp.path());

        state
            .db
            .upsert_wrapped_server(&WrappedServerRecord {
                server_id: "claude_code__sup".to_string(),
                client: ClientId::ClaudeCode,
                config_source: tmp.path().join(".claude.json").display().to_string(),
                server_name: "sup".to_string(),
                original_raw_node: secrecy::SecretString::from("raw".to_string()),
                original_command_json: "\"python3\"".to_string(),
                original_args_json: "[\"sup.py\"]".to_string(),
                original_env_json: secrecy::SecretString::from("{}".to_string()),
                wrapped_node_sha256: "xyz".to_string(),
                config_version: 1,
                share_mode: "share_per_cwd_or_global".to_string(),
                idle_minutes: 10,
                call_timeout_secs: 60,
                wrapped_at: 1_700_000_000,
                wrapped_at_ms: 1_700_000_000_000,
                wrapped_config_version: 1,
                host_was_running_at_wrap: false,
                host_main_pid_at_wrap: None,
                host_main_start_abstime_at_wrap: None,
                restart_banner_dismissed: false,
                safety_class: "stateless".to_string(),
                resolved_command_path: None,
                resolved_interpreter_path: None,
                binary_dev: None,
                binary_ino: None,
                binary_size: None,
                binary_mtime_ns: None,
                binary_sha256: None,
                approved_arg_hashes_json: None,
                was_enabled_before_wrap: Some(true),
                auto_sleep_eligible: Some(false),
                shared_eligible: true,
                config_hmac: None,
                hmac_epoch: None,
                restart_state: "none".to_string(),
                unwrapping_tombstone: false,
                legacy_direct_pid: None,
                legacy_direct_start_abstime: None,
                pending_since_boot_uuid: None,
                pending_since_uptime_secs: None,
                pending_since_wall_unix: None,
                awaiting_since_boot_uuid: None,
                awaiting_since_uptime_secs: None,
                awaiting_since_wall_unix: None,
                host_instances_json: None,
            })
            .unwrap();

        state.handle_internal(InternalMsg::BrokerReportReceived(
            BrokerReport::ManifestCaptured {
                server_id: "claude_code__sup".into(),
                config_fingerprint: "cfg-fp-1".into(),
                protocol_version: "2025-03-26".into(),
                capabilities_json: "{\"tools\":{}}".into(),
                tools_json: "[{\"name\":\"ping\"}]".into(),
                prompts_json: "[]".into(),
                resources_json: "[]".into(),
                captured_at: 1_700_000_123,
                cache_key_hmac: "ck-hmac-sup".into(),
                hmac_epoch: 1,
                share_profile: "lazy_only".into(),
                binary_sha256: "bin-sha-sup".into(),
                client_caps_hash: "caps-h-sup".into(),
                cwd_hash: "cwd-h-sup".into(),
                roots_hash: String::new(),
                client_info_hash: "cinfo-h-sup".into(),
                server_info_json: Some("{\"name\":\"sup\",\"version\":\"1.0\"}".into()),
                instructions: Some("sup instructions".into()),
                supports_server_discover: None,
                list_meta_json: None,
            },
        ));

        let manifest = state
            .db
            .get_manifest_v5(
                "claude_code__sup",
                "2025-03-26",
                "ck-hmac-sup",
                Some(state.hmac_key.as_bytes()),
            )
            .unwrap()
            .expect(
                "ManifestCaptured must persist to SQLite v5 server_manifests with valid row_hmac",
            );
        assert_eq!(manifest.protocol_version, "2025-03-26");
        assert_eq!(manifest.config_hmac, "cfg-fp-1");
        assert_eq!(
            manifest.server_info_json.as_deref(),
            Some("{\"name\":\"sup\",\"version\":\"1.0\"}")
        );
        assert_eq!(manifest.instructions.as_deref(), Some("sup instructions"));

        state.handle_internal(InternalMsg::BrokerReportReceived(
            BrokerReport::DeShareNotice {
                server_id: "claude_code__sup".into(),
                reason: "cwd_mutation".into(),
            },
        ));
        let updated_wrap = state
            .db
            .get_wrapped_server("claude_code__sup")
            .unwrap()
            .unwrap();
        assert_eq!(updated_wrap.share_mode, "ISOLATE_PER_CWD");

        state.handle_internal(InternalMsg::BrokerReportReceived(
            BrokerReport::ServerUnhealthy {
                server_id: "claude_code__sup".into(),
                crash_count: 3,
                retry_after_secs: 60,
            },
        ));
        let audits = state.read_recent_audit(10);
        assert!(audits
            .iter()
            .any(|a| a.tx_id.starts_with("deshare-claude_code__sup-")));
        assert!(audits
            .iter()
            .any(|a| a.tx_id.starts_with("unhealthy-claude_code__sup-")));
    }

    #[tokio::test]
    async fn test_actor_v2_settings_persistence_and_opencode_sleep_finished() {
        let tmp = TempDir::new().unwrap();
        let mut state = make_test_state(tmp.path());
        let peer = PeerContext::with_test_defaults(
            CallerKind::CliOrAgent {
                peer_pid: 123,
                peer_exe: Some("mcp-pulse".into()),
            },
            123,
            Some("mcp-pulse".into()),
            false,
            "cli",
        );

        let (tx1, rx1) = oneshot::channel();
        state.handle_control(ControlEnvelope {
            request: RequestEnvelope {
                request_id: Uuid::new_v4(),
                idempotency_key: Some("upd-oc-sleep-1".into()),
                command: Command::UpdateOpenCodeAutoSleep {
                    enabled: true,
                    dry_run: false,
                    idle_minutes: 25,
                },
            },
            peer: peer.clone(),
            reap_reason: None,
            reply_tx: Some(tx1),
        });
        let ActorReply::Immediate(resp1) = rx1.await.unwrap() else {
            panic!("expected immediate reply");
        };
        assert!(
            matches!(resp1.payload, ResponsePayload::Ok(_)),
            "{:?}",
            resp1.payload
        );

        let (tx2, rx2) = oneshot::channel();
        state.handle_control(ControlEnvelope {
            request: RequestEnvelope {
                request_id: Uuid::new_v4(),
                idempotency_key: Some("upd-lp-cfg-1".into()),
                command: Command::UpdateLazyProxyConfig {
                    idle_minutes: 8,
                    kill_switch: false,
                },
            },
            peer,
            reap_reason: None,
            reply_tx: Some(tx2),
        });
        let ActorReply::Immediate(resp2) = rx2.await.unwrap() else {
            panic!("expected immediate reply");
        };
        assert!(
            matches!(resp2.payload, ResponsePayload::Ok(_)),
            "{:?}",
            resp2.payload
        );

        let persisted = load_or_default_settings(&state.paths.settings_path);
        assert!(persisted.opencode_auto_sleep.enabled);
        assert!(!persisted.opencode_auto_sleep.dry_run);
        assert_eq!(persisted.opencode_auto_sleep.idle_minutes, 25);
        assert_eq!(persisted.lazy_idle_minutes, 8);

        state.handle_internal(InternalMsg::OpenCodeSleepFinished {
            report: SleepReport {
                dry_run: false,
                serve_pid: 7777,
                serve_killed: true,
                planned_pids: vec![7777, 7778],
                late_children_caught: Vec::new(),
                children_kill_report: None,
                freed_bytes: 128 * 1_048_576,
                freed_mb: 128,
            },
            time_wait_sockets: 2,
        });

        assert_eq!(
            state
                .latest_full_dto
                .opencode_auto_sleep
                .last_sleep_freed_mb,
            Some(128)
        );
        assert!(state
            .latest_full_dto
            .opencode_auto_sleep
            .last_dry_run_note
            .as_deref()
            .is_some_and(|n| n.contains("128 MB") && n.contains("TIME_WAIT=2")));
        let audits = state.read_recent_audit(10);
        assert!(audits
            .iter()
            .any(|a| a.tx_id.starts_with("opencode-sleep-7777-") && a.action == "auto_idle_kill"));
    }

    #[tokio::test]
    async fn test_v2_1_post_wrap_main_pid_tracking_stub_clear_and_dismiss() {
        let tmp = TempDir::new().unwrap();
        let mut state = make_test_state(tmp.path());

        let cursor_main = RawProcess {
            pid: 5100,
            ppid: 1,
            pgid: 5100,
            uid: 501,
            start_abstime: 111_000,
            comm: "Cursor".to_string(),
            exe_path: "/Applications/Cursor.app/Contents/MacOS/Cursor".to_string(),
            args: vec!["Cursor".to_string()],
            cwd: None,
            env_pairs_redacted_handle: Vec::new(),
            phys_footprint_bytes: 100_000_000,
            resident_bytes: 100_000_000,
            user_time_ns: 0,
            sys_time_ns: 0,
            disk_read_bytes: 0,
            disk_write_bytes: 0,
            has_controlling_tty: false,
        };
        let cursor_helper = RawProcess {
            pid: 5101,
            ppid: 5100,
            pgid: 5100,
            uid: 501,
            start_abstime: 111_500,
            comm: "Cursor Helper (Renderer)".to_string(),
            exe_path: "/Applications/Cursor.app/Contents/Frameworks/Cursor Helper (Renderer).app/Contents/MacOS/Cursor Helper (Renderer)".to_string(),
            args: vec!["Cursor Helper".to_string()],
            cwd: None,
            env_pairs_redacted_handle: Vec::new(),
            phys_footprint_bytes: 50_000_000,
            resident_bytes: 50_000_000,
            user_time_ns: 0,
            sys_time_ns: 0,
            disk_read_bytes: 0,
            disk_write_bytes: 0,
            has_controlling_tty: false,
        };

        // Main-app selector MUST pick lowest-depth Cursor.app main PID, never Helper!
        let picked = select_client_main_app_process(
            ClientId::Cursor,
            &[cursor_helper.clone(), cursor_main.clone()],
        );
        assert_eq!(picked, Some((5100, 111_000)));

        // Seed 2 wrapped Cursor servers recorded while Cursor main PID 5100 was running.
        for sid in ["cursor__alpha", "cursor__beta"] {
            let sname = sid.split("__").nth(1).unwrap();
            state
                .db
                .upsert_wrapped_server(&WrappedServerRecord {
                    server_id: sid.to_string(),
                    client: ClientId::Cursor,
                    config_source: tmp.path().join(".cursor/mcp.json").display().to_string(),
                    server_name: sname.to_string(),
                    original_raw_node: secrecy::SecretString::from("raw".to_string()),
                    original_command_json: "\"node\"".to_string(),
                    original_args_json: "[\"s.js\"]".to_string(),
                    original_env_json: secrecy::SecretString::from("{}".to_string()),
                    wrapped_node_sha256: "abc".to_string(),
                    config_version: 2,
                    share_mode: "lazy_only".to_string(),
                    idle_minutes: 10,
                    call_timeout_secs: 60,
                    wrapped_at: 1_700_000_000,
                    wrapped_at_ms: 1_700_000_000_000,
                    wrapped_config_version: 2,
                    host_was_running_at_wrap: true,
                    host_main_pid_at_wrap: Some(5100),
                    host_main_start_abstime_at_wrap: Some(111_000),
                    restart_banner_dismissed: false,
                    safety_class: "stateless".to_string(),
                    resolved_command_path: None,
                    resolved_interpreter_path: None,
                    binary_dev: None,
                    binary_ino: None,
                    binary_size: None,
                    binary_mtime_ns: None,
                    binary_sha256: None,
                    approved_arg_hashes_json: None,
                    was_enabled_before_wrap: Some(true),
                    auto_sleep_eligible: Some(false),
                    shared_eligible: true,
                    config_hmac: None,
                    hmac_epoch: None,
                    restart_state: "none".to_string(),
                    unwrapping_tombstone: false,
                    legacy_direct_pid: None,
                    legacy_direct_start_abstime: None,
                    pending_since_boot_uuid: None,
                    pending_since_uptime_secs: None,
                    pending_since_wall_unix: None,
                    awaiting_since_boot_uuid: None,
                    awaiting_since_uptime_secs: None,
                    awaiting_since_wall_unix: None,
                    host_instances_json: None,
                })
                .unwrap();
        }
        state.latest_raw_procs = vec![cursor_main.clone(), cursor_helper.clone()];
        state.rebuild_dto_snapshot();
        assert_eq!(state.latest_full_dto.pending_restarts.len(), 1);
        assert_eq!(state.latest_full_dto.pending_restarts[0].client, "cursor");
        assert_eq!(state.latest_full_dto.pending_restarts[0].server_count, 2);
        assert!(state.latest_full_dto.pending_restarts[0].host_still_running);
        assert!(!state.latest_full_dto.pending_restarts[0].banner_dismissed);

        // DismissRestartBanner persists banner_dismissed=true while keeping restart_required!
        let (tx, rx) = oneshot::channel();
        state.handle_control(ControlEnvelope {
            request: RequestEnvelope {
                request_id: Uuid::new_v4(),
                idempotency_key: Some("dismiss-cursor-1".into()),
                command: Command::DismissRestartBanner {
                    client: "cursor".into(),
                },
            },
            peer: PeerContext::with_test_defaults(
                CallerKind::UiSession {
                    session_id: Uuid::new_v4(),
                    bundle_id: "dev.mcppulse.app".into(),
                },
                9999,
                Some("MCPPulse".into()),
                true,
                "ui",
            ),
            reap_reason: None,
            reply_tx: Some(tx),
        });
        let ActorReply::Immediate(resp) = rx.await.unwrap() else {
            panic!("expected immediate reply");
        };
        assert!(matches!(resp.payload, ResponsePayload::Ok(_)));
        assert!(state.latest_full_dto.pending_restarts[0].banner_dismissed);

        // Stale stub handshake (config_version 1 < 2) MUST NOT clear cursor__alpha.
        state.handle_internal(InternalMsg::BrokerReportReceived(
            BrokerReport::StubConnected {
                server_id: "cursor__alpha".into(),
                client: "cursor".into(),
                config_version: 1,
                stub_started_after_wrap: true,
                stub_pid: 6001,
                stub_start_abstime: 222_000,
                config_hmac: None,
                broker_epoch: String::new(),
            },
        ));
        assert_eq!(state.latest_full_dto.pending_restarts[0].server_count, 2);

        // Fresh stub handshake (config_version 2 >= 2) MUST auto-clear cursor__alpha immediately!
        state.handle_internal(InternalMsg::BrokerReportReceived(
            BrokerReport::StubConnected {
                server_id: "cursor__alpha".into(),
                client: "cursor".into(),
                config_version: 2,
                stub_started_after_wrap: true,
                stub_pid: 6002,
                stub_start_abstime: 222_500,
                config_hmac: None,
                broker_epoch: String::new(),
            },
        ));
        assert_eq!(state.latest_full_dto.pending_restarts[0].server_count, 1);

        // When Cursor main PID 5100 exits (even if helper or new PID appears), cursor__beta auto-clears!
        let wrapped_now = state.db.list_wrapped_servers().unwrap();
        let cleared =
            state.reconcile_post_wrap_restarts_with_records(&[cursor_helper], &wrapped_now);
        assert!(cleared);
        state.rebuild_dto_snapshot();
        assert!(state.latest_full_dto.pending_restarts.is_empty());
    }

    #[tokio::test]
    async fn test_active_tx_deadline_and_late_wal_finished_after_timeout_race() {
        let tmp = TempDir::new().unwrap();
        let mut state = make_test_state(tmp.path());
        state.config.tx_watchdog_timeout = Duration::from_millis(50);

        let peer = PeerContext::with_test_defaults(
            CallerKind::CliOrAgent {
                peer_pid: std::process::id(),
                peer_exe: Some("test-cli".into()),
            },
            std::process::id(),
            Some("test-cli".into()),
            false,
            "cli",
        );

        // 1. start_async_unwrap_all sets extended deadline (+38s) so 30s drain never trips 30s watchdog.
        let (tx_u, _rx_u) = oneshot::channel();
        state.start_async_unwrap_all(
            ControlEnvelope {
                request: RequestEnvelope {
                    request_id: Uuid::new_v4(),
                    idempotency_key: Some("unwrap-deadline-test".into()),
                    command: Command::UnwrapAll { dry_run: false },
                },
                peer: peer.clone(),
                reap_reason: None,
                reply_tx: Some(tx_u),
            },
            false,
            false,
        );
        let unwrap_active = state.active_tx.take().expect("unwrap_all active_tx");
        let unwrap_window = unwrap_active
            .deadline
            .saturating_duration_since(unwrap_active.started_at);
        assert!(
            unwrap_window >= state.config.tx_watchdog_timeout + Duration::from_secs(38),
            "unwrap_all deadline window must include +38s drain margin: {unwrap_window:?}"
        );
        unwrap_active.handle.abort();
        state.in_flight_idempotency.clear();

        // 2. Timed-out tx with blocking_in_flight=true holds active_tx across late WalFinished until worker exits.
        let (tx_reply, rx_reply) = oneshot::channel();
        let blocking_flag = Arc::new(AtomicBool::new(true));
        let past_deadline = Instant::now() - Duration::from_millis(10);
        let dummy_handle = tokio::spawn(async {});
        state.active_tx = Some(ActiveTx {
            tx_id: "tx-race-1".into(),
            started_at: past_deadline - Duration::from_millis(50),
            deadline: past_deadline,
            handle: dummy_handle,
            cancel_flag: Arc::new(AtomicBool::new(false)),
            blocking_in_flight: Arc::clone(&blocking_flag),
            timed_out_waiting_for_worker: false,
            late_outcome_recorded: false,
            progress: None,
            idempotency_key: Some("race-idem-1".into()),
            idem_binding: None,
            request_id: Uuid::new_v4(),
            reply_tx: Some(tx_reply),
            coalesce_tx: None,
        });
        state.pending_kill_switch_unwrap = true;

        // First watchdog tick sends ErrTxTimeout immediately (without falsely claiming rollback)
        // and preserves active_tx while blocking_in_flight=true.
        state.check_active_tx_watchdog();
        let ActorReply::Immediate(timeout_resp) = rx_reply.await.unwrap() else {
            panic!("expected immediate timeout response");
        };
        let ResponsePayload::Error(ref timeout_err) = timeout_resp.payload else {
            panic!("expected ErrTxTimeout error payload");
        };
        assert_eq!(timeout_err.code, ErrorCode::ErrTxTimeout);
        assert!(
            !timeout_err
                .message
                .to_ascii_lowercase()
                .contains("rolled back"),
            "unsettled watchdog timeout must not claim rollback: {}",
            timeout_err.message
        );
        let summary = timeout_err
            .reconcile_summary
            .as_ref()
            .expect("unsettled timeout must carry reconcile_summary");
        assert_eq!(summary["outcome"], "unknown_unsettled");
        assert_eq!(summary["rollback_confirmed"], false);
        assert_eq!(summary["reconcile_required"], true);
        assert!(state.active_tx.is_some());
        assert!(
            state
                .active_tx
                .as_ref()
                .unwrap()
                .timed_out_waiting_for_worker
        );
        assert!(state.pending_kill_switch_unwrap);

        // Late WalFinished(BindKeychainEnv { Ok }) arriving while blocking_in_flight is STILL true
        // must record late commit audit without clearing active_tx or double-replying.
        let cfg_path = ClientId::Cursor.default_config_path(tmp.path());
        state.handle_internal(InternalMsg::WalFinished {
            tx_id: "tx-race-1".into(),
            result: WalWorkResult::BindKeychainEnv {
                client: ClientId::Cursor,
                server_name: "late_kc".into(),
                env_key: "API_KEY".into(),
                keychain_ref: "keychain://mcp-pulse/cursor/late_kc/API_KEY".into(),
                config_path: cfg_path.clone(),
                caller_pid: std::process::id(),
                outcome: Ok(ConfigPatchOutcome {
                    tx_id: "tx-race-1".into(),
                    client: ClientId::Cursor,
                    server_name: "late_kc".into(),
                    resolved_path: cfg_path,
                    dry_run: false,
                    backup_path: None,
                    sha256_before: "before".into(),
                    sha256_after: "after".into(),
                    post_commit_cleanup_error: None,
                }),
            },
        });
        assert!(state.active_tx.is_some());
        assert!(state.active_tx.as_ref().unwrap().late_outcome_recorded);
        let today = AuditEntry::format_utc(now_epoch_secs());
        let recent_audit = state
            .audit
            .read_entries_for_date(&today[..10])
            .unwrap_or_default();
        assert!(
            recent_audit
                .iter()
                .any(|a| a.tx_id == "tx-race-1" && a.outcome == "TIMEOUT_LATE_COMMITTED"),
            "late committed Keychain bind after timeout must be recorded in audit"
        );

        // Stale WalFinished for a different tx_id must also be ignored safely.
        state.handle_internal(InternalMsg::WalFinished {
            tx_id: "tx-other".into(),
            result: WalWorkResult::UnsyncServer {
                outcome: Err(ApiError::new(ErrorCode::ErrTxTimeout, "other")),
            },
        });
        assert!(state.active_tx.is_some());

        // Once blocking worker exits, WalWorkerExited clears active_tx and drains pending_kill_switch_unwrap.
        blocking_flag.store(false, Ordering::Release);
        state.handle_internal(InternalMsg::WalWorkerExited {
            tx_id: "tx-race-1".into(),
        });
        assert!(state.active_tx.is_none());
        assert!(!state.pending_kill_switch_unwrap);
    }

    #[tokio::test]
    async fn test_ui_audit_meta_caller_kind_normalized_and_collision_server_id_unwrap_checks_links()
    {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path();
        let cursor_dir = home.join(".cursor");
        fs::create_dir_all(&cursor_dir).unwrap();
        fs::write(
            cursor_dir.join("mcp.json"),
            serde_json::json!({
                "mcpServers": {
                    "srv": { "command": "/bin/echo", "args": [] }
                }
            })
            .to_string(),
        )
        .unwrap();

        let mut state = make_test_state(home);
        // 1. Canonical UI `caller_kind` in `audit_meta` (`"ui"`, not `"ui:dev.mcppulse.app"`).
        let (tx_set, rx_set) = oneshot::channel();
        let tx_id = "tx-ui-norm-1".to_string();
        state.active_tx = Some(ActiveTx {
            tx_id: tx_id.clone(),
            started_at: Instant::now(),
            deadline: Instant::now() + Duration::from_secs(10),
            handle: tokio::spawn(async {}),
            cancel_flag: Arc::new(AtomicBool::new(false)),
            blocking_in_flight: Arc::new(AtomicBool::new(false)),
            timed_out_waiting_for_worker: false,
            late_outcome_recorded: false,
            progress: None,
            idempotency_key: Some("ui-set-1".into()),
            idem_binding: Some(IdemBinding {
                caller_identity: "ui:dev.mcppulse.app".into(),
                caller_kind: "ui".into(),
                command_name: "set_mcp".into(),
                payload_sha256: "abc".into(),
                summary_json: "{}".into(),
            }),
            request_id: Uuid::new_v4(),
            reply_tx: Some(tx_set),
            coalesce_tx: None,
        });
        let now_secs = now_epoch_secs();
        state
            .audit
            .append_redacted(&AuditEntry {
                tx_id: tx_id.clone(),
                timestamp_utc: AuditEntry::format_utc(now_secs),
                epoch_secs: now_secs,
                action: AuditAction::McpDisable,
                client: Some(ClientId::Cursor),
                server_name: Some("srv".into()),
                caller_exe: "mcp-pulse".into(),
                pid: None,
                freed_bytes: None,
                outcome: "COMMITTED".into(),
                detail: Some("sha256_after=deadbeef".into()),
            })
            .unwrap();
        state.handle_internal(InternalMsg::WalFinished {
            tx_id: tx_id.clone(),
            result: WalWorkResult::SetMcp {
                client: ClientId::Cursor,
                server: "srv".into(),
                enabled: false,
                outcome: Ok(TxOutcome {
                    tx_id: tx_id.clone(),
                    client: ClientId::Cursor,
                    server_name: "srv".into(),
                    strategy_used: DisableStrategy::StashAndRemove,
                    backup_path: home.join("bak"),
                    sha256_before: "aaa".into(),
                    sha256_after: "deadbeef".into(),
                }),
            },
        });
        let _ = rx_set.await.unwrap();
        let meta_raw = state
            .db
            .get_daemon_meta(&format!("audit_meta:{tx_id}"))
            .unwrap()
            .expect("audit_meta persisted");
        let meta_val: serde_json::Value = serde_json::from_str(&meta_raw).unwrap();
        assert_eq!(meta_val["caller_kind"], "ui");
        let audits = state.read_recent_audit(10);
        let ui_entry = audits.iter().find(|a| a.tx_id == tx_id).unwrap();
        assert_eq!(ui_entry.caller_kind, "ui");

        // 2. Collision-suffixed `wrapped_servers.server_id` resolves by `(client, server_name)` on unwrap!
        let collided_sid = "cursor__srv_12345678".to_string();
        state
            .db
            .upsert_wrapped_server(&WrappedServerRecord {
                server_id: collided_sid.clone(),
                client: ClientId::Cursor,
                config_source: cursor_dir.join("mcp.json").display().to_string(),
                server_name: "srv".to_string(),
                original_raw_node: secrecy::SecretString::from("{}".to_string()),
                original_command_json: "\"/bin/echo\"".to_string(),
                original_args_json: "[]".to_string(),
                original_env_json: secrecy::SecretString::from("{}".to_string()),
                wrapped_node_sha256: "sha1".to_string(),
                config_version: 1,
                share_mode: "LAZY_ONLY_NO_SHARE".to_string(),
                idle_minutes: 10,
                call_timeout_secs: 60,
                wrapped_at: 1_700_000_000,
                wrapped_at_ms: 1_700_000_000_000,
                wrapped_config_version: 1,
                host_was_running_at_wrap: false,
                host_main_pid_at_wrap: None,
                host_main_start_abstime_at_wrap: None,
                restart_banner_dismissed: false,
                safety_class: "stateless".to_string(),
                resolved_command_path: None,
                resolved_interpreter_path: None,
                binary_dev: None,
                binary_ino: None,
                binary_size: None,
                binary_mtime_ns: None,
                binary_sha256: None,
                approved_arg_hashes_json: None,
                was_enabled_before_wrap: Some(true),
                auto_sleep_eligible: Some(false),
                shared_eligible: false,
                config_hmac: None,
                hmac_epoch: None,
                restart_state: "none".to_string(),
                unwrapping_tombstone: false,
                legacy_direct_pid: None,
                legacy_direct_start_abstime: None,
                pending_since_boot_uuid: None,
                pending_since_uptime_secs: None,
                pending_since_wall_unix: None,
                awaiting_since_boot_uuid: None,
                awaiting_since_uptime_secs: None,
                awaiting_since_wall_unix: None,
                host_instances_json: None,
            })
            .unwrap();
        state
            .db
            .insert_synced_link(&SyncedLinkRecord {
                link_id: "lnk-col-1".into(),
                source_server_id: collided_sid.clone(),
                target_client: ClientId::ClaudeDesktop,
                target_server_name: "srv-linked".into(),
                injected_node_sha256: "sha-link".into(),
                created_at: 1_700_000_000,
                suspended_by_profile: false,
                tombstoned_tx_id: None,
            })
            .unwrap();

        let (tx_unw, rx_unw) = oneshot::channel();
        state.start_async_unwrap_mcp(
            ControlEnvelope {
                request: RequestEnvelope {
                    request_id: Uuid::new_v4(),
                    idempotency_key: Some("unw-col-1".into()),
                    command: Command::UnwrapMcp {
                        client: "cursor".into(),
                        server: "srv".into(),
                        dry_run: false,
                        cascade_links: false,
                    },
                },
                peer: PeerContext::with_test_defaults(
                    CallerKind::UiSession {
                        bundle_id: "dev.mcppulse.app".into(),
                        session_id: Uuid::new_v4(),
                    },
                    std::process::id(),
                    None,
                    true,
                    "ui",
                ),
                reap_reason: None,
                reply_tx: Some(tx_unw),
            },
            "cursor".into(),
            "srv".into(),
            false,
        );
        let ActorReply::Immediate(unw_resp) = rx_unw.await.unwrap() else {
            panic!("expected immediate ErrConfigConflict");
        };
        assert!(matches!(
            unw_resp.payload,
            ResponsePayload::Error(ref e) if e.code == ErrorCode::ErrConfigConflict
        ));
    }

    #[test]
    fn test_config_env_cache_reuses_stamp_and_invalidates_on_file_change() {
        let tmp = TempDir::new().unwrap();
        let cursor_dir = tmp.path().join(".cursor");
        fs::create_dir_all(&cursor_dir).unwrap();
        let cfg_path = cursor_dir.join("mcp.json");
        fs::write(
            &cfg_path,
            r#"{"mcpServers":{"demo":{"command":"npx","args":["demo"],"env":{"FOO":"one"}}}}"#,
        )
        .unwrap();

        let mut cache: HashMap<ClientId, ConfigEnvFileCache> = HashMap::new();
        let mut stamps1 = HashMap::new();
        let pairs1 = ManagerState::get_config_env_pairs_with_cache(
            tmp.path(),
            &mut cache,
            ClientId::Cursor,
            "demo",
            &mut stamps1,
        );
        assert_eq!(pairs1, vec![("FOO".to_string(), "one".to_string())]);
        assert!(cache
            .get(&ClientId::Cursor)
            .unwrap()
            .by_server
            .contains_key("demo"));

        // Second lookup on unchanged file hits in-memory cache.
        let mut stamps2 = HashMap::new();
        let pairs2 = ManagerState::get_config_env_pairs_with_cache(
            tmp.path(),
            &mut cache,
            ClientId::Cursor,
            "demo",
            &mut stamps2,
        );
        assert_eq!(pairs2, pairs1);

        // Mutating file size/content changes FileMetaStamp -> cache invalidates immediately.
        fs::write(
            &cfg_path,
            r#"{"mcpServers":{"demo":{"command":"npx","args":["demo"],"env":{"FOO":"updated_value"}}}}"#,
        )
        .unwrap();
        let mut stamps3 = HashMap::new();
        let pairs3 = ManagerState::get_config_env_pairs_with_cache(
            tmp.path(),
            &mut cache,
            ClientId::Cursor,
            "demo",
            &mut stamps3,
        );
        assert_eq!(
            pairs3,
            vec![("FOO".to_string(), "updated_value".to_string())]
        );
    }

    #[test]
    fn test_noop_pool_metrics_snapshot_preserves_seq_and_tools_cache() {
        let tmp = TempDir::new().unwrap();
        let mut state = make_test_state(tmp.path());
        let stats = BrokerPoolStatsDto {
            broker_pid: 4242,
            broker_epoch: "epoch-1".to_string(),
            broker_self_mb: 12,
            ..BrokerPoolStatsDto::default()
        };

        // First report populates broker state and advances seq once.
        let changed1 = state.handle_broker_report(BrokerReport::PoolMetricsSnapshot(stats.clone()));
        assert!(changed1);
        let seq_after_first = state.seq;
        state.manifest_metrics_cache.insert(
            "cursor:demo".to_string(),
            (
                Instant::now(),
                Some(CachedManifestMetrics {
                    tools_count: 7,
                    disabled_tools_count: 0,
                    estimated_tokens: 420,
                    saved_tokens: 0,
                    token_grade: "A".to_string(),
                }),
            ),
        );

        // Identical heartbeat report must be a strict no-op: no seq bump and cache preserved.
        let changed2 = state.handle_broker_report(BrokerReport::PoolMetricsSnapshot(stats));
        assert!(!changed2);
        assert_eq!(state.seq, seq_after_first);
        assert_eq!(
            state
                .manifest_metrics_cache
                .get("cursor:demo")
                .and_then(|(_, m)| m.as_ref().map(|x| x.tools_count)),
            Some(7)
        );
    }

    #[test]
    fn test_load_configured_servers_caches_unchanged_files_and_reloads_on_mutation() {
        let tmp = TempDir::new().unwrap();
        let cursor_dir = tmp.path().join(".cursor");
        fs::create_dir_all(&cursor_dir).unwrap();
        let cfg_path = cursor_dir.join("mcp.json");
        fs::write(
            &cfg_path,
            r#"{"mcpServers":{"alpha":{"command":"node","args":["a.js"]}}}"#,
        )
        .unwrap();

        let mut state = make_test_state(tmp.path());
        let first = state.load_configured_servers();
        assert_eq!(first.all.len(), 1);
        assert_eq!(first.all[0].server_name, "alpha");
        assert!(state
            .parsed_client_configs_cache
            .contains_key(&ClientId::Cursor));

        // Second call with unchanged file reuses cache cleanly.
        let second = state.load_configured_servers();
        assert_eq!(second.all.len(), 1);
        assert_eq!(second.all[0].server_name, "alpha");

        // Mutating file size/content immediately invalidates cache and loads new server.
        fs::write(
            &cfg_path,
            r#"{"mcpServers":{"alpha":{"command":"node","args":["a.js"]},"beta":{"command":"python3","args":["b.py"]}}}"#,
        )
        .unwrap();
        let third = state.load_configured_servers();
        assert_eq!(third.all.len(), 2);
    }

    #[test]
    fn test_collision_hash_lookup_in_sync_plan_wrap_all_unwrap_dry_run_and_auto_wrap() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path();
        let cursor_dir = home.join(".cursor");
        fs::create_dir_all(&cursor_dir).unwrap();
        let cfg_path = cursor_dir.join("mcp.json");
        fs::write(
            &cfg_path,
            r#"{"mcpServers":{"foo-bar":{"command":"/usr/local/bin/mcp-pulse","args":["proxy","--server-id","cursor__foo_bar_deadbeef","--client","cursor"]}}}"#,
        )
        .unwrap();

        let mut state = make_test_state(home);
        let collided_sid = "cursor__foo_bar_deadbeef".to_string();
        state
            .db
            .upsert_wrapped_server(&WrappedServerRecord {
                server_id: collided_sid.clone(),
                client: ClientId::Cursor,
                config_source: cfg_path.display().to_string(),
                server_name: "foo-bar".to_string(),
                original_raw_node: secrecy::SecretString::from(
                    r#"{"command":"/bin/echo","args":["hi"]}"#.to_string(),
                ),
                original_command_json: "\"/bin/echo\"".to_string(),
                original_args_json: "[\"hi\"]".to_string(),
                original_env_json: secrecy::SecretString::from("{}".to_string()),
                wrapped_node_sha256: "sha1".to_string(),
                config_version: 1,
                share_mode: "LAZY_ONLY_NO_SHARE".to_string(),
                idle_minutes: 10,
                call_timeout_secs: 60,
                wrapped_at: 1_700_000_000,
                wrapped_at_ms: 1_700_000_000_000,
                wrapped_config_version: 1,
                host_was_running_at_wrap: false,
                host_main_pid_at_wrap: None,
                host_main_start_abstime_at_wrap: None,
                restart_banner_dismissed: false,
                safety_class: "stateless".to_string(),
                resolved_command_path: None,
                resolved_interpreter_path: None,
                binary_dev: None,
                binary_ino: None,
                binary_size: None,
                binary_mtime_ns: None,
                binary_sha256: None,
                approved_arg_hashes_json: None,
                was_enabled_before_wrap: Some(true),
                auto_sleep_eligible: Some(false),
                shared_eligible: false,
                config_hmac: None,
                hmac_epoch: None,
                restart_state: "none".to_string(),
                unwrapping_tombstone: false,
                legacy_direct_pid: None,
                legacy_direct_start_abstime: None,
                pending_since_boot_uuid: None,
                pending_since_uptime_secs: None,
                pending_since_wall_unix: None,
                awaiting_since_boot_uuid: None,
                awaiting_since_uptime_secs: None,
                awaiting_since_wall_unix: None,
                host_instances_json: None,
            })
            .unwrap();
        state
            .db
            .insert_synced_link(&SyncedLinkRecord {
                link_id: "lnk-col-hash".into(),
                source_server_id: collided_sid.clone(),
                target_client: ClientId::Windsurf,
                target_server_name: "foo-bar".into(),
                injected_node_sha256: "sha-link".into(),
                created_at: 1_700_000_000,
                suspended_by_profile: false,
                tombstoned_tx_id: None,
            })
            .unwrap();
        state.reload_configured_servers();
        state.rebuild_dto_snapshot();

        // 1. prepare_sync_plan resolves exact collision-suffixed server_id & already_wrapped=true.
        let sync_plan = state
            .prepare_sync_plan("cursor", "foo-bar", &["antigravity".into()], "skip", false)
            .expect("prepare_sync_plan must resolve collision-hashed wrapped server");
        assert!(sync_plan.already_wrapped);
        assert_eq!(sync_plan.source_server_id, collided_sid);

        // 2. handle_unwrap_mcp_dry_run detects synced link under collision-suffixed server_id.
        let dry_blocked = state.handle_unwrap_mcp_dry_run("cursor", "foo-bar", false);
        assert!(matches!(
            dry_blocked,
            ResponsePayload::Error(ref e) if e.code == ErrorCode::ErrConfigConflict
        ));

        // 3. plan_wrap_all_safe skips already-wrapped collision-suffixed server.
        let wrap_plan = state.plan_wrap_all_safe(None);
        assert!(wrap_plan.wrap_targets.is_empty());
        assert!(wrap_plan
            .skipped
            .iter()
            .any(|(c, s)| c == "cursor" && s == "foo-bar"));

        // 4. rebuild_dto_snapshot resolves collision-suffixed server_id and synced_links.
        let dto = state
            .latest_full_dto
            .mcps
            .iter()
            .find(|m| m.client == "cursor" && m.name == "foo-bar")
            .expect("cursor:foo-bar in snapshot");
        assert_eq!(dto.server_id.as_deref(), Some(collided_sid.as_str()));
        assert_eq!(dto.synced_links.len(), 1);

        // 5. run_auto_wrap_pass_for_client treats collision-suffixed wrapped server as already_wrapped.
        let _ = state.db.upsert_auto_wrap_policy(&AutoWrapPolicyRecord {
            client: ClientId::Cursor,
            enabled: true,
            pause_boot_uuid: None,
            paused_until_uptime_secs: None,
            pause_set_wall_unix: None,
            paused_until_wall_unix: None,
            consecutive_client_failures: 0,
            circuit_broken_reason: None,
            updated_at: 1_700_000_000,
        });
        let outcome = run_auto_wrap_pass_for_client(
            home,
            &state.paths,
            &state.db,
            &state.audit,
            &state.stash,
            &state.hmac_key,
            &state.recent_writes,
            ClientId::Cursor,
            &state.cached_path_snapshot.entries,
            Path::new("/usr/local/bin/mcp-pulse"),
            10,
            "boot-1",
            100,
            1_700_000_000,
            "aw-test",
        );
        assert!(matches!(
            outcome,
            AutoWrapPassOutcome::Processed {
                ref wrapped,
                db_changed: false,
            } if wrapped.is_empty()
        ));
    }

    #[test]
    fn test_project_hints_cache_filters_unrelated_os_processes() {
        let tmp = TempDir::new().unwrap();
        let proj_dir = tmp.path().join("my-project");
        let shell_dir = tmp.path().join("unrelated-shell");
        fs::create_dir_all(&proj_dir).unwrap();
        fs::create_dir_all(&shell_dir).unwrap();
        fs::write(
            proj_dir.join(".mcp.json"),
            r#"{"mcpServers":{"proj-srv":{"command":"node","args":["srv.js"]}}}"#,
        )
        .unwrap();
        fs::write(
            shell_dir.join(".mcp.json"),
            r#"{"mcpServers":{"noise-srv":{"command":"node","args":["noise.js"]}}}"#,
        )
        .unwrap();

        let ai_host_proc = RawProcess {
            pid: 5001,
            ppid: 1,
            pgid: 5001,
            uid: 501,
            start_abstime: 1000,
            comm: "Cursor".into(),
            exe_path: "/Applications/Cursor.app/Contents/MacOS/Cursor".into(),
            args: vec!["/Applications/Cursor.app/Contents/MacOS/Cursor".into()],
            cwd: Some(proj_dir.display().to_string()),
            has_controlling_tty: false,
            phys_footprint_bytes: 100 * 1024 * 1024,
            resident_bytes: 100 * 1024 * 1024,
            user_time_ns: 0,
            sys_time_ns: 0,
            disk_read_bytes: 0,
            disk_write_bytes: 0,
            env_pairs_redacted_handle: Vec::new(),
        };
        let unrelated_shell = RawProcess {
            pid: 9001,
            ppid: 1,
            pgid: 9001,
            uid: 501,
            start_abstime: 2000,
            comm: "zsh".into(),
            exe_path: "/bin/zsh".into(),
            args: vec!["-zsh".into()],
            cwd: Some(shell_dir.display().to_string()),
            has_controlling_tty: false,
            phys_footprint_bytes: 5 * 1024 * 1024,
            resident_bytes: 5 * 1024 * 1024,
            user_time_ns: 0,
            sys_time_ns: 0,
            disk_read_bytes: 0,
            disk_write_bytes: 0,
            env_pairs_redacted_handle: Vec::new(),
        };

        let mut state = make_test_state(tmp.path());
        state.refresh_snapshot_from_raw(
            vec![ai_host_proc.clone(), unrelated_shell],
            &HashMap::new(),
            &HashMap::new(),
            state.latest_sys_mem,
            Instant::now(),
        );
        assert!(
            state
                .latest_project_hints
                .iter()
                .any(|h| h.server_names.iter().any(|s| s == "proj-srv")),
            "AI-host project .mcp.json must be detected"
        );
        assert!(
            !state
                .latest_project_hints
                .iter()
                .any(|h| h.server_names.iter().any(|s| s == "noise-srv")),
            "unrelated OS shell CWD must be excluded from project hints"
        );
        let first_cached_at = state.project_hints_cache.as_ref().unwrap().0;

        // Next tick with a brand-new transient OS shell CWD must hit cache without thrashing.
        let transient_git = RawProcess {
            pid: 9002,
            ppid: 1,
            pgid: 9002,
            uid: 501,
            start_abstime: 3000,
            comm: "git".into(),
            exe_path: "/usr/bin/git".into(),
            args: vec!["git".into(), "status".into()],
            cwd: Some("/tmp".into()),
            has_controlling_tty: false,
            phys_footprint_bytes: 2 * 1024 * 1024,
            resident_bytes: 2 * 1024 * 1024,
            user_time_ns: 0,
            sys_time_ns: 0,
            disk_read_bytes: 0,
            disk_write_bytes: 0,
            env_pairs_redacted_handle: Vec::new(),
        };
        state.refresh_snapshot_from_raw(
            vec![ai_host_proc, transient_git],
            &HashMap::new(),
            &HashMap::new(),
            state.latest_sys_mem,
            Instant::now(),
        );
        let second_cached_at = state.project_hints_cache.as_ref().unwrap().0;
        assert_eq!(
            first_cached_at, second_cached_at,
            "transient OS process CWDs must not invalidate project_hints_cache"
        );
    }

    #[test]
    fn test_cached_logical_fingerprint_and_logical_id_match_uncached() {
        use mcp_pulse_core::model::fingerprint::compute_logical_fingerprint;

        let tmp = TempDir::new().unwrap();
        let salt = [7u8; 32];
        let hmac_key = HmacKey::from_bytes(salt);
        let mut lineage = LineageTracker::new();
        let args = vec![
            "--workspace".to_string(),
            tmp.path().display().to_string(),
            "--cwd=/tmp".to_string(),
            "server.js".to_string(),
        ];
        let env_pairs = vec![("MODE".to_string(), "dev".to_string())];
        let cwd_state = CwdState::Known(tmp.path().display().to_string());

        let uncached_fp = compute_logical_fingerprint("/bin/sh", &args, &[], &salt);
        let canon_cmd = lineage.canonicalize_path_cached("/bin/sh");
        let cached_fp =
            compute_fingerprint_precanonical(&canon_cmd, &strip_cwd_flags(&args), None, &[], &salt);
        assert_eq!(cached_fp, uncached_fp);

        let uncached_pair = compute_logical_and_group(
            &hmac_key,
            Some(ClientId::Cursor),
            "demo",
            Some("/bin/sh"),
            &args,
            &cwd_state,
            &env_pairs,
        );
        let cached_pair = compute_logical_and_group_cached(
            &hmac_key,
            &mut lineage,
            Some(ClientId::Cursor),
            "demo",
            Some("/bin/sh"),
            &args,
            &cwd_state,
            &env_pairs,
        );
        assert_eq!(cached_pair, uncached_pair);
    }

    #[test]
    fn test_orphan_observation_persist_throttled_to_45s_and_immediate_on_host_change() {
        let tmp = TempDir::new().unwrap();
        let mut state = make_test_state(tmp.path());
        let key = (7777u32, 99999u64);
        let mut dirty = Vec::new();

        // First observation persists immediately via production helper.
        let rec1 = state
            .orphan_tracker
            .observe_process(key.0, key.1, Some((100, 500)), "boot-1", 100)
            .unwrap()
            .clone();
        assert!(
            state.maybe_record_orphan_persistence(key, &rec1, &mut dirty),
            "first observation must persist immediately"
        );
        assert_eq!(dirty.len(), 1);
        state.db.upsert_orphan_observation(&rec1).unwrap();

        // Advance 20s (< 45s) with same host -> throttled (no SQLite upsert).
        let rec2 = state
            .orphan_tracker
            .observe_process(key.0, key.1, Some((100, 500)), "boot-1", 120)
            .unwrap()
            .clone();
        assert!(
            !state.maybe_record_orphan_persistence(key, &rec2, &mut dirty),
            "20s delta must be throttled below 45s"
        );
        assert_eq!(dirty.len(), 1);

        // Advance 45s -> MUST persist.
        let rec3 = state
            .orphan_tracker
            .observe_process(key.0, key.1, Some((100, 500)), "boot-1", 145)
            .unwrap()
            .clone();
        assert!(
            state.maybe_record_orphan_persistence(key, &rec3, &mut dirty),
            "45s delta must trigger SQLite upsert"
        );
        assert_eq!(dirty.len(), 2);

        // Host PID change even after 2s -> MUST persist immediately.
        let rec4 = state
            .orphan_tracker
            .observe_process(key.0, key.1, Some((200, 600)), "boot-1", 147)
            .unwrap()
            .clone();
        assert!(
            state.maybe_record_orphan_persistence(key, &rec4, &mut dirty),
            "host provenance change must persist immediately"
        );
        assert_eq!(dirty.len(), 3);

        // Subsequent +2s tick with the new host stays throttled again.
        let rec5 = state
            .orphan_tracker
            .observe_process(key.0, key.1, Some((200, 600)), "boot-1", 149)
            .unwrap()
            .clone();
        assert!(
            !state.maybe_record_orphan_persistence(key, &rec5, &mut dirty),
            "subsequent tick after host-change persist must throttle again"
        );
        assert_eq!(dirty.len(), 3);
    }

    #[test]
    fn test_sanitized_id_collision_does_not_bind_unwrapped_server_to_wrapped_sibling() {
        use mcp_pulse_core::config::wrap::canonical_server_id;

        let tmp = TempDir::new().unwrap();
        let home = tmp.path();
        let cursor_dir = home.join(".cursor");
        fs::create_dir_all(&cursor_dir).unwrap();
        let cfg_path = cursor_dir.join("mcp.json");
        // `"a b"` and `"a_20b"` sanitize to the EXACT same canonical server_id `"cursor__a_20b"`.
        assert_eq!(
            canonical_server_id(ClientId::Cursor, "a b"),
            canonical_server_id(ClientId::Cursor, "a_20b")
        );
        fs::write(
            &cfg_path,
            r#"{"mcpServers":{"a b":{"command":"/usr/local/bin/mcp-pulse","args":["proxy","--server-id","cursor__a_20b","--client","cursor"]},"a_20b":{"command":"/bin/echo","args":["direct"]}}}"#,
        )
        .unwrap();

        let mut state = make_test_state(home);
        state
            .db
            .upsert_wrapped_server(&WrappedServerRecord {
                server_id: "cursor__a_20b".to_string(),
                client: ClientId::Cursor,
                config_source: cfg_path.display().to_string(),
                server_name: "a b".to_string(),
                original_raw_node: secrecy::SecretString::from(
                    r#"{"command":"/bin/echo","args":["wrapped-ab"]}"#.to_string(),
                ),
                original_command_json: "\"/bin/echo\"".to_string(),
                original_args_json: "[\"wrapped-ab\"]".to_string(),
                original_env_json: secrecy::SecretString::from("{}".to_string()),
                wrapped_node_sha256: "sha-ab".to_string(),
                config_version: 1,
                share_mode: "LAZY_ONLY_NO_SHARE".to_string(),
                idle_minutes: 10,
                call_timeout_secs: 60,
                wrapped_at: 1_700_000_000,
                wrapped_at_ms: 1_700_000_000_000,
                wrapped_config_version: 1,
                host_was_running_at_wrap: false,
                host_main_pid_at_wrap: None,
                host_main_start_abstime_at_wrap: None,
                restart_banner_dismissed: false,
                safety_class: "stateless".to_string(),
                resolved_command_path: None,
                resolved_interpreter_path: None,
                binary_dev: None,
                binary_ino: None,
                binary_size: None,
                binary_mtime_ns: None,
                binary_sha256: None,
                approved_arg_hashes_json: None,
                was_enabled_before_wrap: Some(true),
                auto_sleep_eligible: Some(false),
                shared_eligible: false,
                config_hmac: None,
                hmac_epoch: None,
                restart_state: "none".to_string(),
                unwrapping_tombstone: false,
                legacy_direct_pid: None,
                legacy_direct_start_abstime: None,
                pending_since_boot_uuid: None,
                pending_since_uptime_secs: None,
                pending_since_wall_unix: None,
                awaiting_since_boot_uuid: None,
                awaiting_since_uptime_secs: None,
                awaiting_since_wall_unix: None,
                host_instances_json: None,
            })
            .unwrap();
        state
            .db
            .insert_synced_link(&SyncedLinkRecord {
                link_id: "lnk-ab-1".into(),
                source_server_id: "cursor__a_20b".into(),
                target_client: ClientId::Windsurf,
                target_server_name: "a b".into(),
                injected_node_sha256: "sha-link-ab".into(),
                created_at: 1_700_000_000,
                suspended_by_profile: false,
                tombstoned_tx_id: None,
            })
            .unwrap();
        state.reload_configured_servers();
        state.rebuild_dto_snapshot();

        // 1. Stopped DTOs: `"a_20b"` must remain Direct with server_id=None and 0 synced_links,
        //    never binding to `"a b"`'s wrapped record `"cursor__a_20b"`.
        let ab_dto = state
            .latest_full_dto
            .mcps
            .iter()
            .find(|m| m.client == "cursor" && m.name == "a b")
            .expect("cursor:a b in snapshot");
        assert_eq!(ab_dto.proxy_state, ProxyInstanceStateDto::Sleeping);
        assert_eq!(ab_dto.server_id.as_deref(), Some("cursor__a_20b"));
        assert_eq!(ab_dto.synced_links.len(), 1);

        let direct_dto = state
            .latest_full_dto
            .mcps
            .iter()
            .find(|m| m.client == "cursor" && m.name == "a_20b")
            .expect("cursor:a_20b in snapshot");
        assert_eq!(direct_dto.proxy_state, ProxyInstanceStateDto::Direct);
        assert_eq!(direct_dto.server_id, None);
        assert!(direct_dto.synced_links.is_empty());
        assert!(direct_dto.can_wrap);

        // 2. Running DTO for direct `"a_20b"` must also stay Direct with server_id=None.
        state
            .latest_snapshot
            .mcps
            .push(mcp_pulse_core::model::McpGroup {
                server_name: "a_20b".to_string(),
                client: Some(ClientId::Cursor),
                real_host: "Cursor".to_string(),
                description_vi: describe_server("a_20b", "/bin/echo", &[]),
                fingerprint: "fp-a20b".to_string(),
                logical_fingerprint: "lfp-a20b".to_string(),
                logical_duplicate_count: 1,
                stale_cwd: false,
                status: McpStatus::Active,
                is_shared_daemon: false,
                root_pid: 8820,
                start_abstime: 88200,
                self_phys_footprint_bytes: 16 * 1024 * 1024,
                tree_upper_bound_bytes: 16 * 1024 * 1024,
                children: Vec::new(),
                cwd: None,
                transport: McpTransport::Stdio,
                orphan_verdict: OrphanVerdict::NotOrphan,
            });
        state.rebuild_dto_snapshot();
        let running_direct = state
            .latest_full_dto
            .mcps
            .iter()
            .find(|m| m.pid == Some(8820))
            .expect("running cursor:a_20b in snapshot");
        assert_eq!(running_direct.proxy_state, ProxyInstanceStateDto::Direct);
        assert_eq!(running_direct.server_id, None);
        assert!(running_direct.synced_links.is_empty());
        assert!(running_direct.can_wrap);

        // 3. `prepare_sync_plan` for direct `"a_20b"` must NOT bind to `"a b"`'s wrapped record,
        //    must report already_wrapped=false, and must allocate a distinct collision-free `_<hash8>` ID!
        let sync_plan = state
            .prepare_sync_plan("cursor", "a_20b", &["antigravity".into()], "skip", false)
            .expect("prepare_sync_plan must succeed for unwrapped colliding server");
        assert!(!sync_plan.already_wrapped);
        assert_ne!(sync_plan.source_server_id, "cursor__a_20b");
        assert!(
            sync_plan.source_server_id.starts_with("cursor__a_20b_"),
            "expected collision-free _<hash8> server_id, got {}",
            sync_plan.source_server_id
        );

        // 4. `handle_unwrap_mcp_dry_run` and `resolve_wrapped_server_id` for direct `"a_20b"` must
        //    return ErrNotWrapped (never touching `"a b"`'s record or synced links).
        let dry_unwrap = state.handle_unwrap_mcp_dry_run("cursor", "a_20b", false);
        assert!(matches!(
            dry_unwrap,
            ResponsePayload::Error(ref e) if e.code == ErrorCode::ErrNotWrapped
        ));
        let resolved_err = resolve_wrapped_server_id(&state.db, "cursor:a_20b").unwrap_err();
        assert_eq!(resolved_err.code, ErrorCode::ErrNotWrapped);
    }

    #[test]
    fn test_r1_project_dedup_keeps_independent_clients_in_same_root_and_merges_claude_sources() {
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path();
        let proj_root = home.join("workspace/shared-proj");
        let mut state = make_test_state(home);

        state.latest_project_hints = vec![
            ProjectLevelConfigHint {
                kind: "claude_code_project",
                read_only: true,
                badge_vi: "Cấu hình theo dự án".to_string(),
                path: proj_root.join(".mcp.json"),
                server_names: vec!["docs".to_string()],
                parsed_servers: vec![mcp_pulse_core::config::ProjectServerSummary {
                    name: "docs".to_string(),
                    enabled: true,
                    is_remote: false,
                    env_refs: Vec::new(),
                }],
            },
            ProjectLevelConfigHint {
                kind: "cursor_project",
                read_only: true,
                badge_vi: "Cấu hình theo dự án".to_string(),
                path: proj_root.join(".cursor/mcp.json"),
                server_names: vec!["docs".to_string()],
                parsed_servers: vec![mcp_pulse_core::config::ProjectServerSummary {
                    name: "docs".to_string(),
                    enabled: true,
                    is_remote: true,
                    env_refs: Vec::new(),
                }],
            },
        ];
        // Same project root also registered in ~/.claude.json projects -> must deduplicate
        // against `.mcp.json` (both ClaudeCode) without dropping `.cursor/mcp.json` (Cursor)!
        state.latest_claude_project_servers = vec![ClaudeProjectServer {
            project_path: proj_root.display().to_string(),
            name: "docs".to_string(),
            enabled: true,
            command: Some("/bin/echo".to_string()),
            args: Vec::new(),
            url: None,
            has_env: false,
            env_refs: Vec::new(),
            transport: TransportKind::Stdio,
            project_scoped: true,
            wrappable: false,
            blocked_reason_code: "project_scoped_read_only".to_string(),
            remote_transport: None,
            remote_has_headers: false,
        }];

        state.rebuild_dto_snapshot();
        let docs_entries: Vec<&McpEntryDto> = state
            .latest_full_dto
            .mcps
            .iter()
            .filter(|m| m.project_scoped && m.name == "docs")
            .collect();
        assert_eq!(
            docs_entries.len(),
            2,
            "independent clients (.mcp.json and .cursor/mcp.json) must both appear while Claude Code duplicates merge: {docs_entries:?}"
        );
        assert!(docs_entries
            .iter()
            .any(|m| m.client == "claude_code_project"));
        assert!(docs_entries.iter().any(|m| m.client == "cursor_project"));
    }

    #[test]
    fn test_r1_token_tax_and_compact_status_deduplicate_multiple_live_instances_of_same_server() {
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path();
        let cfg_path = ClientId::Cursor.default_config_path(home);
        fs::create_dir_all(cfg_path.parent().unwrap()).unwrap();
        fs::write(
            &cfg_path,
            json!({
                "mcpServers": {
                    "dup_srv": {
                        "command": "/usr/local/bin/mcp-pulse",
                        "args": ["proxy", "--server-id", "cursor__dup_srv", "--client", "cursor"]
                    }
                }
            })
            .to_string(),
        )
        .unwrap();

        let mut state = make_test_state(home);
        state
            .db
            .upsert_wrapped_server(&WrappedServerRecord {
                server_id: "cursor__dup_srv".to_string(),
                client: ClientId::Cursor,
                config_source: cfg_path.display().to_string(),
                server_name: "dup_srv".to_string(),
                original_raw_node: secrecy::SecretString::from(
                    r#"{"command":"/bin/echo","args":["dup"]}"#.to_string(),
                ),
                original_command_json: "\"/bin/echo\"".to_string(),
                original_args_json: "[\"dup\"]".to_string(),
                original_env_json: secrecy::SecretString::from("{}".to_string()),
                wrapped_node_sha256: "sha-dup".to_string(),
                config_version: 1,
                share_mode: "LAZY_ONLY_NO_SHARE".to_string(),
                idle_minutes: 10,
                call_timeout_secs: 60,
                wrapped_at: 1_700_000_000,
                wrapped_at_ms: 1_700_000_000_000,
                wrapped_config_version: 1,
                host_was_running_at_wrap: false,
                host_main_pid_at_wrap: None,
                host_main_start_abstime_at_wrap: None,
                restart_banner_dismissed: false,
                safety_class: "stateless".to_string(),
                resolved_command_path: None,
                resolved_interpreter_path: None,
                binary_dev: None,
                binary_ino: None,
                binary_size: None,
                binary_mtime_ns: None,
                binary_sha256: None,
                approved_arg_hashes_json: None,
                was_enabled_before_wrap: Some(true),
                auto_sleep_eligible: Some(false),
                shared_eligible: false,
                config_hmac: None,
                hmac_epoch: None,
                restart_state: "none".to_string(),
                unwrapping_tombstone: false,
                legacy_direct_pid: None,
                legacy_direct_start_abstime: None,
                pending_since_boot_uuid: None,
                pending_since_uptime_secs: None,
                pending_since_wall_unix: None,
                awaiting_since_boot_uuid: None,
                awaiting_since_uptime_secs: None,
                awaiting_since_wall_unix: None,
                host_instances_json: None,
            })
            .unwrap();
        let tools_json = json!([
            {"name": "tool_a", "description": "Alpha search tool with schema"},
            {"name": "tool_b", "description": "Beta write tool with schema"}
        ])
        .to_string();
        state.handle_broker_report(BrokerReport::ManifestCaptured {
            server_id: "cursor__dup_srv".into(),
            config_fingerprint: "fp-dup".into(),
            protocol_version: "2025-11-25".into(),
            capabilities_json: "{}".into(),
            tools_json,
            prompts_json: "[]".into(),
            resources_json: "[]".into(),
            captured_at: 1_700_000_000,
            cache_key_hmac: String::new(),
            hmac_epoch: 1,
            share_profile: "lazy_only".into(),
            binary_sha256: String::new(),
            client_caps_hash: String::new(),
            cwd_hash: String::new(),
            roots_hash: String::new(),
            client_info_hash: String::new(),
            server_info_json: None,
            instructions: None,
            supports_server_discover: None,
            list_meta_json: None,
        });
        state.reload_configured_servers();

        // Push TWO live process rows for the same configured wrapped server `cursor:dup_srv`.
        for (pid, st, status) in [
            (9101, 91010, McpStatus::Active),
            (9102, 91020, McpStatus::Duplicate),
        ] {
            state
                .latest_snapshot
                .mcps
                .push(mcp_pulse_core::model::McpGroup {
                    server_name: "dup_srv".to_string(),
                    client: Some(ClientId::Cursor),
                    real_host: "Cursor".to_string(),
                    description_vi: describe_server("dup_srv", "/bin/echo", &[]),
                    fingerprint: format!("fp-{pid}"),
                    logical_fingerprint: "lfp-dup".to_string(),
                    logical_duplicate_count: 2,
                    stale_cwd: false,
                    status,
                    is_shared_daemon: false,
                    root_pid: pid,
                    start_abstime: st,
                    self_phys_footprint_bytes: 16 * 1024 * 1024,
                    tree_upper_bound_bytes: 16 * 1024 * 1024,
                    children: Vec::new(),
                    cwd: None,
                    transport: McpTransport::Stdio,
                    orphan_verdict: OrphanVerdict::NotOrphan,
                });
        }
        state.rebuild_dto_snapshot();

        let live_rows: Vec<&McpEntryDto> = state
            .latest_full_dto
            .mcps
            .iter()
            .filter(|m| m.client == "cursor" && m.name == "dup_srv")
            .collect();
        assert_eq!(
            live_rows.len(),
            2,
            "both live process rows must remain in snapshot"
        );
        let single_tokens = live_rows[0]
            .estimated_tokens
            .expect("manifest tokens estimated");
        assert!(single_tokens > 0);

        let cursor_tax = state
            .latest_full_dto
            .client_token_tax
            .iter()
            .find(|c| c.client == "cursor")
            .expect("cursor token tax present");
        assert_eq!(cursor_tax.enabled_servers, 1);
        assert_eq!(cursor_tax.total_tools, 2);
        assert_eq!(cursor_tax.estimated_tokens, single_tokens);

        let compact = state.build_compact_status();
        assert_eq!(compact.tok_total, single_tokens);
    }

    #[tokio::test]
    async fn test_r4_timed_activity_flush_advances_seq_only_when_pruning_changes_totals() {
        let tmp = TempDir::new().unwrap();
        let mut state = make_test_state(tmp.path());
        let cursor_cfg = ClientId::Cursor.default_config_path(tmp.path());
        fs::create_dir_all(cursor_cfg.parent().unwrap()).unwrap();
        fs::write(
            &cursor_cfg,
            serde_json::json!({
                "mcpServers": {
                    "prune_srv": { "command": "/bin/echo", "args": [] }
                }
            })
            .to_string(),
        )
        .unwrap();
        state
            .db
            .upsert_wrapped_server(&WrappedServerRecord {
                server_id: "cursor__prune_srv".to_string(),
                client: ClientId::Cursor,
                config_source: cursor_cfg.display().to_string(),
                server_name: "prune_srv".to_string(),
                original_raw_node: SecretString::from(
                    r#"{"command":"/bin/echo","args":[]}"#.to_string(),
                ),
                original_command_json: "\"/bin/echo\"".to_string(),
                original_args_json: "[]".to_string(),
                original_env_json: SecretString::from("{}".to_string()),
                wrapped_node_sha256: "w".to_string(),
                config_version: 1,
                share_mode: "LAZY_ONLY_NO_SHARE".to_string(),
                idle_minutes: 15,
                call_timeout_secs: 60,
                wrapped_at: 1_700_000_000,
                wrapped_at_ms: 1_700_000_000_000,
                wrapped_config_version: 1,
                host_was_running_at_wrap: false,
                host_main_pid_at_wrap: None,
                host_main_start_abstime_at_wrap: None,
                restart_banner_dismissed: false,
                safety_class: "stateless".to_string(),
                resolved_command_path: None,
                resolved_interpreter_path: None,
                binary_dev: None,
                binary_ino: None,
                binary_size: None,
                binary_mtime_ns: None,
                binary_sha256: None,
                approved_arg_hashes_json: None,
                was_enabled_before_wrap: Some(true),
                auto_sleep_eligible: Some(false),
                shared_eligible: false,
                config_hmac: None,
                hmac_epoch: None,
                restart_state: "none".to_string(),
                unwrapping_tombstone: false,
                legacy_direct_pid: None,
                legacy_direct_start_abstime: None,
                pending_since_boot_uuid: None,
                pending_since_uptime_secs: None,
                pending_since_wall_unix: None,
                awaiting_since_boot_uuid: None,
                awaiting_since_uptime_secs: None,
                awaiting_since_wall_unix: None,
                host_instances_json: None,
            })
            .unwrap();
        state.reload_configured_servers();
        let now_ms = now_unix_ms();

        // 1. Normal timed flush (memory -> SQLite, no pruning) must keep `seq` silent.
        state.ingest_tool_call_batch(vec![ToolCallMetaDto {
            ts_unix_ms: now_ms,
            client: "cursor".into(),
            server_id: "cursor__prune_srv".into(),
            tool_name: "ping".into(),
            duration_ms: 5,
            outcome: "ok".into(),
        }]);
        state.rebuild_dto_snapshot();
        let seq_before_normal = state.seq;
        state.flush_pending_activity_from_timer();
        assert_eq!(
            state.seq, seq_before_normal,
            "normal flush without total change must remain silent"
        );

        // 2. Seed 9,999 more rows (= 10,000 stored rows), then ingest 1 pending row (total=10,001).
        //    Timed flush inserts + prunes oldest row back to 10,000 -> MUST advance seq and rebuild!
        let bulk: Vec<ToolCallActivityRecord> = (0..9_999)
            .map(|i| ToolCallActivityRecord {
                ts_unix_ms: now_ms.saturating_sub(10_000 - i),
                client: "cursor".into(),
                server_id: "cursor__prune_srv".into(),
                tool_name: "ping".into(),
                duration_ms: 1,
                outcome: "ok".into(),
            })
            .collect();
        state.db.insert_tool_call_batch(&bulk).unwrap();
        state.activity_24h_db_cache = None;
        state.ingest_tool_call_batch(vec![ToolCallMetaDto {
            ts_unix_ms: now_ms.saturating_add(1),
            client: "cursor".into(),
            server_id: "cursor__prune_srv".into(),
            tool_name: "ping".into(),
            duration_ms: 2,
            outcome: "ok".into(),
        }]);
        state.rebuild_dto_snapshot();
        let entry_pre = state
            .latest_full_dto
            .mcps
            .iter()
            .find(|m| m.server_id.as_deref() == Some("cursor__prune_srv"))
            .unwrap();
        assert_eq!(entry_pre.tool_calls_24h, 10_001);

        let seq_before_prune = state.seq;
        state.flush_pending_activity_from_timer();
        assert_eq!(
            state.seq,
            seq_before_prune + 1,
            "timed flush that prunes recent rows must advance snapshot seq"
        );
        let entry_post = state
            .latest_full_dto
            .mcps
            .iter()
            .find(|m| m.server_id.as_deref() == Some("cursor__prune_srv"))
            .unwrap();
        assert_eq!(entry_post.tool_calls_24h, 10_000);
    }

    #[tokio::test]
    async fn test_r4_late_sync_timeout_runs_auto_wrapped_source_side_effects() {
        let tmp = TempDir::new().unwrap();
        let mut state = make_test_state(tmp.path());
        let mut ev_rx = state.event_tx.subscribe();

        let past_deadline = Instant::now() - Duration::from_millis(10);
        let blocking_flag = Arc::new(AtomicBool::new(true));
        let (tx_reply, _rx_reply) = oneshot::channel();
        state.active_tx = Some(ActiveTx {
            tx_id: "tx-late-wrap-sync".into(),
            started_at: past_deadline - Duration::from_millis(20),
            deadline: past_deadline,
            handle: tokio::spawn(async {}),
            cancel_flag: Arc::new(AtomicBool::new(true)),
            blocking_in_flight: Arc::clone(&blocking_flag),
            timed_out_waiting_for_worker: true,
            late_outcome_recorded: false,
            progress: None,
            idempotency_key: None,
            idem_binding: None,
            request_id: Uuid::new_v4(),
            reply_tx: Some(tx_reply),
            coalesce_tx: None,
        });

        let wrap_out = WrapOutcome {
            server_id: "cursor__src_srv".into(),
            client: ClientId::Cursor,
            server_name: "src_srv".into(),
            dry_run: false,
            already_wrapped: false,
            backup_path: None,
            sha256_before: "before_sha".into(),
            sha256_after: "after_sha".into(),
            wrapped_node_sha256: "wrapped_sha".into(),
        };
        state.handle_internal(InternalMsg::WalFinished {
            tx_id: "tx-late-wrap-sync".into(),
            result: WalWorkResult::SyncServerToClients {
                source_server_id: "cursor__src_srv".into(),
                safety_class: "safe".into(),
                auto_wrapped_source: Some(wrap_out),
                synced_outcomes: Vec::new(),
                remote_synced_outcomes: Vec::new(),
                skipped_conflicts: Vec::new(),
                warnings: Vec::new(),
                outcome: Err(ApiError::new(ErrorCode::ErrTxTimeout, "cancelled")),
            },
        });

        let ev = ev_rx.try_recv().expect("expected ConfigChanged event");
        assert!(matches!(
            ev,
            DaemonEvent::ConfigChanged {
                ref client,
                ref server,
                enabled: true,
            } if client == "cursor" && server == "src_srv"
        ));
    }

    #[tokio::test]
    async fn test_r5_kill_switch_unwrap_restores_pending_flag_when_committed_journal_reconcile_fails(
    ) {
        let tmp = TempDir::new().unwrap();
        let mut state = make_test_state(tmp.path());

        // Seed a wrapped server so `start_async_kill_switch_unwrap` attempts to start unwrap.
        state
            .db
            .upsert_wrapped_server(&WrappedServerRecord {
                server_id: "cursor__ks_srv".into(),
                client: ClientId::Cursor,
                server_name: "ks_srv".into(),
                config_source: ClientId::Cursor
                    .default_config_path(tmp.path())
                    .display()
                    .to_string(),
                original_raw_node: SecretString::from("{}".to_string()),
                original_command_json: "\"node\"".into(),
                original_args_json: "[\"server.js\"]".into(),
                original_env_json: SecretString::from("{}".to_string()),
                wrapped_node_sha256: "sha-ks".into(),
                config_version: 1,
                share_mode: "LAZY_ONLY_NO_SHARE".into(),
                idle_minutes: 10,
                call_timeout_secs: 60,
                wrapped_at: 1_700_000_000,
                wrapped_at_ms: 1_700_000_000_000,
                wrapped_config_version: 1,
                host_was_running_at_wrap: false,
                host_main_pid_at_wrap: None,
                host_main_start_abstime_at_wrap: None,
                restart_banner_dismissed: false,
                safety_class: "stateless".into(),
                resolved_command_path: None,
                resolved_interpreter_path: None,
                binary_dev: None,
                binary_ino: None,
                binary_size: None,
                binary_mtime_ns: None,
                binary_sha256: None,
                approved_arg_hashes_json: None,
                was_enabled_before_wrap: Some(true),
                auto_sleep_eligible: Some(false),
                shared_eligible: false,
                config_hmac: None,
                hmac_epoch: None,
                restart_state: "none".into(),
                unwrapping_tombstone: false,
                legacy_direct_pid: None,
                legacy_direct_start_abstime: None,
                pending_since_boot_uuid: None,
                pending_since_uptime_secs: None,
                pending_since_wall_unix: None,
                awaiting_since_boot_uuid: None,
                awaiting_since_uptime_secs: None,
                awaiting_since_wall_unix: None,
                host_instances_json: None,
            })
            .unwrap();

        // Create disable-v2 file so kill-switch is active.
        fs::write(state.paths.disable_v2_path(), b"1").unwrap();

        // Simulate a pending Committed journal whose directory/file is unreadable so
        // `try_reconcile_pending_committed_journal()` returns Err(ErrTxReconcileRequired).
        fs::create_dir_all(&state.paths.journal_path).unwrap();
        state.pending_committed_journal_reconcile = true;
        state.pending_kill_switch_unwrap = false;

        // Reconciliation failure must keep `pending_kill_switch_unwrap = true` AND schedule a
        // bounded-backoff retry timer instead of dropping the file-triggered unwrap.
        state.start_async_kill_switch_unwrap();
        assert!(
            state.active_tx.is_none(),
            "unwrap tx must not start while pending journal reconciliation fails"
        );
        assert!(
            state.pending_kill_switch_unwrap,
            "pending_kill_switch_unwrap must stay set when journal reconciliation fails"
        );
        assert!(
            state.kill_switch_retry_at.is_some(),
            "bounded-backoff retry must be scheduled after WAL cleanup failure"
        );
        assert!(state.needs_manual_review.is_none());

        // If disable-v2 is removed before the retry fires, processing the due retry clears pending
        // state without starting unwrap.
        fs::remove_file(state.paths.disable_v2_path()).unwrap();
        state.kill_switch_retry_at = Some(Instant::now() - Duration::from_millis(1));
        state.process_due_kill_switch_unwrap_retry();
        assert!(!state.pending_kill_switch_unwrap);
        assert!(state.kill_switch_retry_at.is_none());
        assert!(state.active_tx.is_none());

        // Re-create disable-v2, fail once to schedule retry, then remove the journal blocker so
        // the scheduled retry succeeds and launches unwrap.
        fs::write(state.paths.disable_v2_path(), b"1").unwrap();
        state.start_async_kill_switch_unwrap();
        assert!(state.pending_kill_switch_unwrap);
        assert!(state.kill_switch_retry_at.is_some());

        fs::remove_dir_all(&state.paths.journal_path).unwrap();
        state.kill_switch_retry_at = Some(Instant::now() - Duration::from_millis(1));
        state.process_due_kill_switch_unwrap_retry();
        assert!(
            state.active_tx.is_some(),
            "scheduled retry must start unwrap once WAL recovery succeeds"
        );
        assert!(!state.pending_kill_switch_unwrap);
        assert!(state.kill_switch_retry_at.is_none());
        if let Some(active) = state.active_tx.take() {
            active.handle.abort();
        }
    }

    #[tokio::test]
    async fn test_r5_commit_durability_uncertain_arms_reconcile_without_manual_review() {
        let tmp = TempDir::new().unwrap();
        let mut state = make_test_state(tmp.path());

        let api_err = map_core_err(CoreError::CommitDurabilityUncertain {
            tx_id: "tx-dur-1".into(),
            detail: "journal dir fsync failed".into(),
        });
        assert_eq!(api_err.code, ErrorCode::ErrBusy);
        assert_eq!(
            api_err
                .reconcile_summary
                .as_ref()
                .and_then(|s| s.get("reconcile_required"))
                .and_then(|v| v.as_bool()),
            Some(true)
        );
        assert_eq!(
            api_err
                .reconcile_summary
                .as_ref()
                .and_then(|s| s.get("outcome"))
                .and_then(|v| v.as_str()),
            Some("commit_durability_uncertain")
        );

        let (tx_reply, rx_reply) = oneshot::channel();
        let now = Instant::now();
        state.active_tx = Some(ActiveTx {
            tx_id: "tx-dur-1".into(),
            started_at: now,
            deadline: now + Duration::from_secs(30),
            handle: tokio::spawn(async {}),
            cancel_flag: Arc::new(AtomicBool::new(false)),
            blocking_in_flight: Arc::new(AtomicBool::new(false)),
            timed_out_waiting_for_worker: false,
            late_outcome_recorded: false,
            progress: None,
            idempotency_key: None,
            idem_binding: None,
            request_id: Uuid::new_v4(),
            reply_tx: Some(tx_reply),
            coalesce_tx: None,
        });

        state.handle_internal(InternalMsg::WalFinished {
            tx_id: "tx-dur-1".into(),
            result: WalWorkResult::BindKeychainEnv {
                client: ClientId::Cursor,
                server_name: "srv".into(),
                env_key: "TOKEN".into(),
                keychain_ref: "keychain://dev.mcppulse.secrets/tok".into(),
                config_path: ClientId::Cursor.default_config_path(tmp.path()),
                caller_pid: std::process::id(),
                outcome: Err(api_err),
            },
        });

        let ActorReply::Immediate(resp) = rx_reply.await.unwrap() else {
            panic!("expected immediate reply");
        };
        let ResponsePayload::Error(err) = resp.payload else {
            panic!("expected Error payload");
        };
        assert_eq!(err.code, ErrorCode::ErrBusy);
        assert!(
            state.pending_committed_journal_reconcile,
            "CommitDurabilityUncertain must arm pending_committed_journal_reconcile"
        );
        assert!(
            state.needs_manual_review.is_none(),
            "CommitDurabilityUncertain must NOT escalate to needs_manual_review"
        );
    }

    #[tokio::test]
    async fn test_r6_durability_uncertain_bind_retry_reconciles_tx_without_overwriting_newer_bind()
    {
        let tmp = TempDir::new().unwrap();
        let mut state = make_test_state(tmp.path());
        let cfg_path = ClientId::Cursor.default_config_path(tmp.path());
        fs::create_dir_all(cfg_path.parent().unwrap()).unwrap();
        fs::write(
            &cfg_path,
            json!({
                "mcpServers": {
                    "srv": {
                        "command": "/bin/echo",
                        "args": ["ok"],
                        "env": { "TOKEN": "keychain://dev.mcppulse.secrets/tok_a" }
                    }
                }
            })
            .to_string(),
        )
        .unwrap();

        let bind_a_cmd = Command::BindKeychainEnv {
            client: "cursor".into(),
            server_name: "srv".into(),
            env_key: "TOKEN".into(),
            keychain_ref: "keychain://tok_a".into(),
            dry_run: false,
        };
        let (cmd_name, payload_sha) = command_name_and_payload_hash(&bind_a_cmd);
        let boot_uuid = if state.sleep_wake.boot_uuid.is_empty() {
            read_boot_session_uuid().unwrap_or_default()
        } else {
            state.sleep_wake.boot_uuid.clone()
        };
        let now_secs = now_epoch_secs();
        state
            .db
            .acquire_idempotency_lease(
                "idem-dur-bind-a",
                "cli",
                &cmd_name,
                &payload_sha,
                &boot_uuid,
                clock_uptime_raw_secs().saturating_add(120),
                None,
                now_secs,
            )
            .unwrap();

        let api_err = map_core_err(CoreError::CommitDurabilityUncertain {
            tx_id: "tx-keychain-dur-a".into(),
            detail: "journal dir fsync failed".into(),
        });
        let (tx_reply, rx_reply) = oneshot::channel();
        let now = Instant::now();
        state.active_tx = Some(ActiveTx {
            tx_id: "tx-keychain-dur-a".into(),
            started_at: now,
            deadline: now + Duration::from_secs(30),
            handle: tokio::spawn(async {}),
            cancel_flag: Arc::new(AtomicBool::new(false)),
            blocking_in_flight: Arc::new(AtomicBool::new(false)),
            timed_out_waiting_for_worker: false,
            late_outcome_recorded: false,
            progress: None,
            idempotency_key: Some("idem-dur-bind-a".into()),
            idem_binding: Some(IdemBinding {
                caller_identity: "cli".into(),
                caller_kind: "cli".into(),
                command_name: cmd_name.clone(),
                payload_sha256: payload_sha.clone(),
                summary_json: "{}".into(),
            }),
            request_id: Uuid::new_v4(),
            reply_tx: Some(tx_reply),
            coalesce_tx: None,
        });

        // Step 1-2: Bind A finishes with CommitDurabilityUncertain -> ErrBusy, but idempotency
        // reservation is RETAINED with original tx_id instead of cleared.
        state.handle_internal(InternalMsg::WalFinished {
            tx_id: "tx-keychain-dur-a".into(),
            result: WalWorkResult::BindKeychainEnv {
                client: ClientId::Cursor,
                server_name: "srv".into(),
                env_key: "TOKEN".into(),
                keychain_ref: "keychain://dev.mcppulse.secrets/tok_a".into(),
                config_path: cfg_path.clone(),
                caller_pid: std::process::id(),
                outcome: Err(api_err),
            },
        });
        let ActorReply::Immediate(first_resp) = rx_reply.await.unwrap() else {
            panic!("expected immediate reply");
        };
        assert!(matches!(
            first_resp.payload,
            ResponsePayload::Error(ref e) if e.code == ErrorCode::ErrBusy
        ));
        assert!(
            state
                .lookup_durability_uncertain_summary("idem-dur-bind-a")
                .is_some(),
            "idempotency reservation must retain commit_durability_uncertain summary"
        );

        // Step 3: FS recovers; Bind B clears the retained journal (marking tx-keychain-dur-a
        // processed) and writes a newer binding `tok_b` to the config file.
        state
            .db
            .mark_tx_processed("tx-keychain-dur-a", now_secs)
            .unwrap();
        state.pending_committed_journal_reconcile = false;
        fs::write(
            &cfg_path,
            json!({
                "mcpServers": {
                    "srv": {
                        "command": "/bin/echo",
                        "args": ["ok"],
                        "env": { "TOKEN": "keychain://dev.mcppulse.secrets/tok_b" }
                    }
                }
            })
            .to_string(),
        )
        .unwrap();

        // Step 4: Same-key retry of Bind A must settle tx-keychain-dur-a WITHOUT re-patching
        // config (Bind B `tok_b` must remain intact on disk!).
        let (retry_tx, retry_rx) = oneshot::channel();
        state.handle_control(ControlEnvelope {
            request: RequestEnvelope {
                request_id: Uuid::new_v4(),
                idempotency_key: Some("idem-dur-bind-a".into()),
                command: bind_a_cmd.clone(),
            },
            peer: PeerContext::with_test_defaults(
                CallerKind::CliOrAgent {
                    peer_pid: std::process::id(),
                    peer_exe: Some("/usr/local/bin/mcp-pulse".into()),
                },
                std::process::id(),
                Some("mcp-pulse".into()),
                false,
                "cli",
            ),
            reap_reason: None,
            reply_tx: Some(retry_tx),
        });
        assert!(
            state.active_tx.is_none(),
            "reconciling prior durability-uncertain bind must NOT spawn a new WAL patch worker"
        );
        let ActorReply::Immediate(retry_resp) = retry_rx.await.unwrap() else {
            panic!("expected immediate settled reply");
        };
        assert!(!retry_resp.replayed);
        let ResponsePayload::Ok(settled_val) = retry_resp.payload else {
            panic!("expected settled Ok payload, got {:?}", retry_resp.payload);
        };
        assert_eq!(settled_val["committed"], true);
        assert_eq!(settled_val["reconciled"], true);
        assert_eq!(settled_val["tx_id"], "tx-keychain-dur-a");
        assert_eq!(
            settled_val["keychain_ref"],
            "keychain://dev.mcppulse.secrets/tok_a"
        );

        let on_disk = fs::read_to_string(&cfg_path).unwrap();
        assert!(
            on_disk.contains("keychain://dev.mcppulse.secrets/tok_b"),
            "Bind B must remain intact on disk after Bind A retry settles: {on_disk}"
        );
        assert!(
            !on_disk.contains("tok_a"),
            "Bind A retry must NOT overwrite Bind B on disk: {on_disk}"
        );

        // Subsequent retry replays the completed settled response from cache.
        let (replay_tx, replay_rx) = oneshot::channel();
        state.handle_control(ControlEnvelope {
            request: RequestEnvelope {
                request_id: Uuid::new_v4(),
                idempotency_key: Some("idem-dur-bind-a".into()),
                command: bind_a_cmd,
            },
            peer: PeerContext::with_test_defaults(
                CallerKind::CliOrAgent {
                    peer_pid: std::process::id(),
                    peer_exe: Some("/usr/local/bin/mcp-pulse".into()),
                },
                std::process::id(),
                Some("mcp-pulse".into()),
                false,
                "cli",
            ),
            reap_reason: None,
            reply_tx: Some(replay_tx),
        });
        let ActorReply::Immediate(replay_resp) = replay_rx.await.unwrap() else {
            panic!("expected immediate replay");
        };
        assert!(replay_resp.replayed);
    }
}

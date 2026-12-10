use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use chrono::NaiveDate;
use mcp_pulse_core::config::flag_verifier::{
    current_mach_abstime, FlagVerifier, LiveMcpObservation,
};
use mcp_pulse_core::config::manifest_cache::read_manifest_validated;
use mcp_pulse_core::config::stash::{Plaintext0600Stash, StashCodec};
use mcp_pulse_core::config::wal::{RecoveryOutcome, TxOutcome, WalEngine};
use mcp_pulse_core::config::wrap::{
    canonical_server_id, check_kill_switch_file, wrap_denylist_reason, UnwrapOutcome, WrapEngine,
    WrapOutcome,
};
use mcp_pulse_core::config::{
    adapter_for, detect_project_level_configs, discover_client_configs, ClientId, DisableStrategy,
    LiveMcpHint, ParsedServer, ProjectLevelConfigHint, TransportKind,
};
use mcp_pulse_core::fs_sync::atomic_write_0600;
use mcp_pulse_core::macos::bundle::{identify_bundled_ai_host, resolve_bundle_executable};
use mcp_pulse_core::macos::fd_probe::{
    probe_capabilities, probe_process_fds, FdProbeCapabilities, FdSummary,
};
use mcp_pulse_core::macos::proc_collect::{
    collect_all_processes, collect_process_identity_with_meta, hash_args,
    read_process_footprint_bytes, ProcessIdentity, RawProcess,
};
use mcp_pulse_core::macos::sys_memory::{read_system_memory, MemoryPressure, SystemMemory};
use mcp_pulse_core::model::catalog_vi::{describe_server, describe_server_en};
use mcp_pulse_core::model::classifier::{
    attach_orphan_verdict, classify_snapshot_with_options, extract_outermost_app_bundle,
    match_host_signature,
};
use mcp_pulse_core::model::fingerprint::{
    compute_fingerprint, compute_logical_fingerprint, load_or_create_salt,
};
use mcp_pulse_core::model::orphan::{ActivitySample, LineageTracker};
use mcp_pulse_core::model::{ClassifiedSnapshot, ClassifyOptions, ConfiguredServer, McpStatus};
use mcp_pulse_core::paths::AppPaths;
use mcp_pulse_core::policy::circuit_breaker::{BreakerState, CircuitBreaker};
use mcp_pulse_core::policy::denylist::{CallerKind, KillTarget, PolicyEngine, TargetProtection};
use mcp_pulse_core::policy::killer::{bytes_to_mb_round, execute_leaf_first_kill, KillReport};
use mcp_pulse_core::policy::opencode_sleep::{
    execute_opencode_sleep, OpenCodeSleepConfig, OpenCodeSleepDecision, OpenCodeSleepGuard,
    SleepReport,
};
use mcp_pulse_core::policy::profiles::ProfileStore;
use mcp_pulse_core::storage::audit_log::{AuditAction, AuditEntry, AuditLog};
use mcp_pulse_core::storage::state_db::{ServerManifestRecord, StateDb, WrappedServerRecord};
use mcp_pulse_core::CoreError;
use mcp_pulse_ipc::broker_protocol::{
    BrokerControlCommand, BrokerControlReply, BrokerPoolStatsDto, BrokerReport,
    ProxyInstanceStateDto, SharedPoolEntryDto,
};
use mcp_pulse_ipc::errors::{ApiError, ErrorCode};
use mcp_pulse_ipc::protocol::{
    AppChildProcDto, AppGroupDto, AuditRecordDto, AutoReapConfigDto, Command, CompactAppItem,
    CompactMcpItem, CompactStatus, DaemonEvent, FullSnapshotDto, KillJobAccepted, KillJobResult,
    KillJobState, McpEntryDto, McpStatusDto, MemoryPressureDto, OpenCodeAutoSleepConfigDto,
    PendingClientRestartDto, ProfileDto, RequestEnvelope, ResponseEnvelope, ResponsePayload,
    SystemMemoryDto, UiConfirmNonceDto,
};
use serde_json::json;
use tokio::sync::{broadcast, mpsc, oneshot, Semaphore};
use toml_edit::{value, Array, DocumentMut, Item, Table};
use uuid::Uuid;

use std::fs::File;

use crate::broker_supervisor::{resolve_binary_for_daemon, BrokerSupervisorHandle};
use crate::reaper::{evaluate_reap_candidates, submit_reap_candidates, ReapReason};
use crate::watcher::{ExternalConfigChange, RecentWrites};
use mcp_pulse_core::config::wal::RecoveryReport;

pub const CONTROL_CHANNEL_CAP: usize = 256;
pub const HEARTBEAT_CHANNEL_CAP: usize = 16;
pub const KILL_CONCURRENCY_LIMIT: usize = 8;
const MAX_ACTIVITY_HISTORY_SAMPLES: usize = 450;

#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub home: PathBuf,
    pub expected_ui_bundle_id: String,
    pub telemetry_interval: Duration,
    pub ui_disconnect_grace: Duration,
    pub heartbeat_silence_timeout: Duration,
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
            telemetry_interval: Duration::from_secs(2),
            ui_disconnect_grace: Duration::from_secs(15),
            heartbeat_silence_timeout: Duration::from_secs(20),
            enable_watcher: true,
            enable_broker: true,
            broker_bin: None,
            proxy_bin: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct PeerContext {
    pub caller: CallerKind,
    pub peer_pid: u32,
    pub peer_exe: Option<String>,
    pub is_ui: bool,
}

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
        idempotency_key: Option<String>,
        request_id: Uuid,
        reply_tx: Option<oneshot::Sender<ActorReply>>,
        coalesce_tx: Option<broadcast::Sender<ResponsePayload>>,
        result: WalWorkResult,
    },
    ProxyControlFinished {
        idempotency_key: Option<String>,
        request_id: Uuid,
        reply_tx: Option<oneshot::Sender<ActorReply>>,
        coalesce_tx: Option<broadcast::Sender<ResponsePayload>>,
        payload: ResponsePayload,
        stats_update: Option<BrokerPoolStatsDto>,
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
        outcome: Result<(), ApiError>,
    },
    WrapMcp {
        client: ClientId,
        server: String,
        outcome: Result<WrapOutcome, ApiError>,
    },
    UnwrapMcp {
        client: ClientId,
        server: String,
        outcome: Result<UnwrapOutcome, ApiError>,
    },
    UnwrapAll {
        outcome: Result<Vec<UnwrapOutcome>, ApiError>,
    },
    KillSwitchActivate {
        outcome: Result<Vec<UnwrapOutcome>, ApiError>,
    },
}

pub struct TelemetrySample {
    pub sys_mem: SystemMemory,
    pub procs: Vec<RawProcess>,
    pub fds_by_pid: HashMap<u32, FdSummary>,
    pub collected_at: Instant,
}

#[derive(Clone)]
pub struct ActorHandle {
    pub control_tx: mpsc::Sender<ControlEnvelope>,
    pub heartbeat_tx: mpsc::Sender<HeartbeatEnvelope>,
    pub internal_tx: mpsc::UnboundedSender<InternalMsg>,
    pub event_tx: broadcast::Sender<DaemonEvent>,
}

struct ConfiguredCache {
    all: Vec<ConfiguredServer>,
    parsed_meta: HashMap<(ClientId, String), (TransportKind, bool)>,
    project_hints: Vec<ProjectLevelConfigHint>,
}

struct ManagerState {
    config: DaemonConfig,
    paths: AppPaths,
    db: StateDb,
    audit: AuditLog,
    stash: Plaintext0600Stash,
    recent_writes: RecentWrites,
    salt: [u8; 32],
    policy: PolicyEngine,
    breaker: CircuitBreaker,
    profiles: ProfileStore,
    flag_verifier: FlagVerifier,
    lineage: LineageTracker,
    fd_caps: FdProbeCapabilities,
    auto_reap: AutoReapConfigDto,
    active_tx: Option<String>,
    needs_manual_review: Option<(String, String)>,
    in_flight_idempotency: HashMap<String, broadcast::Sender<ResponsePayload>>,
    in_flight_kills: HashSet<(u32, u64)>,
    jobs: HashMap<Uuid, KillJobResult>,
    kill_server_keys: HashMap<(u32, u64), String>,
    kill_semaphore: Arc<Semaphore>,
    seq: u64,
    prev_raw_procs: HashMap<(u32, u64), RawProcess>,
    prev_collected_at: Option<Instant>,
    latest_raw_procs: Vec<RawProcess>,
    activity_history: HashMap<(u32, u64), VecDeque<ActivitySample>>,
    latest_snapshot: ClassifiedSnapshot,
    latest_sys_mem: SystemMemory,
    latest_configured: Vec<ConfiguredServer>,
    latest_parsed_meta: HashMap<(ClientId, String), (TransportKind, bool)>,
    latest_project_hints: Vec<ProjectLevelConfigHint>,
    latest_full_dto: FullSnapshotDto,
    bundle_id_cache: HashMap<PathBuf, Option<String>>,
    last_flag_rearm_at: Option<Instant>,
    last_heartbeat_at: Option<Instant>,
    foreground_bundle_id: Option<String>,
    ui_event_connected_count: usize,
    ui_disconnected_since: Option<Instant>,
    foreground_state_unknown: bool,
    telemetry_in_flight: bool,
    broker_supervisor: Option<BrokerSupervisorHandle>,
    broker_alive: bool,
    broker_pid: Option<u32>,
    latest_pool_stats: BrokerPoolStatsDto,
    lazy_idle_minutes: u32,
    v2_kill_switch_active: bool,
    pending_kill_switch_unwrap: bool,
    opencode_sleep_guard: OpenCodeSleepGuard,
    opencode_sleep_in_flight: bool,
    opencode_last_dry_run_note: Option<String>,
    opencode_last_sleep_freed_mb: Option<u64>,
    opencode_last_dry_run_logged_key: Option<(u32, u64)>,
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
    let profiles = ProfileStore::load_or_init_defaults(&init.paths.profiles_path)
        .unwrap_or_else(|_| ProfileStore::defaults());
    let loaded_settings = load_or_default_settings(&init.paths.settings_path);
    let auto_reap = loaded_settings.auto_reap;
    let lazy_idle_minutes = loaded_settings.lazy_idle_minutes;
    let opencode_sleep_cfg = loaded_settings.opencode_auto_sleep;
    let kill_switch_active = check_kill_switch_file(&init.paths);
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

    let mut state = ManagerState {
        config: config.clone(),
        paths: init.paths,
        db: init.db,
        audit: init.audit,
        stash: init.stash,
        recent_writes,
        salt,
        policy,
        breaker: CircuitBreaker::new(),
        profiles,
        flag_verifier: FlagVerifier::new(),
        lineage: LineageTracker::new(),
        fd_caps,
        auto_reap,
        active_tx: None,
        needs_manual_review,
        in_flight_idempotency: HashMap::new(),
        in_flight_kills: HashSet::new(),
        jobs: HashMap::new(),
        kill_server_keys: HashMap::new(),
        kill_semaphore: Arc::new(Semaphore::new(KILL_CONCURRENCY_LIMIT)),
        seq: 0,
        prev_raw_procs: HashMap::new(),
        prev_collected_at: None,
        latest_raw_procs: Vec::new(),
        activity_history: HashMap::new(),
        latest_snapshot: empty_snap,
        latest_sys_mem: sys_mem,
        latest_configured: Vec::new(),
        latest_parsed_meta: HashMap::new(),
        latest_project_hints: Vec::new(),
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
        },
        bundle_id_cache: HashMap::new(),
        last_flag_rearm_at: None,
        last_heartbeat_at: None,
        foreground_bundle_id: None,
        ui_event_connected_count: 0,
        ui_disconnected_since: None,
        foreground_state_unknown: true,
        telemetry_in_flight: false,
        broker_supervisor: None,
        broker_alive: false,
        broker_pid: None,
        latest_pool_stats: BrokerPoolStatsDto::default(),
        lazy_idle_minutes,
        v2_kill_switch_active: kill_switch_active,
        pending_kill_switch_unwrap: false,
        opencode_sleep_guard: OpenCodeSleepGuard::new(opencode_sleep_cfg),
        opencode_sleep_in_flight: false,
        opencode_last_dry_run_note: None,
        opencode_last_sleep_freed_mb: None,
        opencode_last_dry_run_logged_key: None,
        control_tx: control_tx.clone(),
        internal_tx: internal_tx.clone(),
        event_tx: event_tx.clone(),
    };

    // Initial synchronous snapshot build from configs so initial queries immediately work.
    state.refresh_snapshot_from_raw(Vec::new(), &HashMap::new(), sys_mem, Instant::now());

    let handle = ActorHandle {
        control_tx: control_tx.clone(),
        heartbeat_tx,
        internal_tx: internal_tx.clone(),
        event_tx: event_tx.clone(),
    };

    let join = tokio::spawn(async move {
        let _lock_guard = init.lock_file;
        let mut telemetry_tick = tokio::time::interval(config.telemetry_interval);
        let silence_check_period = (config.heartbeat_silence_timeout / 2)
            .min(Duration::from_millis(500))
            .max(Duration::from_millis(25));
        let mut heartbeat_guard_tick = tokio::time::interval(silence_check_period);

        loop {
            tokio::select! {
                biased;

                _ = &mut shutdown_rx => {
                    break;
                }
                Some(hb) = heartbeat_rx.recv() => {
                    let resp = state.handle_heartbeat(hb.request);
                    let _ = hb.reply_tx.send(resp);
                }
                Some(internal) = internal_rx.recv() => {
                    state.handle_internal(internal);
                }
                Some(ctrl) = control_rx.recv() => {
                    state.handle_control(ctrl);
                }
                _ = heartbeat_guard_tick.tick() => {
                    state.check_foreground_heartbeat_guard();
                }
                _ = telemetry_tick.tick() => {
                    state.trigger_telemetry_poll();
                }
            }
        }
    });

    (handle, join)
}

impl ManagerState {
    fn trigger_telemetry_poll(&mut self) {
        if self.telemetry_in_flight {
            return;
        }
        self.telemetry_in_flight = true;
        let tx = self.internal_tx.clone();
        let mcp_pids: Vec<u32> = self
            .latest_snapshot
            .mcps
            .iter()
            .map(|m| m.root_pid)
            .collect();

        tokio::task::spawn_blocking(move || {
            let sys_mem = read_system_memory();
            let procs = collect_all_processes();
            if let (Ok(sys_mem), Ok(procs)) = (sys_mem, procs) {
                let mut fds_by_pid = HashMap::new();
                for pid in mcp_pids {
                    if let Ok(fd_summary) = probe_process_fds(pid) {
                        fds_by_pid.insert(pid, fd_summary);
                    }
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
                    collected_at: Instant::now(),
                }));
            } else {
                // Still clear in-flight flag on next empty tick via empty error recovery if needed.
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
                    collected_at: Instant::now(),
                }));
            }
        });
    }

    fn handle_heartbeat(&mut self, req: RequestEnvelope) -> ResponseEnvelope {
        let Command::ForegroundHeartbeat {
            bundle_id,
            pid: _,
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
        if self.foreground_state_unknown {
            return;
        }
        let now = Instant::now();
        let ui_disconnected_too_long = self.ui_event_connected_count == 0
            && self
                .ui_disconnected_since
                .is_some_and(|t| now.duration_since(t) > self.config.ui_disconnect_grace);
        let heartbeat_silent_too_long = self
            .last_heartbeat_at
            .is_some_and(|t| now.duration_since(t) > self.config.heartbeat_silence_timeout);

        if ui_disconnected_too_long || heartbeat_silent_too_long {
            self.foreground_state_unknown = true;
            self.latest_full_dto.foreground_state_unknown = true;
            let _ = self.event_tx.send(DaemonEvent::ForegroundStateChanged {
                bundle_id: None,
                unknown: true,
            });
        }
    }

    fn handle_internal(&mut self, msg: InternalMsg) {
        match msg {
            InternalMsg::TelemetryCollected(sample) => {
                self.telemetry_in_flight = false;
                self.v2_kill_switch_active = check_kill_switch_file(&self.paths);
                if !sample.procs.is_empty() {
                    self.refresh_snapshot_from_raw(
                        sample.procs,
                        &sample.fds_by_pid,
                        sample.sys_mem,
                        sample.collected_at,
                    );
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

                let candidates = evaluate_reap_candidates(
                    &self.latest_snapshot,
                    &self.auto_reap,
                    self.foreground_state_unknown,
                    self.foreground_bundle_id.as_deref(),
                    &self.breaker,
                    &self.activity_history,
                );
                if !candidates.is_empty() {
                    let seq = self.seq;
                    submit_reap_candidates(
                        &candidates,
                        seq,
                        &self.control_tx,
                        |req, caller, reason| ControlEnvelope {
                            request: req,
                            peer: PeerContext {
                                caller,
                                peer_pid: std::process::id(),
                                peer_exe: Some("mcp-pulsed".to_string()),
                                is_ui: false,
                            },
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
            InternalMsg::WalFinished {
                idempotency_key,
                request_id,
                reply_tx,
                coalesce_tx,
                result,
            } => {
                self.active_tx = None;
                let now_secs = now_epoch_secs();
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
                                let _ = self.flag_verifier.record_flag_disable(
                                    &self.db,
                                    client,
                                    &server,
                                    &tx.sha256_after,
                                    now_secs,
                                    current_mach_abstime(),
                                );
                            } else if enabled {
                                let _ = self.db.delete_flag_pending(client, &server);
                            }

                            let _ = self.event_tx.send(DaemonEvent::ConfigChanged {
                                client: client.slug().to_string(),
                                server: server.clone(),
                                enabled,
                            });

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
                        outcome,
                    } => {
                        for (client, server, enabled, tx) in &applied {
                            let target_path = client.default_config_path(&self.config.home);
                            self.recent_writes
                                .record(&target_path, tx.sha256_after.clone());
                            if !enabled && tx.strategy_used == DisableStrategy::ToggleFlag {
                                let _ = self.flag_verifier.record_flag_disable(
                                    &self.db,
                                    *client,
                                    server,
                                    &tx.sha256_after,
                                    now_secs,
                                    current_mach_abstime(),
                                );
                            } else if *enabled {
                                let _ = self.db.delete_flag_pending(*client, server);
                            }
                            let _ = self.event_tx.send(DaemonEvent::ConfigChanged {
                                client: client.slug().to_string(),
                                server: server.clone(),
                                enabled: *enabled,
                            });
                        }

                        match outcome {
                            Ok(()) => {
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
                                ResponsePayload::Ok(json!({
                                    "profile": profile_name,
                                    "applied_count": applied.len(),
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
                    WalWorkResult::WrapMcp {
                        client,
                        server: _,
                        outcome,
                    } => match outcome {
                        Ok(out) => {
                            let target_path = client.default_config_path(&self.config.home);
                            self.recent_writes
                                .record(&target_path, out.sha256_after.clone());
                            if !out.already_wrapped {
                                let config_version = self
                                    .db
                                    .get_wrapped_server(&out.server_id)
                                    .ok()
                                    .flatten()
                                    .map(|r| r.config_version as u64)
                                    .unwrap_or(1);
                                let wrapped_at_ms = now_unix_ms() as i64;
                                let main_host =
                                    select_client_main_app_process(client, &self.latest_raw_procs);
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
                                if let Some(ref sup) = self.broker_supervisor {
                                    sup.trigger_invalidate(out.server_id.clone(), config_version);
                                }
                                let _ = self.event_tx.send(DaemonEvent::ConfigChanged {
                                    client: client.slug().to_string(),
                                    server: out.server_name.clone(),
                                    enabled: true,
                                });
                                self.reload_configured_servers();
                                self.seq = self.seq.saturating_add(1);
                                self.rebuild_dto_snapshot();
                                let _ = self
                                    .event_tx
                                    .send(DaemonEvent::SnapshotUpdated { seq: self.seq });
                            }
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
                    WalWorkResult::UnwrapMcp {
                        client,
                        server: _,
                        outcome,
                    } => match outcome {
                        Ok(out) => {
                            let target_path = client.default_config_path(&self.config.home);
                            self.recent_writes
                                .record(&target_path, out.sha256_after.clone());
                            let _ = fs::remove_file(self.paths.manifest_cache_path(&out.server_id));
                            if let Some(ref sup) = self.broker_supervisor {
                                sup.trigger_invalidate(out.server_id.clone(), 0);
                            }
                            let _ = self.event_tx.send(DaemonEvent::ConfigChanged {
                                client: client.slug().to_string(),
                                server: out.server_name.clone(),
                                enabled: true,
                            });
                            ResponsePayload::Ok(json!({
                                "unwrapped": true,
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
                    },
                    WalWorkResult::UnwrapAll { outcome } => match outcome {
                        Ok(outcomes) => {
                            let server_ids = self.finish_unwrap_outcomes(&outcomes);
                            ResponsePayload::Ok(json!({
                                "dry_run": false,
                                "unwrapped": outcomes.len(),
                                "server_ids": server_ids,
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
                    WalWorkResult::KillSwitchActivate { outcome } => match outcome {
                        Ok(outcomes) => {
                            let server_ids = self.finish_unwrap_outcomes(&outcomes);
                            ResponsePayload::Ok(json!({
                                "lazy_idle_minutes": self.lazy_idle_minutes,
                                "kill_switch": true,
                                "unwrapped": outcomes.len(),
                                "server_ids": server_ids,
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
                };

                self.reload_configured_servers();
                self.seq = self.seq.saturating_add(1);
                self.rebuild_dto_snapshot();

                if let Some(ref key) = idempotency_key {
                    if should_cache_idempotency_payload(&payload) {
                        if let Ok(json_str) = serde_json::to_string(&payload) {
                            let _ = self.db.put_idempotency(key, &json_str, now_secs);
                        }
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
                    self.pending_kill_switch_unwrap = false;
                    self.start_async_kill_switch_unwrap();
                }
            }
            InternalMsg::ProxyControlFinished {
                idempotency_key,
                request_id,
                reply_tx,
                coalesce_tx,
                payload,
                stats_update,
            } => {
                if let Some(stats) = stats_update {
                    self.broker_alive = true;
                    self.broker_pid = Some(stats.broker_pid);
                    self.latest_pool_stats = stats;
                    self.rebuild_dto_snapshot();
                }

                let now_secs = now_epoch_secs();
                if let Some(ref key) = idempotency_key {
                    if should_cache_idempotency_payload(&payload) {
                        if let Ok(json_str) = serde_json::to_string(&payload) {
                            let _ = self.db.put_idempotency(key, &json_str, now_secs);
                        }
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
            }
            InternalMsg::OpenCodeSleepFinished {
                report,
                time_wait_sockets,
            } => {
                self.opencode_sleep_in_flight = false;
                if report.serve_killed || !report.planned_pids.is_empty() {
                    self.opencode_last_sleep_freed_mb = Some(report.freed_mb);
                    self.opencode_last_dry_run_note = Some(format!(
                        "Đã ngủ opencode-cli serve (PID {}, thu hồi ~{} MB, late_children={}, TIME_WAIT={time_wait_sockets})",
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
            }
            InternalMsg::DisableV2Detected => {
                self.v2_kill_switch_active = true;
                self.start_async_kill_switch_unwrap();
                self.rebuild_dto_snapshot();
            }
            InternalMsg::DisableV2Cleared => {
                self.v2_kill_switch_active = check_kill_switch_file(&self.paths);
                self.rebuild_dto_snapshot();
            }
            InternalMsg::BrokerStatsUpdated { alive, pid, stats } => {
                self.broker_alive = alive;
                self.broker_pid = pid;
                if let Some(s) = stats {
                    self.latest_pool_stats = s;
                }
                self.rebuild_dto_snapshot();
            }
            InternalMsg::BrokerReportReceived(report) => {
                self.handle_broker_report(report);
            }
            InternalMsg::ExternalConfigChanged(ev) => {
                if let Ok(raw) = fs::read_to_string(&ev.path) {
                    let adapter = adapter_for(ev.client);
                    if let Ok(servers) = adapter.list_servers(&raw) {
                        let _ = self
                            .flag_verifier
                            .on_external_config_reload(&self.db, ev.client, &servers);
                    }
                }
                self.reload_configured_servers();
                self.seq = self.seq.saturating_add(1);
                self.rebuild_dto_snapshot();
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
            InternalMsg::QueryAutoIdlePaused(tx) => {
                let paused = !self.auto_reap.auto_idle_enabled || self.foreground_state_unknown;
                let _ = tx.send(paused);
            }
        }
    }

    fn handle_control(&mut self, ctrl: ControlEnvelope) {
        let req_id = ctrl.request.request_id;
        let is_mutation = ctrl.request.command.is_mutation();
        let now_secs = now_epoch_secs();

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

            if let Ok(Some(cached_json)) = self.db.get_idempotency(key, now_secs) {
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
        }

        // Dispatch async WAL and broker control commands separately so they coalesce cleanly via in_flight_idempotency.
        enum AsyncControlCmd {
            SetMcp(String, String, bool),
            ApplyProfile(String),
            WrapMcp(String, String, Option<String>),
            UnwrapMcp(String, String),
            UnwrapAll,
            KillSwitchActivate(u32),
            ProxyList,
            ProxyWake(String),
            ProxySleep(String),
            ProxyRefresh(String),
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
            Command::UnwrapMcp {
                client,
                server,
                dry_run,
            } if !*dry_run => Some(AsyncControlCmd::UnwrapMcp(client.clone(), server.clone())),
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
                AsyncControlCmd::UnwrapMcp(client, server) => {
                    self.start_async_unwrap_mcp(ctrl, client, server);
                }
                AsyncControlCmd::UnwrapAll => {
                    self.start_async_unwrap_all(ctrl, false);
                }
                AsyncControlCmd::KillSwitchActivate(idle_minutes) => {
                    self.start_async_activate_kill_switch(ctrl, idle_minutes);
                }
                AsyncControlCmd::ProxyList => {
                    self.start_async_proxy_list(ctrl);
                }
                AsyncControlCmd::ProxyWake(server_id) => {
                    self.start_async_proxy_server_cmd(ctrl, server_id, ProxyServerAction::Wake);
                }
                AsyncControlCmd::ProxySleep(server_id) => {
                    self.start_async_proxy_server_cmd(ctrl, server_id, ProxyServerAction::Sleep);
                }
                AsyncControlCmd::ProxyRefresh(server_id) => {
                    self.start_async_proxy_server_cmd(ctrl, server_id, ProxyServerAction::Refresh);
                }
            }
            return;
        }

        let payload = self.execute_sync_command(&ctrl.request, &ctrl.peer, ctrl.reap_reason);

        if is_mutation {
            if let Some(key) = ctrl
                .request
                .idempotency_key
                .as_deref()
                .map(str::trim)
                .filter(|k| !k.is_empty())
            {
                if should_cache_idempotency_payload(&payload) {
                    if let Ok(json_str) = serde_json::to_string(&payload) {
                        let _ = self.db.put_idempotency(key, &json_str, now_secs);
                    }
                }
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

    fn start_async_set_mcp(
        &mut self,
        ctrl: ControlEnvelope,
        client_str: String,
        server: String,
        enabled: bool,
    ) {
        let req_id = ctrl.request.request_id;
        let idem_key = ctrl.request.idempotency_key.clone();
        if let Some((ref tx_id, ref detail)) = self.needs_manual_review {
            let resp = ResponseEnvelope::err(
                req_id,
                false,
                ApiError::new(
                    ErrorCode::ErrNeedsManualReview,
                    format!("WAL requires manual review for {tx_id}: {detail}"),
                ),
            );
            if let Some(tx) = ctrl.reply_tx {
                let _ = tx.send(ActorReply::Immediate(resp));
            }
            return;
        }
        if let Some(ref cur) = self.active_tx {
            let resp = ResponseEnvelope::err(
                req_id,
                false,
                ApiError::new(
                    ErrorCode::ErrTxInProgress,
                    format!("WAL transaction '{cur}' already in progress"),
                ),
            );
            if let Some(tx) = ctrl.reply_tx {
                let _ = tx.send(ActorReply::Immediate(resp));
            }
            return;
        }

        let Some(client) = resolve_client_id(&client_str) else {
            let resp = ResponseEnvelope::err(
                req_id,
                false,
                ApiError::new(
                    ErrorCode::ErrNotFound,
                    format!("unknown client '{client_str}'"),
                ),
            );
            if let Some(tx) = ctrl.reply_tx {
                let _ = tx.send(ActorReply::Immediate(resp));
            }
            return;
        };

        let tx_id = format!("tx-{}", Uuid::new_v4());
        self.active_tx = Some(tx_id.clone());
        let coalesce_tx = idem_key.as_ref().map(|k| {
            let (btx, _) = broadcast::channel(4);
            self.in_flight_idempotency.insert(k.clone(), btx.clone());
            btx
        });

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

        tokio::task::spawn_blocking(move || {
            let res = (|| -> Result<TxOutcome, ApiError> {
                let db = StateDb::open(&paths.state_db_path).map_err(map_core_err)?;
                let audit = AuditLog::new(paths.audit_dir.clone());
                let stash =
                    Plaintext0600Stash::new(paths.stash_dir.clone(), paths.backups_dir.clone());
                let wal = WalEngine::new(&paths.journal_path, &stash, &db, &audit);
                let out = if enabled {
                    wal.execute_enable(&tx_id, client, &server, &target_path, &caller_exe, now_secs)
                        .map_err(map_core_err)?
                } else {
                    wal.execute_disable(
                        &tx_id,
                        client,
                        &server,
                        &target_path,
                        &caller_exe,
                        now_secs,
                    )
                    .map_err(map_core_err)?
                };
                recent_writes.record(&target_path, out.sha256_after.clone());
                Ok(out)
            })();

            let _ = internal_tx.send(InternalMsg::WalFinished {
                idempotency_key: idem_key,
                request_id: req_id,
                reply_tx,
                coalesce_tx,
                result: WalWorkResult::SetMcp {
                    client,
                    server,
                    enabled,
                    outcome: res,
                },
            });
        });
    }

    fn start_async_apply_profile(&mut self, ctrl: ControlEnvelope, profile_name: String) {
        let req_id = ctrl.request.request_id;
        let idem_key = ctrl.request.idempotency_key.clone();
        if let Some((ref tx_id, ref detail)) = self.needs_manual_review {
            let resp = ResponseEnvelope::err(
                req_id,
                false,
                ApiError::new(
                    ErrorCode::ErrNeedsManualReview,
                    format!("WAL requires manual review for {tx_id}: {detail}"),
                ),
            );
            if let Some(tx) = ctrl.reply_tx {
                let _ = tx.send(ActorReply::Immediate(resp));
            }
            return;
        }
        if let Some(ref cur) = self.active_tx {
            let resp = ResponseEnvelope::err(
                req_id,
                false,
                ApiError::new(
                    ErrorCode::ErrTxInProgress,
                    format!("WAL transaction '{cur}' already in progress"),
                ),
            );
            if let Some(tx) = ctrl.reply_tx {
                let _ = tx.send(ActorReply::Immediate(resp));
            }
            return;
        }

        let Some(profile) = self.profiles.get(&profile_name).cloned() else {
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
            return;
        };

        let ops = self.plan_profile_ops(&profile);
        let tx_id_prefix = format!("profile-{}", Uuid::new_v4());
        self.active_tx = Some(tx_id_prefix.clone());
        let coalesce_tx = idem_key.as_ref().map(|k| {
            let (btx, _) = broadcast::channel(4);
            self.in_flight_idempotency.insert(k.clone(), btx.clone());
            btx
        });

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

        tokio::task::spawn_blocking(move || {
            let mut applied = Vec::new();
            let mut final_res: Result<(), ApiError> = Ok(());

            match StateDb::open(&paths.state_db_path) {
                Ok(db) => {
                    let audit = AuditLog::new(paths.audit_dir.clone());
                    let stash =
                        Plaintext0600Stash::new(paths.stash_dir.clone(), paths.backups_dir.clone());
                    let wal = WalEngine::new(&paths.journal_path, &stash, &db, &audit);

                    for (idx, (client, server, enabled)) in ops.into_iter().enumerate() {
                        let tx_id = format!("{tx_id_prefix}-{idx}");
                        let target_path = client.default_config_path(&home);
                        let step_res = if enabled {
                            wal.execute_enable(
                                &tx_id,
                                client,
                                &server,
                                &target_path,
                                &caller_exe,
                                now_secs,
                            )
                        } else {
                            wal.execute_disable(
                                &tx_id,
                                client,
                                &server,
                                &target_path,
                                &caller_exe,
                                now_secs,
                            )
                        };

                        match step_res {
                            Ok(outcome) => {
                                recent_writes.record(&target_path, outcome.sha256_after.clone());
                                applied.push((client, server, enabled, outcome));
                            }
                            Err(CoreError::NeedsManualReview { tx_id, detail }) => {
                                // Strictly halt sequential apply_profile on NeedsManualReview.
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
                idempotency_key: idem_key,
                request_id: req_id,
                reply_tx,
                coalesce_tx,
                result: WalWorkResult::ApplyProfile {
                    profile_name,
                    applied,
                    outcome: final_res,
                },
            });
        });
    }

    fn start_async_wrap_mcp(
        &mut self,
        ctrl: ControlEnvelope,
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
        if let Some((ref tx_id, ref detail)) = self.needs_manual_review {
            let resp = ResponseEnvelope::err(
                req_id,
                false,
                ApiError::new(
                    ErrorCode::ErrNeedsManualReview,
                    format!("WAL requires manual review for {tx_id}: {detail}"),
                ),
            );
            if let Some(tx) = ctrl.reply_tx {
                let _ = tx.send(ActorReply::Immediate(resp));
            }
            return;
        }
        if let Some(ref cur) = self.active_tx {
            let resp = ResponseEnvelope::err(
                req_id,
                false,
                ApiError::new(
                    ErrorCode::ErrTxInProgress,
                    format!("WAL transaction '{cur}' already in progress"),
                ),
            );
            if let Some(tx) = ctrl.reply_tx {
                let _ = tx.send(ActorReply::Immediate(resp));
            }
            return;
        }

        let Some(client) = resolve_client_id(&client_str) else {
            let resp = ResponseEnvelope::err(
                req_id,
                false,
                ApiError::new(
                    ErrorCode::ErrNotFound,
                    format!("unknown client '{client_str}'"),
                ),
            );
            if let Some(tx) = ctrl.reply_tx {
                let _ = tx.send(ActorReply::Immediate(resp));
            }
            return;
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
        self.active_tx = Some(tx_id.clone());
        let coalesce_tx = idem_key.as_ref().map(|k| {
            let (btx, _) = broadcast::channel(4);
            self.in_flight_idempotency.insert(k.clone(), btx.clone());
            btx
        });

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

        tokio::task::spawn_blocking(move || {
            let res = (|| -> Result<WrapOutcome, ApiError> {
                let db = StateDb::open(&paths.state_db_path).map_err(map_wrap_err)?;
                let audit = AuditLog::new(paths.audit_dir.clone());
                let stash =
                    Plaintext0600Stash::new(paths.stash_dir.clone(), paths.backups_dir.clone());
                let engine = WrapEngine::new(&paths.journal_path, &stash, &db, &audit, proxy_bin);
                let out = engine
                    .wrap_server_at(
                        &tx_id,
                        client,
                        &server_clone,
                        &target_path,
                        share_mode.as_deref(),
                        Some(idle_mins),
                        false,
                        &caller_exe,
                        now_secs,
                    )
                    .map_err(map_wrap_err)?;
                recent_writes.record(&target_path, out.sha256_after.clone());
                Ok(out)
            })();

            let _ = internal_tx.send(InternalMsg::WalFinished {
                idempotency_key: idem_key,
                request_id: req_id,
                reply_tx,
                coalesce_tx,
                result: WalWorkResult::WrapMcp {
                    client,
                    server,
                    outcome: res,
                },
            });
        });
    }

    fn start_async_unwrap_mcp(
        &mut self,
        ctrl: ControlEnvelope,
        client_str: String,
        server: String,
    ) {
        let req_id = ctrl.request.request_id;
        let idem_key = ctrl.request.idempotency_key.clone();
        if let Some((ref tx_id, ref detail)) = self.needs_manual_review {
            let resp = ResponseEnvelope::err(
                req_id,
                false,
                ApiError::new(
                    ErrorCode::ErrNeedsManualReview,
                    format!("WAL requires manual review for {tx_id}: {detail}"),
                ),
            );
            if let Some(tx) = ctrl.reply_tx {
                let _ = tx.send(ActorReply::Immediate(resp));
            }
            return;
        }
        if let Some(ref cur) = self.active_tx {
            let resp = ResponseEnvelope::err(
                req_id,
                false,
                ApiError::new(
                    ErrorCode::ErrTxInProgress,
                    format!("WAL transaction '{cur}' already in progress"),
                ),
            );
            if let Some(tx) = ctrl.reply_tx {
                let _ = tx.send(ActorReply::Immediate(resp));
            }
            return;
        }

        let Some(client) = resolve_client_id(&client_str) else {
            let resp = ResponseEnvelope::err(
                req_id,
                false,
                ApiError::new(
                    ErrorCode::ErrNotFound,
                    format!("unknown client '{client_str}'"),
                ),
            );
            if let Some(tx) = ctrl.reply_tx {
                let _ = tx.send(ActorReply::Immediate(resp));
            }
            return;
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

        let tx_id = format!("unwrap-{}", Uuid::new_v4());
        self.active_tx = Some(tx_id.clone());
        let coalesce_tx = idem_key.as_ref().map(|k| {
            let (btx, _) = broadcast::channel(4);
            self.in_flight_idempotency.insert(k.clone(), btx.clone());
            btx
        });

        let paths = self.paths.clone();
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

        tokio::task::spawn_blocking(move || {
            let res = (|| -> Result<UnwrapOutcome, ApiError> {
                let db = StateDb::open(&paths.state_db_path).map_err(map_wrap_err)?;
                let audit = AuditLog::new(paths.audit_dir.clone());
                let stash =
                    Plaintext0600Stash::new(paths.stash_dir.clone(), paths.backups_dir.clone());
                let engine = WrapEngine::new(&paths.journal_path, &stash, &db, &audit, proxy_bin);
                let out = engine
                    .unwrap_server_at(
                        &tx_id,
                        client,
                        &server_clone,
                        &target_path,
                        false,
                        &caller_exe,
                        now_secs,
                    )
                    .map_err(map_wrap_err)?;
                recent_writes.record(&target_path, out.sha256_after.clone());
                Ok(out)
            })();

            let _ = internal_tx.send(InternalMsg::WalFinished {
                idempotency_key: idem_key,
                request_id: req_id,
                reply_tx,
                coalesce_tx,
                result: WalWorkResult::UnwrapMcp {
                    client,
                    server,
                    outcome: res,
                },
            });
        });
    }

    fn start_async_unwrap_all(&mut self, ctrl: ControlEnvelope, is_kill_switch: bool) {
        let req_id = ctrl.request.request_id;
        let idem_key = ctrl.request.idempotency_key.clone();
        if let Some((ref tx_id, ref detail)) = self.needs_manual_review {
            let resp = ResponseEnvelope::err(
                req_id,
                false,
                ApiError::new(
                    ErrorCode::ErrNeedsManualReview,
                    format!("WAL requires manual review for {tx_id}: {detail}"),
                ),
            );
            if let Some(tx) = ctrl.reply_tx {
                let _ = tx.send(ActorReply::Immediate(resp));
            }
            return;
        }
        if let Some(ref cur) = self.active_tx {
            let resp = ResponseEnvelope::err(
                req_id,
                false,
                ApiError::new(
                    ErrorCode::ErrTxInProgress,
                    format!("WAL transaction '{cur}' already in progress"),
                ),
            );
            if let Some(tx) = ctrl.reply_tx {
                let _ = tx.send(ActorReply::Immediate(resp));
            }
            return;
        }

        let tx_id = format!("unwrap-all-{}", Uuid::new_v4());
        self.active_tx = Some(tx_id);
        let coalesce_tx = idem_key.as_ref().map(|k| {
            let (btx, _) = broadcast::channel(4);
            self.in_flight_idempotency.insert(k.clone(), btx.clone());
            btx
        });

        let paths = self.paths.clone();
        let home = self.config.home.clone();
        let proxy_bin = resolve_binary_for_daemon(
            &self.config.home,
            self.config.proxy_bin.as_deref(),
            "mcp-pulse",
        )
        .unwrap_or_else(|| self.config.home.join(".local/bin/mcp-pulse"));
        let recent_writes = self.recent_writes.clone();
        let internal_tx = self.internal_tx.clone();
        let reply_tx = ctrl.reply_tx;

        tokio::task::spawn_blocking(move || {
            let res = (|| -> Result<Vec<UnwrapOutcome>, ApiError> {
                let db = StateDb::open(&paths.state_db_path).map_err(map_wrap_err)?;
                let audit = AuditLog::new(paths.audit_dir.clone());
                let stash =
                    Plaintext0600Stash::new(paths.stash_dir.clone(), paths.backups_dir.clone());
                let engine = WrapEngine::new(&paths.journal_path, &stash, &db, &audit, proxy_bin);
                let outcomes = engine.unwrap_all(false).map_err(map_wrap_err)?;
                for out in &outcomes {
                    recent_writes.record(
                        &out.client.default_config_path(&home),
                        out.sha256_after.clone(),
                    );
                }
                Ok(outcomes)
            })();

            let result = if is_kill_switch {
                WalWorkResult::KillSwitchActivate { outcome: res }
            } else {
                WalWorkResult::UnwrapAll { outcome: res }
            };
            let _ = internal_tx.send(InternalMsg::WalFinished {
                idempotency_key: idem_key,
                request_id: req_id,
                reply_tx,
                coalesce_tx,
                result,
            });
        });
    }

    fn start_async_activate_kill_switch(&mut self, ctrl: ControlEnvelope, idle_minutes: u32) {
        let req_id = ctrl.request.request_id;
        let clamped = idle_minutes.clamp(2, 60);
        self.lazy_idle_minutes = clamped;
        if let Err(e) = save_settings(
            &self.paths.settings_path,
            &self.auto_reap,
            self.lazy_idle_minutes,
            &self.opencode_sleep_guard.config(),
        ) {
            if let Some(tx) = ctrl.reply_tx {
                let _ = tx.send(ActorReply::Immediate(ResponseEnvelope::err(
                    req_id,
                    false,
                    ApiError::new(ErrorCode::ErrInternal, e.to_string()),
                )));
            }
            return;
        }
        if let Err(e) = atomic_write_0600(&self.paths.disable_v2_path(), b"1") {
            if let Some(tx) = ctrl.reply_tx {
                let _ = tx.send(ActorReply::Immediate(ResponseEnvelope::err(
                    req_id,
                    false,
                    ApiError::new(ErrorCode::ErrInternal, e.to_string()),
                )));
            }
            return;
        }
        self.v2_kill_switch_active = true;
        self.start_async_unwrap_all(ctrl, true);
    }

    fn start_async_kill_switch_unwrap(&mut self) {
        let has_wrapped = self
            .db
            .list_wrapped_servers()
            .map(|v| !v.is_empty())
            .unwrap_or(false);
        if !has_wrapped {
            return;
        }
        if self.needs_manual_review.is_some() || self.active_tx.is_some() {
            self.pending_kill_switch_unwrap = true;
            return;
        }
        let dummy_ctrl = ControlEnvelope {
            request: RequestEnvelope {
                request_id: Uuid::new_v4(),
                idempotency_key: None,
                command: Command::UnwrapAll { dry_run: false },
            },
            peer: PeerContext {
                caller: CallerKind::AutoReaper,
                peer_pid: std::process::id(),
                peer_exe: Some("mcp-pulsed".to_string()),
                is_ui: false,
            },
            reap_reason: None,
            reply_tx: None,
        };
        self.start_async_unwrap_all(dummy_ctrl, false);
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
                request_id: req_id,
                reply_tx,
                coalesce_tx: None,
                payload,
                stats_update,
            });
        });
    }

    fn start_async_proxy_server_cmd(
        &mut self,
        ctrl: ControlEnvelope,
        raw_server_id: String,
        action: ProxyServerAction,
    ) {
        let req_id = ctrl.request.request_id;
        let idem_key = ctrl.request.idempotency_key.clone();
        let resolved_id = match resolve_wrapped_server_id(&self.db, &raw_server_id) {
            Ok(id) => id,
            Err(err) => {
                if let Some(tx) = ctrl.reply_tx {
                    let _ = tx.send(ActorReply::Immediate(ResponseEnvelope::err(
                        req_id, false, err,
                    )));
                }
                return;
            }
        };
        let Some(sup) = self.broker_supervisor.clone() else {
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

        let coalesce_tx = idem_key.as_ref().map(|k| {
            let (btx, _) = broadcast::channel(4);
            self.in_flight_idempotency.insert(k.clone(), btx.clone());
            btx
        });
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
                request_id: req_id,
                reply_tx,
                coalesce_tx,
                payload,
                stats_update,
            });
        });
    }

    fn finish_unwrap_outcomes(&self, outcomes: &[UnwrapOutcome]) -> Vec<String> {
        let mut server_ids = Vec::with_capacity(outcomes.len());
        for out in outcomes {
            let target_path = out.client.default_config_path(&self.config.home);
            self.recent_writes
                .record(&target_path, out.sha256_after.clone());
            let _ = fs::remove_file(self.paths.manifest_cache_path(&out.server_id));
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

    fn handle_broker_report(&mut self, report: BrokerReport) {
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
            } => {
                let parsed_tools_count = serde_json::from_str::<serde_json::Value>(&tools_json)
                    .ok()
                    .and_then(|v| v.as_array().and_then(|a| u32::try_from(a.len()).ok()));
                let rec = ServerManifestRecord {
                    server_id: server_id.clone(),
                    protocol_version,
                    config_fingerprint,
                    capabilities_json,
                    tools_json,
                    prompts_json,
                    resources_json,
                    captured_at: captured_at as i64,
                };
                if let Err(e) = self.db.upsert_manifest(&rec) {
                    tracing::warn!(server_id = %server_id, error = %e, "failed to persist ManifestCaptured");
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
            }
            BrokerReport::PoolMetricsSnapshot(stats) => {
                self.broker_alive = true;
                self.broker_pid = Some(stats.broker_pid);
                let mut restart_cleared = false;
                for (sid, &stub_ver) in &stats.active_stub_config_versions {
                    if let Ok(Some(rec)) = self.db.get_wrapped_server(sid) {
                        if (rec.host_was_running_at_wrap || !rec.restart_banner_dismissed)
                            && stub_ver >= rec.wrapped_config_version
                            && self
                                .db
                                .clear_restart_required_for_server(sid)
                                .unwrap_or(false)
                        {
                            restart_cleared = true;
                        }
                    }
                }
                let changed = restart_cleared || self.latest_pool_stats != stats;
                self.latest_pool_stats = stats;
                if changed {
                    self.seq = self.seq.saturating_add(1);
                    self.rebuild_dto_snapshot();
                    let _ = self
                        .event_tx
                        .send(DaemonEvent::SnapshotUpdated { seq: self.seq });
                } else {
                    self.rebuild_dto_snapshot();
                }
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
            }
            BrokerReport::StubConnected {
                server_id,
                client: _,
                config_version,
                stub_started_after_wrap,
            } => {
                self.broker_alive = true;
                let mut cleared = false;
                if let Ok(Some(rec)) = self.db.get_wrapped_server(&server_id) {
                    if config_version >= rec.wrapped_config_version
                        && (stub_started_after_wrap || rec.wrapped_at_ms <= 0)
                    {
                        cleared = self
                            .db
                            .clear_restart_required_for_server(&server_id)
                            .unwrap_or(false);
                    }
                }
                if cleared {
                    self.seq = self.seq.saturating_add(1);
                    self.rebuild_dto_snapshot();
                    let _ = self
                        .event_tx
                        .send(DaemonEvent::SnapshotUpdated { seq: self.seq });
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
                    "Dry-Run: sẵn sàng ngủ opencode-cli serve (PID {serve_pid}, {} tiến trình con, ~{} MB, TIME_WAIT={time_wait_sockets})",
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
                        "active_profile": self.profiles.active_profile(),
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
            } => self.handle_clean(*orphans, *idle, *dry_run, peer),
            Command::SetMcp {
                client,
                server,
                enabled,
                dry_run: true,
            } => self.handle_set_mcp_dry_run(client, server, *enabled),
            Command::ListProfiles => {
                let active = self.profiles.active_profile().to_string();
                let list: Vec<ProfileDto> = self
                    .profiles
                    .list()
                    .iter()
                    .map(|p| ProfileDto {
                        name: p.name.clone(),
                        display_name_vi: p.display_name_vi.clone(),
                        description_vi: p.description_vi.clone(),
                        display_name_en: p.display_name_en.clone(),
                        description_en: p.description_en.clone(),
                        builtin: p.builtin,
                        active: p.name == active,
                        enabled_servers: p.enabled_servers.clone(),
                        disabled_servers: p.disabled_servers.clone(),
                    })
                    .collect();
                ResponsePayload::Ok(serde_json::to_value(list).unwrap_or(serde_json::Value::Null))
            }
            Command::ApplyProfile {
                name,
                dry_run: true,
            } => {
                let Some(profile) = self.profiles.get(name).cloned() else {
                    return ResponsePayload::Error(ApiError::new(
                        ErrorCode::ErrNotFound,
                        format!("unknown profile '{name}'"),
                    ));
                };
                let ops = self.plan_profile_ops(&profile);
                let changes: Vec<serde_json::Value> = ops
                    .into_iter()
                    .map(|(c, s, en)| json!({ "client": c.slug(), "server": s, "enabled": en }))
                    .collect();
                ResponsePayload::Ok(json!({
                    "dry_run": true,
                    "profile": name,
                    "changes": changes,
                }))
            }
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
            } => self.handle_unwrap_mcp_dry_run(client, server),
            Command::UnwrapAll { dry_run: true } => self.handle_unwrap_all_dry_run(),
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
            Command::SubscribeEvents
            | Command::ForegroundHeartbeat { .. }
            | Command::SetMcp { dry_run: false, .. }
            | Command::ApplyProfile { dry_run: false, .. }
            | Command::WrapMcp { dry_run: false, .. }
            | Command::UnwrapMcp { dry_run: false, .. }
            | Command::UnwrapAll { dry_run: false }
            | Command::ProxyList
            | Command::ProxyWake { .. }
            | Command::ProxySleep { .. }
            | Command::ProxyRefresh { .. }
            | Command::UpdateLazyProxyConfig {
                kill_switch: true, ..
            } => ResponsePayload::Error(ApiError::new(
                ErrorCode::ErrInternal,
                "unexpected command routing",
            )),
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
        let Some(client) = resolve_client_id(client_str) else {
            return ResponsePayload::Error(ApiError::new(
                ErrorCode::ErrNotFound,
                format!("unknown client '{client_str}'"),
            ));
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

    fn handle_unwrap_mcp_dry_run(&self, client_str: &str, server: &str) -> ResponsePayload {
        let Some(client) = resolve_client_id(client_str) else {
            return ResponsePayload::Error(ApiError::new(
                ErrorCode::ErrNotFound,
                format!("unknown client '{client_str}'"),
            ));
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
        match engine.unwrap_server(client, server, &target_path, true) {
            Ok(out) => ResponsePayload::Ok(json!({
                "dry_run": true,
                "unwrapped": false,
                "would_unwrap": true,
                "server_id": out.server_id,
                "client": client.slug(),
                "server": out.server_name,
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
        match engine.unwrap_all(true) {
            Ok(outcomes) => {
                let server_ids: Vec<&str> = outcomes.iter().map(|o| o.server_id.as_str()).collect();
                ResponsePayload::Ok(json!({
                    "dry_run": true,
                    "unwrapped": outcomes.len(),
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
            self.foreground_bundle_id.as_deref(),
            &self.breaker,
            &self.activity_history,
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

        let pids: Vec<u32> = candidates.iter().map(|c| c.pid).collect();
        let freed_mb: u64 = candidates.iter().map(|c| c.estimated_free_mb).sum();

        if dry_run {
            return ResponsePayload::Ok(json!({
                "dry_run": true,
                "pids": pids,
                "freed_mb": freed_mb,
                "count": pids.len(),
            }));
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

        ResponsePayload::Ok(json!({
            "dry_run": false,
            "accepted_jobs": accepted_jobs,
            "pids": pids,
            "freed_mb": freed_mb,
        }))
    }

    fn handle_set_mcp_dry_run(
        &self,
        client_str: &str,
        server: &str,
        enabled: bool,
    ) -> ResponsePayload {
        let Some(client) = resolve_client_id(client_str) else {
            return ResponsePayload::Error(ApiError::new(
                ErrorCode::ErrNotFound,
                format!("unknown client '{client_str}'"),
            ));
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
            Ok(()) => ResponsePayload::Ok(json!({
                "dry_run": true,
                "client": client.slug(),
                "server": server,
                "enabled": enabled,
                "strategy": strategy.as_str(),
                "valid": true,
            })),
            Err(e) => ResponsePayload::Error(map_core_err(e)),
        }
    }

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
        sys_mem: SystemMemory,
        collected_at: Instant,
    ) {
        let elapsed_ns = self
            .prev_collected_at
            .map(|prev| collected_at.duration_since(prev).as_nanos() as u64)
            .unwrap_or(2_000_000_000)
            .max(1);

        let mut next_prev_map = HashMap::with_capacity(procs.len());
        let mut live_pids: HashSet<u32> = HashSet::with_capacity(procs.len());
        let mut live_keys: HashSet<(u32, u64)> = HashSet::with_capacity(procs.len());

        for p in &procs {
            let key = (p.pid, p.start_abstime);
            live_pids.insert(p.pid);
            live_keys.insert(key);
            if let Some(prev) = self.prev_raw_procs.get(&key) {
                let sample = ActivitySample::from_process_delta(prev, p, elapsed_ns);
                let ring = self.activity_history.entry(key).or_default();
                ring.push_back(sample);
                while ring.len() > MAX_ACTIVITY_HISTORY_SAMPLES {
                    ring.pop_front();
                }
            }
            next_prev_map.insert(key, p.clone());
        }
        self.activity_history.retain(|k, _| live_keys.contains(k));
        self.prev_raw_procs = next_prev_map;
        self.prev_collected_at = Some(collected_at);

        let cfg_cache = self.load_configured_servers(&procs);
        self.latest_configured = cfg_cache.all;
        self.latest_parsed_meta = cfg_cache.parsed_meta;
        self.latest_project_hints = cfg_cache.project_hints;
        let _ = self.reconcile_post_wrap_restarts(&procs);

        let mut snap = classify_snapshot_with_options(
            &procs,
            &self.latest_configured,
            &mut self.lineage,
            self.fd_caps,
            ClassifyOptions {
                salt: self.salt,
                include_system: true,
            },
        );

        let proc_by_pid: HashMap<u32, &RawProcess> = procs.iter().map(|p| (p.pid, p)).collect();
        let mut live_obs = Vec::with_capacity(snap.mcps.len());

        for mcp in &mut snap.mcps {
            if let Some(&raw_proc) = proc_by_pid.get(&mcp.root_pid) {
                let parent_alive = raw_proc.ppid > 1 && live_pids.contains(&raw_proc.ppid);
                let fds = fds_by_pid.get(&mcp.root_pid).cloned().unwrap_or(FdSummary {
                    pipes: Vec::new(),
                    sockets: Vec::new(),
                    vnodes: Vec::new(),
                    total_fds: 0,
                });
                let samples: Vec<ActivitySample> = self
                    .activity_history
                    .get(&(mcp.root_pid, mcp.start_abstime))
                    .map(|q| q.iter().copied().collect())
                    .unwrap_or_default();
                attach_orphan_verdict(
                    mcp,
                    raw_proc,
                    &self.lineage,
                    parent_alive,
                    &fds,
                    &samples,
                    self.fd_caps,
                );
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

        let now_secs = now_epoch_secs();
        if let Ok(flag_events) =
            self.flag_verifier
                .on_live_snapshot(&self.db, Some(&self.audit), &live_obs, now_secs)
        {
            for ev in flag_events {
                let _ = self.event_tx.send(DaemonEvent::FlagIgnored {
                    client: ev.client.slug().to_string(),
                    server: ev.server_name,
                    reason: "FLAG_IGNORED".to_string(),
                });
            }
        }
        self.maybe_tick_flag_verifier(now_secs);

        self.latest_raw_procs = procs;
        self.latest_sys_mem = sys_mem;
        self.latest_snapshot = snap;
        self.seq = self.seq.saturating_add(1);
        self.rebuild_dto_snapshot();
        let _ = self
            .event_tx
            .send(DaemonEvent::SnapshotUpdated { seq: self.seq });
    }

    fn reload_configured_servers(&mut self) {
        let cfg_cache = self.load_configured_servers(&self.latest_raw_procs);
        self.latest_configured = cfg_cache.all;
        self.latest_parsed_meta = cfg_cache.parsed_meta;
        self.latest_project_hints = cfg_cache.project_hints;
    }

    fn reconcile_post_wrap_restarts(&mut self, procs: &[RawProcess]) -> bool {
        let Ok(records) = self.db.list_wrapped_servers() else {
            return false;
        };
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

    fn resolve_tools_count(&self, server_id: Option<&str>) -> Option<u32> {
        let sid = server_id?;
        let cache_path = self.paths.manifest_cache_path(sid);
        if let Ok(Some(disk)) = read_manifest_validated(&cache_path, None, None) {
            if let Some(arr) = disk.tools.as_array() {
                return Some(arr.len() as u32);
            }
        }
        if let Ok(Some(rec)) = self.db.get_manifest(sid, None) {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&rec.tools_json) {
                if let Some(arr) = val.as_array() {
                    return Some(arr.len() as u32);
                }
            }
        }
        None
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

        let mut by_client: HashMap<ClientId, Vec<ParsedServer>> = HashMap::new();
        for cfg in &self.latest_configured {
            let (transport, wrappable) = self
                .latest_parsed_meta
                .get(&(cfg.client, cfg.server_name.clone()))
                .copied()
                .unwrap_or_else(|| {
                    if cfg.command.is_none() && cfg.url.is_some() {
                        (TransportKind::Remote, false)
                    } else if cfg.command.is_some() {
                        (TransportKind::Stdio, true)
                    } else {
                        (TransportKind::InvalidOrEmpty, false)
                    }
                });
            by_client.entry(cfg.client).or_default().push(ParsedServer {
                name: cfg.server_name.clone(),
                enabled: cfg.enabled,
                command: cfg.command.clone(),
                args: cfg.args.clone(),
                url: cfg.url.clone(),
                has_env: false,
                transport,
                wrappable,
                warning: None,
            });
        }
        let client_configs: Vec<(ClientId, Vec<ParsedServer>)> = by_client.into_iter().collect();
        if let Err(err) =
            self.flag_verifier
                .tick_rearm_or_expire(&self.db, &client_configs, now_secs)
        {
            tracing::warn!(error = %err, "flag_verifier tick_rearm_or_expire failed");
        }
    }

    fn load_configured_servers(&self, procs: &[RawProcess]) -> ConfiguredCache {
        let mut all = Vec::new();
        let mut parsed_meta: HashMap<(ClientId, String), (TransportKind, bool)> = HashMap::new();

        for loc in discover_client_configs(&self.config.home) {
            if !loc.exists {
                continue;
            }
            let Ok(raw) = fs::read_to_string(&loc.path) else {
                continue;
            };
            let adapter = adapter_for(loc.client);
            let Ok(parsed) = adapter.list_servers(&raw) else {
                continue;
            };
            for s in parsed {
                let expected_fingerprint = s
                    .command
                    .as_ref()
                    .map(|cmd| compute_fingerprint(cmd, &s.args, None, &[], &self.salt));
                parsed_meta.insert((loc.client, s.name.clone()), (s.transport, s.wrappable));
                all.push(ConfiguredServer {
                    client: loc.client,
                    server_name: s.name,
                    command: s.command,
                    args: s.args,
                    url: s.url,
                    enabled: s.enabled,
                    project_level: false,
                    expected_fingerprint,
                });
            }
        }

        // Also include stashed disabled servers so UI can toggle them back ON!
        if let Ok(stashed) = self.stash.list_stashed() {
            for (client, server_name) in stashed {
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
        }

        let live_hints: Vec<LiveMcpHint> = procs
            .iter()
            .filter_map(|p| {
                p.cwd.as_ref().map(|cwd| LiveMcpHint {
                    server_name: p.comm.clone(),
                    cwd: Some(cwd.clone()),
                })
            })
            .collect();
        let project_hints = detect_project_level_configs(&live_hints);

        ConfiguredCache {
            all,
            parsed_meta,
            project_hints,
        }
    }

    fn resolve_running_attribution(
        m: &mcp_pulse_core::model::McpGroup,
        pool_match: Option<&SharedPoolEntryDto>,
        wrapped_by_id: &HashMap<String, WrappedServerRecord>,
    ) -> (Option<ClientId>, String, String) {
        if let Some(c) = m.client {
            (Some(c), m.server_name.clone(), m.real_host.clone())
        } else if let Some(pe) = pool_match {
            if let Some(w) = wrapped_by_id.get(&pe.server_id) {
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

    fn rebuild_dto_snapshot(&mut self) {
        let mut mcps = Vec::new();
        let mut matched_configured = HashSet::new();
        let kill_switch_active = check_kill_switch_file(&self.paths);
        self.v2_kill_switch_active = kill_switch_active;

        let wrapped_records = self.db.list_wrapped_servers().unwrap_or_default();
        let wrapped_by_id: HashMap<String, WrappedServerRecord> = wrapped_records
            .into_iter()
            .map(|r| (r.server_id.clone(), r))
            .collect();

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

        for m in &self.latest_snapshot.mcps {
            let pool_match = pool_by_pid.get(&m.root_pid).copied();
            let (effective_client, effective_server_name, effective_real_host) =
                Self::resolve_running_attribution(m, pool_match, &wrapped_by_id);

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

            let server_id =
                effective_client.map(|c| canonical_server_id(c, &effective_server_name));
            let wrapped_rec = server_id.as_deref().and_then(|sid| wrapped_by_id.get(sid));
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
                    .copied()
            });
            let is_remote = meta.is_some_and(|(t, _)| t == TransportKind::Remote)
                || matched_cfg.is_some_and(|c| c.command.is_none() && c.url.is_some());
            let (can_wrap, wrap_blocked_reason) = compute_wrap_eligibility(
                effective_client,
                matched_cfg,
                meta,
                wrapped_rec.is_some(),
                kill_switch_active,
            );
            let desc_en = describe_server_en(
                &effective_server_name,
                matched_cfg.and_then(|c| c.command.as_deref()).unwrap_or(""),
                matched_cfg.map(|c| c.args.as_slice()).unwrap_or(&[]),
            );
            let tools_count = self.resolve_tools_count(server_id.as_deref());
            let tools_cached =
                tools_count.is_some() && proxy_state != ProxyInstanceStateDto::Active;
            let restart_required = wrapped_rec.is_some_and(|w| w.host_was_running_at_wrap);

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
            let sid = canonical_server_id(cfg.client, &cfg.server_name);
            let wrapped_rec = wrapped_by_id.get(&sid);
            let proxy_state = if wrapped_rec.is_some() {
                pool_by_server_id
                    .get(sid.as_str())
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
                .get(&(cfg.client, cfg.server_name.clone()))
                .copied();
            let is_remote = meta.is_some_and(|(t, _)| t == TransportKind::Remote)
                || (cfg.command.is_none() && cfg.url.is_some());
            let (can_wrap, wrap_blocked_reason) = compute_wrap_eligibility(
                Some(cfg.client),
                Some(cfg),
                meta,
                wrapped_rec.is_some(),
                kill_switch_active,
            );
            let logical_fingerprint = cfg
                .command
                .as_deref()
                .map(|cmd| compute_logical_fingerprint(cmd, &cfg.args, &[], &self.salt))
                .unwrap_or_default();
            let tools_count = self.resolve_tools_count(Some(sid.as_str()));
            let tools_cached =
                tools_count.is_some() && proxy_state != ProxyInstanceStateDto::Active;
            let restart_required = wrapped_rec.is_some_and(|w| w.host_was_running_at_wrap);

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
                server_id: Some(sid),
                is_remote,
                tools_count,
                tools_cached,
                restart_required,
            });
        }

        // Add read-only project-level hints.
        for hint in &self.latest_project_hints {
            for sname in &hint.server_names {
                let desc = describe_server(sname, "", &[]);
                let desc_en = describe_server_en(sname, "", &[]);
                mcps.push(McpEntryDto {
                    name: sname.clone(),
                    client: hint.kind.to_string(),
                    description_vi: format!("{} — {}", desc.short_title, hint.badge_vi),
                    description_en: format!("{} — Project config (read-only)", desc_en.short_title),
                    status: McpStatusDto::Stopped,
                    configured_enabled: true,
                    project_scoped: true,
                    project_config_path: Some(hint.path.display().to_string()),
                    pid: None,
                    start_abstime: None,
                    self_phys_footprint_mb: 0,
                    tree_upper_bound_mb: 0,
                    fingerprint_prefix: None,
                    child_pids: Vec::new(),
                    protected: false,
                    can_toggle: false,
                    can_kill: false,
                    real_host: String::new(),
                    logical_fingerprint: String::new(),
                    logical_duplicate_count: 1,
                    stale_cwd: false,
                    proxy_state: ProxyInstanceStateDto::Direct,
                    share_mode: String::new(),
                    can_wrap: false,
                    wrap_blocked_reason: Some("Cấu hình theo dự án (chỉ đọc)".to_string()),
                    server_id: None,
                    is_remote: false,
                    tools_count: None,
                    tools_cached: false,
                    restart_required: false,
                });
            }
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
                name: "Hệ thống macOS".to_string(),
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

        let active_profile = self.profiles.active_profile().to_string();
        let profiles: Vec<ProfileDto> = self
            .profiles
            .list()
            .iter()
            .map(|p| ProfileDto {
                name: p.name.clone(),
                display_name_vi: p.display_name_vi.clone(),
                description_vi: p.description_vi.clone(),
                display_name_en: if p.display_name_en.is_empty() {
                    p.display_name_vi.clone()
                } else {
                    p.display_name_en.clone()
                },
                description_en: if p.description_en.is_empty() {
                    p.description_vi.clone()
                } else {
                    p.description_en.clone()
                },
                builtin: p.builtin,
                active: p.name == active_profile,
                enabled_servers: p.enabled_servers.clone(),
                disabled_servers: p.disabled_servers.clone(),
            })
            .collect();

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
            format!("{mcp_on} MCP đang chạy, hệ thống ổn định")
        } else {
            format!("{dup} MCP trùng (~{dup_mb}MB), {orphan} mồ côi (~{orphan_mb}MB)")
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
        }
    }

    fn build_compact_mcps(&self, fields: Option<&[String]>) -> Vec<CompactMcpItem> {
        let want = |name: &str| -> bool {
            fields.is_none_or(|f| f.is_empty() || f.iter().any(|x| x == name))
        };
        let wrapped_records = self.db.list_wrapped_servers().unwrap_or_default();
        let wrapped_by_id: HashMap<String, WrappedServerRecord> = wrapped_records
            .into_iter()
            .map(|r| (r.server_id.clone(), r))
            .collect();
        let pool_by_pid: HashMap<u32, &SharedPoolEntryDto> = self
            .latest_pool_stats
            .instances
            .iter()
            .filter_map(|e| e.pid.map(|p| (p, e)))
            .collect();

        self.latest_snapshot
            .mcps
            .iter()
            .map(|m| {
                let pool_match = pool_by_pid.get(&m.root_pid).copied();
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
                    remote: None,
                }
            })
            .collect()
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
                }
                .to_string();
                let undoable = matches!(e.action, AuditAction::McpDisable | AuditAction::McpEnable)
                    && e.client.is_some()
                    && e.server_name.is_some();
                let target = match (&e.client, &e.server_name, e.pid) {
                    (Some(c), Some(s), _) => format!("{}:{s}", c.slug()),
                    (_, Some(s), _) => s.clone(),
                    (_, _, Some(p)) => format!("pid:{p}"),
                    _ => "system".to_string(),
                };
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
                    summary: e.detail.unwrap_or_else(|| e.outcome.clone()),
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
                _ => false,
            }
    })
}

enum ProxyServerAction {
    Wake,
    Sleep,
    Refresh,
}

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
            let cand = canonical_server_id(client, s_name);
            if let Ok(Some(rec)) = db.get_wrapped_server(&cand) {
                return Ok(rec.server_id);
            }
        }
    }
    Err(ApiError::new(
        ErrorCode::ErrNotWrapped,
        format!("server '{raw}' is not wrapped"),
    ))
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
        ClientId::VsCode => "VS Code",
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

fn compute_wrap_eligibility(
    client: Option<ClientId>,
    cfg: Option<&ConfiguredServer>,
    parsed_meta: Option<(TransportKind, bool)>,
    already_wrapped: bool,
    kill_switch_active: bool,
) -> (bool, Option<String>) {
    let Some(c) = client else {
        return (false, Some("Unknown client config".to_string()));
    };
    if c == ClientId::Hermes {
        return (
            false,
            Some("Hermes uses YAML (NO_WRAP_V2 — safe toggle only)".to_string()),
        );
    }
    if let Some((transport, wrappable)) = parsed_meta {
        if transport == TransportKind::Remote {
            return (
                false,
                Some("Remote HTTP/SSE server — no local process to wrap".to_string()),
            );
        }
        if !wrappable {
            return (
                false,
                Some("Non-standard server entry cannot be wrapped safely".to_string()),
            );
        }
    }
    if let Some(cfg) = cfg {
        if !cfg.enabled {
            return (false, Some("Enable server before wrapping".to_string()));
        }
        if cfg.command.is_none() && cfg.url.is_some() {
            return (
                false,
                Some("Remote HTTP/SSE server — no local process to wrap".to_string()),
            );
        }
        if cfg.command.is_some() {
            let pseudo = ParsedServer {
                name: cfg.server_name.clone(),
                enabled: cfg.enabled,
                command: cfg.command.clone(),
                args: cfg.args.clone(),
                url: cfg.url.clone(),
                has_env: false,
                transport: parsed_meta.map(|(t, _)| t).unwrap_or(TransportKind::Stdio),
                wrappable: parsed_meta.map(|(_, w)| w).unwrap_or(true),
                warning: None,
            };
            if let Some(reason) = wrap_denylist_reason(&pseudo) {
                return (false, Some(format!("Skipped by denylist: {reason}")));
            }
        }
    }
    if kill_switch_active {
        return (false, Some("Kill-Switch v2 is active".to_string()));
    }
    if already_wrapped {
        return (false, None);
    }
    (true, None)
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
        CoreError::ServerNotFound { client, server } => ApiError::new(
            ErrorCode::ErrNotFound,
            format!("server '{server}' not found in {client}"),
        ),
        CoreError::ServerAlreadyExists { client, server } => ApiError::new(
            ErrorCode::ErrConfigConflict,
            format!("server '{server}' already exists in {client}"),
        ),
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
        ),
    }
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
        let out = StdCommand::new("/usr/bin/plutil")
            .args(["-convert", "xml1", "-o", "-"])
            .arg(&plist_path)
            .output()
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
    use std::process::Stdio;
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
        ManagerState {
            config: DaemonConfig::for_home(home),
            paths,
            db,
            audit,
            stash,
            recent_writes: RecentWrites::new(),
            salt: [1u8; 32],
            policy: PolicyEngine::new(),
            breaker: CircuitBreaker::new(),
            profiles: ProfileStore::defaults(),
            flag_verifier: FlagVerifier::new(),
            lineage: LineageTracker::new(),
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
            needs_manual_review: None,
            in_flight_idempotency: HashMap::new(),
            in_flight_kills: HashSet::new(),
            jobs: HashMap::new(),
            kill_server_keys: HashMap::new(),
            kill_semaphore: Arc::new(Semaphore::new(KILL_CONCURRENCY_LIMIT)),
            seq: 0,
            prev_raw_procs: HashMap::new(),
            prev_collected_at: None,
            latest_raw_procs: Vec::new(),
            activity_history: HashMap::new(),
            latest_snapshot: empty_snap,
            latest_sys_mem: sys_mem,
            latest_configured: Vec::new(),
            latest_parsed_meta: HashMap::new(),
            latest_project_hints: Vec::new(),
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
            },
            bundle_id_cache: HashMap::new(),
            last_flag_rearm_at: None,
            last_heartbeat_at: None,
            foreground_bundle_id: None,
            ui_event_connected_count: 0,
            ui_disconnected_since: None,
            foreground_state_unknown: true,
            telemetry_in_flight: false,
            broker_supervisor: None,
            broker_alive: false,
            broker_pid: None,
            latest_pool_stats: BrokerPoolStatsDto::default(),
            lazy_idle_minutes: 10,
            v2_kill_switch_active: false,
            pending_kill_switch_unwrap: false,
            opencode_sleep_guard: OpenCodeSleepGuard::new(OpenCodeSleepConfig::default()),
            opencode_sleep_in_flight: false,
            opencode_last_dry_run_note: None,
            opencode_last_sleep_freed_mb: None,
            opencode_last_dry_run_logged_key: None,
            control_tx,
            internal_tx,
            event_tx,
        }
    }

    #[tokio::test]
    async fn test_actor_subtree_kill_blocks_hard_deny_and_protected_descendant() {
        let tmp = TempDir::new().unwrap();
        let mut state = make_test_state(tmp.path());

        let mut child = StdCommand::new("/bin/sleep")
            .arg("30")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let root_pid = child.id();
        let root_id = verify_pid_identity(root_pid).unwrap().unwrap();

        let ui_session = Uuid::new_v4();
        let ui_caller = CallerKind::UiSession {
            session_id: ui_session,
            bundle_id: "dev.mcppulse.app".into(),
        };
        let ui_peer = PeerContext {
            caller: ui_caller.clone(),
            peer_pid: 4242,
            peer_exe: Some("/Applications/MCPPulse.app/Contents/MacOS/MCPPulse".into()),
            is_ui: true,
        };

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

        let mut child = StdCommand::new("/bin/sleep")
            .arg("30")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id();
        let ident = verify_pid_identity(pid).unwrap().unwrap();

        let ui_caller = CallerKind::UiSession {
            session_id: Uuid::new_v4(),
            bundle_id: "dev.mcppulse.app".into(),
        };
        let ui_peer = PeerContext {
            caller: ui_caller.clone(),
            peer_pid: 5555,
            peer_exe: Some("/Applications/MCPPulse.app/Contents/MacOS/MCPPulse".into()),
            is_ui: true,
        };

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
            let status = StdCommand::new("/usr/bin/plutil")
                .args(["-convert", "binary1"])
                .arg(&bin_plist)
                .status()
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
            },
        ));

        let manifest = state
            .db
            .get_manifest("claude_code__sup", None)
            .unwrap()
            .expect("ManifestCaptured must persist to server_manifests");
        assert_eq!(manifest.protocol_version, "2025-03-26");
        assert_eq!(manifest.config_fingerprint, "cfg-fp-1");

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
        let peer = PeerContext {
            caller: CallerKind::CliOrAgent {
                peer_pid: 123,
                peer_exe: Some("mcp-pulse".into()),
            },
            peer_pid: 123,
            peer_exe: Some("mcp-pulse".into()),
            is_ui: false,
        };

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
            peer: PeerContext {
                caller: CallerKind::UiSession {
                    session_id: Uuid::new_v4(),
                    bundle_id: "dev.mcppulse.app".into(),
                },
                peer_pid: 9999,
                peer_exe: Some("MCPPulse".into()),
                is_ui: true,
            },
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
            },
        ));
        assert_eq!(state.latest_full_dto.pending_restarts[0].server_count, 1);

        // When Cursor main PID 5100 exits (even if helper or new PID appears), cursor__beta auto-clears!
        let cleared = state.reconcile_post_wrap_restarts(&[cursor_helper]);
        assert!(cleared);
        state.rebuild_dto_snapshot();
        assert!(state.latest_full_dto.pending_restarts.is_empty());
    }
}

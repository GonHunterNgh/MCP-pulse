use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mcp_pulse_core::macos::code_sign::read_proc_start_abstime;
use mcp_pulse_core::macos::port_probe::{
    build_pre_signal_baseline_from_scan, collect_same_uid_process_tree,
    probe_process_listening_meta, scan_listening_tcp_ports, scan_port_listeners, BindExposure,
    IpFamily, ListeningPortScanResult, PartialScanReason, PortEndpoint, PreSignalBaseline,
    ProcessTreeNode, RuntimeHint, ScannedProcessMeta, SingleProcessProbeOutcome,
    VerificationCompleteness, SCAN_TIMEOUT_MS,
};
use mcp_pulse_core::macos::proc_collect::{is_pid_alive_non_zombie, read_process_pidpath};
use mcp_pulse_core::policy::denylist::CallerKind;
use mcp_pulse_core::policy::port_policy::{
    build_peer_ancestry_cache, canonicalize_owner_ids, discover_launch_agent_hints_in_dirs_bounded,
    evaluate_kill_port_plan, evaluate_owner_policy, evaluate_plan_consent_regression,
    evaluate_scan_groups, filter_default_dev_groups, ConsentedOwnerSnapshot,
    CurrentOwnerProbeState, CurrentOwnerSnapshot, EvaluatedDevPortGroup, KnownProcessIdentity,
    ManagedMcpRegistryState, PeerAncestryCache, PlanConsentVerdict, PortOwnerId, PortPolicyContext,
    ProtectionCompleteness, ProtectionTier, SupervisorTier, LAUNCH_AGENT_DISCOVERY_DEADLINE_MS,
};
use mcp_pulse_core::storage::audit_log::{AuditAction, AuditEntry, AuditLog};
use mcp_pulse_core::storage::state_db::{
    is_db_busy_or_locked, PortKillClaimOutcome, PortKillIdempotencyRow, StateDb,
    IDEMPOTENCY_TTL_SECS,
};
use mcp_pulse_ipc::errors::{ApiError, ErrorCode};
use mcp_pulse_ipc::protocol::{
    validate_port_idempotency_key, BindExposureDto, DevPortGroupDto, DevPortOwnerDto,
    DevPortSocketDto, IdempotentKillPortResult, IpFamilyDto, KillPortOutcomeDto, KillPortPlanDto,
    KillPortResponse, ListDevPortsResponse, OwnerKillOutcomeDto, OwnerSignalResultDto,
    PartialScanReasonDto, PortEndpointDto, PortOwnerRef, PrepareKillPortResponse,
    ProtectionCompletenessDto, ProtectionTierDto, ResponseEnvelope, RuntimeHintDto,
    SupervisorTierDto, VerificationCompletenessDto, VerifiedPortOwnerDto,
    VERIFICATION_SCOPE_SAME_UID,
};
use sha2::{Digest, Sha256};
use tokio::sync::{broadcast, mpsc, oneshot, Notify, Semaphore};
use uuid::Uuid;

use crate::actor::{ActorReply, InternalMsg, PeerContext};

pub const SCAN_CACHE_TTL_SECS: u64 = 3;
pub const SNAPSHOT_TTL_SECS: u64 = 60;
pub const PLAN_INITIAL_TTL_SECS: u64 = 30;
pub const PLAN_MAX_LIFETIME_SECS: u64 = 60;
pub const PLAN_RESTORE_MIN_EXTEND_SECS: u64 = 15;
pub const PLAN_MAX_RESTORES: u8 = 2;
pub const MAX_TARGET_OWNERS_PER_PLAN: usize = 32;
pub const MAX_PENDING_SCAN_WAITERS: usize = 4;

pub const UI_SNAPSHOT_POOL_CAP: usize = 16;
pub const UI_PLAN_POOL_CAP: usize = 16;
pub const UI_KILL_ATTEMPTS_PER_60S: usize = 20;

pub const CLI_SNAPSHOT_CAP_PER_EXE: usize = 8;
pub const CLI_PLAN_CAP_PER_EXE: usize = 8;
pub const CLI_GLOBAL_SNAPSHOT_CAP: usize = 48;
pub const CLI_GLOBAL_PLAN_CAP: usize = 48;
pub const CLI_REFRESH_PER_60S: usize = 15;
pub const CLI_PREPARE_PER_60S: usize = 20;
pub const CLI_KILL_ATTEMPTS_PER_60S: usize = 10;

pub const RATE_WINDOW: Duration = Duration::from_secs(60);
pub const SIGTERM_GRACE_DURATION: Duration = Duration::from_secs(3);
pub const STEP11_SETTLE_RESCAN1_DELAY: Duration = Duration::from_millis(400);
pub const STEP11_SETTLE_RESCAN2_DELAY: Duration = Duration::from_millis(900);
pub const STEP11_TOTAL_SETTLE_BUDGET: Duration = Duration::from_millis(1500);
pub const LAUNCH_AGENT_CACHE_TTL: Duration = Duration::from_secs(30);
pub const LAUNCH_AGENT_WAIT_TIMEOUT_MS: u64 = 1000;
pub const MAX_LIST_DEV_PORTS_PAYLOAD_BYTES: usize = 768 * 1024;
pub const MAX_DEV_PORT_DISPLAY_STR_CHARS: usize = 160;

/// Optional deterministic fault-injection hooks for `v2_4_ports_tests` (disabled in production).
#[doc(hidden)]
#[derive(Default)]
pub struct PortKillTestHooks {
    pub force_scan_sleep_ms: AtomicU64,
    pub force_baseline_timeout: AtomicBool,
    pub force_step8b_busy: AtomicBool,
    pub force_pre_sigkill_unknown: AtomicBool,
    pub force_fd_truncated: AtomicBool,
    pub force_launch_agent_timeout: AtomicBool,
    pub force_eperm_pid: AtomicU32,
    pub force_post_signal_db_commit_fail: AtomicBool,
    pub force_business_abort_db_commit_fail: AtomicBool,
    pub force_audit_fail: AtomicBool,
    pub force_post_kill_partial: AtomicBool,
    pub force_managed_registry_stale: AtomicBool,
    pub force_collateral_unknown: AtomicBool,
    pub allow_in_process_self_descendant: AtomicBool,
    pub on_before_baseline: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    pub on_after_baseline_before_revalidate: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    pub on_before_sigterm_dispatch: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    pub on_launch_agent_discover: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    pub on_after_terminal_commit_before_disarm: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    pub on_before_disarm_after_business_abort: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    pub on_between_step6_and_step7: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

impl std::fmt::Debug for PortKillTestHooks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PortKillTestHooks").finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum PeerQuotaKey {
    UiSession(Uuid),
    CliExe {
        uid: u32,
        exe_dev: u64,
        exe_ino: u64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum RateBucket {
    ListRefresh,
    PrepareKill,
    KillAttempt,
}

#[derive(Debug, Clone)]
pub(crate) struct DerivedPeerAuth {
    pub quota_key: PeerQuotaKey,
    pub caller_identity: String,
    pub is_ui: bool,
    pub caller_exe_label: String,
}

struct StoredSnapshot {
    owner: PeerQuotaKey,
    created_at: Instant,
    expires_at: Instant,
    scanned_at_unix_ms: u64,
    raw_scan: Arc<ListeningPortScanResult>,
}

struct StoredPlan {
    owner: PeerQuotaKey,
    bound_key_hash: String,
    payload_sha256: String,
    confirm_nonce_hash: Option<String>,
    port: u16,
    immediate_kill: bool,
    target_rss_mb: u64,
    per_owner_consent: BTreeMap<(u32, u64), ConsentedOwnerSnapshot>,
    exe_basename_by_owner: BTreeMap<(u32, u64), String>,
    created_at: Instant,
    expires_at: Instant,
    max_lifetime_at: Instant,
    restore_count: u8,
    bad_nonce_strikes: u8,
    reserved_by: Option<Uuid>,
}

struct CachedScan {
    scanned_at: Instant,
    scanned_at_unix_ms: u64,
    raw_scan: Arc<ListeningPortScanResult>,
}

struct InFlightListScan {
    gen_id: u64,
    started: bool,
    tx: broadcast::Sender<Arc<ScanOutcome>>,
}

#[derive(Default)]
struct ScanSchedulerState {
    pending_waiters: usize,
    /// Shared raw `scan_listening_tcp_ports()` cache across both `include_all: false` and `true`
    /// (filtering happens downstream in `finish_list_dev_ports`).
    cache: Option<CachedScan>,
    generation: u64,
    in_flight: Option<InFlightListScan>,
}

struct ScanOutcome {
    scanned_at_unix_ms: u64,
    raw_scan: Arc<ListeningPortScanResult>,
}

#[derive(Clone)]
pub struct ScanCoordinator {
    scan_semaphore: Arc<Semaphore>,
    priority_pending: Arc<AtomicUsize>,
    priority_done_notify: Arc<Notify>,
    state: Arc<tokio::sync::Mutex<ScanSchedulerState>>,
}

impl Default for ScanCoordinator {
    fn default() -> Self {
        Self::new()
    }
}

impl ScanCoordinator {
    pub fn new() -> Self {
        Self {
            scan_semaphore: Arc::new(Semaphore::new(1)),
            priority_pending: Arc::new(AtomicUsize::new(0)),
            priority_done_notify: Arc::new(Notify::new()),
            state: Arc::new(tokio::sync::Mutex::new(ScanSchedulerState::default())),
        }
    }

    pub async fn request_list_scan(
        &self,
        _include_all: bool,
        refresh: bool,
        hooks: Option<Arc<PortKillTestHooks>>,
    ) -> Result<(u64, Arc<ListeningPortScanResult>), Box<ApiError>> {
        let mut rx_opt = None;
        let mut spawn_gen: Option<(u64, broadcast::Sender<Arc<ScanOutcome>>)> = None;

        {
            let mut st = self.state.lock().await;
            let ttl = Duration::from_secs(SCAN_CACHE_TTL_SECS);
            if st
                .cache
                .as_ref()
                .is_some_and(|v| v.scanned_at.elapsed() >= ttl)
            {
                st.cache = None;
            }

            if !refresh {
                if let Some(ref cached) = st.cache {
                    return Ok((cached.scanned_at_unix_ms, Arc::clone(&cached.raw_scan)));
                }
            }

            if st.pending_waiters >= MAX_PENDING_SCAN_WAITERS {
                return Err(Box::new(ApiError::new(
                    ErrorCode::ErrPortRateLimited,
                    "dev ports scan queue is full (max 4 pending requests)",
                )));
            }

            let can_coalesce = st
                .in_flight
                .as_ref()
                .is_some_and(|inf| !refresh || !inf.started);
            if can_coalesce {
                if let Some(ref inf) = st.in_flight {
                    rx_opt = Some(inf.tx.subscribe());
                    st.pending_waiters += 1;
                }
            } else {
                let next_gen = st.generation.saturating_add(1);
                st.generation = next_gen;
                let (tx, rx) = broadcast::channel(16);
                st.in_flight = Some(InFlightListScan {
                    gen_id: next_gen,
                    started: false,
                    tx: tx.clone(),
                });
                st.pending_waiters += 1;
                rx_opt = Some(rx);
                spawn_gen = Some((next_gen, tx));
            }
        }

        let _waiter_guard = WaiterCountGuard {
            state: Arc::clone(&self.state),
        };

        if let Some((gen_id, tx)) = spawn_gen {
            let coord = self.clone();
            let hooks_clone = hooks.clone();
            tokio::spawn(async move {
                coord.run_list_scan_worker(gen_id, tx, hooks_clone).await;
            });
        }

        let mut rx = rx_opt.expect("list scan rx initialized");
        let timeout_dur = Duration::from_millis(SCAN_TIMEOUT_MS);
        match tokio::time::timeout(timeout_dur, rx.recv()).await {
            Ok(Ok(outcome)) => Ok((outcome.scanned_at_unix_ms, Arc::clone(&outcome.raw_scan))),
            _ => Ok((now_unix_ms(), Arc::new(synthetic_timeout_scan_result()))),
        }
    }

    async fn run_list_scan_worker(
        &self,
        gen_id: u64,
        tx: broadcast::Sender<Arc<ScanOutcome>>,
        hooks: Option<Arc<PortKillTestHooks>>,
    ) {
        let wait_deadline = Instant::now() + Duration::from_millis(SCAN_TIMEOUT_MS);
        let permit = loop {
            if self.priority_pending.load(Ordering::Acquire) > 0 {
                let rem = wait_deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    self.finish_list_scan_timeout(gen_id, &tx).await;
                    return;
                }
                let _ = tokio::time::timeout(rem, self.priority_done_notify.notified()).await;
                continue;
            }

            let rem = wait_deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                self.finish_list_scan_timeout(gen_id, &tx).await;
                return;
            }
            match tokio::time::timeout(rem, self.scan_semaphore.clone().acquire_owned()).await {
                Ok(Ok(p)) => {
                    if self.priority_pending.load(Ordering::Acquire) > 0 {
                        drop(p);
                        self.priority_done_notify.notify_one();
                        continue;
                    }
                    break p;
                }
                _ => {
                    self.finish_list_scan_timeout(gen_id, &tx).await;
                    return;
                }
            }
        };

        {
            let mut st = self.state.lock().await;
            if let Some(ref mut inf) = st.in_flight {
                if inf.gen_id == gen_id {
                    inf.started = true;
                }
            }
        }

        let scan_deadline = Instant::now() + Duration::from_millis(SCAN_TIMEOUT_MS);
        let test_sleep_ms = hooks
            .as_ref()
            .map(|h| h.force_scan_sleep_ms.load(Ordering::Relaxed))
            .unwrap_or(0);

        // Hold `permit` INSIDE `spawn_blocking` until the blocking scan actually finishes.
        let blocking_res = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            if test_sleep_ms > 0 {
                std::thread::sleep(Duration::from_millis(test_sleep_ms));
            }
            scan_listening_tcp_ports(scan_deadline)
        })
        .await;

        let (scan_ok, raw_scan) = match blocking_res {
            Ok(Ok(res)) => (true, res),
            Ok(Err(mcp_pulse_core::CoreError::Io(err)))
                if err.raw_os_error() == Some(libc::EPERM) =>
            {
                (false, synthetic_eperm_scan_result())
            }
            Ok(Err(_)) | Err(_) => (false, synthetic_timeout_scan_result()),
        };
        let scanned_at_unix_ms = now_unix_ms();
        let outcome = Arc::new(ScanOutcome {
            scanned_at_unix_ms,
            raw_scan: Arc::new(raw_scan),
        });

        {
            let mut st = self.state.lock().await;
            let should_cache = scan_ok
                && !outcome
                    .raw_scan
                    .partial_reasons
                    .contains(&PartialScanReason::ScanTimeout);
            if should_cache {
                st.cache = Some(CachedScan {
                    scanned_at: Instant::now(),
                    scanned_at_unix_ms,
                    raw_scan: Arc::clone(&outcome.raw_scan),
                });
            }
            if st
                .in_flight
                .as_ref()
                .is_some_and(|inf| inf.gen_id == gen_id)
            {
                st.in_flight = None;
            }
        }
        let _ = tx.send(outcome);
    }

    async fn finish_list_scan_timeout(
        &self,
        gen_id: u64,
        tx: &broadcast::Sender<Arc<ScanOutcome>>,
    ) {
        {
            let mut st = self.state.lock().await;
            if st
                .in_flight
                .as_ref()
                .is_some_and(|inf| inf.gen_id == gen_id)
            {
                st.in_flight = None;
            }
        }
        let _ = tx.send(Arc::new(ScanOutcome {
            scanned_at_unix_ms: now_unix_ms(),
            raw_scan: Arc::new(synthetic_timeout_scan_result()),
        }));
    }

    pub async fn run_priority_port_scan(
        &self,
        port: u16,
        timeout: Duration,
        force_timeout: bool,
    ) -> Result<ListeningPortScanResult, Box<ApiError>> {
        if force_timeout {
            return Err(Box::new(ApiError::new(
                ErrorCode::ErrPortBusyRetryable,
                "priority port scan timed out (injected)",
            )));
        }

        let _prio_guard = PriorityWaiterGuard::enter(
            Arc::clone(&self.priority_pending),
            Arc::clone(&self.priority_done_notify),
        );

        let Ok(Ok(permit)) =
            tokio::time::timeout(timeout, self.scan_semaphore.clone().acquire_owned()).await
        else {
            return Err(Box::new(ApiError::new(
                ErrorCode::ErrPortBusyRetryable,
                "scan worker busy during priority port scan",
            )));
        };

        let deadline = Instant::now() + timeout;
        let join = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            scan_port_listeners(port, deadline)
        });

        match tokio::time::timeout(timeout, join).await {
            Ok(Ok(Ok(scan))) => {
                if scan
                    .partial_reasons
                    .contains(&PartialScanReason::ScanTimeout)
                {
                    Err(Box::new(ApiError::new(
                        ErrorCode::ErrPortBusyRetryable,
                        "priority port scan timed out",
                    )))
                } else {
                    Ok(scan)
                }
            }
            _ => Err(Box::new(ApiError::new(
                ErrorCode::ErrPortBusyRetryable,
                "priority port scan did not complete before timeout",
            ))),
        }
    }
}

struct WaiterCountGuard {
    state: Arc<tokio::sync::Mutex<ScanSchedulerState>>,
}

impl Drop for WaiterCountGuard {
    fn drop(&mut self) {
        if let Ok(mut st) = self.state.try_lock() {
            st.pending_waiters = st.pending_waiters.saturating_sub(1);
        } else {
            let state = Arc::clone(&self.state);
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    let mut st = state.lock().await;
                    st.pending_waiters = st.pending_waiters.saturating_sub(1);
                });
            }
        }
    }
}

struct PriorityWaiterGuard {
    pending: Arc<AtomicUsize>,
    notify: Arc<Notify>,
}

impl PriorityWaiterGuard {
    fn enter(pending: Arc<AtomicUsize>, notify: Arc<Notify>) -> Self {
        pending.fetch_add(1, Ordering::SeqCst);
        Self { pending, notify }
    }
}

impl Drop for PriorityWaiterGuard {
    fn drop(&mut self) {
        self.pending.fetch_sub(1, Ordering::SeqCst);
        self.notify.notify_waiters();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardDropOutcome {
    Disarmed,
    PreSignalRollback { rows_affected: usize },
    PostSignalExpire { rows_affected: usize },
    DbUnavailable,
}

/// RAII DB-CAS guard armed BEFORE Step 6 DB `in_progress` claim.
/// - Disarmed once after Step 12 terminal DB commit (or clean pre-signal rollback).
/// - On panic/drop before disarm, executes bounded-timeout (`500 ms`) DB CAS:
///   - `rows_affected == 0` -> strict no-op (never clobbers `completed` or restores burned tokens).
///   - `!signals_dispatched && rows_affected == 1` -> deletes `in_progress` row so actor can compare-and-restore plan.
///   - `signals_dispatched && rows_affected == 1` -> marks `expired_in_progress` (`ERR_TX_RECONCILE_REQUIRED`).
struct PortKillExecutionGuard {
    db_path: PathBuf,
    key: String,
    execution_id: Uuid,
    signals_dispatched: Arc<AtomicBool>,
    disarmed: Arc<AtomicBool>,
    outcome_slot: Arc<Mutex<Option<GuardDropOutcome>>>,
}

impl PortKillExecutionGuard {
    fn new(
        db_path: PathBuf,
        key: String,
        execution_id: Uuid,
        signals_dispatched: Arc<AtomicBool>,
    ) -> Self {
        Self {
            db_path,
            key,
            execution_id,
            signals_dispatched,
            disarmed: Arc::new(AtomicBool::new(false)),
            outcome_slot: Arc::new(Mutex::new(None)),
        }
    }

    fn disarm(&self) {
        if !self.disarmed.swap(true, Ordering::SeqCst) {
            if let Ok(mut slot) = self.outcome_slot.lock() {
                *slot = Some(GuardDropOutcome::Disarmed);
            }
        }
    }

    fn outcome_handle(&self) -> Arc<Mutex<Option<GuardDropOutcome>>> {
        Arc::clone(&self.outcome_slot)
    }
}

impl Drop for PortKillExecutionGuard {
    fn drop(&mut self) {
        if self.disarmed.load(Ordering::Acquire) {
            return;
        }
        let dispatched = self.signals_dispatched.load(Ordering::SeqCst);
        let exec_id_str = self.execution_id.to_string();
        let outcome = match StateDb::open(&self.db_path) {
            Ok(db) => {
                if dispatched {
                    match db.expire_port_kill_in_progress_cas(&self.key, &exec_id_str) {
                        Ok(rows) => GuardDropOutcome::PostSignalExpire {
                            rows_affected: rows,
                        },
                        Err(e) => {
                            tracing::error!(error = %e, key = %self.key, "PortKillExecutionGuard post-signal DB CAS failed");
                            GuardDropOutcome::DbUnavailable
                        }
                    }
                } else {
                    match db.rollback_port_kill_in_progress_cas(&self.key, &exec_id_str) {
                        Ok(rows) => GuardDropOutcome::PreSignalRollback {
                            rows_affected: rows,
                        },
                        Err(e) => {
                            tracing::error!(error = %e, key = %self.key, "PortKillExecutionGuard pre-signal DB CAS failed");
                            GuardDropOutcome::DbUnavailable
                        }
                    }
                }
            }
            Err(e) => {
                tracing::error!(error = %e, key = %self.key, "PortKillExecutionGuard failed to open StateDb");
                GuardDropOutcome::DbUnavailable
            }
        };
        if let Ok(mut slot) = self.outcome_slot.lock() {
            *slot = Some(outcome);
        }
    }
}

struct OuterTaskPanicFallback {
    execution_id: Uuid,
    key: String,
    completed: bool,
    internal_tx: mpsc::UnboundedSender<InternalMsg>,
    reply_tx: Option<oneshot::Sender<ActorReply>>,
    request_id: Uuid,
    guard_outcome: Arc<Mutex<Option<GuardDropOutcome>>>,
}

impl Drop for OuterTaskPanicFallback {
    fn drop(&mut self) {
        if self.completed {
            return;
        }
        let guard_outcome = self
            .guard_outcome
            .lock()
            .ok()
            .and_then(|g| *g)
            .unwrap_or(GuardDropOutcome::DbUnavailable);
        let _ = self.internal_tx.send(InternalMsg::PortKillWorkerFinished {
            execution_id: self.execution_id,
            key: std::mem::take(&mut self.key),
            outcome: PortKillWorkerOutcome::Panicked { guard_outcome },
            reply_tx: self.reply_tx.take(),
            request_id: self.request_id,
        });
    }
}

pub enum PortKillWorkerOutcome {
    TransientBusyRollback {
        rows_affected: usize,
        error: ApiError,
    },
    BusinessAbort {
        error: ApiError,
        consume_plan: bool,
    },
    Completed {
        response: KillPortResponse,
    },
    Panicked {
        guard_outcome: GuardDropOutcome,
    },
}

pub type LaunchAgentHints = (BTreeSet<String>, BTreeSet<String>);

#[derive(Default)]
struct InFlightLaunchAgentRefresh {
    done: AtomicBool,
    result: Mutex<Option<Result<LaunchAgentHints, String>>>,
    condvar: Condvar,
    notify: Notify,
}

#[derive(Default)]
struct LaunchAgentCacheState {
    entry: Option<(Instant, LaunchAgentHints)>,
    in_flight: Option<Arc<InFlightLaunchAgentRefresh>>,
}

struct LaunchAgentLeaderGuard<'a> {
    cache: &'a LaunchAgentCache,
    flight: Arc<InFlightLaunchAgentRefresh>,
    finished: bool,
}

impl Drop for LaunchAgentLeaderGuard<'_> {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        self.cache.finish_leader(
            &self.flight,
            Err("LaunchAgent policy discovery aborted".to_string()),
        );
    }
}

pub struct LaunchAgentCache {
    home: PathBuf,
    dirs_override: Option<Vec<PathBuf>>,
    state: Mutex<LaunchAgentCacheState>,
    refresh_count: AtomicUsize,
    test_hooks: Option<Arc<PortKillTestHooks>>,
}

impl LaunchAgentCache {
    pub fn new(home: PathBuf) -> Self {
        Self::with_hooks(home, None)
    }

    pub fn with_hooks(home: PathBuf, test_hooks: Option<Arc<PortKillTestHooks>>) -> Self {
        Self {
            home,
            dirs_override: None,
            state: Mutex::new(LaunchAgentCacheState::default()),
            refresh_count: AtomicUsize::new(0),
            test_hooks,
        }
    }

    #[doc(hidden)]
    pub fn with_dirs_and_hooks(
        dirs: Vec<PathBuf>,
        test_hooks: Option<Arc<PortKillTestHooks>>,
    ) -> Self {
        Self {
            home: PathBuf::new(),
            dirs_override: Some(dirs),
            state: Mutex::new(LaunchAgentCacheState::default()),
            refresh_count: AtomicUsize::new(0),
            test_hooks,
        }
    }

    #[doc(hidden)]
    pub fn refresh_count(&self) -> usize {
        self.refresh_count.load(Ordering::SeqCst)
    }

    fn execute_discovery(&self) -> Result<LaunchAgentHints, String> {
        self.refresh_count.fetch_add(1, Ordering::SeqCst);
        if let Some(ref h) = self.test_hooks {
            let cb = h.on_launch_agent_discover.lock().unwrap().clone();
            if let Some(cb) = cb {
                cb();
            }
            if h.force_launch_agent_timeout.load(Ordering::Relaxed) {
                return Err("LaunchAgent policy discovery timed out (injected)".to_string());
            }
        }
        let deadline = Duration::from_millis(LAUNCH_AGENT_DISCOVERY_DEADLINE_MS);
        if let Some(ref dirs) = self.dirs_override {
            let refs: Vec<&std::path::Path> = dirs.iter().map(PathBuf::as_path).collect();
            return discover_launch_agent_hints_in_dirs_bounded(&refs, deadline);
        }
        let user_la = self.home.join("Library/LaunchAgents");
        let sys_la = PathBuf::from("/Library/LaunchAgents");
        if self.home.as_os_str().is_empty() {
            discover_launch_agent_hints_in_dirs_bounded(&[sys_la.as_path()], deadline)
        } else {
            discover_launch_agent_hints_in_dirs_bounded(
                &[user_la.as_path(), sys_la.as_path()],
                deadline,
            )
        }
    }

    #[allow(clippy::type_complexity)]
    fn try_cached_or_join(
        &self,
    ) -> Result<Result<LaunchAgentHints, (Arc<InFlightLaunchAgentRefresh>, bool)>, Box<ApiError>>
    {
        if self
            .test_hooks
            .as_ref()
            .is_some_and(|h| h.force_launch_agent_timeout.load(Ordering::Relaxed))
        {
            return Err(Box::new(ApiError::new(
                ErrorCode::ErrPortBusyRetryable,
                "LaunchAgent policy discovery timed out; retry",
            )));
        }
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((fetched_at, ref hints)) = guard.entry {
            if fetched_at.elapsed() < LAUNCH_AGENT_CACHE_TTL {
                return Ok(Ok(hints.clone()));
            }
        }
        if let Some(ref flight) = guard.in_flight {
            return Ok(Err((Arc::clone(flight), false)));
        }
        let flight = Arc::new(InFlightLaunchAgentRefresh::default());
        guard.in_flight = Some(Arc::clone(&flight));
        Ok(Err((flight, true)))
    }

    fn finish_leader(
        &self,
        flight: &Arc<InFlightLaunchAgentRefresh>,
        res: Result<LaunchAgentHints, String>,
    ) {
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Ok(ref hints) = res {
                st.entry = Some((Instant::now(), hints.clone()));
            }
            if st
                .in_flight
                .as_ref()
                .is_some_and(|f| Arc::ptr_eq(f, flight))
            {
                st.in_flight = None;
            }
        }
        {
            let mut rguard = flight.result.lock().unwrap_or_else(|e| e.into_inner());
            *rguard = Some(res);
        }
        flight.done.store(true, Ordering::Release);
        flight.condvar.notify_all();
        flight.notify.notify_waiters();
    }

    fn run_leader_blocking(&self, flight: &Arc<InFlightLaunchAgentRefresh>) {
        let mut leader_guard = LaunchAgentLeaderGuard {
            cache: self,
            flight: Arc::clone(flight),
            finished: false,
        };
        let res = self.execute_discovery();
        leader_guard.finished = true;
        self.finish_leader(flight, res);
    }

    fn map_flight_result(
        flight: &InFlightLaunchAgentRefresh,
    ) -> Result<LaunchAgentHints, Box<ApiError>> {
        let guard = flight.result.lock().unwrap_or_else(|e| e.into_inner());
        match guard.as_ref() {
            Some(Ok(hints)) => Ok(hints.clone()),
            _ => Err(Box::new(ApiError::new(
                ErrorCode::ErrPortBusyRetryable,
                "LaunchAgent policy discovery timed out; retry",
            ))),
        }
    }

    pub fn get_or_refresh(&self) -> Result<LaunchAgentHints, Box<ApiError>> {
        let (flight, is_leader) = match self.try_cached_or_join()? {
            Ok(hints) => return Ok(hints),
            Err(pair) => pair,
        };
        if is_leader {
            self.run_leader_blocking(&flight);
            return Self::map_flight_result(&flight);
        }
        let deadline = Instant::now() + Duration::from_millis(LAUNCH_AGENT_WAIT_TIMEOUT_MS);
        let mut res_guard = flight.result.lock().unwrap_or_else(|e| e.into_inner());
        while res_guard.is_none() {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err(Box::new(ApiError::new(
                    ErrorCode::ErrPortBusyRetryable,
                    "LaunchAgent policy discovery timed out; retry",
                )));
            }
            let (g, wait_res) = flight
                .condvar
                .wait_timeout(res_guard, rem)
                .unwrap_or_else(|e| e.into_inner());
            res_guard = g;
            if wait_res.timed_out() && res_guard.is_none() {
                return Err(Box::new(ApiError::new(
                    ErrorCode::ErrPortBusyRetryable,
                    "LaunchAgent policy discovery timed out; retry",
                )));
            }
        }
        match res_guard.as_ref() {
            Some(Ok(hints)) => Ok(hints.clone()),
            _ => Err(Box::new(ApiError::new(
                ErrorCode::ErrPortBusyRetryable,
                "LaunchAgent policy discovery timed out; retry",
            ))),
        }
    }

    pub async fn get_or_refresh_async(self: &Arc<Self>) -> Result<LaunchAgentHints, Box<ApiError>> {
        let (flight, is_leader) = match self.try_cached_or_join()? {
            Ok(hints) => return Ok(hints),
            Err(pair) => pair,
        };
        if is_leader {
            let cache = Arc::clone(self);
            let fl = Arc::clone(&flight);
            tokio::task::spawn_blocking(move || {
                cache.run_leader_blocking(&fl);
            });
        }
        let deadline = Instant::now() + Duration::from_millis(LAUNCH_AGENT_WAIT_TIMEOUT_MS);
        loop {
            let notified = flight.notify.notified();
            if flight.done.load(Ordering::Acquire) {
                break;
            }
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err(Box::new(ApiError::new(
                    ErrorCode::ErrPortBusyRetryable,
                    "LaunchAgent policy discovery timed out; retry",
                )));
            }
            if tokio::time::timeout(rem, notified).await.is_err() {
                if flight.done.load(Ordering::Acquire) {
                    break;
                }
                return Err(Box::new(ApiError::new(
                    ErrorCode::ErrPortBusyRetryable,
                    "LaunchAgent policy discovery timed out; retry",
                )));
            }
        }
        Self::map_flight_result(&flight)
    }
}

#[derive(Debug, Clone)]
pub struct LivePortPolicyState {
    pub protected_apps: Vec<String>,
    pub managed_mcp_roots: BTreeSet<(u32, u64)>,
    pub managed_registry_state: ManagedMcpRegistryState,
    pub broker_pid: Option<u32>,
    pub connected_ui_peers: Vec<(u32, u64)>,
    pub policy_generation: u64,
}

impl Default for LivePortPolicyState {
    fn default() -> Self {
        Self {
            protected_apps: Vec::new(),
            managed_mcp_roots: BTreeSet::new(),
            managed_registry_state: ManagedMcpRegistryState::Verified,
            broker_pid: None,
            connected_ui_peers: Vec::new(),
            policy_generation: 0,
        }
    }
}

pub struct PortsManager {
    pub scan_coordinator: ScanCoordinator,
    ui_snapshots: HashMap<String, StoredSnapshot>,
    cli_snapshots: HashMap<String, StoredSnapshot>,
    ui_plans: HashMap<String, StoredPlan>,
    cli_plans: HashMap<String, StoredPlan>,
    rate_limits: HashMap<(PeerQuotaKey, RateBucket), VecDeque<Instant>>,
    pub active_port_kills: HashMap<String, Uuid>,
    pub active_port_kill_owners: HashMap<(u32, u64), Uuid>,
    pub live_policy_state: Arc<RwLock<LivePortPolicyState>>,
    pub launch_agent_cache: Arc<LaunchAgentCache>,
    pub test_hooks: Option<Arc<PortKillTestHooks>>,
}

impl Default for PortsManager {
    fn default() -> Self {
        Self::new(None)
    }
}

impl PortsManager {
    pub fn new(test_hooks: Option<Arc<PortKillTestHooks>>) -> Self {
        Self::with_home_and_live_state(
            PathBuf::new(),
            Arc::new(RwLock::new(LivePortPolicyState::default())),
            test_hooks,
        )
    }

    pub fn with_home_and_live_state(
        home: PathBuf,
        live_policy_state: Arc<RwLock<LivePortPolicyState>>,
        test_hooks: Option<Arc<PortKillTestHooks>>,
    ) -> Self {
        Self {
            scan_coordinator: ScanCoordinator::new(),
            ui_snapshots: HashMap::new(),
            cli_snapshots: HashMap::new(),
            ui_plans: HashMap::new(),
            cli_plans: HashMap::new(),
            rate_limits: HashMap::new(),
            active_port_kills: HashMap::new(),
            active_port_kill_owners: HashMap::new(),
            live_policy_state,
            launch_agent_cache: Arc::new(LaunchAgentCache::with_hooks(home, test_hooks.clone())),
            test_hooks,
        }
    }

    pub fn is_port_kill_key_active(&self, key: &str) -> bool {
        self.active_port_kills.contains_key(key)
    }

    fn sweep_expired(&mut self, now: Instant) {
        self.ui_snapshots.retain(|_, s| s.expires_at > now);
        self.cli_snapshots.retain(|_, s| s.expires_at > now);
        // Pinned plans (`reserved_by.is_some()`) are exempt from expiry sweep.
        self.ui_plans
            .retain(|_, p| p.reserved_by.is_some() || p.expires_at > now);
        self.cli_plans
            .retain(|_, p| p.reserved_by.is_some() || p.expires_at > now);
        self.rate_limits.retain(|_, q| {
            while q
                .front()
                .is_some_and(|t| now.saturating_duration_since(*t) >= RATE_WINDOW)
            {
                q.pop_front();
            }
            !q.is_empty()
        });
    }

    fn check_and_charge_rate_limit(
        &mut self,
        key: &PeerQuotaKey,
        bucket: RateBucket,
        limit: usize,
        now: Instant,
    ) -> Result<(), Box<ApiError>> {
        let q = self.rate_limits.entry((key.clone(), bucket)).or_default();
        while q
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) >= RATE_WINDOW)
        {
            q.pop_front();
        }
        if q.len() >= limit {
            return Err(Box::new(ApiError::new(
                ErrorCode::ErrPortRateLimited,
                "dev ports rate limit exceeded; retry shortly",
            )));
        }
        q.push_back(now);
        Ok(())
    }

    fn check_snapshot_quota(&self, key: &PeerQuotaKey) -> Result<(), Box<ApiError>> {
        match key {
            PeerQuotaKey::UiSession(_) => {
                let count = self
                    .ui_snapshots
                    .values()
                    .filter(|s| &s.owner == key)
                    .count();
                if count >= UI_SNAPSHOT_POOL_CAP {
                    return Err(Box::new(ApiError::new(
                        ErrorCode::ErrPortRateLimited,
                        "UI snapshot pool full (max 16 live snapshots)",
                    )));
                }
            }
            PeerQuotaKey::CliExe { .. } => {
                if self.cli_snapshots.len() >= CLI_GLOBAL_SNAPSHOT_CAP {
                    return Err(Box::new(ApiError::new(
                        ErrorCode::ErrPortRateLimited,
                        "CLI global snapshot pool full (max 48 live snapshots)",
                    )));
                }
                let count = self
                    .cli_snapshots
                    .values()
                    .filter(|s| &s.owner == key)
                    .count();
                if count >= CLI_SNAPSHOT_CAP_PER_EXE {
                    return Err(Box::new(ApiError::new(
                        ErrorCode::ErrPortRateLimited,
                        "CLI executable snapshot quota full (max 8 live snapshots)",
                    )));
                }
            }
        }
        Ok(())
    }

    fn check_plan_quota(&self, key: &PeerQuotaKey) -> Result<(), Box<ApiError>> {
        match key {
            PeerQuotaKey::UiSession(_) => {
                let count = self.ui_plans.values().filter(|p| &p.owner == key).count();
                if count >= UI_PLAN_POOL_CAP {
                    return Err(Box::new(ApiError::new(
                        ErrorCode::ErrPortRateLimited,
                        "UI kill-plan pool full (max 16 live plans)",
                    )));
                }
            }
            PeerQuotaKey::CliExe { .. } => {
                if self.cli_plans.len() >= CLI_GLOBAL_PLAN_CAP {
                    return Err(Box::new(ApiError::new(
                        ErrorCode::ErrPortRateLimited,
                        "CLI global kill-plan pool full (max 48 live plans)",
                    )));
                }
                let count = self.cli_plans.values().filter(|p| &p.owner == key).count();
                if count >= CLI_PLAN_CAP_PER_EXE {
                    return Err(Box::new(ApiError::new(
                        ErrorCode::ErrPortRateLimited,
                        "CLI executable kill-plan quota full (max 8 live plans)",
                    )));
                }
            }
        }
        Ok(())
    }

    pub(crate) fn derive_peer_auth(peer: &PeerContext) -> Result<DerivedPeerAuth, Box<ApiError>> {
        if peer.negotiated_minor < 4 {
            return Err(Box::new(ApiError::new(
                ErrorCode::ErrUnsupportedCommand,
                "Dev Ports requires negotiated IPC protocol v2.4+",
            )));
        }

        let self_euid = unsafe { libc::geteuid() };
        if peer.peer_uid != self_euid || peer.peer_pid == 0 {
            return Err(Box::new(ApiError::new(
                ErrorCode::ErrForbiddenProtectedTarget,
                "unauthenticated peer rejected for Dev Ports",
            )));
        }
        if peer.peer_exe_dev == 0 && peer.peer_exe_ino == 0 {
            return Err(Box::new(ApiError::new(
                ErrorCode::ErrForbiddenProtectedTarget,
                "peer executable identity (dev/ino) could not be verified",
            )));
        }

        let exe_label = peer
            .peer_exe
            .as_deref()
            .and_then(|p| std::path::Path::new(p).file_name())
            .and_then(|s| s.to_str())
            .unwrap_or(if peer.is_ui { "MCPPulse" } else { "mcp-pulse" })
            .to_string();

        match &peer.caller {
            CallerKind::UiSession { session_id, .. } if peer.is_ui => Ok(DerivedPeerAuth {
                quota_key: PeerQuotaKey::UiSession(*session_id),
                caller_identity: format!(
                    "ui:{}:{}:{}",
                    peer.peer_uid, peer.peer_exe_dev, peer.peer_exe_ino
                ),
                is_ui: true,
                caller_exe_label: exe_label,
            }),
            CallerKind::CliOrAgent { .. } if !peer.is_ui => Ok(DerivedPeerAuth {
                quota_key: PeerQuotaKey::CliExe {
                    uid: peer.peer_uid,
                    exe_dev: peer.peer_exe_dev,
                    exe_ino: peer.peer_exe_ino,
                },
                caller_identity: format!(
                    "cli:{}:{}:{}",
                    peer.peer_uid, peer.peer_exe_dev, peer.peer_exe_ino
                ),
                is_ui: false,
                caller_exe_label: exe_label,
            }),
            _ => Err(Box::new(ApiError::new(
                ErrorCode::ErrForbiddenProtectedTarget,
                "caller class not permitted for Dev Ports",
            ))),
        }
    }

    pub fn allows_in_process_self_descendant(&self) -> bool {
        self.test_hooks
            .as_ref()
            .is_some_and(|h| h.allow_in_process_self_descendant.load(Ordering::Relaxed))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn handle_list_dev_ports(
        &mut self,
        peer: &PeerContext,
        refresh: bool,
        include_all: bool,
        policy_ctx: PortPolicyContext,
        internal_tx: mpsc::UnboundedSender<InternalMsg>,
        request_id: Uuid,
        reply_tx: Option<oneshot::Sender<ActorReply>>,
    ) {
        let auth = match Self::derive_peer_auth(peer) {
            Ok(a) => a,
            Err(e) => {
                send_err_reply(reply_tx, request_id, *e);
                return;
            }
        };

        let now = Instant::now();
        self.sweep_expired(now);

        if !auth.is_ui && refresh {
            if let Err(e) = self.check_and_charge_rate_limit(
                &auth.quota_key,
                RateBucket::ListRefresh,
                CLI_REFRESH_PER_60S,
                now,
            ) {
                send_err_reply(reply_tx, request_id, *e);
                return;
            }
        }

        if let Err(e) = self.check_snapshot_quota(&auth.quota_key) {
            send_err_reply(reply_tx, request_id, *e);
            return;
        }

        let coord = self.scan_coordinator.clone();
        let hooks = self.test_hooks.clone();
        let la_cache = Arc::clone(&self.launch_agent_cache);
        tokio::spawn(async move {
            let mut scan_res = coord.request_list_scan(include_all, refresh, hooks).await;
            let mut policy_ctx = policy_ctx;
            if scan_res.is_ok() {
                match la_cache.get_or_refresh_async().await {
                    Ok((gen_rt, conf_exes)) => {
                        policy_ctx.launch_agent_generic_runtime_exes = gen_rt;
                        policy_ctx.confirmed_launchd_service_exes = conf_exes;
                    }
                    Err(la_err) => {
                        scan_res = Err(la_err);
                    }
                }
            }
            let _ = internal_tx.send(InternalMsg::ListDevPortsCompleted {
                quota_key: auth.quota_key,
                is_ui: auth.is_ui,
                include_all,
                policy_ctx,
                scan_res,
                request_id,
                reply_tx,
            });
        });
    }

    #[allow(clippy::too_many_arguments)]
    pub fn finish_list_dev_ports(
        &mut self,
        quota_key: PeerQuotaKey,
        is_ui: bool,
        include_all: bool,
        mut policy_ctx: PortPolicyContext,
        scan_res: Result<(u64, Arc<ListeningPortScanResult>), Box<ApiError>>,
        request_id: Uuid,
        reply_tx: Option<oneshot::Sender<ActorReply>>,
    ) {
        let (scanned_at_unix_ms, raw_scan) = match scan_res {
            Ok(pair) => pair,
            Err(e) => {
                send_err_reply(reply_tx, request_id, *e);
                return;
            }
        };

        let now = Instant::now();
        self.sweep_expired(now);

        if let Err(e) = self.check_snapshot_quota(&quota_key) {
            send_err_reply(reply_tx, request_id, *e);
            return;
        }

        if self
            .test_hooks
            .as_ref()
            .is_some_and(|h| h.force_managed_registry_stale.load(Ordering::Relaxed))
        {
            policy_ctx.managed_registry_state = ManagedMcpRegistryState::StaleOrUnreadable;
        }

        let mut evaluated = evaluate_scan_groups(&raw_scan, &policy_ctx);
        if self
            .test_hooks
            .as_ref()
            .is_some_and(|h| h.force_collateral_unknown.load(Ordering::Relaxed))
        {
            for g in &mut evaluated {
                for s in &mut g.sockets {
                    for o in &mut s.owners {
                        if o.protection_completeness == ProtectionCompleteness::Complete {
                            o.protection_completeness = ProtectionCompleteness::CollateralUnknown;
                        }
                    }
                }
            }
        }
        if !include_all {
            evaluated = filter_default_dev_groups(evaluated);
        }

        let snapshot_id = mint_128bit_hex_token();
        let expires_at = now + Duration::from_secs(SNAPSHOT_TTL_SECS);
        let expires_at_unix_ms = scanned_at_unix_ms.saturating_add(SNAPSHOT_TTL_SECS * 1000);

        let stored = StoredSnapshot {
            owner: quota_key.clone(),
            created_at: now,
            expires_at,
            scanned_at_unix_ms,
            raw_scan: Arc::clone(&raw_scan),
        };
        if is_ui {
            self.ui_snapshots.insert(snapshot_id.clone(), stored);
        } else {
            self.cli_snapshots.insert(snapshot_id.clone(), stored);
        }

        let mut resp = ListDevPortsResponse {
            snapshot_id,
            scanned_at_unix_ms,
            expires_at_unix_ms,
            verification_scope: VERIFICATION_SCOPE_SAME_UID.to_string(),
            verification_completeness: map_verification_completeness(
                raw_scan.verification_completeness,
            ),
            partial_reasons: raw_scan
                .partial_reasons
                .iter()
                .copied()
                .map(map_partial_reason)
                .collect(),
            other_uid_pids_skipped: raw_scan.other_uid_pids_skipped,
            groups: evaluated.iter().map(evaluated_group_to_dto).collect(),
        };

        enforce_list_dev_ports_frame_budget(&mut resp);
        send_ok_reply(reply_tx, request_id, false, &resp);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn handle_prepare_kill_port(
        &mut self,
        db: &StateDb,
        boot_uuid: &str,
        peer: &PeerContext,
        idempotency_key: Option<&str>,
        snapshot_id: Option<&str>,
        port: u16,
        target_owners: &[PortOwnerRef],
        immediate_kill: bool,
        dry_run: bool,
        replay_probe_only: bool,
        expect_risk_digest: Option<&str>,
        policy_ctx: PortPolicyContext,
        internal_tx: mpsc::UnboundedSender<InternalMsg>,
        request_id: Uuid,
        reply_tx: Option<oneshot::Sender<ActorReply>>,
    ) {
        let auth = match Self::derive_peer_auth(peer) {
            Ok(a) => a,
            Err(e) => {
                send_err_reply(reply_tx, request_id, *e);
                return;
            }
        };

        if replay_probe_only && dry_run {
            send_err_reply(
                reply_tx,
                request_id,
                ApiError::new(
                    ErrorCode::ErrInvalidArgument,
                    "replay_probe_only and dry_run cannot both be true",
                ),
            );
            return;
        }

        if port == 0 {
            send_err_reply(
                reply_tx,
                request_id,
                ApiError::new(ErrorCode::ErrInvalidArgument, "port must be 1..=65535"),
            );
            return;
        }

        if replay_probe_only {
            let Some(key) = idempotency_key.filter(|k| validate_port_idempotency_key(k)) else {
                send_err_reply(
                    reply_tx,
                    request_id,
                    ApiError::new(
                        ErrorCode::ErrInvalidArgument,
                        "replay_probe_only requires a valid idempotency_key",
                    ),
                );
                return;
            };
            let canonical_owners = canonical_owner_set(target_owners);
            if canonical_owners.is_empty() || canonical_owners.len() > MAX_TARGET_OWNERS_PER_PLAN {
                send_err_reply(
                    reply_tx,
                    request_id,
                    ApiError::new(
                        ErrorCode::ErrInvalidArgument,
                        "target_owners must contain 1..=32 distinct owners",
                    ),
                );
                return;
            }
            let payload_sha = compute_port_kill_payload_sha256(
                auth.is_ui,
                port,
                &canonical_owners,
                immediate_kill,
            );
            match self.lookup_prepare_replay(
                db,
                boot_uuid,
                key,
                &auth.caller_identity,
                &payload_sha,
                false,
            ) {
                Ok(Some((replayed, resp))) => send_ok_reply(reply_tx, request_id, replayed, &resp),
                Ok(None) => send_ok_reply(
                    reply_tx,
                    request_id,
                    false,
                    &PrepareKillPortResponse::NotFoundProceed,
                ),
                Err(e) => send_err_reply(reply_tx, request_id, *e),
            }
            return;
        }

        if !dry_run {
            let Some(key) = idempotency_key.filter(|k| validate_port_idempotency_key(k)) else {
                send_err_reply(
                    reply_tx,
                    request_id,
                    ApiError::new(
                        ErrorCode::ErrInvalidArgument,
                        "PrepareKillPort(dry_run=false) requires a valid RequestEnvelope.idempotency_key",
                    ),
                );
                return;
            };
            let canonical_owners = canonical_owner_set(target_owners);
            if canonical_owners.is_empty() || canonical_owners.len() > MAX_TARGET_OWNERS_PER_PLAN {
                send_err_reply(
                    reply_tx,
                    request_id,
                    ApiError::new(
                        ErrorCode::ErrInvalidArgument,
                        "target_owners must contain 1..=32 distinct owners",
                    ),
                );
                return;
            }
            let payload_sha = compute_port_kill_payload_sha256(
                auth.is_ui,
                port,
                &canonical_owners,
                immediate_kill,
            );
            match self.lookup_prepare_replay(
                db,
                boot_uuid,
                key,
                &auth.caller_identity,
                &payload_sha,
                true,
            ) {
                Ok(Some((replayed, resp))) => {
                    send_ok_reply(reply_tx, request_id, replayed, &resp);
                    return;
                }
                Ok(None) => {}
                Err(e) => {
                    send_err_reply(reply_tx, request_id, *e);
                    return;
                }
            }
        }

        let now = Instant::now();
        self.sweep_expired(now);

        if dry_run && !target_owners.is_empty() {
            let set = canonical_owner_set(target_owners);
            if set.is_empty() || set.len() > MAX_TARGET_OWNERS_PER_PLAN {
                send_err_reply(
                    reply_tx,
                    request_id,
                    ApiError::new(
                        ErrorCode::ErrInvalidArgument,
                        "target_owners must contain 1..=32 distinct owners",
                    ),
                );
                return;
            }
        }

        if !auth.is_ui {
            if let Err(e) = self.check_and_charge_rate_limit(
                &auth.quota_key,
                RateBucket::PrepareKill,
                CLI_PREPARE_PER_60S,
                now,
            ) {
                send_err_reply(reply_tx, request_id, *e);
                return;
            }
        }

        // Snapshot lookup (or on-demand scan ONLY when dry_run == true && snapshot_id == None)
        let raw_scan = if let Some(sid) = snapshot_id {
            let stored = if auth.is_ui {
                self.ui_snapshots.get(sid)
            } else {
                self.cli_snapshots.get(sid)
            };
            let Some(snap) = stored else {
                send_err_reply(
                    reply_tx,
                    request_id,
                    ApiError::new(
                        ErrorCode::ErrPortSnapshotStale,
                        "snapshot_id is missing, expired, or belongs to a different caller",
                    ),
                );
                return;
            };
            if snap.owner != auth.quota_key || now >= snap.expires_at {
                send_err_reply(
                    reply_tx,
                    request_id,
                    ApiError::new(
                        ErrorCode::ErrPortSnapshotStale,
                        "snapshot_id is expired or belongs to a different caller",
                    ),
                );
                return;
            }
            let _ = snap.created_at;
            let _ = snap.scanned_at_unix_ms;
            Arc::clone(&snap.raw_scan)
        } else if dry_run {
            let coord = self.scan_coordinator.clone();
            let hooks = self.test_hooks.clone();
            let la_cache = Arc::clone(&self.launch_agent_cache);
            let target_owners_vec = target_owners.to_vec();
            let expect_digest = expect_risk_digest.map(str::to_string);
            tokio::spawn(async move {
                let mut scan_res = coord.request_list_scan(true, true, hooks).await;
                let mut policy_ctx = policy_ctx;
                if let Ok((_, ref raw_scan)) = scan_res {
                    if validate_prepare_targets(raw_scan, port, &target_owners_vec, true).is_ok() {
                        match la_cache.get_or_refresh_async().await {
                            Ok((gen_rt, conf_exes)) => {
                                policy_ctx.launch_agent_generic_runtime_exes = gen_rt;
                                policy_ctx.confirmed_launchd_service_exes = conf_exes;
                            }
                            Err(la_err) => {
                                scan_res = Err(la_err);
                            }
                        }
                    }
                }
                let _ = internal_tx.send(InternalMsg::PrepareDryRunScanCompleted {
                    quota_key: auth.quota_key,
                    is_ui: auth.is_ui,
                    port,
                    target_owners: target_owners_vec,
                    immediate_kill,
                    expect_risk_digest: expect_digest,
                    policy_ctx,
                    scan_res,
                    request_id,
                    reply_tx,
                });
            });
            return;
        } else {
            send_err_reply(
                reply_tx,
                request_id,
                ApiError::new(
                    ErrorCode::ErrPortSnapshotStale,
                    "snapshot_id is required when dry_run=false",
                ),
            );
            return;
        };

        if let Err(e) = validate_prepare_targets(&raw_scan, port, target_owners, dry_run) {
            send_err_reply(reply_tx, request_id, *e);
            return;
        }

        let la_cache = Arc::clone(&self.launch_agent_cache);
        let target_owners_vec = target_owners.to_vec();
        let idem_key_owned = idempotency_key.map(str::to_string);
        let expect_digest = expect_risk_digest.map(str::to_string);
        tokio::spawn(async move {
            let policy_ctx = match la_cache.get_or_refresh_async().await {
                Ok((gen_rt, conf_exes)) => {
                    let mut ctx = policy_ctx;
                    ctx.launch_agent_generic_runtime_exes = gen_rt;
                    ctx.confirmed_launchd_service_exes = conf_exes;
                    Ok(ctx)
                }
                Err(la_err) => Err(la_err),
            };
            let _ = internal_tx.send(InternalMsg::PrepareWithSnapshotCompleted {
                quota_key: auth.quota_key,
                is_ui: auth.is_ui,
                idempotency_key: idem_key_owned,
                raw_scan,
                port,
                target_owners: target_owners_vec,
                immediate_kill,
                dry_run,
                expect_risk_digest: expect_digest,
                policy_ctx,
                request_id,
                reply_tx,
            });
        });
    }

    #[allow(clippy::too_many_arguments)]
    pub fn finish_prepare_with_snapshot(
        &mut self,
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
    ) {
        let policy_ctx = match policy_ctx {
            Ok(ctx) => ctx,
            Err(e) => {
                send_err_reply(reply_tx, request_id, *e);
                return;
            }
        };
        let now = Instant::now();
        self.sweep_expired(now);
        match self.build_prepare_response(
            &quota_key,
            is_ui,
            idempotency_key.as_deref(),
            &raw_scan,
            port,
            &target_owners,
            immediate_kill,
            dry_run,
            expect_risk_digest.as_deref(),
            policy_ctx,
            now,
        ) {
            Ok(resp) => send_ok_reply(reply_tx, request_id, false, &resp),
            Err(e) => send_err_reply(reply_tx, request_id, *e),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn finish_prepare_dry_run_scan(
        &mut self,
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
    ) {
        let (_, raw_scan) = match scan_res {
            Ok(pair) => pair,
            Err(e) => {
                send_err_reply(reply_tx, request_id, *e);
                return;
            }
        };
        let now = Instant::now();
        self.sweep_expired(now);
        match self.build_prepare_response(
            &quota_key,
            is_ui,
            None,
            &raw_scan,
            port,
            &target_owners,
            immediate_kill,
            true,
            expect_risk_digest.as_deref(),
            policy_ctx,
            now,
        ) {
            Ok(resp) => send_ok_reply(reply_tx, request_id, false, &resp),
            Err(e) => send_err_reply(reply_tx, request_id, *e),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn build_prepare_response(
        &mut self,
        quota_key: &PeerQuotaKey,
        is_ui: bool,
        idempotency_key: Option<&str>,
        raw_scan: &ListeningPortScanResult,
        port: u16,
        target_owners: &[PortOwnerRef],
        immediate_kill: bool,
        dry_run: bool,
        expect_risk_digest: Option<&str>,
        mut policy_ctx: PortPolicyContext,
        now: Instant,
    ) -> Result<PrepareKillPortResponse, Box<ApiError>> {
        let canonical_owners = validate_prepare_targets(raw_scan, port, target_owners, dry_run)?;

        if self
            .test_hooks
            .as_ref()
            .is_some_and(|h| h.force_managed_registry_stale.load(Ordering::Relaxed))
        {
            policy_ctx.managed_registry_state = ManagedMcpRegistryState::StaleOrUnreadable;
        }

        let mut eval = evaluate_kill_port_plan(
            port,
            &canonical_owners,
            immediate_kill,
            raw_scan,
            &policy_ctx,
        )
        .map_err(|e| Box::new(ApiError::new(ErrorCode::ErrPortOwnerChanged, e.to_string())))?;

        if self
            .test_hooks
            .as_ref()
            .is_some_and(|h| h.force_collateral_unknown.load(Ordering::Relaxed))
        {
            if eval.plan.protection_completeness == ProtectionCompleteness::Complete {
                eval.plan.protection_completeness = ProtectionCompleteness::CollateralUnknown;
            }
            for vo in &mut eval.plan.verified_owners {
                if vo.protection_completeness == ProtectionCompleteness::Complete {
                    vo.protection_completeness = ProtectionCompleteness::CollateralUnknown;
                }
            }
            for snap in eval.per_owner_consent.values_mut() {
                if snap.completeness == ProtectionCompleteness::Complete {
                    snap.completeness = ProtectionCompleteness::CollateralUnknown;
                }
            }
        }

        // Validate `expect_risk_digest` BEFORE minting `plan_id` / `confirm_nonce`.
        if let Some(expected) = expect_risk_digest {
            if expected != eval.plan.risk_digest {
                return Err(Box::new(ApiError::new(
                    ErrorCode::ErrPortOwnerChanged,
                    format!(
                        "risk_digest mismatch: expected {expected}, current {}",
                        eval.plan.risk_digest
                    ),
                )));
            }
        }

        if dry_run {
            let dto = kill_port_plan_to_dto(&eval.plan, None, None, None);
            return Ok(PrepareKillPortResponse::Preview { plan: dto });
        }

        // Enforce protection & completeness rules when `dry_run == false`.
        if eval.plan.aggregate_protection == ProtectionTier::AbsoluteHardDeny
            || eval.plan.protection_completeness
                == ProtectionCompleteness::IdentityOrRegistryUnknown
        {
            return Err(Box::new(ApiError::new(
                ErrorCode::ErrPortProtected,
                "target owner or its identity/registry state is strictly protected and cannot be killed",
            )));
        }
        if !is_ui && eval.plan.aggregate_protection == ProtectionTier::ProtectedOverrideableByUi {
            return Err(Box::new(ApiError::new(
                ErrorCode::ErrPortProtected,
                "target owner is protected and can only be overridden from the MCPPulse UI",
            )));
        }
        if !is_ui && eval.plan.protection_completeness == ProtectionCompleteness::CollateralUnknown
        {
            return Err(Box::new(ApiError::new(
                ErrorCode::ErrPortPartialScan,
                "collateral listening ports could not be fully enumerated (CLI fails closed)",
            )));
        }

        self.check_plan_quota(quota_key)?;

        let key = idempotency_key.expect("validated non-empty idempotency_key when dry_run=false");
        let plan_id = mint_128bit_hex_token();
        let plan_hash = sha256_hex(&plan_id);
        let bound_key_hash = sha256_hex(key);
        let payload_sha256 =
            compute_port_kill_payload_sha256(is_ui, port, &canonical_owners, immediate_kill);
        let confirm_nonce = is_ui.then(mint_128bit_hex_token);
        let confirm_nonce_hash = confirm_nonce.as_deref().map(sha256_hex);

        let exe_basename_by_owner = eval
            .plan
            .verified_owners
            .iter()
            .map(|o| ((o.pid, o.start_abstime), o.exe_basename.clone()))
            .collect();

        let expires_at = now + Duration::from_secs(PLAN_INITIAL_TTL_SECS);
        let max_lifetime_at = now + Duration::from_secs(PLAN_MAX_LIFETIME_SECS);
        let expires_at_unix_ms = now_unix_ms().saturating_add(PLAN_INITIAL_TTL_SECS * 1000);

        let stored = StoredPlan {
            owner: quota_key.clone(),
            bound_key_hash,
            payload_sha256,
            confirm_nonce_hash,
            port,
            immediate_kill,
            target_rss_mb: eval.plan.target_rss_mb,
            per_owner_consent: eval.per_owner_consent,
            exe_basename_by_owner,
            created_at: now,
            expires_at,
            max_lifetime_at,
            restore_count: 0,
            bad_nonce_strikes: 0,
            reserved_by: None,
        };
        if is_ui {
            self.ui_plans.insert(plan_hash, stored);
        } else {
            self.cli_plans.insert(plan_hash, stored);
        }

        let dto = kill_port_plan_to_dto(
            &eval.plan,
            Some(plan_id),
            confirm_nonce,
            Some(expires_at_unix_ms),
        );
        Ok(PrepareKillPortResponse::Prepared { plan: dto })
    }

    fn lookup_prepare_replay(
        &self,
        db: &StateDb,
        boot_uuid: &str,
        key: &str,
        caller_identity: &str,
        payload_sha256: &str,
        cas_expire_stale: bool,
    ) -> Result<Option<(bool, PrepareKillPortResponse)>, Box<ApiError>> {
        let row_opt = db
            .lookup_port_kill_idempotency(key)
            .map_err(|e| Box::new(map_port_db_err(&e)))?;
        let Some(row) = row_opt else {
            return Ok(None);
        };
        let now_secs = now_epoch_secs();
        if matches!(row.status.as_str(), "completed" | "tombstoned") && now_secs > row.expires_at {
            return Ok(None);
        }

        if row.caller_identity.as_deref() != Some(caller_identity)
            || row.command_name.as_deref() != Some("kill_port")
            || row.payload_sha256.as_deref() != Some(payload_sha256)
        {
            return Err(Box::new(ApiError::new(
                ErrorCode::ErrIdempotencyConflict,
                format!("idempotency_key '{key}' is bound to a different caller or target"),
            )));
        }

        match row.status.as_str() {
            "completed" => {
                let decoded = decode_idempotent_result(row.response_json.as_deref())?;
                match decoded {
                    IdempotentKillPortResult::Ok { response } => {
                        Ok(Some((true, PrepareKillPortResponse::Replayed { response })))
                    }
                    IdempotentKillPortResult::Err { error } => Ok(Some((
                        true,
                        PrepareKillPortResponse::ReplayedError { error },
                    ))),
                }
            }
            "in_progress" => {
                if row.lease_boot_uuid.as_deref() == Some(boot_uuid)
                    && self.active_port_kills.contains_key(key)
                {
                    Err(Box::new(ApiError::new(
                        ErrorCode::ErrTxInProgress,
                        format!("kill_port for idempotency_key '{key}' is currently in progress"),
                    )))
                } else {
                    if cas_expire_stale {
                        if let Some(exec_id) = row.execution_id.as_deref() {
                            let _ = db.expire_port_kill_in_progress_cas(key, exec_id);
                        }
                    }
                    Err(Box::new(ApiError::new(
                        ErrorCode::ErrTxReconcileRequired,
                        format!(
                            "stale in-progress kill_port transaction for '{key}' requires reconciliation"
                        ),
                    )))
                }
            }
            "expired_in_progress" => Err(Box::new(ApiError::new(
                ErrorCode::ErrTxReconcileRequired,
                format!(
                    "expired in-progress kill_port transaction for '{key}' requires reconciliation"
                ),
            ))),
            "tombstoned" => Err(Box::new(ApiError::new(
                ErrorCode::ErrIdempotencyConflict,
                format!("idempotency_key '{key}' was tombstoned; supply a fresh idempotency_key"),
            ))),
            _ => Ok(None),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn handle_kill_port(
        &mut self,
        db: &StateDb,
        db_path: PathBuf,
        audit_dir: PathBuf,
        boot_uuid: &str,
        peer: &PeerContext,
        idempotency_key: Option<&str>,
        plan_id: &str,
        confirm_nonce: Option<&str>,
        policy_ctx: PortPolicyContext,
        internal_tx: mpsc::UnboundedSender<InternalMsg>,
        request_id: Uuid,
        reply_tx: Option<oneshot::Sender<ActorReply>>,
    ) {
        // Step 1: Strict peer auth + syntactic validation.
        let auth = match Self::derive_peer_auth(peer) {
            Ok(a) => a,
            Err(e) => {
                send_err_reply(reply_tx, request_id, *e);
                return;
            }
        };

        let Some(key_raw) = idempotency_key.filter(|k| !k.is_empty()) else {
            send_err_reply(
                reply_tx,
                request_id,
                ApiError::new(
                    ErrorCode::ErrMissingIdempotencyKey,
                    "idempotency_key is required for kill_port",
                ),
            );
            return;
        };
        if !validate_port_idempotency_key(key_raw) {
            send_err_reply(
                reply_tx,
                request_id,
                ApiError::new(
                    ErrorCode::ErrInvalidArgument,
                    "invalid idempotency_key format",
                ),
            );
            return;
        }
        if plan_id.trim().is_empty() {
            send_err_reply(
                reply_tx,
                request_id,
                ApiError::new(ErrorCode::ErrInvalidArgument, "plan_id must not be empty"),
            );
            return;
        }

        let plan_hash = sha256_hex(plan_id);
        let key_hash = sha256_hex(key_raw);
        let now = Instant::now();
        let now_secs = now_epoch_secs();
        self.sweep_expired(now);

        // Step 2: Replay-first lookup (`idempotency_cache`).
        let row_opt = match db.lookup_port_kill_idempotency(key_raw) {
            Ok(r) => r,
            Err(e) => {
                send_err_reply(reply_tx, request_id, map_port_db_err(&e));
                return;
            }
        };

        if let Some(row) = row_opt {
            if !(matches!(row.status.as_str(), "completed" | "tombstoned")
                && now_secs > row.expires_at)
            {
                let live_plan_opt = if auth.is_ui {
                    self.ui_plans.get(&plan_hash)
                } else {
                    self.cli_plans.get(&plan_hash)
                }
                .filter(|lp| lp.owner == auth.quota_key);

                if let Err(e) = verify_direct_kill_row_binding(
                    &row,
                    &auth.caller_identity,
                    &plan_hash,
                    &key_hash,
                    live_plan_opt,
                ) {
                    send_err_reply(reply_tx, request_id, *e);
                    return;
                }

                match row.status.as_str() {
                    "completed" => {
                        match decode_idempotent_result(row.response_json.as_deref()) {
                            Ok(IdempotentKillPortResult::Ok { response }) => {
                                send_ok_reply(reply_tx, request_id, true, &response);
                            }
                            Ok(IdempotentKillPortResult::Err { error }) => {
                                send_err_reply_replayed(reply_tx, request_id, true, error);
                            }
                            Err(e) => send_err_reply(reply_tx, request_id, *e),
                        }
                        return;
                    }
                    "in_progress" => {
                        if row.lease_boot_uuid.as_deref() == Some(boot_uuid)
                            && self.active_port_kills.contains_key(key_raw)
                        {
                            send_err_reply(
                                reply_tx,
                                request_id,
                                ApiError::new(
                                    ErrorCode::ErrTxInProgress,
                                    format!("kill_port for key '{key_raw}' is already in progress"),
                                ),
                            );
                        } else {
                            if let Some(exec_id) = row.execution_id.as_deref() {
                                let _ = db.expire_port_kill_in_progress_cas(key_raw, exec_id);
                            }
                            send_err_reply(
                                reply_tx,
                                request_id,
                                ApiError::new(
                                    ErrorCode::ErrTxReconcileRequired,
                                    format!(
                                        "stale in-progress kill_port for '{key_raw}' requires reconciliation"
                                    ),
                                ),
                            );
                        }
                        return;
                    }
                    "expired_in_progress" => {
                        send_err_reply(
                            reply_tx,
                            request_id,
                            ApiError::new(
                                ErrorCode::ErrTxReconcileRequired,
                                format!(
                                    "expired in-progress kill_port for '{key_raw}' requires reconciliation"
                                ),
                            ),
                        );
                        return;
                    }
                    "tombstoned" => {
                        send_err_reply(
                            reply_tx,
                            request_id,
                            ApiError::new(
                                ErrorCode::ErrIdempotencyConflict,
                                format!("idempotency_key '{key_raw}' was tombstoned"),
                            ),
                        );
                        return;
                    }
                    _ => {}
                }
            }
        }

        // Step 3: Charge non-replay KillPort attempt rate limit & read-only validate plan + nonce.
        let kill_limit = if auth.is_ui {
            UI_KILL_ATTEMPTS_PER_60S
        } else {
            CLI_KILL_ATTEMPTS_PER_60S
        };
        if let Err(e) = self.check_and_charge_rate_limit(
            &auth.quota_key,
            RateBucket::KillAttempt,
            kill_limit,
            now,
        ) {
            send_err_reply(reply_tx, request_id, *e);
            return;
        }

        let plan_lookup = if auth.is_ui {
            self.ui_plans.get_mut(&plan_hash)
        } else {
            self.cli_plans.get_mut(&plan_hash)
        };
        let Some(plan) = plan_lookup else {
            send_err_reply(
                reply_tx,
                request_id,
                ApiError::new(
                    ErrorCode::ErrPortSnapshotStale,
                    "kill plan_id not found or expired; re-prepare before killing",
                ),
            );
            return;
        };
        if plan.owner != auth.quota_key {
            send_err_reply(
                reply_tx,
                request_id,
                ApiError::new(
                    ErrorCode::ErrPortSnapshotStale,
                    "kill plan_id belongs to a different caller session",
                ),
            );
            return;
        }
        if plan.bound_key_hash != key_hash {
            send_err_reply(
                reply_tx,
                request_id,
                ApiError::new(
                    ErrorCode::ErrIdempotencyConflict,
                    "idempotency_key does not match key bound at PrepareKillPort",
                ),
            );
            return;
        }
        if plan.reserved_by.is_some() {
            send_err_reply(
                reply_tx,
                request_id,
                ApiError::new(
                    ErrorCode::ErrTxInProgress,
                    "kill plan is currently reserved by an active execution",
                ),
            );
            return;
        }
        if now >= plan.expires_at {
            if auth.is_ui {
                self.ui_plans.remove(&plan_hash);
            } else {
                self.cli_plans.remove(&plan_hash);
            }
            send_err_reply(
                reply_tx,
                request_id,
                ApiError::new(
                    ErrorCode::ErrPortSnapshotStale,
                    "kill plan_id expired before claim; re-prepare before killing",
                ),
            );
            return;
        }
        let _ = plan.created_at;

        // Read-only confirm_nonce validation (3 strikes invalidates plan; NO consumption yet!).
        if auth.is_ui {
            let expected_hash = plan.confirm_nonce_hash.as_deref().unwrap_or("");
            let valid_nonce = confirm_nonce
                .map(sha256_hex)
                .is_some_and(|h| constant_time_eq_bytes(h.as_bytes(), expected_hash.as_bytes()));
            if !valid_nonce {
                plan.bad_nonce_strikes = plan.bad_nonce_strikes.saturating_add(1);
                let strikes = plan.bad_nonce_strikes;
                if strikes >= 3 {
                    self.ui_plans.remove(&plan_hash);
                }
                send_err_reply(
                    reply_tx,
                    request_id,
                    ApiError::new(
                        ErrorCode::ErrForbiddenProtectedTarget,
                        if strikes >= 3 {
                            "invalid UI confirm_nonce (3 strikes; plan invalidated)"
                        } else {
                            "invalid or missing UI confirm_nonce"
                        },
                    ),
                );
                return;
            }
        } else if confirm_nonce.is_some() {
            send_err_reply(
                reply_tx,
                request_id,
                ApiError::new(
                    ErrorCode::ErrForbiddenProtectedTarget,
                    "CLI/Agent callers cannot submit UI confirm_nonce",
                ),
            );
            return;
        }

        // Step 4: Active-owner overlap check (`ERR_TX_IN_PROGRESS`; plan/nonce remain UNCONSUMED!).
        for owner in plan.per_owner_consent.keys() {
            if self.active_port_kill_owners.contains_key(owner) {
                send_err_reply(
                    reply_tx,
                    request_id,
                    ApiError::new(
                        ErrorCode::ErrTxInProgress,
                        format!(
                            "another kill_port transaction is already active for owner {}:{}",
                            owner.0, owner.1
                        ),
                    ),
                );
                return;
            }
        }

        // Snapshot immutable plan details needed for Steps 6-12.
        let payload_sha256 = plan.payload_sha256.clone();
        let port = plan.port;
        let immediate_kill = plan.immediate_kill;
        let plan_target_rss_mb = plan.target_rss_mb;
        let per_owner_consent = plan.per_owner_consent.clone();
        let exe_basename_by_owner = plan.exe_basename_by_owner.clone();

        // Step 5: Mint `execution_id` and arm `PortKillExecutionGuard` BEFORE DB commit!
        let execution_id = Uuid::new_v4();
        let signals_dispatched = Arc::new(AtomicBool::new(false));
        let guard = PortKillExecutionGuard::new(
            db_path.clone(),
            key_raw.to_string(),
            execution_id,
            Arc::clone(&signals_dispatched),
        );
        let guard_outcome_slot = guard.outcome_handle();

        // Step 6: Bounded 500ms DB claim (`in_progress`).
        match db.claim_port_kill_in_progress(
            key_raw,
            &auth.caller_identity,
            &payload_sha256,
            &execution_id.to_string(),
            &plan_hash,
            boot_uuid,
            now_secs,
            IDEMPOTENCY_TTL_SECS,
        ) {
            Ok(PortKillClaimOutcome::Claimed) => {}
            Ok(PortKillClaimOutcome::AlreadyExists(_)) => {
                guard.disarm();
                send_err_reply(
                    reply_tx,
                    request_id,
                    ApiError::new(
                        ErrorCode::ErrTxInProgress,
                        format!("idempotency_key '{key_raw}' is already claimed"),
                    ),
                );
                return;
            }
            Err(e) if is_db_busy_or_locked(&e) => {
                guard.disarm();
                send_err_reply(
                    reply_tx,
                    request_id,
                    ApiError::new(
                        ErrorCode::ErrPortBusyRetryable,
                        "SQLite busy while claiming kill_port transaction; retry with same idempotency_key",
                    ),
                );
                return;
            }
            Err(e) => {
                guard.disarm();
                send_err_reply(
                    reply_tx,
                    request_id,
                    ApiError::new(ErrorCode::ErrInternal, format!("database claim error: {e}")),
                );
                return;
            }
        }

        if let Some(ref hooks) = self.test_hooks {
            let cb = hooks.on_between_step6_and_step7.lock().unwrap().clone();
            if let Some(cb) = cb {
                cb();
            }
        }

        // Step 7: Pin `plan.reserved_by` & insert RAM tracking maps (zero `.await` between Step 6 and Step 7!).
        if let Some(p) = if auth.is_ui {
            self.ui_plans.get_mut(&plan_hash)
        } else {
            self.cli_plans.get_mut(&plan_hash)
        } {
            p.reserved_by = Some(execution_id);
        }
        self.active_port_kills
            .insert(key_raw.to_string(), execution_id);
        for &owner in per_owner_consent.keys() {
            self.active_port_kill_owners.insert(owner, execution_id);
        }

        // Spawn Steps 8-12 async execution under reservation.
        let coord = self.scan_coordinator.clone();
        let hooks = self.test_hooks.clone();
        let live_policy = Arc::clone(&self.live_policy_state);
        let la_cache = Arc::clone(&self.launch_agent_cache);
        let key_owned = key_raw.to_string();
        let allow_collateral_override = auth.is_ui;
        let caller_exe = auth.caller_exe_label;
        let caller_kind_short = if auth.is_ui { "ui" } else { "cli" }.to_string();

        tokio::spawn(async move {
            let mut panic_fallback = OuterTaskPanicFallback {
                execution_id,
                key: key_owned.clone(),
                completed: false,
                internal_tx: internal_tx.clone(),
                reply_tx,
                request_id,
                guard_outcome: guard_outcome_slot,
            };

            let outcome = execute_reserved_port_kill(
                coord,
                db_path,
                audit_dir,
                key_owned.clone(),
                execution_id,
                port,
                immediate_kill,
                plan_target_rss_mb,
                allow_collateral_override,
                caller_exe,
                caller_kind_short,
                per_owner_consent,
                exe_basename_by_owner,
                policy_ctx,
                live_policy,
                la_cache,
                signals_dispatched,
                guard,
                hooks,
            )
            .await;

            panic_fallback.completed = true;
            let reply_tx_taken = panic_fallback.reply_tx.take();
            let _ = internal_tx.send(InternalMsg::PortKillWorkerFinished {
                execution_id,
                key: key_owned,
                outcome,
                reply_tx: reply_tx_taken,
                request_id,
            });
        });
    }

    pub fn finish_kill_port(
        &mut self,
        execution_id: Uuid,
        key: &str,
        outcome: PortKillWorkerOutcome,
        reply_tx: Option<oneshot::Sender<ActorReply>>,
        request_id: Uuid,
    ) {
        // Compare-and-remove RAM tracking maps ONLY where value == execution_id (Zero ABA!).
        if self.active_port_kills.get(key) == Some(&execution_id) {
            self.active_port_kills.remove(key);
        }
        self.active_port_kill_owners
            .retain(|_, v| *v != execution_id);

        match outcome {
            PortKillWorkerOutcome::TransientBusyRollback {
                rows_affected,
                error,
            } => {
                if rows_affected == 1 {
                    self.compare_and_restore_plan(execution_id);
                } else {
                    self.consume_plan_by_execution(execution_id);
                }
                send_err_reply(reply_tx, request_id, error);
            }
            PortKillWorkerOutcome::BusinessAbort {
                error,
                consume_plan,
            } => {
                if consume_plan {
                    self.consume_plan_by_execution(execution_id);
                }
                send_err_reply(reply_tx, request_id, error);
            }
            PortKillWorkerOutcome::Completed { response } => {
                self.consume_plan_by_execution(execution_id);
                send_ok_reply(reply_tx, request_id, false, &response);
            }
            PortKillWorkerOutcome::Panicked { guard_outcome } => match guard_outcome {
                GuardDropOutcome::PreSignalRollback { rows_affected: 1 } => {
                    self.compare_and_restore_plan(execution_id);
                    send_err_reply(
                        reply_tx,
                        request_id,
                        ApiError::new(
                            ErrorCode::ErrPortBusyRetryable,
                            "kill_port worker aborted pre-signal; plan restored for retry",
                        ),
                    );
                }
                _ => {
                    self.consume_plan_by_execution(execution_id);
                    send_err_reply(
                        reply_tx,
                        request_id,
                        ApiError::new(
                            ErrorCode::ErrTxReconcileRequired,
                            "kill_port worker terminated unexpectedly; reconcile required",
                        ),
                    );
                }
            },
        }
    }

    fn compare_and_restore_plan(&mut self, execution_id: Uuid) {
        let now = Instant::now();
        for plans in [&mut self.ui_plans, &mut self.cli_plans] {
            let mut remove_hash: Option<String> = None;
            for (hash, plan) in plans.iter_mut() {
                if plan.reserved_by == Some(execution_id) {
                    if plan.restore_count < PLAN_MAX_RESTORES && now < plan.max_lifetime_at {
                        plan.reserved_by = None;
                        plan.restore_count += 1;
                        let extended = now + Duration::from_secs(PLAN_RESTORE_MIN_EXTEND_SECS);
                        plan.expires_at = plan.max_lifetime_at.min(plan.expires_at.max(extended));
                    } else {
                        remove_hash = Some(hash.clone());
                    }
                    break;
                }
            }
            if let Some(h) = remove_hash {
                plans.remove(&h);
            }
        }
    }

    fn consume_plan_by_execution(&mut self, execution_id: Uuid) {
        self.ui_plans
            .retain(|_, p| p.reserved_by != Some(execution_id));
        self.cli_plans
            .retain(|_, p| p.reserved_by != Some(execution_id));
    }
}

#[allow(clippy::too_many_arguments)]
async fn execute_reserved_port_kill(
    coord: ScanCoordinator,
    db_path: PathBuf,
    audit_dir: PathBuf,
    key: String,
    execution_id: Uuid,
    port: u16,
    immediate_kill: bool,
    plan_target_rss_mb: u64,
    allow_collateral_unknown_override: bool,
    caller_exe: String,
    caller_kind_short: String,
    per_owner_consent: BTreeMap<(u32, u64), ConsentedOwnerSnapshot>,
    exe_basename_by_owner: BTreeMap<(u32, u64), String>,
    policy_ctx: PortPolicyContext,
    live_policy: Arc<RwLock<LivePortPolicyState>>,
    la_cache: Arc<LaunchAgentCache>,
    signals_dispatched: Arc<AtomicBool>,
    guard: PortKillExecutionGuard,
    hooks: Option<Arc<PortKillTestHooks>>,
) -> PortKillWorkerOutcome {
    let exec_id_str = execution_id.to_string();
    let target_owners_set: BTreeSet<(u32, u64)> = per_owner_consent.keys().copied().collect();

    if let Some(ref h) = hooks {
        let cb = h.on_before_baseline.lock().unwrap().clone();
        if let Some(cb) = cb {
            cb();
        }
    }

    // Step 8a: Capture `PreSignalBaseline` FIRST (under reservation) via priority scan slot.
    let force_baseline_timeout = hooks
        .as_ref()
        .is_some_and(|h| h.force_baseline_timeout.load(Ordering::Relaxed));
    let baseline_scan = match coord
        .run_priority_port_scan(
            port,
            Duration::from_millis(SCAN_TIMEOUT_MS),
            force_baseline_timeout,
        )
        .await
    {
        Ok(s) => s,
        Err(busy_err) => {
            return run_transient_pre_signal_rollback(db_path, key, exec_id_str, guard, *busy_err)
                .await;
        }
    };
    let baseline = build_pre_signal_baseline_from_scan(port, &target_owners_set, &baseline_scan);

    if let Some(ref h) = hooks {
        let cb = h
            .on_after_baseline_before_revalidate
            .lock()
            .unwrap()
            .clone();
        if let Some(cb) = cb {
            cb();
        }
    }

    // Step 8b: Final per-owner revalidation IMMEDIATELY AFTER baseline & RIGHT BEFORE signal.
    let reval_res = tokio::task::spawn_blocking({
        let per_owner_consent = per_owner_consent.clone();
        let policy_ctx = policy_ctx.clone();
        let live_policy = Arc::clone(&live_policy);
        let la_cache = Arc::clone(&la_cache);
        let hooks = hooks.clone();
        move || {
            let (mut live_ctx, mut sampled_gen_8b) = match refresh_live_policy_ctx(
                &policy_ctx,
                &live_policy,
                &la_cache,
                hooks.as_deref(),
            ) {
                Ok(pair) => pair,
                Err(busy_err) => {
                    return (
                        BTreeMap::new(),
                        PlanConsentVerdict::AbortBusyRetryable {
                            reason: busy_err.message,
                        },
                        0,
                    );
                }
            };
            let (mut process_tree_8b, mut verdict_8b) = revalidate_all_owners_step8b(
                port,
                &per_owner_consent,
                &live_ctx,
                allow_collateral_unknown_override,
                hooks.as_deref(),
            );
            if live_policy
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .policy_generation
                != sampled_gen_8b
            {
                match refresh_live_policy_ctx(
                    &policy_ctx,
                    &live_policy,
                    &la_cache,
                    hooks.as_deref(),
                ) {
                    Ok((new_ctx, new_gen)) => {
                        live_ctx = new_ctx;
                        sampled_gen_8b = new_gen;
                        let (pt2, v2) = revalidate_all_owners_step8b(
                            port,
                            &per_owner_consent,
                            &live_ctx,
                            allow_collateral_unknown_override,
                            hooks.as_deref(),
                        );
                        process_tree_8b = pt2;
                        verdict_8b = v2;
                        if live_policy
                            .read()
                            .unwrap_or_else(|e| e.into_inner())
                            .policy_generation
                            != sampled_gen_8b
                            && matches!(verdict_8b, PlanConsentVerdict::Proceed { .. })
                        {
                            verdict_8b = PlanConsentVerdict::AbortProtected {
                                reason: "live port policy changed concurrently during pre-signal revalidation".into(),
                            };
                        }
                    }
                    Err(busy_err) => {
                        verdict_8b = PlanConsentVerdict::AbortBusyRetryable {
                            reason: busy_err.message,
                        };
                    }
                }
            }
            (process_tree_8b, verdict_8b, sampled_gen_8b)
        }
    })
    .await;

    let (process_tree_8b, verdict_8b, sampled_gen_8b) = match reval_res {
        Ok(triple) => triple,
        Err(join_err) => {
            // Re-propagate panic so OuterTaskPanicFallback sees guard outcome cleanly.
            std::panic::resume_unwind(join_err.into_panic());
        }
    };

    let (eligible_owners, excluded_exited, excluded_socket_closed) = match verdict_8b {
        PlanConsentVerdict::Proceed {
            eligible_owners,
            excluded_exited,
            excluded_socket_closed,
        } => (eligible_owners, excluded_exited, excluded_socket_closed),
        PlanConsentVerdict::AbortBusyRetryable { reason } => {
            return run_transient_pre_signal_rollback(
                db_path,
                key,
                exec_id_str,
                guard,
                ApiError::new(ErrorCode::ErrPortBusyRetryable, reason),
            )
            .await;
        }
        PlanConsentVerdict::AbortProtected { reason } => {
            return run_business_abort_commit(
                db_path,
                key,
                exec_id_str,
                guard,
                hooks,
                ApiError::new(ErrorCode::ErrPortProtected, reason),
            )
            .await;
        }
        PlanConsentVerdict::AbortOwnerChanged { reason } => {
            return run_business_abort_commit(
                db_path,
                key,
                exec_id_str,
                guard,
                hooks,
                ApiError::new(ErrorCode::ErrPortOwnerChanged, reason),
            )
            .await;
        }
        PlanConsentVerdict::AbortPartialScan { reason } => {
            return run_business_abort_commit(
                db_path,
                key,
                exec_id_str,
                guard,
                hooks,
                ApiError::new(ErrorCode::ErrPortPartialScan, reason),
            )
            .await;
        }
    };

    let mut owner_results_map: BTreeMap<(u32, u64), OwnerSignalResultDto> = BTreeMap::new();
    for owner in &excluded_exited {
        owner_results_map.insert(*owner, OwnerSignalResultDto::AlreadyExited);
    }
    for owner in &excluded_socket_closed {
        owner_results_map.insert(*owner, OwnerSignalResultDto::SocketClosedBeforeKill);
    }

    // Step 10: Signal dispatch (ONLY if eligible_owners is non-empty).
    if !eligible_owners.is_empty() {
        let ordered_eligible = sort_owners_leaf_first(&eligible_owners, &process_tree_8b);

        if immediate_kill {
            // Mode B: Immediate SIGKILL first & only (ZERO SIGTERM, ZERO 3s grace!).
            let mode_b_res = tokio::task::spawn_blocking({
                let per_owner_consent = per_owner_consent.clone();
                let policy_ctx = policy_ctx.clone();
                let live_policy = Arc::clone(&live_policy);
                let la_cache = Arc::clone(&la_cache);
                let signals_dispatched = Arc::clone(&signals_dispatched);
                let hooks = hooks.clone();
                move || {
                    dispatch_mode_b_immediate_sigkill(
                        port,
                        &ordered_eligible,
                        &per_owner_consent,
                        &policy_ctx,
                        &live_policy,
                        &la_cache,
                        sampled_gen_8b,
                        allow_collateral_unknown_override,
                        &signals_dispatched,
                        hooks.as_deref(),
                    )
                }
            })
            .await;
            let mode_b_outcome = match mode_b_res {
                Ok(v) => v,
                Err(join_err) => std::panic::resume_unwind(join_err.into_panic()),
            };
            match mode_b_outcome {
                ModeBOutcome::PreSignalAbort(abort) => match *abort {
                    PreSignalAbortKind::Busy(err) => {
                        return run_transient_pre_signal_rollback(
                            db_path,
                            key,
                            exec_id_str,
                            guard,
                            err,
                        )
                        .await;
                    }
                    PreSignalAbortKind::Business(err) => {
                        return run_business_abort_commit(
                            db_path,
                            key,
                            exec_id_str,
                            guard,
                            hooks,
                            err,
                        )
                        .await;
                    }
                },
                ModeBOutcome::Dispatched(outcomes) => {
                    for (owner, res) in outcomes {
                        owner_results_map.insert(owner, res);
                    }
                }
            }
        } else {
            // Mode A: Graceful SIGTERM -> 3s grace -> full revalidation -> SIGKILL.
            let term_res = tokio::task::spawn_blocking({
                let ordered = ordered_eligible.clone();
                let per_owner_consent = per_owner_consent.clone();
                let policy_ctx = policy_ctx.clone();
                let live_policy = Arc::clone(&live_policy);
                let la_cache = Arc::clone(&la_cache);
                let signals_dispatched = Arc::clone(&signals_dispatched);
                let hooks = hooks.clone();
                move || {
                    dispatch_mode_a_sigterm(
                        port,
                        &ordered,
                        &per_owner_consent,
                        &policy_ctx,
                        &live_policy,
                        &la_cache,
                        sampled_gen_8b,
                        allow_collateral_unknown_override,
                        &signals_dispatched,
                        hooks.as_deref(),
                    )
                }
            })
            .await;
            let term_outcome = match term_res {
                Ok(v) => v,
                Err(join_err) => std::panic::resume_unwind(join_err.into_panic()),
            };
            let (term_outcomes, term_sent_owners) = match term_outcome {
                ModeASigtermOutcome::PreSignalAbort(abort) => match *abort {
                    PreSignalAbortKind::Busy(err) => {
                        return run_transient_pre_signal_rollback(
                            db_path,
                            key,
                            exec_id_str,
                            guard,
                            err,
                        )
                        .await;
                    }
                    PreSignalAbortKind::Business(err) => {
                        return run_business_abort_commit(
                            db_path,
                            key,
                            exec_id_str,
                            guard,
                            hooks,
                            err,
                        )
                        .await;
                    }
                },
                ModeASigtermOutcome::Dispatched {
                    outcomes,
                    term_sent,
                } => (outcomes, term_sent),
            };
            for (owner, res) in term_outcomes {
                owner_results_map.insert(owner, res);
            }

            if !term_sent_owners.is_empty() {
                // 3s grace window (exits early if every SIGTERM'd process already terminated).
                let grace_deadline = Instant::now() + SIGTERM_GRACE_DURATION;
                loop {
                    let all_gone = term_sent_owners.iter().all(|&(pid, start)| {
                        read_proc_start_abstime(pid) != Some(start) || !is_pid_alive_non_zombie(pid)
                    });
                    if all_gone || Instant::now() >= grace_deadline {
                        break;
                    }
                    let step = grace_deadline
                        .saturating_duration_since(Instant::now())
                        .min(Duration::from_millis(100));
                    tokio::time::sleep(step).await;
                }

                let kill_res = tokio::task::spawn_blocking({
                    let per_owner_consent = per_owner_consent.clone();
                    let policy_ctx = policy_ctx.clone();
                    let live_policy = Arc::clone(&live_policy);
                    let la_cache = Arc::clone(&la_cache);
                    let hooks = hooks.clone();
                    move || {
                        dispatch_mode_a_post_grace_sigkill(
                            port,
                            &term_sent_owners,
                            &per_owner_consent,
                            &policy_ctx,
                            &live_policy,
                            &la_cache,
                            allow_collateral_unknown_override,
                            hooks.as_deref(),
                        )
                    }
                })
                .await;
                let post_outcomes = match kill_res {
                    Ok(v) => v,
                    Err(join_err) => std::panic::resume_unwind(join_err.into_panic()),
                };
                for (owner, res) in post_outcomes {
                    owner_results_map.insert(owner, res);
                }
            }
        }
    }

    // Step 11: Post-kill priority verification across all families/addrs with finite settle window (<= 1.5s).
    let settle_start = Instant::now();
    let force_partial = hooks
        .as_ref()
        .is_some_and(|h| h.force_post_kill_partial.load(Ordering::Relaxed));

    if signals_dispatched.load(Ordering::Acquire) {
        tokio::time::sleep(STEP11_SETTLE_RESCAN1_DELAY).await;
    }

    let rescan1_budget = (settle_start + STEP11_TOTAL_SETTLE_BUDGET)
        .saturating_duration_since(Instant::now())
        .max(Duration::from_millis(250));
    let rescan1 = coord
        .run_priority_port_scan(port, rescan1_budget, force_partial)
        .await;

    let rem_after_1 =
        (settle_start + STEP11_TOTAL_SETTLE_BUDGET).saturating_duration_since(Instant::now());
    let final_scan = if rem_after_1 > Duration::from_millis(150) && !force_partial {
        let sleep_2 = rem_after_1
            .saturating_sub(Duration::from_millis(120))
            .min(STEP11_SETTLE_RESCAN2_DELAY);
        if !sleep_2.is_zero() {
            tokio::time::sleep(sleep_2).await;
        }
        let rescan2_budget = (settle_start + STEP11_TOTAL_SETTLE_BUDGET)
            .saturating_duration_since(Instant::now())
            .max(Duration::from_millis(250));
        match coord
            .run_priority_port_scan(port, rescan2_budget, force_partial)
            .await
        {
            Ok(s2) => s2,
            Err(_) => rescan1.unwrap_or_else(|_| synthetic_timeout_scan_result()),
        }
    } else {
        rescan1.unwrap_or_else(|_| synthetic_timeout_scan_result())
    };

    let per_owner_results: Vec<OwnerKillOutcomeDto> = per_owner_consent
        .keys()
        .map(|&owner| OwnerKillOutcomeDto {
            pid: owner.0,
            start_abstime: owner.1,
            exe_basename: exe_basename_by_owner
                .get(&owner)
                .cloned()
                .unwrap_or_default(),
            result: owner_results_map
                .get(&owner)
                .copied()
                .unwrap_or(OwnerSignalResultDto::UnknownBeforeKill),
        })
        .collect();

    // Step 11 response evaluation + Step 12 DB CAS Terminal Commit FIRST, then secret-free audit write, then disarm guard!
    let step12_res = tokio::task::spawn_blocking(move || {
        let live_ctx = refresh_live_policy_ctx(&policy_ctx, &live_policy, &la_cache, hooks.as_deref())
            .map(|(ctx, _)| ctx)
            .unwrap_or_else(|_| policy_ctx.clone());
        let mut resp = build_step11_kill_port_response(
            port,
            plan_target_rss_mb,
            &baseline,
            &final_scan,
            per_owner_results,
            &target_owners_set,
            &live_ctx,
        );
        let force_db_fail = hooks
            .as_ref()
            .is_some_and(|h| h.force_post_signal_db_commit_fail.load(Ordering::Relaxed));
        let force_audit_fail = hooks
            .as_ref()
            .is_some_and(|h| h.force_audit_fail.load(Ordering::Relaxed));

        let payload = IdempotentKillPortResult::Ok {
            response: resp.clone(),
        };
        let payload_json = serde_json::to_string(&payload).unwrap_or_default();

        let commit_ok = if force_db_fail {
            false
        } else {
            match StateDb::open(&db_path) {
                Ok(db) => db
                    .commit_port_kill_completed_cas(&key, &exec_id_str, &payload_json)
                    .is_ok_and(|rows| rows == 1),
                Err(e) => {
                    tracing::error!(error = %e, key = %key, "Step 12 StateDb::open failed");
                    false
                }
            }
        };

        if !commit_ok {
            // Keep row `in_progress` (NEVER delete!) so retries enter ERR_TX_RECONCILE_REQUIRED.
            resp.persistence_warning =
                Some("idempotency_commit_failed_reconcile_required".to_string());
        } else if let Some(ref h) = hooks {
            let cb = h
                .on_after_terminal_commit_before_disarm
                .lock()
                .unwrap()
                .clone();
            if let Some(cb) = cb {
                // Intentionally executed BEFORE `guard.disarm()` to test post-commit panic safety.
                cb();
            }
        }

        let audit_ok = if force_audit_fail {
            false
        } else {
            let now_secs = now_epoch_secs();
            let entry = AuditEntry {
                tx_id: format!("kill-port-{execution_id}"),
                timestamp_utc: AuditEntry::format_utc(now_secs),
                epoch_secs: now_secs,
                action: AuditAction::ProcessKill,
                client: None,
                server_name: Some(format!("port:{port}")),
                caller_exe,
                pid: resp.per_owner_results.first().map(|o| o.pid),
                freed_bytes: (resp.outcome == KillPortOutcomeDto::FreedObserved)
                    .then(|| resp.target_rss_mb.saturating_mul(1_048_576)),
                outcome: format!("{:?}", resp.outcome).to_uppercase(),
                detail: Some(format!(
                    "port={port} outcome={:?} owners={} caller={caller_kind_short}",
                    resp.outcome,
                    resp.per_owner_results.len()
                )),
            };
            AuditLog::new(audit_dir).append_redacted(&entry).is_ok()
        };

        if !audit_ok {
            tracing::warn!(port, execution_id = %execution_id, "failed appending secret-free kill-port audit entry");
            resp.audit_warning = Some("audit_append_failed".to_string());
        }

        // Disarm guard AFTER DB commit (and even if DB commit failed, so Drop does NOT expire/delete).
        guard.disarm();
        resp
    })
    .await;

    match step12_res {
        Ok(final_resp) => PortKillWorkerOutcome::Completed {
            response: final_resp,
        },
        Err(join_err) => std::panic::resume_unwind(join_err.into_panic()),
    }
}

async fn run_transient_pre_signal_rollback(
    db_path: PathBuf,
    key: String,
    exec_id_str: String,
    guard: PortKillExecutionGuard,
    busy_err: ApiError,
) -> PortKillWorkerOutcome {
    let join_res = tokio::task::spawn_blocking(move || {
        let rows = match StateDb::open(&db_path) {
            Ok(db) => db
                .rollback_port_kill_in_progress_cas(&key, &exec_id_str)
                .unwrap_or(0),
            Err(e) => {
                tracing::error!(error = %e, key = %key, "pre-signal rollback StateDb::open failed");
                0
            }
        };
        guard.disarm();
        rows
    })
    .await;

    let rows_affected = match join_res {
        Ok(r) => r,
        Err(join_err) => std::panic::resume_unwind(join_err.into_panic()),
    };

    if rows_affected == 1 {
        PortKillWorkerOutcome::TransientBusyRollback {
            rows_affected,
            error: busy_err,
        }
    } else {
        PortKillWorkerOutcome::BusinessAbort {
            consume_plan: true,
            error: ApiError::new(
                ErrorCode::ErrTxReconcileRequired,
                "failed rolling back pre-signal in_progress transaction; reconcile required",
            ),
        }
    }
}

async fn run_business_abort_commit(
    db_path: PathBuf,
    key: String,
    exec_id_str: String,
    guard: PortKillExecutionGuard,
    hooks: Option<Arc<PortKillTestHooks>>,
    api_err: ApiError,
) -> PortKillWorkerOutcome {
    let join_res = tokio::task::spawn_blocking(move || {
        let force_fail = hooks.as_ref().is_some_and(|h| {
            h.force_business_abort_db_commit_fail
                .load(Ordering::Relaxed)
        });
        let payload = IdempotentKillPortResult::Err {
            error: api_err.clone(),
        };
        let payload_json = serde_json::to_string(&payload).unwrap_or_default();

        let committed = if force_fail {
            false
        } else {
            match StateDb::open(&db_path) {
                Ok(db) => db
                    .commit_port_kill_completed_cas(&key, &exec_id_str, &payload_json)
                    .is_ok_and(|rows| rows == 1),
                Err(_) => false,
            }
        };

        if committed {
            if let Some(ref h) = hooks {
                let cb = h
                    .on_before_disarm_after_business_abort
                    .lock()
                    .unwrap()
                    .clone();
                if let Some(cb) = cb {
                    cb();
                }
            }
            guard.disarm();
            return PortKillWorkerOutcome::BusinessAbort {
                error: api_err,
                consume_plan: true,
            };
        }

        // Business-abort DB commit failed: attempt CAS DELETE + compare-and-restore ONLY if rows_affected == 1.
        let rb_rows = StateDb::open(&db_path)
            .ok()
            .and_then(|db| {
                db.rollback_port_kill_in_progress_cas(&key, &exec_id_str)
                    .ok()
            })
            .unwrap_or(0);
        guard.disarm();
        if rb_rows == 1 {
            PortKillWorkerOutcome::TransientBusyRollback {
                rows_affected: 1,
                error: ApiError::new(
                    ErrorCode::ErrPortBusyRetryable,
                    "SQLite busy committing pre-signal abort; plan restored for retry",
                ),
            }
        } else {
            PortKillWorkerOutcome::BusinessAbort {
                consume_plan: true,
                error: ApiError::new(
                    ErrorCode::ErrTxReconcileRequired,
                    "pre-signal abort DB commit and rollback both failed; reconcile required",
                ),
            }
        }
    })
    .await;

    match join_res {
        Ok(v) => v,
        Err(join_err) => std::panic::resume_unwind(join_err.into_panic()),
    }
}

fn revalidate_all_owners_step8b(
    port: u16,
    per_owner_consent: &BTreeMap<(u32, u64), ConsentedOwnerSnapshot>,
    policy_ctx: &PortPolicyContext,
    allow_collateral_unknown_override: bool,
    hooks: Option<&PortKillTestHooks>,
) -> (BTreeMap<u32, ProcessTreeNode>, PlanConsentVerdict) {
    if hooks.is_some_and(|h| h.force_step8b_busy.load(Ordering::Relaxed)) {
        return (
            BTreeMap::new(),
            PlanConsentVerdict::AbortBusyRetryable {
                reason: "step 8b revalidation probe busy (injected)".into(),
            },
        );
    }

    let mut ctx = policy_ctx.clone();
    if hooks.is_some_and(|h| h.force_managed_registry_stale.load(Ordering::Relaxed)) {
        ctx.managed_registry_state = ManagedMcpRegistryState::StaleOrUnreadable;
    }

    let Ok((process_tree, _)) = collect_same_uid_process_tree() else {
        return (
            BTreeMap::new(),
            PlanConsentVerdict::AbortBusyRetryable {
                reason: "failed reading same-UID process tree during revalidation".into(),
            },
        );
    };
    let peer_ancestry = build_peer_ancestry_cache(&ctx, &process_tree);
    let mut current_owners = BTreeMap::new();

    for &(pid, start_abstime) in per_owner_consent.keys() {
        let state = match probe_process_listening_meta(pid, Some(start_abstime)) {
            SingleProcessProbeOutcome::Exited => CurrentOwnerProbeState::Exited,
            SingleProcessProbeOutcome::PermissionDenied => {
                // Unreadable / UID-changed same-UID target fails closed as protected.
                CurrentOwnerProbeState::Alive(CurrentOwnerSnapshot {
                    exe_dev: None,
                    exe_ino: None,
                    target_endpoints: BTreeSet::new(),
                    target_probe_complete: false,
                    protection: ProtectionTier::AbsoluteHardDeny,
                    protection_reason_code: Some("permission_denied_revalidation".into()),
                    supervisor_tier: SupervisorTier::Normal,
                    completeness: ProtectionCompleteness::IdentityOrRegistryUnknown,
                    collateral_endpoints: BTreeSet::new(),
                })
            }
            SingleProcessProbeOutcome::Alive {
                meta,
                all_listening_endpoints,
                fd_truncated,
            } => {
                let mut eval = evaluate_owner_policy(
                    &meta,
                    &all_listening_endpoints,
                    port,
                    false,
                    &process_tree,
                    &peer_ancestry,
                    &ctx,
                );
                if hooks.is_some_and(|h| h.force_collateral_unknown.load(Ordering::Relaxed))
                    && eval.protection_completeness == ProtectionCompleteness::Complete
                {
                    eval.protection_completeness = ProtectionCompleteness::CollateralUnknown;
                }
                let target_endpoints = all_listening_endpoints
                    .iter()
                    .filter(|(p, _, _)| *p == port)
                    .map(|(_, addr, fam)| (addr.clone(), *fam))
                    .collect();
                let collateral_endpoints = all_listening_endpoints
                    .iter()
                    .filter(|(p, _, _)| *p != port)
                    .cloned()
                    .collect();
                let force_trunc = fd_truncated
                    || hooks.is_some_and(|h| h.force_fd_truncated.load(Ordering::Relaxed));

                CurrentOwnerProbeState::Alive(CurrentOwnerSnapshot {
                    exe_dev: meta.exe_dev,
                    exe_ino: meta.exe_ino,
                    target_endpoints,
                    target_probe_complete: !force_trunc,
                    protection: eval.protection,
                    protection_reason_code: eval.protection_reason_code,
                    supervisor_tier: eval.supervisor_tier,
                    completeness: eval.protection_completeness,
                    collateral_endpoints,
                })
            }
        };
        current_owners.insert((pid, start_abstime), state);
    }

    let verdict = evaluate_plan_consent_regression(
        per_owner_consent,
        &current_owners,
        allow_collateral_unknown_override,
    );
    (process_tree, verdict)
}

enum PreSignalAbortKind {
    Busy(ApiError),
    Business(ApiError),
}

enum ModeASigtermOutcome {
    PreSignalAbort(Box<PreSignalAbortKind>),
    Dispatched {
        outcomes: Vec<((u32, u64), OwnerSignalResultDto)>,
        term_sent: Vec<(u32, u64)>,
    },
}

enum ModeBOutcome {
    PreSignalAbort(Box<PreSignalAbortKind>),
    Dispatched(Vec<((u32, u64), OwnerSignalResultDto)>),
}

#[allow(clippy::too_many_arguments)]
fn dispatch_mode_a_sigterm(
    port: u16,
    ordered_eligible: &[(u32, u64)],
    per_owner_consent: &BTreeMap<(u32, u64), ConsentedOwnerSnapshot>,
    base_policy_ctx: &PortPolicyContext,
    live_policy: &RwLock<LivePortPolicyState>,
    la_cache: &LaunchAgentCache,
    sampled_gen_8b: u64,
    allow_collateral_unknown_override: bool,
    signals_dispatched: &AtomicBool,
    hooks: Option<&PortKillTestHooks>,
) -> ModeASigtermOutcome {
    if let Some(h) = hooks {
        let cb = h.on_before_sigterm_dispatch.lock().unwrap().clone();
        if let Some(cb) = cb {
            cb();
        }
    }

    let mut current_gen = sampled_gen_8b;
    let mut outcomes = Vec::new();
    let mut term_sent = Vec::new();
    let forced_eperm = hooks
        .map(|h| h.force_eperm_pid.load(Ordering::Relaxed))
        .unwrap_or(0);

    'owners: for (idx, &(pid, start_abstime)) in ordered_eligible.iter().enumerate() {
        if pid <= 1 || pid == std::process::id() {
            outcomes.push(((pid, start_abstime), OwnerSignalResultDto::PermissionDenied));
            for &rem in &ordered_eligible[idx + 1..] {
                outcomes.push((rem, OwnerSignalResultDto::SkippedAfterAbort));
            }
            break;
        }
        if forced_eperm != 0 && forced_eperm == pid {
            outcomes.push(((pid, start_abstime), OwnerSignalResultDto::PermissionDenied));
            for &rem in &ordered_eligible[idx + 1..] {
                outcomes.push((rem, OwnerSignalResultDto::SkippedAfterAbort));
            }
            break;
        }

        let mut reval_attempts = 0u8;
        let rc = loop {
            let observed_gen = live_policy
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .policy_generation;
            if observed_gen != current_gen {
                if reval_attempts >= 1 {
                    if !signals_dispatched.load(Ordering::Acquire) {
                        return ModeASigtermOutcome::PreSignalAbort(Box::new(
                            PreSignalAbortKind::Business(ApiError::new(
                                ErrorCode::ErrPortProtected,
                                "live port policy changed concurrently before SIGTERM",
                            )),
                        ));
                    }
                    outcomes.push((
                        (pid, start_abstime),
                        OwnerSignalResultDto::IdentityChangedBeforeKill,
                    ));
                    for &rem in &ordered_eligible[idx + 1..] {
                        outcomes.push((rem, OwnerSignalResultDto::SkippedAfterAbort));
                    }
                    break 'owners;
                }
                reval_attempts += 1;

                let (new_ctx, new_gen) =
                    match refresh_live_policy_ctx(base_policy_ctx, live_policy, la_cache, hooks) {
                        Ok(pair) => pair,
                        Err(busy_err) => {
                            if !signals_dispatched.load(Ordering::Acquire) {
                                return ModeASigtermOutcome::PreSignalAbort(Box::new(
                                    PreSignalAbortKind::Busy(*busy_err),
                                ));
                            }
                            outcomes.push((
                                (pid, start_abstime),
                                OwnerSignalResultDto::UnknownBeforeKill,
                            ));
                            for &rem in &ordered_eligible[idx + 1..] {
                                outcomes.push((rem, OwnerSignalResultDto::SkippedAfterAbort));
                            }
                            break 'owners;
                        }
                    };

                let subset_keys: BTreeMap<(u32, u64), ConsentedOwnerSnapshot> =
                    if !signals_dispatched.load(Ordering::Acquire) {
                        ordered_eligible[idx..]
                            .iter()
                            .filter_map(|k| per_owner_consent.get(k).map(|v| (*k, v.clone())))
                            .collect()
                    } else {
                        per_owner_consent
                            .get(&(pid, start_abstime))
                            .map(|v| BTreeMap::from([((pid, start_abstime), v.clone())]))
                            .unwrap_or_default()
                    };

                if subset_keys.len()
                    != if !signals_dispatched.load(Ordering::Acquire) {
                        ordered_eligible[idx..].len()
                    } else {
                        1
                    }
                {
                    if !signals_dispatched.load(Ordering::Acquire) {
                        return ModeASigtermOutcome::PreSignalAbort(Box::new(
                            PreSignalAbortKind::Business(ApiError::new(
                                ErrorCode::ErrPortOwnerChanged,
                                "consented owner missing during pre-SIGTERM revalidation",
                            )),
                        ));
                    }
                    outcomes.push((
                        (pid, start_abstime),
                        OwnerSignalResultDto::UnknownBeforeKill,
                    ));
                    for &rem in &ordered_eligible[idx + 1..] {
                        outcomes.push((rem, OwnerSignalResultDto::SkippedAfterAbort));
                    }
                    break 'owners;
                }

                let (_, verdict) = revalidate_all_owners_step8b(
                    port,
                    &subset_keys,
                    &new_ctx,
                    allow_collateral_unknown_override,
                    hooks,
                );
                match verdict {
                    PlanConsentVerdict::Proceed {
                        excluded_exited,
                        excluded_socket_closed,
                        ..
                    } => {
                        current_gen = new_gen;
                        if excluded_exited.contains(&(pid, start_abstime)) {
                            outcomes
                                .push(((pid, start_abstime), OwnerSignalResultDto::AlreadyExited));
                            continue 'owners;
                        }
                        if excluded_socket_closed.contains(&(pid, start_abstime)) {
                            outcomes.push((
                                (pid, start_abstime),
                                OwnerSignalResultDto::SocketClosedBeforeKill,
                            ));
                            continue 'owners;
                        }
                    }
                    PlanConsentVerdict::AbortBusyRetryable { reason } => {
                        if !signals_dispatched.load(Ordering::Acquire) {
                            return ModeASigtermOutcome::PreSignalAbort(Box::new(
                                PreSignalAbortKind::Busy(ApiError::new(
                                    ErrorCode::ErrPortBusyRetryable,
                                    reason,
                                )),
                            ));
                        }
                        outcomes.push((
                            (pid, start_abstime),
                            OwnerSignalResultDto::UnknownBeforeKill,
                        ));
                        for &rem in &ordered_eligible[idx + 1..] {
                            outcomes.push((rem, OwnerSignalResultDto::SkippedAfterAbort));
                        }
                        break 'owners;
                    }
                    PlanConsentVerdict::AbortProtected { reason } => {
                        if !signals_dispatched.load(Ordering::Acquire) {
                            return ModeASigtermOutcome::PreSignalAbort(Box::new(
                                PreSignalAbortKind::Business(ApiError::new(
                                    ErrorCode::ErrPortProtected,
                                    reason,
                                )),
                            ));
                        }
                        outcomes.push((
                            (pid, start_abstime),
                            OwnerSignalResultDto::IdentityChangedBeforeKill,
                        ));
                        for &rem in &ordered_eligible[idx + 1..] {
                            outcomes.push((rem, OwnerSignalResultDto::SkippedAfterAbort));
                        }
                        break 'owners;
                    }
                    PlanConsentVerdict::AbortOwnerChanged { reason } => {
                        if !signals_dispatched.load(Ordering::Acquire) {
                            return ModeASigtermOutcome::PreSignalAbort(Box::new(
                                PreSignalAbortKind::Business(ApiError::new(
                                    ErrorCode::ErrPortOwnerChanged,
                                    reason,
                                )),
                            ));
                        }
                        outcomes.push((
                            (pid, start_abstime),
                            OwnerSignalResultDto::IdentityChangedBeforeKill,
                        ));
                        for &rem in &ordered_eligible[idx + 1..] {
                            outcomes.push((rem, OwnerSignalResultDto::SkippedAfterAbort));
                        }
                        break 'owners;
                    }
                    PlanConsentVerdict::AbortPartialScan { reason } => {
                        if !signals_dispatched.load(Ordering::Acquire) {
                            return ModeASigtermOutcome::PreSignalAbort(Box::new(
                                PreSignalAbortKind::Business(ApiError::new(
                                    ErrorCode::ErrPortPartialScan,
                                    reason,
                                )),
                            ));
                        }
                        outcomes.push((
                            (pid, start_abstime),
                            OwnerSignalResultDto::UnknownBeforeKill,
                        ));
                        for &rem in &ordered_eligible[idx + 1..] {
                            outcomes.push((rem, OwnerSignalResultDto::SkippedAfterAbort));
                        }
                        break 'owners;
                    }
                }
            }

            if read_proc_start_abstime(pid) != Some(start_abstime) {
                outcomes.push(((pid, start_abstime), OwnerSignalResultDto::AlreadyExited));
                continue 'owners;
            }

            let gen_guard = live_policy.read().unwrap_or_else(|e| e.into_inner());
            if gen_guard.policy_generation != current_gen {
                drop(gen_guard);
                continue;
            }
            // Set `signals_dispatched` IMMEDIATELY BEFORE the first `libc::kill(2)` syscall.
            signals_dispatched.store(true, Ordering::SeqCst);
            let rc = unsafe { libc::kill(pid as libc::c_int, libc::SIGTERM) };
            drop(gen_guard);
            break rc;
        };

        if rc == 0 {
            outcomes.push(((pid, start_abstime), OwnerSignalResultDto::SignaledTerm));
            term_sent.push((pid, start_abstime));
        } else {
            let errno = std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EPERM);
            if errno == libc::ESRCH {
                outcomes.push(((pid, start_abstime), OwnerSignalResultDto::AlreadyExited));
            } else {
                outcomes.push(((pid, start_abstime), OwnerSignalResultDto::PermissionDenied));
                for &rem in &ordered_eligible[idx + 1..] {
                    outcomes.push((rem, OwnerSignalResultDto::SkippedAfterAbort));
                }
                break;
            }
        }
    }

    ModeASigtermOutcome::Dispatched {
        outcomes,
        term_sent,
    }
}

#[allow(clippy::too_many_arguments)]
fn dispatch_mode_a_post_grace_sigkill(
    port: u16,
    term_sent_owners: &[(u32, u64)],
    per_owner_consent: &BTreeMap<(u32, u64), ConsentedOwnerSnapshot>,
    base_policy_ctx: &PortPolicyContext,
    live_policy: &RwLock<LivePortPolicyState>,
    la_cache: &LaunchAgentCache,
    allow_collateral_unknown_override: bool,
    hooks: Option<&PortKillTestHooks>,
) -> Vec<((u32, u64), OwnerSignalResultDto)> {
    let Ok((mut ctx, mut current_gen)) =
        refresh_live_policy_ctx(base_policy_ctx, live_policy, la_cache, hooks)
    else {
        return term_sent_owners
            .iter()
            .map(|&o| (o, OwnerSignalResultDto::UnknownBeforeKill))
            .collect();
    };
    let Ok((mut process_tree, _)) = collect_same_uid_process_tree() else {
        return term_sent_owners
            .iter()
            .map(|&o| (o, OwnerSignalResultDto::UnknownBeforeKill))
            .collect();
    };
    let mut peer_ancestry = build_peer_ancestry_cache(&ctx, &process_tree);
    let force_unknown = hooks.is_some_and(|h| h.force_pre_sigkill_unknown.load(Ordering::Relaxed));
    let force_fd_truncated = hooks.is_some_and(|h| h.force_fd_truncated.load(Ordering::Relaxed));
    let forced_eperm = hooks
        .map(|h| h.force_eperm_pid.load(Ordering::Relaxed))
        .unwrap_or(0);

    let mut outcomes = Vec::new();
    let mut aborted = false;

    for &(pid, start_abstime) in term_sent_owners {
        if aborted {
            outcomes.push((
                (pid, start_abstime),
                OwnerSignalResultDto::SkippedAfterAbort,
            ));
            continue;
        }
        if force_unknown {
            outcomes.push((
                (pid, start_abstime),
                OwnerSignalResultDto::UnknownBeforeKill,
            ));
            continue;
        }
        let Some(consented) = per_owner_consent.get(&(pid, start_abstime)) else {
            outcomes.push((
                (pid, start_abstime),
                OwnerSignalResultDto::UnknownBeforeKill,
            ));
            continue;
        };

        let mut attempts = 0u8;
        let outcome = loop {
            match revalidate_owner_before_sigkill(
                port,
                pid,
                start_abstime,
                consented,
                &process_tree,
                &peer_ancestry,
                &ctx,
                allow_collateral_unknown_override,
                force_fd_truncated,
                true,
            ) {
                PreSigkillCheck::Exited => break OwnerSignalResultDto::SignaledTerm,
                PreSigkillCheck::UnknownBeforeKill => {
                    break OwnerSignalResultDto::UnknownBeforeKill;
                }
                PreSigkillCheck::IdentityChangedBeforeKill => {
                    aborted = true;
                    break OwnerSignalResultDto::IdentityChangedBeforeKill;
                }
                PreSigkillCheck::SocketClosedBeforeKill => {
                    break OwnerSignalResultDto::SocketClosedBeforeKill;
                }
                PreSigkillCheck::ReadyForSigkill => {
                    if forced_eperm != 0 && forced_eperm == pid {
                        aborted = true;
                        break OwnerSignalResultDto::PermissionDenied;
                    }
                    let gen_guard = live_policy.read().unwrap_or_else(|e| e.into_inner());
                    if gen_guard.policy_generation != current_gen {
                        drop(gen_guard);
                        if attempts >= 1 {
                            aborted = true;
                            break OwnerSignalResultDto::IdentityChangedBeforeKill;
                        }
                        attempts += 1;
                        let Ok((new_ctx, new_gen)) =
                            refresh_live_policy_ctx(base_policy_ctx, live_policy, la_cache, hooks)
                        else {
                            aborted = true;
                            break OwnerSignalResultDto::UnknownBeforeKill;
                        };
                        let Ok((new_tree, _)) = collect_same_uid_process_tree() else {
                            aborted = true;
                            break OwnerSignalResultDto::UnknownBeforeKill;
                        };
                        ctx = new_ctx;
                        current_gen = new_gen;
                        process_tree = new_tree;
                        peer_ancestry = build_peer_ancestry_cache(&ctx, &process_tree);
                        continue;
                    }
                    let rc = unsafe { libc::kill(pid as libc::c_int, libc::SIGKILL) };
                    drop(gen_guard);
                    if rc == 0 {
                        break OwnerSignalResultDto::SignaledKill;
                    } else {
                        let errno = std::io::Error::last_os_error()
                            .raw_os_error()
                            .unwrap_or(libc::EPERM);
                        if errno == libc::ESRCH {
                            break OwnerSignalResultDto::SignaledTerm;
                        } else {
                            aborted = true;
                            break OwnerSignalResultDto::PermissionDenied;
                        }
                    }
                }
            }
        };
        outcomes.push(((pid, start_abstime), outcome));
    }

    outcomes
}

#[allow(clippy::too_many_arguments)]
fn dispatch_mode_b_immediate_sigkill(
    port: u16,
    ordered_eligible: &[(u32, u64)],
    per_owner_consent: &BTreeMap<(u32, u64), ConsentedOwnerSnapshot>,
    base_policy_ctx: &PortPolicyContext,
    live_policy: &RwLock<LivePortPolicyState>,
    la_cache: &LaunchAgentCache,
    sampled_gen_8b: u64,
    allow_collateral_unknown_override: bool,
    signals_dispatched: &AtomicBool,
    hooks: Option<&PortKillTestHooks>,
) -> ModeBOutcome {
    let (mut ctx, mut current_gen) =
        match refresh_live_policy_ctx(base_policy_ctx, live_policy, la_cache, hooks) {
            Ok(pair) => pair,
            Err(busy_err) => {
                return ModeBOutcome::PreSignalAbort(Box::new(PreSignalAbortKind::Busy(*busy_err)));
            }
        };
    let Ok((mut process_tree, _)) = collect_same_uid_process_tree() else {
        return ModeBOutcome::Dispatched(
            ordered_eligible
                .iter()
                .map(|&o| (o, OwnerSignalResultDto::UnknownBeforeKill))
                .collect(),
        );
    };
    let mut peer_ancestry = build_peer_ancestry_cache(&ctx, &process_tree);
    let force_unknown = hooks.is_some_and(|h| h.force_pre_sigkill_unknown.load(Ordering::Relaxed));
    let force_fd_truncated = hooks.is_some_and(|h| h.force_fd_truncated.load(Ordering::Relaxed));
    let forced_eperm = hooks
        .map(|h| h.force_eperm_pid.load(Ordering::Relaxed))
        .unwrap_or(0);

    let mut outcomes = Vec::new();
    let mut aborted = false;

    for &(pid, start_abstime) in ordered_eligible {
        if aborted {
            outcomes.push((
                (pid, start_abstime),
                OwnerSignalResultDto::SkippedAfterAbort,
            ));
            continue;
        }
        if pid <= 1 || pid == std::process::id() {
            outcomes.push(((pid, start_abstime), OwnerSignalResultDto::PermissionDenied));
            aborted = true;
            continue;
        }
        if force_unknown {
            outcomes.push((
                (pid, start_abstime),
                OwnerSignalResultDto::UnknownBeforeKill,
            ));
            continue;
        }
        let Some(consented) = per_owner_consent.get(&(pid, start_abstime)) else {
            outcomes.push((
                (pid, start_abstime),
                OwnerSignalResultDto::UnknownBeforeKill,
            ));
            continue;
        };

        let mut attempts = 0u8;
        let outcome = loop {
            match revalidate_owner_before_sigkill(
                port,
                pid,
                start_abstime,
                consented,
                &process_tree,
                &peer_ancestry,
                &ctx,
                allow_collateral_unknown_override,
                force_fd_truncated,
                false,
            ) {
                PreSigkillCheck::Exited => break OwnerSignalResultDto::AlreadyExited,
                PreSigkillCheck::UnknownBeforeKill => {
                    break OwnerSignalResultDto::UnknownBeforeKill;
                }
                PreSigkillCheck::IdentityChangedBeforeKill => {
                    if !signals_dispatched.load(Ordering::Acquire) && current_gen != sampled_gen_8b
                    {
                        return ModeBOutcome::PreSignalAbort(Box::new(
                            PreSignalAbortKind::Business(ApiError::new(
                                ErrorCode::ErrPortProtected,
                                "live port policy changed before SIGKILL",
                            )),
                        ));
                    }
                    aborted = true;
                    break OwnerSignalResultDto::IdentityChangedBeforeKill;
                }
                PreSigkillCheck::SocketClosedBeforeKill => {
                    break OwnerSignalResultDto::SocketClosedBeforeKill;
                }
                PreSigkillCheck::ReadyForSigkill => {
                    if forced_eperm != 0 && forced_eperm == pid {
                        aborted = true;
                        break OwnerSignalResultDto::PermissionDenied;
                    }
                    let gen_guard = live_policy.read().unwrap_or_else(|e| e.into_inner());
                    if gen_guard.policy_generation != current_gen {
                        drop(gen_guard);
                        if attempts >= 1 {
                            if !signals_dispatched.load(Ordering::Acquire) {
                                return ModeBOutcome::PreSignalAbort(Box::new(
                                    PreSignalAbortKind::Business(ApiError::new(
                                        ErrorCode::ErrPortProtected,
                                        "live port policy changed concurrently before SIGKILL",
                                    )),
                                ));
                            }
                            aborted = true;
                            break OwnerSignalResultDto::IdentityChangedBeforeKill;
                        }
                        attempts += 1;
                        let (new_ctx, new_gen) = match refresh_live_policy_ctx(
                            base_policy_ctx,
                            live_policy,
                            la_cache,
                            hooks,
                        ) {
                            Ok(pair) => pair,
                            Err(busy_err) => {
                                if !signals_dispatched.load(Ordering::Acquire) {
                                    return ModeBOutcome::PreSignalAbort(Box::new(
                                        PreSignalAbortKind::Busy(*busy_err),
                                    ));
                                }
                                aborted = true;
                                break OwnerSignalResultDto::UnknownBeforeKill;
                            }
                        };
                        let Ok((new_tree, _)) = collect_same_uid_process_tree() else {
                            aborted = true;
                            break OwnerSignalResultDto::UnknownBeforeKill;
                        };
                        ctx = new_ctx;
                        current_gen = new_gen;
                        process_tree = new_tree;
                        peer_ancestry = build_peer_ancestry_cache(&ctx, &process_tree);
                        continue;
                    }
                    // Set `signals_dispatched` IMMEDIATELY BEFORE the first `libc::kill(2)` syscall.
                    signals_dispatched.store(true, Ordering::SeqCst);
                    let rc = unsafe { libc::kill(pid as libc::c_int, libc::SIGKILL) };
                    drop(gen_guard);
                    if rc == 0 {
                        break OwnerSignalResultDto::SignaledKill;
                    } else {
                        let errno = std::io::Error::last_os_error()
                            .raw_os_error()
                            .unwrap_or(libc::EPERM);
                        if errno == libc::ESRCH {
                            break OwnerSignalResultDto::AlreadyExited;
                        } else {
                            aborted = true;
                            break OwnerSignalResultDto::PermissionDenied;
                        }
                    }
                }
            }
        };
        outcomes.push(((pid, start_abstime), outcome));
    }

    ModeBOutcome::Dispatched(outcomes)
}

#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreSigkillCheck {
    Exited,
    UnknownBeforeKill,
    IdentityChangedBeforeKill,
    SocketClosedBeforeKill,
    ReadyForSigkill,
}

#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub fn evaluate_pre_sigkill_alive_probe(
    port: u16,
    meta: &ScannedProcessMeta,
    all_listening_endpoints: &BTreeSet<(u16, String, IpFamily)>,
    fd_truncated: bool,
    scan_truncated_globally: bool,
    consented: &ConsentedOwnerSnapshot,
    process_tree: &BTreeMap<u32, ProcessTreeNode>,
    peer_ancestry: &PeerAncestryCache,
    ctx: &PortPolicyContext,
    allow_collateral_unknown_override: bool,
) -> PreSigkillCheck {
    let mut effective_meta = meta.clone();
    if fd_truncated && !effective_meta.fd_truncated {
        effective_meta.fd_truncated = true;
    }
    let eval = evaluate_owner_policy(
        &effective_meta,
        all_listening_endpoints,
        port,
        scan_truncated_globally,
        process_tree,
        peer_ancestry,
        ctx,
    );
    if eval.protection == ProtectionTier::AbsoluteHardDeny
        || eval.protection_completeness == ProtectionCompleteness::IdentityOrRegistryUnknown
    {
        return PreSigkillCheck::IdentityChangedBeforeKill;
    }
    if meta.exe_dev != Some(consented.exe_dev) || meta.exe_ino != Some(consented.exe_ino) {
        return PreSigkillCheck::IdentityChangedBeforeKill;
    }
    if eval.protection > consented.protection
        || eval.supervisor_tier > consented.supervisor_tier
        || (eval.protection != ProtectionTier::Unprotected
            && eval.protection_reason_code != consented.protection_reason_code)
    {
        return PreSigkillCheck::IdentityChangedBeforeKill;
    }
    let current_collateral: BTreeSet<(u16, String, IpFamily)> = all_listening_endpoints
        .iter()
        .filter(|(p, _, _)| *p != port)
        .cloned()
        .collect();
    if !current_collateral.is_subset(&consented.collateral_endpoints) {
        return PreSigkillCheck::IdentityChangedBeforeKill;
    }
    let current_targets: BTreeSet<(String, IpFamily)> = all_listening_endpoints
        .iter()
        .filter(|(p, _, _)| *p == port)
        .map(|(_, addr, fam)| (addr.clone(), *fam))
        .collect();
    if !current_targets.is_subset(&consented.target_endpoints) {
        return PreSigkillCheck::IdentityChangedBeforeKill;
    }
    if fd_truncated {
        return PreSigkillCheck::UnknownBeforeKill;
    }
    if eval.protection_completeness == ProtectionCompleteness::CollateralUnknown
        && !allow_collateral_unknown_override
    {
        return PreSigkillCheck::UnknownBeforeKill;
    }
    if eval.protection_completeness > consented.completeness {
        return PreSigkillCheck::IdentityChangedBeforeKill;
    }
    if current_targets.is_empty() {
        return PreSigkillCheck::SocketClosedBeforeKill;
    }
    PreSigkillCheck::ReadyForSigkill
}

#[allow(clippy::too_many_arguments)]
fn revalidate_owner_before_sigkill(
    port: u16,
    pid: u32,
    start_abstime: u64,
    consented: &ConsentedOwnerSnapshot,
    process_tree: &BTreeMap<u32, ProcessTreeNode>,
    peer_ancestry: &PeerAncestryCache,
    ctx: &PortPolicyContext,
    allow_collateral_unknown_override: bool,
    force_fd_truncated: bool,
    _after_sigterm: bool,
) -> PreSigkillCheck {
    match probe_process_listening_meta(pid, Some(start_abstime)) {
        SingleProcessProbeOutcome::Exited => PreSigkillCheck::Exited,
        SingleProcessProbeOutcome::PermissionDenied => PreSigkillCheck::UnknownBeforeKill,
        SingleProcessProbeOutcome::Alive {
            meta,
            all_listening_endpoints,
            fd_truncated,
        } => evaluate_pre_sigkill_alive_probe(
            port,
            &meta,
            &all_listening_endpoints,
            fd_truncated || force_fd_truncated,
            false,
            consented,
            process_tree,
            peer_ancestry,
            ctx,
            allow_collateral_unknown_override,
        ),
    }
}

fn build_step11_kill_port_response(
    port: u16,
    plan_target_rss_mb: u64,
    baseline: &PreSignalBaseline,
    final_scan: &ListeningPortScanResult,
    per_owner_results: Vec<OwnerKillOutcomeDto>,
    target_owners: &BTreeSet<(u32, u64)>,
    policy_ctx: &PortPolicyContext,
) -> KillPortResponse {
    let evaluated_groups = evaluate_scan_groups(final_scan, policy_ctx);
    let remaining_sockets: Vec<DevPortSocketDto> = evaluated_groups
        .iter()
        .find(|g| g.port == port)
        .map(|g| g.sockets.iter().map(evaluated_socket_to_dto).collect())
        .unwrap_or_default();

    let mut live_owner_ids: BTreeSet<(u32, u64)> = BTreeSet::new();
    let mut live_endpoints: Vec<(u32, u64, String, IpFamily)> = Vec::new();
    let mut any_non_target_supervisor = false;
    let mut remaining_target_rss_mb = 0u64;

    if let Some(group) = evaluated_groups.iter().find(|g| g.port == port) {
        let mut counted_rss = BTreeSet::new();
        for sock in &group.sockets {
            for owner in &sock.owners {
                let id = (owner.pid, owner.start_abstime);
                live_owner_ids.insert(id);
                live_endpoints.push((
                    owner.pid,
                    owner.start_abstime,
                    sock.bind_addr.clone(),
                    sock.family,
                ));
                if target_owners.contains(&id) && counted_rss.insert(id) {
                    remaining_target_rss_mb = remaining_target_rss_mb.saturating_add(owner.rss_mb);
                }
                if !target_owners.contains(&id)
                    && matches!(
                        owner.supervisor_tier,
                        SupervisorTier::ConfirmedSupervisor | SupervisorTier::SuspectedSupervisor
                    )
                {
                    any_non_target_supervisor = true;
                }
            }
        }
    }
    let target_rss_mb = plan_target_rss_mb.max(remaining_target_rss_mb);

    let any_target_still_listening = live_owner_ids.iter().any(|id| target_owners.contains(id));
    let any_inherited_descendant = baseline.baseline_completeness
        == VerificationCompleteness::SameUidComplete
        && live_owner_ids
            .iter()
            .any(|id| baseline.baseline_target_descendants.contains(id));
    let any_preexisting_unselected = live_endpoints
        .iter()
        .any(|ep| baseline.baseline_unselected_owners.contains(ep));
    let any_partial_or_aborted_owner = per_owner_results.iter().any(|r| {
        matches!(
            r.result,
            OwnerSignalResultDto::PermissionDenied
                | OwnerSignalResultDto::SkippedAfterAbort
                | OwnerSignalResultDto::UnknownBeforeKill
        )
    });

    let outcome = if any_target_still_listening {
        KillPortOutcomeDto::StillListeningSameOwner
    } else if any_inherited_descendant {
        KillPortOutcomeDto::InheritedSocketOwner
    } else if any_preexisting_unselected || any_partial_or_aborted_owner {
        KillPortOutcomeDto::PartiallyFreed
    } else if !live_endpoints.is_empty() {
        if baseline.baseline_completeness == VerificationCompleteness::SameUidComplete {
            KillPortOutcomeDto::NewOwnerListening
        } else {
            KillPortOutcomeDto::UnverifiedPartial
        }
    } else if final_scan.verification_completeness == VerificationCompleteness::SameUidPartial {
        KillPortOutcomeDto::UnverifiedPartial
    } else {
        KillPortOutcomeDto::FreedObserved
    };

    let respawn_suspected =
        outcome == KillPortOutcomeDto::NewOwnerListening && any_non_target_supervisor;

    KillPortResponse {
        port,
        outcome,
        verification_scope: VERIFICATION_SCOPE_SAME_UID.to_string(),
        verification_completeness: map_verification_completeness(
            final_scan.verification_completeness,
        ),
        partial_reasons: final_scan
            .partial_reasons
            .iter()
            .copied()
            .map(map_partial_reason)
            .collect(),
        other_uid_pids_skipped: final_scan.other_uid_pids_skipped,
        respawn_suspected,
        per_owner_results,
        target_rss_mb,
        remaining_sockets,
        persistence_warning: None,
        audit_warning: None,
    }
}

fn verify_direct_kill_row_binding(
    row: &PortKillIdempotencyRow,
    caller_identity: &str,
    plan_hash: &str,
    key_hash: &str,
    live_plan_opt: Option<&StoredPlan>,
) -> Result<(), Box<ApiError>> {
    if row.caller_identity.as_deref() != Some(caller_identity)
        || row.command_name.as_deref() != Some("kill_port")
    {
        return Err(Box::new(ApiError::new(
            ErrorCode::ErrIdempotencyConflict,
            "idempotency_key is bound to a different caller or command",
        )));
    }

    let plan_hash_matches = row.plan_hash.as_deref() == Some(plan_hash);
    let live_plan_matches = live_plan_opt.is_some_and(|lp| {
        lp.bound_key_hash == key_hash
            && row.payload_sha256.as_deref() == Some(lp.payload_sha256.as_str())
    });

    if !plan_hash_matches && !live_plan_matches {
        return Err(Box::new(ApiError::new(
            ErrorCode::ErrIdempotencyConflict,
            "idempotency_key does not match stored plan_hash or bound live plan",
        )));
    }
    Ok(())
}

fn decode_idempotent_result(
    response_json: Option<&str>,
) -> Result<IdempotentKillPortResult, Box<ApiError>> {
    let raw = response_json.ok_or_else(|| {
        Box::new(ApiError::new(
            ErrorCode::ErrInternal,
            "completed kill_port idempotency row missing response_json",
        ))
    })?;
    serde_json::from_str::<IdempotentKillPortResult>(raw).map_err(|e| {
        Box::new(ApiError::new(
            ErrorCode::ErrInternal,
            format!("failed decoding cached IdempotentKillPortResult: {e}"),
        ))
    })
}

fn sort_owners_leaf_first(
    owners: &BTreeSet<(u32, u64)>,
    process_tree: &BTreeMap<u32, ProcessTreeNode>,
) -> Vec<(u32, u64)> {
    let mut depth_map: HashMap<(u32, u64), usize> = HashMap::with_capacity(owners.len());
    for &(pid, start) in owners {
        let mut depth = 0usize;
        let mut seen = BTreeSet::new();
        seen.insert(pid);
        let mut cur_ppid = process_tree.get(&pid).map(|n| n.ppid).unwrap_or(0);
        while cur_ppid > 1 && seen.insert(cur_ppid) {
            if let Some(parent_node) = process_tree.get(&cur_ppid) {
                if owners.contains(&(parent_node.pid, parent_node.start_abstime)) {
                    depth += 1;
                }
                cur_ppid = parent_node.ppid;
            } else {
                break;
            }
            if depth >= owners.len() {
                break;
            }
        }
        depth_map.insert((pid, start), depth);
    }

    let mut ordered: Vec<(u32, u64)> = owners.iter().copied().collect();
    ordered.sort_by(|a, b| {
        let da = depth_map.get(a).copied().unwrap_or(0);
        let db = depth_map.get(b).copied().unwrap_or(0);
        db.cmp(&da).then_with(|| b.0.cmp(&a.0))
    });
    ordered
}

#[allow(clippy::too_many_arguments)]
pub fn build_base_port_policy_context(
    home: &std::path::Path,
    allowed_cli_exes: &[PathBuf],
    broker_bin: Option<&std::path::Path>,
    broker_pid: Option<u32>,
    connected_ui_peers: &[(u32, u64)],
    managed_mcp_roots: BTreeSet<(u32, u64)>,
    managed_registry_state: ManagedMcpRegistryState,
    user_protected_apps: &[String],
    requesting_peer: &PeerContext,
) -> PortPolicyContext {
    let mut ctx = PortPolicyContext {
        current_euid: unsafe { libc::geteuid() },
        managed_mcp_roots,
        managed_registry_state,
        ..PortPolicyContext::default()
    };
    ctx.set_user_protected_apps(user_protected_apps.iter());

    // Self identities: daemon + broker + installed MCP Pulse binaries.
    let self_pid = std::process::id();
    let self_start = read_proc_start_abstime(self_pid).unwrap_or(0);
    let self_exe = read_process_pidpath(self_pid);
    ctx.self_identities.push(known_identity_from_path(
        self_pid,
        self_start,
        self_exe.as_deref(),
        Some("dev.mcppulse.daemon"),
    ));
    ctx.self_descendant_roots.push(PortOwnerId {
        pid: self_pid,
        start_abstime: self_start,
    });
    if self_start > 0 {
        ctx.protected_peer_roots.push(PortOwnerId {
            pid: self_pid,
            start_abstime: self_start,
        });
    }

    if let Some(bpid) = broker_pid {
        add_broker_to_policy_ctx(&mut ctx, bpid);
    }

    for cli_bin in allowed_cli_exes {
        register_self_binary_path(&mut ctx, cli_bin);
    }
    if let Some(bb) = broker_bin {
        register_self_binary_path(&mut ctx, bb);
    }
    register_self_binary_path(&mut ctx, &home.join(".local/bin/mcp-pulsed"));
    register_self_binary_path(
        &mut ctx,
        &PathBuf::from("/Applications/MCPPulse.app/Contents/MacOS/MCPPulse"),
    );
    register_self_binary_path(
        &mut ctx,
        &home.join("Applications/MCPPulse.app/Contents/MacOS/MCPPulse"),
    );

    for &(ui_pid, ui_start) in connected_ui_peers {
        if ui_pid > 1 && ui_start > 0 {
            ctx.protected_peer_roots.push(PortOwnerId {
                pid: ui_pid,
                start_abstime: ui_start,
            });
        }
    }
    if requesting_peer.peer_pid > 1 && requesting_peer.peer_start_abstime > 0 {
        ctx.protected_peer_roots.push(PortOwnerId {
            pid: requesting_peer.peer_pid,
            start_abstime: requesting_peer.peer_start_abstime,
        });
    }

    ctx
}

fn add_broker_to_policy_ctx(ctx: &mut PortPolicyContext, bpid: u32) {
    if bpid > 1 {
        let bstart = read_proc_start_abstime(bpid).unwrap_or(0);
        let bexe = read_process_pidpath(bpid);
        ctx.self_identities.push(known_identity_from_path(
            bpid,
            bstart,
            bexe.as_deref(),
            Some("dev.mcppulse.broker"),
        ));
        ctx.self_descendant_roots.push(PortOwnerId {
            pid: bpid,
            start_abstime: bstart,
        });
        if bstart > 0 {
            ctx.protected_peer_roots.push(PortOwnerId {
                pid: bpid,
                start_abstime: bstart,
            });
        }
    }
}

fn refresh_live_policy_ctx(
    base: &PortPolicyContext,
    live: &RwLock<LivePortPolicyState>,
    la_cache: &LaunchAgentCache,
    hooks: Option<&PortKillTestHooks>,
) -> Result<(PortPolicyContext, u64), Box<ApiError>> {
    // Load LaunchAgent hints BEFORE sampling live policy state so live policy generation covers the whole view.
    let (gen_rt, conf_exes) = la_cache.get_or_refresh()?;

    let snapshot = live.read().unwrap_or_else(|e| e.into_inner()).clone();
    let sampled_generation = snapshot.policy_generation;

    let mut ctx = base.clone();
    ctx.set_user_protected_apps(snapshot.protected_apps.iter());
    ctx.managed_mcp_roots = snapshot.managed_mcp_roots;
    ctx.managed_registry_state = snapshot.managed_registry_state;

    let prev_broker_pids: BTreeSet<u32> = ctx
        .self_identities
        .iter()
        .filter(|id| id.bundle_or_signing_id.as_deref() == Some("dev.mcppulse.broker"))
        .map(|id| id.pid)
        .collect();
    if !prev_broker_pids.is_empty() {
        ctx.self_identities
            .retain(|id| id.bundle_or_signing_id.as_deref() != Some("dev.mcppulse.broker"));
        let self_pid = std::process::id();
        ctx.self_descendant_roots
            .retain(|r| r.pid == self_pid || !prev_broker_pids.contains(&r.pid));
        ctx.protected_peer_roots
            .retain(|r| r.pid == self_pid || !prev_broker_pids.contains(&r.pid));
    }
    if let Some(bpid) = snapshot.broker_pid {
        add_broker_to_policy_ctx(&mut ctx, bpid);
    }

    for &(ui_pid, ui_start) in &snapshot.connected_ui_peers {
        if ui_pid > 1 && ui_start > 0 {
            let owner = PortOwnerId {
                pid: ui_pid,
                start_abstime: ui_start,
            };
            if !ctx.protected_peer_roots.contains(&owner) {
                ctx.protected_peer_roots.push(owner);
            }
        }
    }

    ctx.launch_agent_generic_runtime_exes = gen_rt;
    ctx.confirmed_launchd_service_exes = conf_exes;

    if hooks.is_some_and(|h| h.force_managed_registry_stale.load(Ordering::Relaxed)) {
        ctx.managed_registry_state = ManagedMcpRegistryState::StaleOrUnreadable;
    }
    Ok((ctx, sampled_generation))
}

fn validate_prepare_targets(
    raw_scan: &ListeningPortScanResult,
    port: u16,
    target_owners: &[PortOwnerRef],
    dry_run: bool,
) -> Result<BTreeSet<(u32, u64)>, Box<ApiError>> {
    let Some(group) = raw_scan.groups.iter().find(|g| g.port == port) else {
        return Err(Box::new(ApiError::new(
            ErrorCode::ErrPortNotFound,
            format!("no listening process found on TCP port {port}"),
        )));
    };

    let mut all_group_owners: BTreeSet<(u32, u64)> = BTreeSet::new();
    for sock in &group.sockets {
        for owner in &sock.owners {
            all_group_owners.insert((owner.pid, owner.start_abstime));
        }
    }

    let canonical_owners: BTreeSet<(u32, u64)> = if target_owners.is_empty() {
        if !dry_run {
            return Err(Box::new(ApiError::new(
                ErrorCode::ErrInvalidArgument,
                "target_owners must contain 1..=32 owners when dry_run=false",
            )));
        }
        if all_group_owners.len() > 1 {
            return Err(Box::new(ApiError::new(
                ErrorCode::ErrPortMultiOwner,
                format!(
                    "port {port} has {} listening owners; specify explicit --owner <pid>:<start_abstime>",
                    all_group_owners.len()
                ),
            )));
        }
        all_group_owners.clone()
    } else {
        let set = canonical_owner_set(target_owners);
        if set.is_empty() || set.len() > MAX_TARGET_OWNERS_PER_PLAN {
            return Err(Box::new(ApiError::new(
                ErrorCode::ErrInvalidArgument,
                "target_owners must contain 1..=32 distinct owners",
            )));
        }
        set
    };

    for &(pid, start_abstime) in &canonical_owners {
        if !all_group_owners.contains(&(pid, start_abstime)) {
            return Err(Box::new(ApiError::new(
                ErrorCode::ErrPortOwnerChanged,
                format!("owner {pid}:{start_abstime} is not listening on port {port} in snapshot"),
            )));
        }
    }

    Ok(canonical_owners)
}

struct JsonByteCounter(usize);

impl Write for JsonByteCounter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len());
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn serialized_json_len<T: serde::Serialize>(val: &T) -> usize {
    let mut counter = JsonByteCounter(0);
    if serde_json::to_writer(&mut counter, val).is_ok() {
        counter.0
    } else {
        usize::MAX
    }
}

fn truncate_utf8_chars(s: &mut String, max_chars: usize) {
    if let Some((byte_idx, _)) = s.char_indices().nth(max_chars) {
        s.truncate(byte_idx);
    }
}

pub fn enforce_list_dev_ports_frame_budget(resp: &mut ListDevPortsResponse) {
    for group in &mut resp.groups {
        for sock in &mut group.sockets {
            for owner in &mut sock.owners {
                truncate_utf8_chars(&mut owner.exe_basename, MAX_DEV_PORT_DISPLAY_STR_CHARS);
                if let Some(ref mut app) = owner.host_app_name {
                    truncate_utf8_chars(app, MAX_DEV_PORT_DISPLAY_STR_CHARS);
                }
                if let Some(ref mut bid) = owner.bundle_id {
                    truncate_utf8_chars(bid, MAX_DEV_PORT_DISPLAY_STR_CHARS);
                }
            }
        }
    }

    if serialized_json_len(resp) <= MAX_LIST_DEV_PORTS_PAYLOAD_BYTES {
        return;
    }

    resp.verification_completeness = VerificationCompletenessDto::SameUidPartial;
    if !resp
        .partial_reasons
        .contains(&PartialScanReasonDto::ListenerCapExceeded)
    {
        resp.partial_reasons
            .push(PartialScanReasonDto::ListenerCapExceeded);
    }

    let all_groups = std::mem::take(&mut resp.groups);
    let mut running_len = serialized_json_len(resp);
    for group in all_groups {
        let g_len = serialized_json_len(&group);
        let sep = usize::from(!resp.groups.is_empty());
        if running_len.saturating_add(sep).saturating_add(g_len) <= MAX_LIST_DEV_PORTS_PAYLOAD_BYTES
        {
            running_len = running_len.saturating_add(sep).saturating_add(g_len);
            resp.groups.push(group);
        } else {
            break;
        }
    }

    while serialized_json_len(resp) > MAX_LIST_DEV_PORTS_PAYLOAD_BYTES && !resp.groups.is_empty() {
        resp.groups.pop();
    }
}

fn known_identity_from_path(
    pid: u32,
    start_abstime: u64,
    exe_path: Option<&str>,
    signing_id: Option<&str>,
) -> KnownProcessIdentity {
    use std::os::unix::fs::MetadataExt;
    let canon = exe_path.and_then(|p| std::fs::canonicalize(p).ok());
    let meta = canon
        .as_deref()
        .and_then(|p| std::fs::metadata(p).ok())
        .or_else(|| exe_path.and_then(|p| std::fs::metadata(p).ok()));
    KnownProcessIdentity {
        pid,
        start_abstime,
        canonical_exe_path: canon.map(|p| p.to_string_lossy().into_owned()),
        exe_dev: meta.as_ref().map(|m| m.dev()),
        exe_ino: meta.as_ref().map(|m| m.ino()),
        bundle_or_signing_id: signing_id.map(str::to_string),
    }
}

fn register_self_binary_path(ctx: &mut PortPolicyContext, path: &std::path::Path) {
    use std::os::unix::fs::MetadataExt;
    if let Ok(canon) = std::fs::canonicalize(path) {
        if let Ok(meta) = std::fs::metadata(&canon) {
            ctx.self_canonical_exes
                .insert(canon.to_string_lossy().into_owned());
            ctx.self_inodes.insert((meta.dev(), meta.ino()));
        }
    }
}

pub fn compute_port_kill_payload_sha256(
    is_ui: bool,
    port: u16,
    owners: &BTreeSet<(u32, u64)>,
    immediate_kill: bool,
) -> String {
    let mut h = Sha256::new();
    h.update(b"mcp-pulse-kill-port-payload-v1");
    h.update([u8::from(is_ui)]);
    h.update(port.to_be_bytes());
    h.update((owners.len() as u64).to_be_bytes());
    for &(pid, start_abstime) in owners {
        h.update(pid.to_be_bytes());
        h.update(start_abstime.to_be_bytes());
    }
    h.update([u8::from(immediate_kill)]);
    hex::encode(h.finalize())
}

fn canonical_owner_set(owners: &[PortOwnerRef]) -> BTreeSet<(u32, u64)> {
    let mapped: Vec<PortOwnerId> = owners
        .iter()
        .map(|o| PortOwnerId {
            pid: o.pid,
            start_abstime: o.start_abstime,
        })
        .collect();
    canonicalize_owner_ids(&mapped)
}

fn mint_128bit_hex_token() -> String {
    let mut h = Sha256::new();
    h.update(Uuid::new_v4().as_bytes());
    h.update(Uuid::new_v4().as_bytes());
    hex::encode(&h.finalize()[..16])
}

fn sha256_hex(input: &str) -> String {
    hex::encode(Sha256::digest(input.as_bytes()))
}

fn constant_time_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn map_port_db_err(err: &mcp_pulse_core::CoreError) -> ApiError {
    if is_db_busy_or_locked(err) {
        ApiError::new(
            ErrorCode::ErrPortBusyRetryable,
            "SQLite busy during Dev Ports operation; retry shortly",
        )
    } else {
        ApiError::new(ErrorCode::ErrInternal, format!("database error: {err}"))
    }
}

fn synthetic_timeout_scan_result() -> ListeningPortScanResult {
    ListeningPortScanResult {
        groups: Vec::new(),
        verification_completeness: VerificationCompleteness::SameUidPartial,
        partial_reasons: vec![PartialScanReason::ScanTimeout],
        other_uid_pids_skipped: 0,
        total_listeners_observed: 0,
        scan_truncated_globally: true,
        processes_by_pid: BTreeMap::new(),
        process_tree: BTreeMap::new(),
    }
}

fn synthetic_eperm_scan_result() -> ListeningPortScanResult {
    ListeningPortScanResult {
        groups: Vec::new(),
        verification_completeness: VerificationCompleteness::SameUidPartial,
        partial_reasons: vec![PartialScanReason::SameUidEperm],
        other_uid_pids_skipped: 0,
        total_listeners_observed: 0,
        scan_truncated_globally: true,
        processes_by_pid: BTreeMap::new(),
        process_tree: BTreeMap::new(),
    }
}

fn send_ok_reply<T: serde::Serialize>(
    reply_tx: Option<oneshot::Sender<ActorReply>>,
    request_id: Uuid,
    replayed: bool,
    value: &T,
) {
    if let Some(tx) = reply_tx {
        let resp = ResponseEnvelope::ok(request_id, replayed, value).unwrap_or_else(|e| {
            ResponseEnvelope::err(
                request_id,
                replayed,
                ApiError::new(ErrorCode::ErrInternal, e.to_string()),
            )
        });
        let _ = tx.send(ActorReply::Immediate(resp));
    }
}

fn send_err_reply(
    reply_tx: Option<oneshot::Sender<ActorReply>>,
    request_id: Uuid,
    error: ApiError,
) {
    send_err_reply_replayed(reply_tx, request_id, false, error);
}

fn send_err_reply_replayed(
    reply_tx: Option<oneshot::Sender<ActorReply>>,
    request_id: Uuid,
    replayed: bool,
    error: ApiError,
) {
    if let Some(tx) = reply_tx {
        let _ = tx.send(ActorReply::Immediate(ResponseEnvelope::err(
            request_id, replayed, error,
        )));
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

fn map_ip_family_from_eval(f: IpFamily) -> IpFamilyDto {
    match f {
        IpFamily::Ipv4 => IpFamilyDto::Ipv4,
        IpFamily::Ipv6 => IpFamilyDto::Ipv6,
    }
}

fn map_exposure(e: BindExposure) -> BindExposureDto {
    match e {
        BindExposure::Loopback => BindExposureDto::Loopback,
        BindExposure::AllInterfaces => BindExposureDto::AllInterfaces,
        BindExposure::SpecificInterface => BindExposureDto::SpecificInterface,
    }
}

fn map_verification_completeness(c: VerificationCompleteness) -> VerificationCompletenessDto {
    match c {
        VerificationCompleteness::SameUidComplete => VerificationCompletenessDto::SameUidComplete,
        VerificationCompleteness::SameUidPartial => VerificationCompletenessDto::SameUidPartial,
    }
}

fn map_partial_reason(r: PartialScanReason) -> PartialScanReasonDto {
    match r {
        PartialScanReason::SameUidEperm => PartialScanReasonDto::SameUidEperm,
        PartialScanReason::FdCapExceeded => PartialScanReasonDto::FdCapExceeded,
        PartialScanReason::ListenerCapExceeded => PartialScanReasonDto::ListenerCapExceeded,
        PartialScanReason::ScanTimeout => PartialScanReasonDto::ScanTimeout,
        PartialScanReason::ProcessExitedDuringScan => PartialScanReasonDto::ProcessExitedDuringScan,
    }
}

fn map_runtime_hint(h: RuntimeHint) -> RuntimeHintDto {
    match h {
        RuntimeHint::Node => RuntimeHintDto::Node,
        RuntimeHint::Bun => RuntimeHintDto::Bun,
        RuntimeHint::Deno => RuntimeHintDto::Deno,
        RuntimeHint::Python => RuntimeHintDto::Python,
        RuntimeHint::Ruby => RuntimeHintDto::Ruby,
        RuntimeHint::Java => RuntimeHintDto::Java,
        RuntimeHint::Go => RuntimeHintDto::Go,
        RuntimeHint::Php => RuntimeHintDto::Php,
        RuntimeHint::Vite => RuntimeHintDto::Vite,
        RuntimeHint::Next => RuntimeHintDto::Next,
        RuntimeHint::Nuxt => RuntimeHintDto::Nuxt,
        RuntimeHint::Webpack => RuntimeHintDto::Webpack,
        RuntimeHint::Esbuild => RuntimeHintDto::Esbuild,
        RuntimeHint::Tsx => RuntimeHintDto::Tsx,
        RuntimeHint::Uvicorn => RuntimeHintDto::Uvicorn,
        RuntimeHint::Gunicorn => RuntimeHintDto::Gunicorn,
        RuntimeHint::Django => RuntimeHintDto::Django,
        RuntimeHint::Flask => RuntimeHintDto::Flask,
        RuntimeHint::Fastapi => RuntimeHintDto::Fastapi,
        RuntimeHint::Rails => RuntimeHintDto::Rails,
        RuntimeHint::Cargo => RuntimeHintDto::Cargo,
        RuntimeHint::Spring => RuntimeHintDto::Spring,
        RuntimeHint::Postgres => RuntimeHintDto::Postgres,
        RuntimeHint::Mysql => RuntimeHintDto::Mysql,
        RuntimeHint::Redis => RuntimeHintDto::Redis,
        RuntimeHint::Mongo => RuntimeHintDto::Mongo,
        RuntimeHint::Docker => RuntimeHintDto::Docker,
        RuntimeHint::Chrome => RuntimeHintDto::Chrome,
        RuntimeHint::Unknown => RuntimeHintDto::Unknown,
    }
}

fn map_protection_tier(t: ProtectionTier) -> ProtectionTierDto {
    match t {
        ProtectionTier::AbsoluteHardDeny => ProtectionTierDto::AbsoluteHardDeny,
        ProtectionTier::ProtectedOverrideableByUi => ProtectionTierDto::ProtectedOverrideableByUi,
        ProtectionTier::Unprotected => ProtectionTierDto::Unprotected,
    }
}

fn map_protection_completeness(c: ProtectionCompleteness) -> ProtectionCompletenessDto {
    match c {
        ProtectionCompleteness::Complete => ProtectionCompletenessDto::Complete,
        ProtectionCompleteness::CollateralUnknown => ProtectionCompletenessDto::CollateralUnknown,
        ProtectionCompleteness::IdentityOrRegistryUnknown => {
            ProtectionCompletenessDto::IdentityOrRegistryUnknown
        }
    }
}

fn map_supervisor_tier(t: SupervisorTier) -> SupervisorTierDto {
    match t {
        SupervisorTier::ConfirmedSupervisor => SupervisorTierDto::ConfirmedSupervisor,
        SupervisorTier::SuspectedSupervisor => SupervisorTierDto::SuspectedSupervisor,
        SupervisorTier::OrphanDevCandidate => SupervisorTierDto::OrphanDevCandidate,
        SupervisorTier::Normal => SupervisorTierDto::Normal,
    }
}

fn ensure_compact_cwd_snippet(raw: Option<&str>) -> Option<String> {
    let s = raw?.trim();
    if s.is_empty() {
        return None;
    }
    if s.starts_with('/') {
        // Defense-in-depth per SECURITY.md:64: never expose a raw absolute OS path in Dev Ports IPC.
        mcp_pulse_core::macos::port_probe::sanitize_cwd_snippet(s, None)
    } else {
        Some(s.to_string())
    }
}

fn evaluated_socket_to_dto(
    s: &mcp_pulse_core::policy::port_policy::EvaluatedDevPortSocket,
) -> DevPortSocketDto {
    DevPortSocketDto {
        bind_addr: s.bind_addr.clone(),
        family: map_ip_family_from_eval(s.family),
        exposure: map_exposure(s.exposure),
        owners: s
            .owners
            .iter()
            .map(|o| DevPortOwnerDto {
                pid: o.pid,
                start_abstime: o.start_abstime,
                ppid: o.ppid,
                parent_in_same_port_group: o.parent_in_same_port_group,
                exe_basename: o.exe_basename.clone(),
                bundle_id: o.bundle_id.clone(),
                host_app_name: o.host_app_name.clone(),
                rss_mb: o.rss_mb,
                uptime_secs: o.uptime_secs,
                runtime_hint: map_runtime_hint(o.runtime_hint),
                protection: map_protection_tier(o.protection),
                protection_reason_code: o.protection_reason_code.clone(),
                protection_completeness: map_protection_completeness(o.protection_completeness),
                supervisor_tier: map_supervisor_tier(o.supervisor_tier),
                supervisor_hint_code: o.supervisor_hint_code.clone(),
                collateral_ports_count: o.collateral_ports_count,
                other_listening_ports: o.other_listening_ports.clone(),
                other_listening_ports_truncated: o.other_listening_ports_truncated,
                cwd_snippet: ensure_compact_cwd_snippet(o.cwd_snippet.as_deref()),
            })
            .collect(),
    }
}

fn evaluated_group_to_dto(g: &EvaluatedDevPortGroup) -> DevPortGroupDto {
    DevPortGroupDto {
        port: g.port,
        sockets: g.sockets.iter().map(evaluated_socket_to_dto).collect(),
        total_rss_mb: g.total_rss_mb,
        any_lan_exposed: g.any_lan_exposed,
        is_known_dev_port_hint: g.is_known_dev_port_hint,
    }
}

fn map_port_endpoint(e: &PortEndpoint) -> PortEndpointDto {
    PortEndpointDto {
        bind_addr: e.bind_addr.clone(),
        family: map_ip_family_from_eval(e.family),
        exposure: map_exposure(e.exposure),
    }
}

fn kill_port_plan_to_dto(
    plan: &mcp_pulse_core::policy::port_policy::KillPortPlan,
    plan_id: Option<String>,
    confirm_nonce: Option<String>,
    expires_at_unix_ms: Option<u64>,
) -> KillPortPlanDto {
    KillPortPlanDto {
        plan_id,
        confirm_nonce,
        port: plan.port,
        immediate_kill: plan.immediate_kill,
        verified_owners: plan
            .verified_owners
            .iter()
            .map(|o| VerifiedPortOwnerDto {
                pid: o.pid,
                start_abstime: o.start_abstime,
                exe_basename: o.exe_basename.clone(),
                bundle_id: o.bundle_id.clone(),
                host_app_name: o.host_app_name.clone(),
                runtime_hint: map_runtime_hint(o.runtime_hint),
                rss_mb: o.rss_mb,
                target_endpoints: o.target_endpoints.iter().map(map_port_endpoint).collect(),
                protection: map_protection_tier(o.protection),
                protection_reason_code: o.protection_reason_code.clone(),
                protection_completeness: map_protection_completeness(o.protection_completeness),
                supervisor_tier: map_supervisor_tier(o.supervisor_tier),
                supervisor_hint_code: o.supervisor_hint_code.clone(),
                collateral_ports_count: o.collateral_ports_count,
                other_listening_ports: o.other_listening_ports.clone(),
                other_listening_ports_truncated: o.other_listening_ports_truncated,
                protected_collateral_ports: o.protected_collateral_ports.clone(),
            })
            .collect(),
        aggregate_protection: map_protection_tier(plan.aggregate_protection),
        protection_completeness: map_protection_completeness(plan.protection_completeness),
        subset_leaves_remaining_owners: plan.subset_leaves_remaining_owners,
        risk_digest: plan.risk_digest.clone(),
        warning_code: plan.warning_code.clone(),
        supervisor_hint_code: plan.supervisor_hint_code.clone(),
        target_rss_mb: plan.target_rss_mb,
        expires_at_unix_ms,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_scan_coordinator_shares_raw_cache_across_include_all_modes() {
        let coord = ScanCoordinator::new();
        let (ts1, scan1) = coord.request_list_scan(false, false, None).await.unwrap();
        let (ts2, scan2) = coord.request_list_scan(true, false, None).await.unwrap();
        assert_eq!(ts1, ts2, "include_all toggle must reuse cached raw scan");
        assert!(
            Arc::ptr_eq(&scan1, &scan2),
            "include_all=false and include_all=true must share the exact cached Arc<ListeningPortScanResult>"
        );
    }

    #[test]
    fn test_evaluated_group_to_dto_propagates_cwd_snippet_deterministically() {
        use mcp_pulse_core::macos::port_probe::{BindExposure, IpFamily, RuntimeHint};
        use mcp_pulse_core::policy::port_policy::{
            EvaluatedDevPortGroup, EvaluatedDevPortOwner, EvaluatedDevPortSocket,
            ProtectionCompleteness, ProtectionTier, SupervisorTier,
        };

        let group = EvaluatedDevPortGroup {
            port: 3000,
            sockets: vec![EvaluatedDevPortSocket {
                bind_addr: "127.0.0.1".to_string(),
                family: IpFamily::Ipv4,
                exposure: BindExposure::Loopback,
                owners: vec![
                    EvaluatedDevPortOwner {
                        pid: 4242,
                        start_abstime: 99_001,
                        ppid: 1,
                        parent_in_same_port_group: None,
                        exe_basename: "node".to_string(),
                        bundle_id: None,
                        host_app_name: Some("Terminal".to_string()),
                        rss_mb: 64,
                        uptime_secs: 120,
                        runtime_hint: RuntimeHint::Node,
                        protection: ProtectionTier::Unprotected,
                        protection_reason_code: None,
                        protection_completeness: ProtectionCompleteness::Complete,
                        supervisor_tier: SupervisorTier::Normal,
                        supervisor_hint_code: None,
                        collateral_ports_count: 0,
                        other_listening_ports: Vec::new(),
                        other_listening_ports_truncated: false,
                        cwd_snippet: Some("…/projects/demo-web".to_string()),
                    },
                    EvaluatedDevPortOwner {
                        pid: 4243,
                        start_abstime: 99_002,
                        ppid: 4242,
                        parent_in_same_port_group: Some(4242),
                        exe_basename: "node".to_string(),
                        bundle_id: None,
                        host_app_name: None,
                        rss_mb: 16,
                        uptime_secs: 119,
                        runtime_hint: RuntimeHint::Node,
                        protection: ProtectionTier::Unprotected,
                        protection_reason_code: None,
                        protection_completeness: ProtectionCompleteness::Complete,
                        supervisor_tier: SupervisorTier::Normal,
                        supervisor_hint_code: None,
                        collateral_ports_count: 0,
                        other_listening_ports: Vec::new(),
                        other_listening_ports_truncated: false,
                        cwd_snippet: Some("/opt/app".to_string()),
                    },
                    EvaluatedDevPortOwner {
                        pid: 4244,
                        start_abstime: 99_003,
                        ppid: 4242,
                        parent_in_same_port_group: Some(4242),
                        exe_basename: "node".to_string(),
                        bundle_id: None,
                        host_app_name: None,
                        rss_mb: 8,
                        uptime_secs: 118,
                        runtime_hint: RuntimeHint::Node,
                        protection: ProtectionTier::Unprotected,
                        protection_reason_code: None,
                        protection_completeness: ProtectionCompleteness::Complete,
                        supervisor_tier: SupervisorTier::Normal,
                        supervisor_hint_code: None,
                        collateral_ports_count: 0,
                        other_listening_ports: Vec::new(),
                        other_listening_ports_truncated: false,
                        cwd_snippet: Some("/".to_string()),
                    },
                    EvaluatedDevPortOwner {
                        pid: 4245,
                        start_abstime: 99_004,
                        ppid: 4242,
                        parent_in_same_port_group: Some(4242),
                        exe_basename: "node".to_string(),
                        bundle_id: None,
                        host_app_name: None,
                        rss_mb: 8,
                        uptime_secs: 117,
                        runtime_hint: RuntimeHint::Node,
                        protection: ProtectionTier::Unprotected,
                        protection_reason_code: None,
                        protection_completeness: ProtectionCompleteness::Complete,
                        supervisor_tier: SupervisorTier::Normal,
                        supervisor_hint_code: None,
                        collateral_ports_count: 0,
                        other_listening_ports: Vec::new(),
                        other_listening_ports_truncated: false,
                        cwd_snippet: None,
                    },
                ],
            }],
            total_rss_mb: 96,
            any_lan_exposed: false,
            is_known_dev_port_hint: true,
        };

        let dto = evaluated_group_to_dto(&group);
        assert_eq!(dto.port, 3000);
        assert_eq!(dto.sockets.len(), 1);
        assert_eq!(dto.sockets[0].owners.len(), 4);
        assert_eq!(
            dto.sockets[0].owners[0].cwd_snippet.as_deref(),
            Some("…/projects/demo-web")
        );
        assert_eq!(
            dto.sockets[0].owners[1].cwd_snippet.as_deref(),
            Some("…/app"),
            "full non-home absolute paths like /opt/app must be shortened per SECURITY.md"
        );
        assert_eq!(dto.sockets[0].owners[2].cwd_snippet, None);
        assert_eq!(dto.sockets[0].owners[3].cwd_snippet, None);
    }
}

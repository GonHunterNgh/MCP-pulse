use std::collections::{HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};

use mcp_pulse_core::macos::code_sign::clock_uptime_raw_secs;
use mcp_pulse_core::macos::proc_collect::{
    collect_descendants_via_proc_listchildpids, read_process_footprint_bytes,
    read_process_rusage_sample,
};
use mcp_pulse_ipc::broker_protocol::{
    BrokerPoolStatsDto, BrokerReport, LockOwnerDto, ProxyInstanceStateDto, SharedPoolEntryDto,
};
use secrecy::SecretString;
use serde_json::Value;
use tokio::sync::{oneshot, Notify};
use uuid::Uuid;

use crate::child::UpstreamChildHandle;

pub const MAX_IN_FLIGHT_PER_INSTANCE: usize = 8;
pub const REPORT_QUEUE_CAP: usize = 100;
pub const NOTIFICATION_REPLAY_MAX_ENTRIES: usize = 32;
pub const NOTIFICATION_REPLAY_MAX_BYTES: usize = 64 * 1024;
const IDLE_CPU_PCT_MAX: f64 = 0.2;
const IDLE_DISK_BYTES_MAX: u64 = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ShareMode {
    IsolatePerCwd,
    LazyOnlyNoShare,
    SharedGlobal,
}

impl ShareMode {
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "lazy_only" | "lazy_only_no_share" | "no_share" => Self::LazyOnlyNoShare,
            "shared_global" | "shared" => Self::SharedGlobal,
            _ => Self::IsolatePerCwd,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::IsolatePerCwd => "ISOLATE_PER_CWD",
            Self::LazyOnlyNoShare => "LAZY_ONLY_NO_SHARE",
            Self::SharedGlobal => "SHARED_GLOBAL",
        }
    }

    pub fn share_profile_str(self) -> &'static str {
        match self {
            Self::SharedGlobal => "shared_global",
            Self::LazyOnlyNoShare | Self::IsolatePerCwd => "lazy_only",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum PoolKey {
    IsolatePerCwd {
        server_id: String,
        cwd: String,
    },
    LazyOnly {
        instance_id: String,
        session_id: Uuid,
    },
    SharedGlobal {
        server_id: String,
        canonical_config_key: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamInitState {
    pub protocol_version: String,
    pub capabilities: Value,
    pub server_info: Option<Value>,
    pub instructions: Option<String>,
}

/// Bounded per-session/per-instance notification replay queue (`X5`):
/// Capped at 32 entries AND 64 KiB total bytes. On overflow, drops buffered
/// notifications and sets `needs_roots_refresh = true` + `needs_manifest_invalidate = true`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NotificationReplayQueue {
    entries: VecDeque<Vec<u8>>,
    total_bytes: usize,
    pub needs_roots_refresh: bool,
    pub needs_manifest_invalidate: bool,
}

impl NotificationReplayQueue {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn push(&mut self, payload: Vec<u8>) -> bool {
        let len = payload.len();
        if self.entries.len() >= NOTIFICATION_REPLAY_MAX_ENTRIES
            || self.total_bytes.saturating_add(len) > NOTIFICATION_REPLAY_MAX_BYTES
        {
            self.entries.clear();
            self.total_bytes = 0;
            self.needs_roots_refresh = true;
            self.needs_manifest_invalidate = true;
            return false;
        }
        self.total_bytes = self.total_bytes.saturating_add(len);
        self.entries.push_back(payload);
        true
    }

    pub fn drain_with_flags(&mut self) -> (Vec<Vec<u8>>, bool, bool) {
        let items: Vec<Vec<u8>> = self.entries.drain(..).collect();
        self.total_bytes = 0;
        let roots = std::mem::take(&mut self.needs_roots_refresh);
        let manifest = std::mem::take(&mut self.needs_manifest_invalidate);
        (items, roots, manifest)
    }
}

/// Evaluates the 6 mandatory Share eligibility gates before admitting a server to `SHARED_GLOBAL`.
pub fn check_6_share_gates(
    server_name: &str,
    args: &[String],
    env_pairs: &[(String, SecretString)],
    de_shared: bool,
) -> Result<(), &'static str> {
    let lower_name = server_name.to_ascii_lowercase();
    let joined_args = args.join(" ").to_ascii_lowercase();

    // 1. Stateless gate
    for stateful in [
        "chrome-devtools",
        "chatgpt",
        "node_repl",
        "node-repl",
        "playwright",
        "puppeteer",
        "browser-use",
        "browser",
        "selenium",
        "chromium",
        "msedge",
        "webkit",
    ] {
        if lower_name.contains(stateful) || joined_args.contains(stateful) {
            return Err("failed gate 1 (stateless): stateful/browser server");
        }
    }

    // 2. No-Cwd gate
    if lower_name.contains("codegraph")
        || args.iter().any(|a| {
            a == "--path"
                || a == "--cwd"
                || a == "--workspace"
                || a.starts_with("--path=")
                || a.starts_with("--cwd=")
                || a.starts_with("--workspace=")
        })
    {
        return Err("failed gate 2 (no-cwd): workspace-scoped server");
    }

    // 3. No-Profile gate
    if args
        .iter()
        .any(|a| a.contains("--user-data-dir") || a.contains("--profile"))
        || env_pairs.iter().any(|(k, _)| {
            let ku = k.to_ascii_uppercase();
            ku.ends_with("_PROFILE") || ku.contains("USER_DATA_DIR") || ku.starts_with("CHROME_")
        })
    {
        return Err("failed gate 3 (no-profile): profile-bound configuration");
    }

    // 4. Roots/Sampling-safe gate
    if de_shared {
        return Err("failed gate 4 (roots/sampling-safe): previously de-shared on divergence");
    }

    // 5. No-Side-Effect gate
    for side_effect in [
        "filesystem",
        "sqlite",
        "postgres",
        "mysql",
        "shell",
        "terminal",
    ] {
        if lower_name.contains(side_effect) {
            return Err("failed gate 5 (no-side-effect): side-effectful server");
        }
    }

    // Gate 6 (identical canonical_config_key / secret_scope_digest) is enforced structurally by `PoolKey::SharedGlobal`.
    Ok(())
}

/// Bounded ring queue (`cap = 100`) for Broker -> Daemon reports.
/// `ManifestCaptured`, `ToolDriftDetected`, `DeShareNotice`, `SharedIneligibleDetected`, and
/// `ServerUnhealthy` have priority over droppable `PoolMetricsSnapshot` and `ToolCallBatch`
/// reports so JSON-RPC never blocks and security/manifest events are never evicted by telemetry.
#[derive(Debug)]
struct ReportQueueInner {
    queue: VecDeque<BrokerReport>,
    in_flight_critical: usize,
    manifest_invalidation_gens: HashMap<String, u64>,
}

#[derive(Debug)]
pub struct ReportQueue {
    inner: std::sync::Mutex<ReportQueueInner>,
    notify: Notify,
}

/// RAII handle for a report popped for control-stream delivery.
/// Reserves queue capacity for in-flight critical reports (`ManifestCaptured` / `ToolDriftDetected`)
/// until `mark_delivered()` or `mark_discarded()` is called, so dropping on I/O disconnect or task
/// abort is guaranteed to restore current reports at the front without hitting the hard cap, while
/// skipping invalidated `ManifestCaptured` reports whose server generation advanced in-flight.
pub struct InFlightReport<'a> {
    queue: &'a ReportQueue,
    report: Option<BrokerReport>,
    reserved_critical: bool,
    manifest_invalidation_gen: Option<(String, u64)>,
}

impl InFlightReport<'_> {
    pub fn report(&self) -> &BrokerReport {
        self.report
            .as_ref()
            .expect("InFlightReport::report called after completion")
    }

    pub fn mark_delivered(mut self) {
        self.report = None;
        self.release_reservation();
    }

    pub fn mark_discarded(mut self) {
        self.report = None;
        self.release_reservation();
    }

    fn release_reservation(&mut self) {
        if self.reserved_critical {
            let mut guard = match self.queue.inner.lock() {
                Ok(g) => g,
                Err(e) => e.into_inner(),
            };
            guard.in_flight_critical = guard.in_flight_critical.saturating_sub(1);
            self.reserved_critical = false;
        }
    }
}

impl Drop for InFlightReport<'_> {
    fn drop(&mut self) {
        if let Some(rep) = self.report.take() {
            let mut guard = match self.queue.inner.lock() {
                Ok(g) => g,
                Err(e) => e.into_inner(),
            };
            if self.reserved_critical {
                guard.in_flight_critical = guard.in_flight_critical.saturating_sub(1);
                self.reserved_critical = false;
            }
            if let Some((ref server_id, popped_gen)) = self.manifest_invalidation_gen {
                let current_gen = guard
                    .manifest_invalidation_gens
                    .get(server_id)
                    .copied()
                    .unwrap_or(0);
                if current_gen != popped_gen {
                    // Server's manifest was invalidated while this report was in flight; do not
                    // restore or replay the stale capture after disconnect.
                    return;
                }
            }
            if !matches!(rep, BrokerReport::PoolMetricsSnapshot(_)) {
                let inserted = push_front_locked(&mut guard, rep);
                drop(guard);
                if inserted {
                    self.queue.notify.notify_one();
                }
            }
        } else {
            self.release_reservation();
        }
    }
}

fn is_droppable_report(report: &BrokerReport) -> bool {
    matches!(
        report,
        BrokerReport::PoolMetricsSnapshot(_) | BrokerReport::ToolCallBatch(_)
    )
}

fn is_critical_non_droppable_report(report: &BrokerReport) -> bool {
    matches!(
        report,
        BrokerReport::ManifestCaptured { .. } | BrokerReport::ToolDriftDetected { .. }
    )
}

fn push_front_locked(inner: &mut ReportQueueInner, report: BrokerReport) -> bool {
    let effective_len = inner.queue.len().saturating_add(inner.in_flight_critical);
    if effective_len >= REPORT_QUEUE_CAP {
        if let Some(pos) = inner
            .queue
            .iter()
            .rposition(|r| matches!(r, BrokerReport::PoolMetricsSnapshot(_)))
        {
            inner.queue.remove(pos);
        } else if !is_critical_non_droppable_report(&report) {
            if let Some(pos) = inner.queue.iter().rposition(is_droppable_report) {
                inner.queue.remove(pos);
            } else {
                return false;
            }
        } else if let Some(pos) = inner
            .queue
            .iter()
            .rposition(|r| !is_critical_non_droppable_report(r))
        {
            inner.queue.remove(pos);
        } else if effective_len >= REPORT_QUEUE_CAP.saturating_mul(2) {
            return false;
        }
    }
    inner.queue.push_front(report);
    true
}

impl Default for ReportQueue {
    fn default() -> Self {
        Self::new()
    }
}

impl ReportQueue {
    pub fn new() -> Self {
        Self {
            inner: std::sync::Mutex::new(ReportQueueInner {
                queue: VecDeque::with_capacity(REPORT_QUEUE_CAP),
                in_flight_critical: 0,
                manifest_invalidation_gens: HashMap::new(),
            }),
            notify: Notify::new(),
        }
    }

    pub fn push(&self, report: BrokerReport) {
        let mut guard = match self.inner.lock() {
            Ok(g) => g,
            Err(e) => e.into_inner(),
        };
        let effective_len = guard.queue.len().saturating_add(guard.in_flight_critical);
        if effective_len >= REPORT_QUEUE_CAP {
            if is_droppable_report(&report) {
                return;
            }
            if let Some(pos) = guard.queue.iter().position(is_droppable_report) {
                guard.queue.remove(pos);
            } else if let Some(pos) = guard
                .queue
                .iter()
                .position(|r| !is_critical_non_droppable_report(r))
            {
                guard.queue.remove(pos);
            } else if !is_critical_non_droppable_report(&report) {
                // Queue is full of critical `ManifestCaptured`/`ToolDriftDetected` reports:
                // never evict a critical report for a lower-priority diagnostic.
                tracing::warn!(
                    "ReportQueue full of critical reports; dropping lower-priority diagnostic"
                );
                return;
            } else {
                // Critical-only overflow: coalesce any older ManifestCaptured ONLY when
                // `(server_id, protocol_version, cache_key_hmac)` all match so distinct directory
                // or protocol contexts are never lost; otherwise allow bounded critical overflow
                // up to `2 * REPORT_QUEUE_CAP` (including reserved in-flight critical slots).
                if let BrokerReport::ManifestCaptured {
                    server_id,
                    protocol_version,
                    cache_key_hmac,
                    ..
                } = &report
                {
                    if let Some(pos) = guard.queue.iter().position(|r| {
                        matches!(
                            r,
                            BrokerReport::ManifestCaptured {
                                server_id: sid,
                                protocol_version: pv,
                                cache_key_hmac: ck,
                                ..
                            } if sid == server_id
                                && pv == protocol_version
                                && ck == cache_key_hmac
                        )
                    }) {
                        guard.queue.remove(pos);
                    }
                }
                if guard.queue.len().saturating_add(guard.in_flight_critical)
                    >= REPORT_QUEUE_CAP.saturating_mul(2)
                {
                    tracing::error!(
                        "ReportQueue reached hard critical overflow cap; dropping oldest critical report"
                    );
                    guard.queue.pop_front();
                }
            }
        }
        guard.queue.push_back(report);
        drop(guard);
        self.notify.notify_one();
    }

    /// Re-queues an unsent report at the front (e.g. after a control-stream disconnect) so
    /// pending `ToolCallBatch`, `ManifestCaptured`, and `ToolDriftDetected` reports survive
    /// daemon reconnects without losing order.
    pub fn push_front(&self, report: BrokerReport) {
        let mut guard = match self.inner.lock() {
            Ok(g) => g,
            Err(e) => e.into_inner(),
        };
        let inserted = push_front_locked(&mut guard, report);
        drop(guard);
        if inserted {
            self.notify.notify_one();
        }
    }

    /// Pops the next report for delivery while reserving capacity for in-flight critical reports
    /// and capturing the server's current manifest invalidation generation for `ManifestCaptured`.
    pub fn pop_front_for_delivery(&self) -> Option<InFlightReport<'_>> {
        let mut guard = match self.inner.lock() {
            Ok(g) => g,
            Err(e) => e.into_inner(),
        };
        let rep = guard.queue.pop_front()?;
        let reserved_critical = is_critical_non_droppable_report(&rep);
        if reserved_critical {
            guard.in_flight_critical = guard.in_flight_critical.saturating_add(1);
        }
        let manifest_invalidation_gen = match &rep {
            BrokerReport::ManifestCaptured { server_id, .. } => {
                let gen = guard
                    .manifest_invalidation_gens
                    .get(server_id)
                    .copied()
                    .unwrap_or(0);
                Some((server_id.clone(), gen))
            }
            _ => None,
        };
        Some(InFlightReport {
            queue: self,
            report: Some(rep),
            reserved_critical,
            manifest_invalidation_gen,
        })
    }

    /// Bumps the per-server manifest invalidation generation (preventing in-flight
    /// `ManifestCaptured` reports from being restored on disconnect) and removes any still-queued
    /// pre-invalidation `ManifestCaptured` reports for `server_id` without disturbing
    /// `ToolDriftDetected` or other servers' reports.
    pub fn discard_manifest_captured_for_server(&self, server_id: &str) {
        let mut guard = match self.inner.lock() {
            Ok(g) => g,
            Err(e) => e.into_inner(),
        };
        let entry = guard
            .manifest_invalidation_gens
            .entry(server_id.to_string())
            .or_insert(0);
        *entry = entry.wrapping_add(1);
        guard.queue.retain(|r| {
            !matches!(
                r,
                BrokerReport::ManifestCaptured { server_id: sid, .. } if sid == server_id
            )
        });
    }

    pub fn pop_front(&self) -> Option<BrokerReport> {
        let mut guard = match self.inner.lock() {
            Ok(g) => g,
            Err(e) => e.into_inner(),
        };
        guard.queue.pop_front()
    }

    pub async fn notified(&self) {
        self.notify.notified().await;
    }
}

#[derive(Debug, Clone)]
pub struct QueuedCall {
    pub session_id: Uuid,
    pub stream_id: u32,
    pub downstream_id: Value,
    pub client: String,
    pub method: String,
    pub tool_name: Option<String>,
    pub payload_json: Value,
    pub progress_token: Option<Value>,
    pub queued_at: Instant,
    pub last_wake_progress_at: Instant,
    pub wake_progress_step: u64,
    pub is_discovery: bool,
    pub needs_manifest_refresh: bool,
}

#[derive(Debug, Clone)]
pub struct InFlightCall {
    pub upstream_id: u64,
    pub session_id: Uuid,
    pub stream_id: u32,
    pub downstream_id: Value,
    pub client: String,
    pub method: String,
    pub tool_name: Option<String>,
    pub downstream_progress_token: Option<Value>,
    pub upstream_progress_token: Option<String>,
    pub cancelled: bool,
    pub started_at: Instant,
    pub deadline: Instant,
    pub max_deadline: Instant,
    pub last_progress_val: Option<f64>,
    pub last_progress_total: Option<f64>,
    pub last_progress_msg: Option<String>,
    pub had_advancing_progress: bool,
}

#[derive(Debug)]
pub struct PendingUpstreamRequest {
    pub upstream_id: Value,
    pub session_id: Uuid,
    pub method: String,
}

#[derive(Debug)]
pub struct InternalWaiter {
    pub tx: oneshot::Sender<Value>,
    /// True for client-facing probes (`server/discover`, foreground manifest captures, `initialize`)
    /// that must keep the upstream awake; false for best-effort background post-wake refreshes.
    pub blocks_sleep: bool,
}

#[derive(Debug)]
pub struct TrackedDiscoverRequest {
    pub session_id: Uuid,
    pub stream_id: u32,
    pub downstream_id: Value,
    pub upstream_id: u64,
    pub cancelled: bool,
    pub cancel_tx: Option<oneshot::Sender<()>>,
}

#[derive(Debug, Clone)]
pub struct ClientSessionInfo {
    pub session_id: Uuid,
    pub client: String,
    pub kernel_cwd: String,
    pub capabilities: Value,
    pub protocol_version: Option<String>,
    pub client_info: Option<Value>,
}

#[derive(Debug, Clone)]
pub struct ServerLock {
    pub server_id: String,
    pub owner_session_id: Uuid,
    pub owner_host_label: String,
    pub owner_stub_pid: u32,
    pub owner_stub_start_abstime: u64,
    pub owner_euid: u32,
    pub acquired_at: Instant,
    pub acquired_at_unix_ms: u64,
    pub last_activity_at: Instant,
    pub last_activity_unix_ms: u64,
    pub broker_epoch: String,
}

pub struct PoolInstance {
    pub instance_id: Uuid,
    pub key: PoolKey,
    pub server_id: String,
    pub server_name: String,
    pub safety_class: String,
    pub share_mode: ShareMode,
    pub effective_cwd: Option<String>,
    pub state: ProxyInstanceStateDto,
    pub config_version: u64,
    pub child: Option<std::sync::Arc<UpstreamChildHandle>>,
    pub in_flight: HashMap<u64, InFlightCall>,
    pub fifo_queue: VecDeque<QueuedCall>,
    pub warming_waiters: Vec<QueuedCall>,
    pub warming_started_at: Option<Instant>,
    pub next_upstream_id: u64,
    pub internal_waiters: HashMap<u64, InternalWaiter>,
    pub active_discover_requests: Vec<TrackedDiscoverRequest>,
    pub pending_upstream_reqs: HashMap<u64, PendingUpstreamRequest>,
    pub progress_token_to_up_id: HashMap<String, u64>,
    pub attached_sessions: HashSet<Uuid>,
    pub attached_clients: Vec<String>,
    pub idle_timeout: Duration,
    pub call_timeout: Duration,
    pub last_rpc_activity: Instant,
    pub last_activity_uptime_secs: u64,
    pub last_server_notification: Instant,
    pub last_call_unix_ms: Option<u64>,
    pub idle_since: Option<Instant>,
    pub rusage_prev: HashMap<u32, (u64, u64, Instant)>,
    pub crash_times: VecDeque<Instant>,
    pub unhealthy_until: Option<Instant>,
    pub unhealthy_reason: Option<String>,
    pub de_shared: bool,
    pub dirty_draining: bool,
    pub dirty_marked_at: Option<Instant>,
    pub last_phys_footprint_mb: u64,
    pub peak_saved_mb: u64,
    pub manifest_cached: bool,
    pub tools_count: Option<u32>,
    pub cached_protocol_version: Option<String>,
    pub cached_capabilities: Option<Value>,
    pub known_server_discover: Option<bool>,
    pub known_discover_meta: Option<Value>,
    pub upstream_init: Option<UpstreamInitState>,
    pub auto_sleep_probed: bool,
    pub replay_queue: NotificationReplayQueue,
}

#[derive(Debug, Clone)]
pub struct IdleRusageProbe {
    pub footprint_bytes: Option<u64>,
    pub samples: Vec<(u32, u64, u64)>,
}

/// Probes process memory footprint and (when `probe_tree_rusage` is true) CPU/disk rusage
/// across `root_pid` and its descendants via `proc_listchildpids`. Designed to be called
/// outside `core.pool` lock so JSON-RPC routing never stalls on kernel syscalls.
pub fn probe_process_tree_idle_rusage(root_pid: u32, probe_tree_rusage: bool) -> IdleRusageProbe {
    let footprint_bytes = read_process_footprint_bytes(root_pid);
    let mut samples = Vec::new();
    if probe_tree_rusage {
        let mut pids = vec![root_pid];
        pids.extend(collect_descendants_via_proc_listchildpids(root_pid));
        samples.reserve(pids.len());
        for check_pid in pids {
            if let Some((_, cur_cpu_ns, cur_disk)) = read_process_rusage_sample(check_pid) {
                samples.push((check_pid, cur_cpu_ns, cur_disk));
            }
        }
    }
    IdleRusageProbe {
        footprint_bytes,
        samples,
    }
}

impl PoolInstance {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        key: PoolKey,
        server_id: String,
        server_name: String,
        safety_class: String,
        share_mode: ShareMode,
        effective_cwd: Option<String>,
        idle_timeout: Duration,
        call_timeout: Duration,
    ) -> Self {
        let now = Instant::now();
        let now_uptime = clock_uptime_raw_secs();
        Self {
            instance_id: Uuid::new_v4(),
            key,
            server_id,
            server_name,
            safety_class,
            share_mode,
            effective_cwd,
            state: ProxyInstanceStateDto::Sleeping,
            config_version: 1,
            child: None,
            in_flight: HashMap::new(),
            fifo_queue: VecDeque::new(),
            warming_waiters: Vec::new(),
            warming_started_at: None,
            next_upstream_id: 1,
            internal_waiters: HashMap::new(),
            active_discover_requests: Vec::new(),
            pending_upstream_reqs: HashMap::new(),
            progress_token_to_up_id: HashMap::new(),
            attached_sessions: HashSet::new(),
            attached_clients: Vec::new(),
            idle_timeout,
            call_timeout,
            last_rpc_activity: now,
            last_activity_uptime_secs: now_uptime,
            last_server_notification: now,
            last_call_unix_ms: None,
            idle_since: None,
            rusage_prev: HashMap::new(),
            crash_times: VecDeque::new(),
            unhealthy_until: None,
            unhealthy_reason: None,
            de_shared: false,
            dirty_draining: false,
            dirty_marked_at: None,
            last_phys_footprint_mb: 0,
            peak_saved_mb: 0,
            manifest_cached: false,
            tools_count: None,
            cached_protocol_version: None,
            cached_capabilities: None,
            known_server_discover: None,
            known_discover_meta: None,
            upstream_init: None,
            auto_sleep_probed: false,
            replay_queue: NotificationReplayQueue::new(),
        }
    }

    pub fn alloc_upstream_id(&mut self) -> u64 {
        let id = self.next_upstream_id;
        self.next_upstream_id = self.next_upstream_id.wrapping_add(1).max(1);
        id
    }

    pub fn mark_activity(&mut self, now: Instant, now_uptime_secs: u64, now_unix_ms: u64) {
        self.last_rpc_activity = now;
        self.last_activity_uptime_secs = now_uptime_secs;
        self.last_call_unix_ms = Some(now_unix_ms);
        self.idle_since = None;
    }

    /// Returns `true` when any client RPC, queued waiter, or live foreground internal probe is pending.
    pub fn has_pending_work(&self) -> bool {
        !self.in_flight.is_empty()
            || !self.fifo_queue.is_empty()
            || !self.warming_waiters.is_empty()
            || self.internal_waiters.values().any(|w| w.blocks_sleep)
            || !self.active_discover_requests.is_empty()
    }

    /// Fast in-memory check for Signals 1 & 3 (zero child-tree syscalls).
    pub fn passes_idle_rpc_signals(&mut self, now: Instant) -> bool {
        if self.state != ProxyInstanceStateDto::Active || self.dirty_draining {
            self.idle_since = None;
            return false;
        }
        if self.child.is_none() {
            self.idle_since = None;
            return false;
        }

        // Signal 1: no in-flight RPCs, no queued RPCs, and no pending internal probes.
        if self.has_pending_work() {
            self.idle_since = None;
            self.rusage_prev.clear();
            return false;
        }
        // Signal 3: 0 RPC activity and 0 server notifications within idle window (CLOCK_UPTIME_RAW).
        if now.duration_since(self.last_rpc_activity) < self.idle_timeout
            || now.duration_since(self.last_server_notification) < self.idle_timeout
        {
            return false;
        }
        if self.idle_timeout >= Duration::from_secs(2) {
            let now_uptime = clock_uptime_raw_secs();
            if now_uptime.saturating_sub(self.last_activity_uptime_secs)
                < self.idle_timeout.as_secs().saturating_sub(1)
            {
                return false;
            }
        }
        true
    }

    /// Evaluates Signals 2 & 4 from pre-collected `(pid, cpu_ns, disk_bytes)` samples
    /// gathered outside `core.pool` lock.
    pub fn evaluate_idle_rusage_samples(
        &mut self,
        now: Instant,
        samples: &[(u32, u64, u64)],
    ) -> bool {
        if !self.passes_idle_rpc_signals(now) {
            return false;
        }

        let mut all_had_prev = true;
        let mut active_detected = false;
        let mut next_prev = HashMap::with_capacity(samples.len());

        for &(check_pid, cur_cpu_ns, cur_disk) in samples {
            if let Some(&(prev_cpu, prev_disk, prev_at)) = self.rusage_prev.get(&check_pid) {
                let dt_ns = now.duration_since(prev_at).as_nanos() as u64;
                let cpu_delta = cur_cpu_ns.saturating_sub(prev_cpu);
                let disk_delta = cur_disk.saturating_sub(prev_disk);
                let cpu_pct = if dt_ns > 0 {
                    (cpu_delta as f64 / dt_ns as f64) * 100.0
                } else if cpu_delta > 0 {
                    100.0
                } else {
                    0.0
                };
                if cpu_pct >= IDLE_CPU_PCT_MAX || disk_delta >= IDLE_DISK_BYTES_MAX {
                    active_detected = true;
                }
            } else {
                all_had_prev = false;
            }
            next_prev.insert(check_pid, (cur_cpu_ns, cur_disk, now));
        }
        self.rusage_prev = next_prev;

        if active_detected {
            self.idle_since = None;
            self.last_rpc_activity = now;
            self.last_activity_uptime_secs = clock_uptime_raw_secs();
            return false;
        }

        if all_had_prev && self.idle_since.is_none() {
            self.idle_since = Some(now);
        }
        true
    }

    pub fn is_idle_ready_4_signals(&mut self, now: Instant) -> bool {
        if !self.passes_idle_rpc_signals(now) {
            return false;
        }
        let Some(ref child) = self.child else {
            return false;
        };
        let probe = probe_process_tree_idle_rusage(child.pid, true);
        self.evaluate_idle_rusage_samples(now, &probe.samples)
    }

    pub fn to_shared_pool_dto(&self, now: Instant) -> SharedPoolEntryDto {
        let pid = self.child.as_ref().map(|c| c.pid);
        let phys_footprint_mb = pid
            .and_then(mcp_pulse_core::macos::proc_collect::read_process_footprint_bytes)
            .map(|b| b.saturating_add(524_288) / 1_048_576)
            .unwrap_or(0);
        let saved_mb = if self.state == ProxyInstanceStateDto::Sleeping {
            self.peak_saved_mb.max(self.last_phys_footprint_mb)
        } else if self.share_mode == ShareMode::SharedGlobal && self.attached_clients.len() > 1 {
            phys_footprint_mb.saturating_mul((self.attached_clients.len() - 1) as u64)
        } else {
            0
        };
        let idle_seconds_remaining =
            if self.state == ProxyInstanceStateDto::Active && !self.has_pending_work() {
                let elapsed = now.duration_since(self.last_rpc_activity);
                Some(self.idle_timeout.saturating_sub(elapsed).as_secs())
            } else {
                None
            };
        SharedPoolEntryDto {
            server_id: self.server_id.clone(),
            server_name: self.server_name.clone(),
            share_mode: self.share_mode.as_str().to_string(),
            state: self.state,
            attached_clients: self.attached_clients.clone(),
            cwd: self.effective_cwd.clone(),
            pid,
            phys_footprint_mb,
            saved_mb,
            in_flight_calls: self.in_flight.len(),
            last_call_unix_ms: self.last_call_unix_ms,
            idle_seconds_remaining,
            manifest_cached: self.manifest_cached,
            tools_count: self.tools_count,
            unhealthy_reason: self.unhealthy_reason.clone(),
            safety_class: self.safety_class.clone(),
            lock_owner: None,
        }
    }
}

pub struct PoolState {
    pub instances: HashMap<PoolKey, PoolInstance>,
    pub draining: HashMap<Uuid, PoolInstance>,
    pub de_shared_servers: HashSet<String>,
    pub server_locks: HashMap<String, ServerLock>,
    pub displaced_sessions: HashMap<(String, Uuid), String>,
}

impl Default for PoolState {
    fn default() -> Self {
        Self::new()
    }
}

impl PoolState {
    pub fn new() -> Self {
        Self {
            instances: HashMap::new(),
            draining: HashMap::new(),
            de_shared_servers: HashSet::new(),
            server_locks: HashMap::new(),
            displaced_sessions: HashMap::new(),
        }
    }

    pub fn total_in_flight_for_server(&self, server_id: &str) -> usize {
        self.instances
            .values()
            .chain(self.draining.values())
            .filter(|inst| inst.server_id == server_id)
            .map(|inst| inst.in_flight.len() + inst.warming_waiters.len() + inst.fifo_queue.len())
            .sum()
    }

    pub fn build_stats(&self, broker_pid: u32, broker_epoch: &str) -> BrokerPoolStatsDto {
        let now = Instant::now();
        let broker_self_mb =
            mcp_pulse_core::macos::proc_collect::read_process_footprint_bytes(broker_pid)
                .map(|b| b.saturating_add(524_288) / 1_048_576)
                .unwrap_or(0);

        let mut instances_dto = Vec::new();
        let mut sleeping = 0usize;
        let mut warming = 0usize;
        let mut active = 0usize;
        let mut saved_total = 0u64;
        let mut active_sessions = HashSet::new();

        for inst in self.instances.values().chain(self.draining.values()) {
            let mut dto = inst.to_shared_pool_dto(now);
            if let Some(lock) = self.server_locks.get(&inst.server_id) {
                dto.lock_owner = Some(LockOwnerDto {
                    owner_host_label: lock.owner_host_label.clone(),
                    owner_stub_pid: lock.owner_stub_pid,
                    acquired_at_unix_ms: lock.acquired_at_unix_ms,
                    last_activity_unix_ms: lock.last_activity_unix_ms,
                    in_flight_calls: self.total_in_flight_for_server(&inst.server_id),
                });
            }
            match dto.state {
                ProxyInstanceStateDto::Sleeping => sleeping += 1,
                ProxyInstanceStateDto::Warming => warming += 1,
                ProxyInstanceStateDto::Active | ProxyInstanceStateDto::DirtyDraining => active += 1,
                _ => {}
            }
            saved_total = saved_total.saturating_add(dto.saved_mb);
            for sid in &inst.attached_sessions {
                active_sessions.insert(*sid);
            }
            instances_dto.push(dto);
        }

        let present_ids: HashSet<String> = instances_dto
            .iter()
            .map(|dto| dto.server_id.clone())
            .collect();
        for (server_id, lock) in &self.server_locks {
            if !present_ids.contains(server_id) {
                sleeping += 1;
                instances_dto.push(SharedPoolEntryDto {
                    server_id: server_id.clone(),
                    server_name: server_id.clone(),
                    share_mode: ShareMode::IsolatePerCwd.as_str().to_string(),
                    state: ProxyInstanceStateDto::Sleeping,
                    attached_clients: vec![lock.owner_host_label.clone()],
                    safety_class: "stateful".to_string(),
                    lock_owner: Some(LockOwnerDto {
                        owner_host_label: lock.owner_host_label.clone(),
                        owner_stub_pid: lock.owner_stub_pid,
                        acquired_at_unix_ms: lock.acquired_at_unix_ms,
                        last_activity_unix_ms: lock.last_activity_unix_ms,
                        in_flight_calls: self.total_in_flight_for_server(server_id),
                    }),
                    ..Default::default()
                });
            }
        }

        BrokerPoolStatsDto {
            broker_pid,
            broker_epoch: broker_epoch.to_string(),
            broker_self_mb,
            active_sessions: active_sessions.len(),
            sleeping_servers: sleeping,
            warming_servers: warming,
            active_servers: active,
            estimated_saved_mb: saved_total,
            instances: instances_dto,
            active_stub_config_versions: std::collections::BTreeMap::new(),
        }
    }
}

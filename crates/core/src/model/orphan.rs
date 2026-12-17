use std::collections::{BTreeSet, HashMap};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::macos::fd_probe::{FdProbeCapabilities, FdSummary, StdinPipeState};
use crate::macos::foreground::ForegroundResult;
use crate::macos::proc_collect::{RawProcess, TreeRusageTotals};
use crate::model::McpTransport;
use crate::policy::path_probe::resolve_executable_and_interpreter_paths_only;
use crate::storage::state_db::OrphanObservationRecord;

pub const ORPHAN_IDLE_SAMPLES_REQUIRED: usize = 5;
pub const ORPHAN_IDLE_CPU_PCT_MAX: f64 = 0.1;
pub const ORPHAN_IDLE_DISK_BYTES_MAX: u64 = 4096;
pub const ORPHAN_MIN_OBSERVATION_SECS: u64 = 30;
pub const ORPHAN_MAX_OBSERVATION_GAP_SECS: u64 = 15;
pub const UNMANAGED_IDLE_MIN_MINUTES: u32 = 5;
pub const UNMANAGED_IDLE_MAX_MINUTES: u32 = 120;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum OrphanVerdict {
    NotOrphan,
    SuspectedOrphan,
    VerifiedOrphan,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ActivitySample {
    pub cpu_pct: f64,
    pub disk_io_delta_bytes: u64,
}

impl ActivitySample {
    pub fn from_counters(
        prev_user_time_ns: u64,
        prev_sys_time_ns: u64,
        prev_disk_read_bytes: u64,
        prev_disk_write_bytes: u64,
        curr: &RawProcess,
        elapsed_ns: u64,
    ) -> Self {
        let cpu_ns = curr
            .user_time_ns
            .saturating_sub(prev_user_time_ns)
            .saturating_add(curr.sys_time_ns.saturating_sub(prev_sys_time_ns));
        let cpu_pct = if elapsed_ns > 0 {
            (cpu_ns as f64 / elapsed_ns as f64) * 100.0
        } else {
            0.0
        };
        let disk_io_delta_bytes = curr
            .disk_read_bytes
            .saturating_sub(prev_disk_read_bytes)
            .saturating_add(curr.disk_write_bytes.saturating_sub(prev_disk_write_bytes));
        Self {
            cpu_pct,
            disk_io_delta_bytes,
        }
    }

    pub fn from_process_delta(prev: &RawProcess, curr: &RawProcess, elapsed_ns: u64) -> Self {
        Self::from_counters(
            prev.user_time_ns,
            prev.sys_time_ns,
            prev.disk_read_bytes,
            prev.disk_write_bytes,
            curr,
            elapsed_ns,
        )
    }

    pub fn is_idle(&self) -> bool {
        self.cpu_pct < ORPHAN_IDLE_CPU_PCT_MAX
            && self.disk_io_delta_bytes < ORPHAN_IDLE_DISK_BYTES_MAX
    }
}

#[derive(Debug, Clone, Copy)]
struct LineageEntry {
    first_seen_ppid: u32,
    latest_ppid: u32,
    last_seen_seq: u64,
    sig_hash: u64,
    last_host_probe_seq: u64,
}

fn host_signature_input_hash(proc: &RawProcess) -> u64 {
    // Fast FNV-1a 64-bit hash over the fields `match_host_signature` inspects so we
    // re-evaluate on delayed args or `exec` without re-scanning unchanged processes.
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut feed = |bytes: &[u8]| {
        for &b in bytes {
            h ^= b as u64;
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        h ^= 0xff;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    };
    feed(proc.comm.as_bytes());
    feed(proc.exe_path.as_bytes());
    for a in &proc.args {
        feed(a.as_bytes());
    }
    h
}

const PATH_CACHE_TTL: Duration = Duration::from_secs(30);
const CANON_CACHE_MAX_ENTRIES: usize = 2048;
const EXEC_PATHS_CACHE_MAX_ENTRIES: usize = 512;

type ExecPathsResult = std::result::Result<(String, Option<String>), String>;

/// Bounded TTL cache for expensive `std::fs::canonicalize` (`realpath`) and
/// `resolve_executable_and_interpreter_paths_only` (`open` + shebang + `realpath`) calls
/// during 2-second daemon telemetry classification ticks.
///
/// Lives on `LineageTracker` so each test gets an isolated cache with zero global state.
#[derive(Debug, Default)]
pub(crate) struct PathResolutionCache {
    canon_cache: HashMap<String, (Instant, String)>,
    exec_empty_path_cache: HashMap<String, (Instant, ExecPathsResult)>,
    exec_with_path_cache: HashMap<(String, Vec<String>), (Instant, ExecPathsResult)>,
}

impl PathResolutionCache {
    pub(crate) fn clear(&mut self) {
        self.canon_cache.clear();
        self.exec_empty_path_cache.clear();
        self.exec_with_path_cache.clear();
    }

    pub(crate) fn canonicalize_or_keep(&mut self, raw: &str) -> String {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return String::new();
        }
        let now = Instant::now();
        if let Some((ts, cached)) = self.canon_cache.get(trimmed) {
            if now.duration_since(*ts) < PATH_CACHE_TTL {
                return cached.clone();
            }
        }
        let resolved = std::fs::canonicalize(trimmed)
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| trimmed.to_string());
        if !self.canon_cache.contains_key(trimmed)
            && self.canon_cache.len() >= CANON_CACHE_MAX_ENTRIES
        {
            self.canon_cache
                .retain(|_, (ts, _)| now.duration_since(*ts) < PATH_CACHE_TTL);
            if self.canon_cache.len() >= CANON_CACHE_MAX_ENTRIES {
                self.canon_cache.clear();
            }
        }
        self.canon_cache
            .insert(trimmed.to_string(), (now, resolved.clone()));
        resolved
    }

    pub(crate) fn resolve_exec_paths_only(
        &mut self,
        command: &str,
        path_entries: &[String],
    ) -> ExecPathsResult {
        let now = Instant::now();
        if path_entries.is_empty() {
            if let Some((ts, cached)) = self.exec_empty_path_cache.get(command) {
                if now.duration_since(*ts) < PATH_CACHE_TTL {
                    return cached.clone();
                }
            }
            let res = resolve_executable_and_interpreter_paths_only(command, path_entries);
            if !self.exec_empty_path_cache.contains_key(command)
                && self.exec_empty_path_cache.len() >= EXEC_PATHS_CACHE_MAX_ENTRIES
            {
                self.exec_empty_path_cache
                    .retain(|_, (ts, _)| now.duration_since(*ts) < PATH_CACHE_TTL);
                if self.exec_empty_path_cache.len() >= EXEC_PATHS_CACHE_MAX_ENTRIES {
                    self.exec_empty_path_cache.clear();
                }
            }
            self.exec_empty_path_cache
                .insert(command.to_string(), (now, res.clone()));
            return res;
        }

        let key = (command.to_string(), path_entries.to_vec());
        if let Some((ts, cached)) = self.exec_with_path_cache.get(&key) {
            if now.duration_since(*ts) < PATH_CACHE_TTL {
                return cached.clone();
            }
        }
        let res = resolve_executable_and_interpreter_paths_only(command, path_entries);
        if !self.exec_with_path_cache.contains_key(&key)
            && self.exec_with_path_cache.len() >= EXEC_PATHS_CACHE_MAX_ENTRIES
        {
            self.exec_with_path_cache
                .retain(|_, (ts, _)| now.duration_since(*ts) < PATH_CACHE_TTL);
            if self.exec_with_path_cache.len() >= EXEC_PATHS_CACHE_MAX_ENTRIES {
                self.exec_with_path_cache.clear();
            }
        }
        self.exec_with_path_cache.insert(key, (now, res.clone()));
        res
    }
}

#[derive(Debug, Default)]
pub struct LineageTracker {
    entries: HashMap<(u32, u64), LineageEntry>,
    latest_by_pid: HashMap<u32, u64>,
    host_hints: HashMap<(u32, u64), &'static str>,
    seq: u64,
    pub(crate) path_cache: PathResolutionCache,
}

impl LineageTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Clears cached filesystem path/executable resolutions (e.g. after PATH or config changes).
    pub fn clear_path_cache(&mut self) {
        self.path_cache.clear();
    }

    /// Resolves `path` via `std::fs::canonicalize` using the bounded 30s TTL path cache.
    pub fn canonicalize_path_cached(&mut self, path: &str) -> String {
        self.path_cache.canonicalize_or_keep(path)
    }

    pub fn observe(&mut self, procs: &[RawProcess]) {
        self.seq = self.seq.saturating_add(1);
        let cur_seq = self.seq;

        for proc in procs {
            let key = (proc.pid, proc.start_abstime);
            let sig_hash = host_signature_input_hash(proc);
            self.latest_by_pid.insert(proc.pid, proc.start_abstime);
            match self.entries.get_mut(&key) {
                Some(entry) => {
                    entry.latest_ppid = proc.ppid;
                    entry.last_seen_seq = cur_seq;
                    let sig_changed = entry.sig_hash != sig_hash;
                    let periodic_bundle_retry = !self.host_hints.contains_key(&key)
                        && (proc.exe_path.contains(".app/") || proc.exe_path.ends_with(".app"))
                        && cur_seq.saturating_sub(entry.last_host_probe_seq) >= 10;
                    if sig_changed || periodic_bundle_retry {
                        entry.sig_hash = sig_hash;
                        entry.last_host_probe_seq = cur_seq;
                        if let Some(host_sig) = crate::model::classifier::match_host_signature(proc)
                        {
                            self.host_hints.insert(key, host_sig);
                        }
                    }
                }
                None => {
                    if let Some(host_sig) = crate::model::classifier::match_host_signature(proc) {
                        self.host_hints.insert(key, host_sig);
                    }
                    self.entries.insert(
                        key,
                        LineageEntry {
                            first_seen_ppid: proc.ppid,
                            latest_ppid: proc.ppid,
                            last_seen_seq: cur_seq,
                            sig_hash,
                            last_host_probe_seq: cur_seq,
                        },
                    );
                }
            }
        }

        // Prune very old dead entries so memory remains bounded across long uptime
        // while keeping dead ancestors available for recent orphan/reparent inspection.
        if self.entries.len() > 8192 {
            let cutoff = cur_seq.saturating_sub(300);
            self.entries.retain(|_, v| v.last_seen_seq >= cutoff);
            self.host_hints.retain(|k, _| self.entries.contains_key(k));
        }
    }

    pub fn first_seen_ppid(&self, pid: u32, start_abstime: u64) -> Option<u32> {
        self.entries
            .get(&(pid, start_abstime))
            .map(|e| e.first_seen_ppid)
    }

    pub fn host_hint_for_pid(&self, pid: u32) -> Option<&'static str> {
        let &start = self.latest_by_pid.get(&pid)?;
        self.host_hints.get(&(pid, start)).copied()
    }

    pub fn ancestor_pids(&self, pid: u32, start_abstime: u64) -> Vec<u32> {
        let mut ancestors = Vec::new();
        let mut cur_key = (pid, start_abstime);
        for _ in 0..32 {
            let Some(entry) = self.entries.get(&cur_key) else {
                break;
            };
            let parent_pid = if entry.latest_ppid > 1 {
                entry.latest_ppid
            } else {
                entry.first_seen_ppid
            };
            if parent_pid <= 1 || parent_pid == cur_key.0 || ancestors.contains(&parent_pid) {
                break;
            }
            ancestors.push(parent_pid);
            let Some(&parent_start) = self.latest_by_pid.get(&parent_pid) else {
                break;
            };
            cur_key = (parent_pid, parent_start);
        }
        ancestors
    }
}

pub fn is_idle_across_samples(samples: &[ActivitySample], required: usize) -> bool {
    if samples.len() < required {
        return false;
    }
    samples[samples.len() - required..]
        .iter()
        .all(ActivitySample::is_idle)
}

#[allow(clippy::too_many_arguments)]
pub fn evaluate_orphan(
    proc: &RawProcess,
    transport: McpTransport,
    lineage: &LineageTracker,
    parent_alive: bool,
    fds: &FdSummary,
    samples: &[ActivitySample],
    is_shared_daemon: bool,
    caps: FdProbeCapabilities,
) -> OrphanVerdict {
    // SHARED_DAEMON exclusion applies symmetrically to BOTH stdio and HTTP/SSE MCPs.
    if is_shared_daemon {
        return OrphanVerdict::NotOrphan;
    }

    // Must be idle across 5 consecutive samples (<0.1% CPU and <4096 B/sample).
    if !is_idle_across_samples(samples, ORPHAN_IDLE_SAMPLES_REQUIRED) {
        return OrphanVerdict::NotOrphan;
    }

    let first_ppid = lineage
        .first_seen_ppid(proc.pid, proc.start_abstime)
        .unwrap_or(proc.ppid);
    let reparented_to_init = proc.ppid == 1 && first_ppid > 1;
    let orphaned_from_parent = reparented_to_init || !parent_alive || proc.ppid == 1;

    match transport {
        McpTransport::Stdio => {
            let has_pipe_eof = fds.pipes.iter().any(|p| p.is_eof);
            let has_live_pipe = fds.pipes.iter().any(|p| !p.is_eof);

            if !orphaned_from_parent && !has_pipe_eof {
                return OrphanVerdict::NotOrphan;
            }

            // PoC fail-safe: if pipe EOF detection isn't supported on this macOS kernel,
            // strictly cap at SuspectedOrphan (never VerifiedOrphan).
            if !caps.pipe_eof_supported {
                return OrphanVerdict::SuspectedOrphan;
            }

            if has_pipe_eof || (orphaned_from_parent && !has_live_pipe) {
                OrphanVerdict::VerifiedOrphan
            } else {
                OrphanVerdict::SuspectedOrphan
            }
        }
        McpTransport::HttpOrSse => {
            let has_active_client = fds
                .sockets
                .iter()
                .any(|s| s.is_connected && !s.peer_closed_read);
            let has_closed_peer = fds.sockets.iter().any(|s| s.peer_closed_read);

            if has_active_client {
                return OrphanVerdict::NotOrphan;
            }
            if !orphaned_from_parent && !has_closed_peer {
                return OrphanVerdict::NotOrphan;
            }

            // Symmetric PoC fail-safe for HTTP/SSE sockets.
            if !caps.socket_state_supported {
                return OrphanVerdict::SuspectedOrphan;
            }

            OrphanVerdict::VerifiedOrphan
        }
        McpTransport::Unknown => {
            if orphaned_from_parent {
                OrphanVerdict::SuspectedOrphan
            } else {
                OrphanVerdict::NotOrphan
            }
        }
    }
}

/// Tracks continuous observation windows & prior AI-host provenance (`orphan_observations` semantics).
#[derive(Debug, Default)]
pub struct OrphanObservationTracker {
    records: HashMap<(u32, u64), OrphanObservationRecord>,
}

impl OrphanObservationTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get(&self, pid: u32, start_abstime: u64) -> Option<&OrphanObservationRecord> {
        self.records.get(&(pid, start_abstime))
    }

    pub fn remove(&mut self, pid: u32, start_abstime: u64) {
        self.records.remove(&(pid, start_abstime));
    }

    /// Updates continuous observation for `(pid, start_abstime)` at `(boot_uuid, uptime_secs)`.
    /// - Requires `live_host` provenance on first sighting (a process already at `ppid == 1` with no
    ///   prior live AI-host observation receives `None` -> capped at `SuspectedOrphan`).
    /// - Resets observation window on boot change or observation gap `> 15s`.
    pub fn observe_process(
        &mut self,
        pid: u32,
        start_abstime: u64,
        live_host: Option<(u32, u64)>,
        boot_uuid: &str,
        uptime_secs: u64,
    ) -> Option<&OrphanObservationRecord> {
        let key = (pid, start_abstime);
        let reset_needed = if let Some(existing) = self.records.get(&key) {
            existing.last_seen_boot_uuid != boot_uuid
                || uptime_secs < existing.last_seen_uptime_secs
        } else {
            false
        };

        if reset_needed {
            self.records.remove(&key);
        }

        if let Some(rec) = self.records.get_mut(&key) {
            let gap = uptime_secs.saturating_sub(rec.last_seen_uptime_secs);
            if gap > ORPHAN_MAX_OBSERVATION_GAP_SECS {
                rec.first_seen_uptime_secs = uptime_secs;
                rec.last_seen_uptime_secs = uptime_secs;
                rec.max_gap_secs = 0;
            } else {
                rec.last_seen_uptime_secs = uptime_secs;
                rec.max_gap_secs = rec.max_gap_secs.max(gap);
            }
            if let Some((hp, hs)) = live_host {
                rec.known_host_pid = hp;
                rec.known_host_start_abstime = hs;
            }
            return self.records.get(&key);
        }

        let (known_host_pid, known_host_start_abstime) = live_host?;
        self.records.insert(
            key,
            OrphanObservationRecord {
                pid,
                start_abstime,
                known_host_pid,
                known_host_start_abstime,
                first_seen_boot_uuid: boot_uuid.to_string(),
                first_seen_uptime_secs: uptime_secs,
                last_seen_boot_uuid: boot_uuid.to_string(),
                last_seen_uptime_secs: uptime_secs,
                max_gap_secs: 0,
            },
        );
        self.records.get(&key)
    }
}

#[derive(Debug, Clone)]
pub struct ProvenanceOrphanInput<'a> {
    pub proc: &'a RawProcess,
    pub transport: McpTransport,
    pub parent_alive: bool,
    pub host_alive: bool,
    pub stdin_pipe_state: StdinPipeState,
    pub fds: &'a FdSummary,
    pub is_idle: bool,
    pub is_shared_daemon: bool,
    pub caps: FdProbeCapabilities,
    pub observation: Option<&'a OrphanObservationRecord>,
    pub current_boot_uuid: &'a str,
}

/// Provenance-mandatory orphan verdict (`SPEC_V2_3.md §6.3`):
/// - `VerifiedOrphan` requires ALL of:
///   1) Prior live AI-host provenance (`observation.is_some()`),
///   2) Continuous `>= 30s` observation in current boot with `max_gap_secs <= 15s`,
///   3) `StdinPipeState::ClosedPeer` (`PROC_PIDFDPIPEINFO pipe_peerhandle == 0`) for `Stdio`
///      (or verified peer-closed socket for `HttpOrSse`).
/// - `ppid == 1` without prior host provenance -> `SuspectedOrphan` (NEVER `VerifiedOrphan`).
pub fn evaluate_orphan_with_provenance(input: &ProvenanceOrphanInput<'_>) -> OrphanVerdict {
    if input.is_shared_daemon || !input.is_idle {
        return OrphanVerdict::NotOrphan;
    }

    let orphaned_from_parent = input.proc.ppid == 1 || !input.parent_alive || !input.host_alive;
    let Some(obs) = input.observation else {
        return if input.proc.ppid == 1 || !input.parent_alive {
            OrphanVerdict::SuspectedOrphan
        } else {
            OrphanVerdict::NotOrphan
        };
    };

    let continuous_30s = obs.first_seen_boot_uuid == input.current_boot_uuid
        && obs.last_seen_boot_uuid == input.current_boot_uuid
        && obs.max_gap_secs <= ORPHAN_MAX_OBSERVATION_GAP_SECS
        && obs
            .last_seen_uptime_secs
            .saturating_sub(obs.first_seen_uptime_secs)
            >= ORPHAN_MIN_OBSERVATION_SECS;

    match input.transport {
        McpTransport::Stdio => {
            if input.stdin_pipe_state == StdinPipeState::OpenPeer {
                return OrphanVerdict::NotOrphan;
            }
            if !orphaned_from_parent && input.stdin_pipe_state != StdinPipeState::ClosedPeer {
                return OrphanVerdict::NotOrphan;
            }
            if input.stdin_pipe_state == StdinPipeState::NotAPipeOrError
                || !input.caps.pipe_eof_supported
            {
                return OrphanVerdict::SuspectedOrphan;
            }
            if continuous_30s
                && orphaned_from_parent
                && input.stdin_pipe_state == StdinPipeState::ClosedPeer
            {
                OrphanVerdict::VerifiedOrphan
            } else {
                OrphanVerdict::SuspectedOrphan
            }
        }
        McpTransport::HttpOrSse => {
            let has_active_client = input
                .fds
                .sockets
                .iter()
                .any(|s| s.is_connected && !s.peer_closed_read);
            let has_closed_peer = input.fds.sockets.iter().any(|s| s.peer_closed_read);
            if has_active_client {
                return OrphanVerdict::NotOrphan;
            }
            if !orphaned_from_parent && !has_closed_peer {
                return OrphanVerdict::NotOrphan;
            }
            if !input.caps.socket_state_supported {
                return OrphanVerdict::SuspectedOrphan;
            }
            if continuous_30s && orphaned_from_parent {
                OrphanVerdict::VerifiedOrphan
            } else {
                OrphanVerdict::SuspectedOrphan
            }
        }
        McpTransport::Unknown => {
            if orphaned_from_parent {
                OrphanVerdict::SuspectedOrphan
            } else {
                OrphanVerdict::NotOrphan
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct UnmanagedIdleSampleInput {
    pub boot_uuid: String,
    pub uptime_secs: u64,
    pub post_wake_grace_until_uptime_secs: Option<u64>,
    pub tree_totals: TreeRusageTotals,
    pub child_pids: Vec<u32>,
    pub has_established_non_loopback_tcp: bool,
    pub foreground: ForegroundResult,
    pub host_bundle_ids: Vec<String>,
    pub host_pids: Vec<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnmanagedIdleVerdict {
    IdleReady {
        idle_since_uptime_secs: u64,
        idle_elapsed_secs: u64,
        required_secs: u64,
    },
    Warming {
        idle_since_uptime_secs: Option<u64>,
        idle_elapsed_secs: u64,
        required_secs: u64,
    },
    Vetoed {
        reason: &'static str,
    },
}

#[derive(Debug, Clone)]
struct UnmanagedIdleState {
    idle_since_uptime_secs: Option<u64>,
    last_boot_uuid: String,
    last_uptime_secs: u64,
    last_totals: TreeRusageTotals,
    last_child_pids: BTreeSet<u32>,
}

/// Continuous timestamp-based unmanaged idle tracker supporting the full `5..=120` min range
/// (`SPEC_V2_3.md §6.3`), replacing the old 450-sample ceiling.
#[derive(Debug, Default)]
pub struct UnmanagedIdleTracker {
    states: HashMap<(u32, u64), UnmanagedIdleState>,
}

impl UnmanagedIdleTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn idle_since(&self, pid: u32, start_abstime: u64) -> Option<u64> {
        self.states
            .get(&(pid, start_abstime))
            .and_then(|s| s.idle_since_uptime_secs)
    }

    pub fn retain_live(&mut self, live_keys: &[(u32, u64)]) {
        let live: BTreeSet<(u32, u64)> = live_keys.iter().copied().collect();
        self.states.retain(|k, _| live.contains(k));
    }

    pub fn reset_idle_window(&mut self, pid: u32, start_abstime: u64) {
        if let Some(st) = self.states.get_mut(&(pid, start_abstime)) {
            st.idle_since_uptime_secs = None;
        }
    }

    pub fn observe_tick(
        &mut self,
        pid: u32,
        start_abstime: u64,
        idle_minutes: u32,
        input: &UnmanagedIdleSampleInput,
    ) -> UnmanagedIdleVerdict {
        let clamped_mins =
            idle_minutes.clamp(UNMANAGED_IDLE_MIN_MINUTES, UNMANAGED_IDLE_MAX_MINUTES);
        let required_secs = (clamped_mins as u64).saturating_mul(60);
        let key = (pid, start_abstime);
        let child_set: BTreeSet<u32> = input.child_pids.iter().copied().collect();

        let reset_state = |states: &mut HashMap<(u32, u64), UnmanagedIdleState>,
                           child_set: BTreeSet<u32>| {
            states.insert(
                key,
                UnmanagedIdleState {
                    idle_since_uptime_secs: None,
                    last_boot_uuid: input.boot_uuid.clone(),
                    last_uptime_secs: input.uptime_secs,
                    last_totals: input.tree_totals,
                    last_child_pids: child_set,
                },
            );
        };

        if input
            .post_wake_grace_until_uptime_secs
            .is_some_and(|until| input.uptime_secs < until)
        {
            reset_state(&mut self.states, child_set);
            return UnmanagedIdleVerdict::Vetoed {
                reason: "post_wake_grace",
            };
        }

        match &input.foreground {
            ForegroundResult::Unknown => {
                reset_state(&mut self.states, child_set);
                return UnmanagedIdleVerdict::Vetoed {
                    reason: "foreground_unknown",
                };
            }
            ForegroundResult::Active {
                bundle_id,
                pid: fg_pid,
            } => {
                let host_fg_pid = fg_pid.is_some_and(|p| input.host_pids.contains(&p));
                let host_fg_bundle = bundle_id.as_deref().is_some_and(|bid| {
                    input
                        .host_bundle_ids
                        .iter()
                        .any(|hb| hb.eq_ignore_ascii_case(bid))
                });
                if host_fg_pid || host_fg_bundle {
                    reset_state(&mut self.states, child_set);
                    return UnmanagedIdleVerdict::Vetoed {
                        reason: "host_foreground",
                    };
                }
            }
            ForegroundResult::LockedOrOffConsole => {}
        }

        if input.has_established_non_loopback_tcp {
            reset_state(&mut self.states, child_set);
            return UnmanagedIdleVerdict::Vetoed {
                reason: "established_non_loopback_tcp",
            };
        }

        if input.tree_totals.sampled_pids == 0 {
            reset_state(&mut self.states, child_set);
            return UnmanagedIdleVerdict::Vetoed {
                reason: "rusage_unavailable",
            };
        }

        let needs_init = self.states.get(&key).is_none_or(|prev| {
            prev.last_boot_uuid != input.boot_uuid || input.uptime_secs < prev.last_uptime_secs
        });
        if needs_init {
            reset_state(&mut self.states, child_set);
            return UnmanagedIdleVerdict::Warming {
                idle_since_uptime_secs: None,
                idle_elapsed_secs: 0,
                required_secs,
            };
        }

        let prev = self.states.get_mut(&key).expect("state initialized above");
        let prev_uptime = prev.last_uptime_secs;
        let cpu_delta = input
            .tree_totals
            .total_cpu_ns
            .saturating_sub(prev.last_totals.total_cpu_ns);
        let io_delta = input
            .tree_totals
            .total_disk_io_bytes
            .saturating_sub(prev.last_totals.total_disk_io_bytes);
        let child_churn = child_set != prev.last_child_pids;

        prev.last_uptime_secs = input.uptime_secs;
        prev.last_totals = input.tree_totals;
        prev.last_child_pids = child_set;

        if cpu_delta > 0 || io_delta > 0 || child_churn {
            prev.idle_since_uptime_secs = None;
            return UnmanagedIdleVerdict::Vetoed {
                reason: if child_churn {
                    "child_set_churn"
                } else {
                    "tree_cpu_or_io_activity"
                },
            };
        }

        let since = match prev.idle_since_uptime_secs {
            Some(s) => s,
            None => {
                prev.idle_since_uptime_secs = Some(prev_uptime);
                prev_uptime
            }
        };
        let elapsed = input.uptime_secs.saturating_sub(since);
        if elapsed >= required_secs {
            UnmanagedIdleVerdict::IdleReady {
                idle_since_uptime_secs: since,
                idle_elapsed_secs: elapsed,
                required_secs,
            }
        } else {
            UnmanagedIdleVerdict::Warming {
                idle_since_uptime_secs: Some(since),
                idle_elapsed_secs: elapsed,
                required_secs,
            }
        }
    }
}

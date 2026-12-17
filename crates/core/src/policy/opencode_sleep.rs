use std::collections::{HashMap, HashSet, VecDeque};
use std::path::Path;
use std::thread;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::config::flag_verifier::current_mach_abstime;
use crate::macos::fd_probe::{
    FdSummary, SOCKINFO_TCP, SOCKINFO_UN, TSI_S_ESTABLISHED, TSI_S_TIME_WAIT,
};
use crate::macos::proc_collect::{
    collect_all_processes, hash_args, is_pid_alive_non_zombie, read_process_footprint_bytes,
    verify_pid_identity, ProcessIdentity, RawProcess,
};
use crate::model::classifier::{detect_heuristic_mcp_name, is_mcp_pulse_self, is_system_process};
use crate::policy::denylist::is_protected_ai_host_fields;
use crate::policy::killer::{bytes_to_mb_round, execute_leaf_first_kill, KillReport};

pub const OPENCODE_SLEEP_CPU_PCT_MAX: f64 = 0.2;
pub const OPENCODE_SLEEP_DISK_BYTES_MAX: u64 = 4096;
pub const OPENCODE_BRIDGE_WINDOW_SECS: u64 = 300;
pub const OPENCODE_CONFIRM_GAP_SECS: u64 = 60;
const SERVE_SIGTERM_WAIT_POLLS: usize = 30; // 30 * 100ms = 3s
const SERVE_WAIT_INTERVAL: Duration = Duration::from_millis(100);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenCodeSleepConfig {
    pub enabled: bool,
    pub dry_run: bool,
    pub idle_minutes: u32,
}

impl Default for OpenCodeSleepConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            dry_run: true,
            idle_minutes: 15,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenCodeSleepBlockReason {
    Disabled,
    NoServeProcess,
    OpenCodeAppRunning {
        pid: u32,
    },
    HasControllingTty {
        pid: u32,
    },
    ShellParent {
        pid: u32,
        ppid: u32,
        parent_name: String,
    },
    NonServiceArgs {
        pid: u32,
    },
    ActiveSocketConnections {
        established_tcp: usize,
        connected_unix: usize,
    },
    SocketProbeUnavailable,
    BridgeOrInteractiveCliRecent {
        last_seen_secs_ago: u64,
    },
    ActivityDetectedReset {
        reason: String,
    },
    WarmingIdleWindow {
        elapsed_secs: u64,
        required_secs: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenCodeSleepDecision {
    Blocked(OpenCodeSleepBlockReason),
    PendingConfirm {
        serve_pid: u32,
        serve_start_abstime: u64,
        first_confirmed_at: u64,
        time_wait_sockets: usize,
    },
    ReadyDryRun {
        serve_pid: u32,
        serve_start_abstime: u64,
        child_pids: Vec<u32>,
        time_wait_sockets: usize,
    },
    ReadyToSleep {
        serve_pid: u32,
        serve_start_abstime: u64,
        child_pids: Vec<u32>,
        time_wait_sockets: usize,
    },
}

#[derive(Debug, Clone, Copy)]
struct ProcActivitySnapshot {
    cpu_ns: u64,
    disk_bytes: u64,
    observed_at_secs: u64,
}

#[derive(Debug, Default)]
pub struct OpenCodeSleepGuard {
    config: OpenCodeSleepConfig,
    last_bridge_or_cli_seen_at: Option<u64>,
    tracked_serve: Option<(u32, u64)>,
    prev_samples: HashMap<(u32, u64), ProcActivitySnapshot>,
    idle_since_epoch_secs: Option<u64>,
    first_confirm_at: Option<u64>,
    exe_base_cache: HashMap<String, (std::time::Instant, String)>,
}

impl OpenCodeSleepGuard {
    pub fn new(config: OpenCodeSleepConfig) -> Self {
        Self {
            config,
            ..Self::default()
        }
    }

    pub fn config(&self) -> OpenCodeSleepConfig {
        self.config
    }

    pub fn set_config(&mut self, config: OpenCodeSleepConfig) {
        if !config.enabled {
            self.reset_idle();
        }
        self.config = config;
    }

    pub fn last_bridge_or_cli_seen_at(&self) -> Option<u64> {
        self.last_bridge_or_cli_seen_at
    }

    pub fn observe_tick(
        &mut self,
        now_epoch_secs: u64,
        procs: &[RawProcess],
        serve_fds: Option<&FdSummary>,
    ) -> OpenCodeSleepDecision {
        // Always update 5-minute sliding window for opencode_bridge.py or interactive opencode CLI.
        if procs.iter().any(is_bridge_or_interactive_cli) {
            self.last_bridge_or_cli_seen_at = Some(now_epoch_secs);
        }

        if !self.config.enabled {
            return OpenCodeSleepDecision::Blocked(OpenCodeSleepBlockReason::Disabled);
        }

        // Condition 1: No OpenCode.app running.
        if let Some(app) = procs.iter().find(|p| is_opencode_app(p)) {
            self.reset_idle();
            return OpenCodeSleepDecision::Blocked(OpenCodeSleepBlockReason::OpenCodeAppRunning {
                pid: app.pid,
            });
        }

        // Condition 2: Resolved `opencode` / `opencode-cli` + semantic `serve` arg, no ctty, non-shell parent.
        let Some(serve) = find_opencode_sidecar_serve_cached(procs, &mut self.exe_base_cache)
        else {
            self.reset_idle();
            if let Some(non_svc) = procs
                .iter()
                .find(|p| is_non_serve_opencode_cli_cached(p, &mut self.exe_base_cache))
            {
                return OpenCodeSleepDecision::Blocked(OpenCodeSleepBlockReason::NonServiceArgs {
                    pid: non_svc.pid,
                });
            }
            return OpenCodeSleepDecision::Blocked(OpenCodeSleepBlockReason::NoServeProcess);
        };

        if serve.has_controlling_tty {
            self.reset_idle();
            return OpenCodeSleepDecision::Blocked(OpenCodeSleepBlockReason::HasControllingTty {
                pid: serve.pid,
            });
        }

        if let Some(parent) = procs.iter().find(|p| p.pid == serve.ppid) {
            if let Some(shell_name) = shell_parent_name(parent) {
                self.reset_idle();
                return OpenCodeSleepDecision::Blocked(OpenCodeSleepBlockReason::ShellParent {
                    pid: serve.pid,
                    ppid: serve.ppid,
                    parent_name: shell_name,
                });
            }
        }

        // Condition 3: 0 ESTABLISHED TCP or connected Unix connections (TIME_WAIT never blocks — VF4).
        let Some(fds) = serve_fds else {
            self.reset_idle();
            return OpenCodeSleepDecision::Blocked(
                OpenCodeSleepBlockReason::SocketProbeUnavailable,
            );
        };
        let mut established_tcp = 0usize;
        let mut connected_unix = 0usize;
        let mut time_wait_sockets = 0usize;
        for s in &fds.sockets {
            if s.soi_kind == SOCKINFO_TCP {
                if s.tcp_state == Some(TSI_S_TIME_WAIT) {
                    time_wait_sockets += 1;
                } else if s.tcp_state == Some(TSI_S_ESTABLISHED) {
                    established_tcp += 1;
                }
            } else if s.soi_kind == SOCKINFO_UN && s.is_connected {
                connected_unix += 1;
            }
        }
        if established_tcp > 0 || connected_unix > 0 {
            self.reset_idle();
            return OpenCodeSleepDecision::Blocked(
                OpenCodeSleepBlockReason::ActiveSocketConnections {
                    established_tcp,
                    connected_unix,
                },
            );
        }

        // Condition 4: Cumulative CPU + Disk I/O deltas of serve + ALL children stay below idle
        // thresholds across idle_minutes (RH2). Update samples on every tick.
        let subtree = collect_descendant_procs(serve, procs);
        let child_pids: Vec<u32> = subtree.iter().skip(1).map(|p| p.pid).collect();

        let serve_key = (serve.pid, serve.start_abstime);
        if self.tracked_serve != Some(serve_key) {
            self.reset_idle();
            self.tracked_serve = Some(serve_key);
            self.record_samples(&subtree, now_epoch_secs);
            let required_secs = (self.config.idle_minutes as u64).saturating_mul(60);
            return OpenCodeSleepDecision::Blocked(OpenCodeSleepBlockReason::WarmingIdleWindow {
                elapsed_secs: 0,
                required_secs,
            });
        }

        let mut activity_reason: Option<String> = None;
        let mut earliest_prev_ts: Option<u64> = None;
        let mut all_had_prev = true;

        for p in &subtree {
            let key = (p.pid, p.start_abstime);
            let cur_cpu = p.user_time_ns.saturating_add(p.sys_time_ns);
            let cur_disk = p.disk_read_bytes.saturating_add(p.disk_write_bytes);
            if let Some(prev) = self.prev_samples.get(&key) {
                earliest_prev_ts = Some(
                    earliest_prev_ts
                        .map(|t| t.min(prev.observed_at_secs))
                        .unwrap_or(prev.observed_at_secs),
                );
                let dt_secs = now_epoch_secs.saturating_sub(prev.observed_at_secs);
                let cpu_delta = cur_cpu.saturating_sub(prev.cpu_ns);
                let disk_delta = cur_disk.saturating_sub(prev.disk_bytes);
                let cpu_pct = if dt_secs > 0 {
                    let elapsed_ns = dt_secs.saturating_mul(1_000_000_000) as f64;
                    (cpu_delta as f64 / elapsed_ns) * 100.0
                } else if cpu_delta > 0 {
                    100.0
                } else {
                    0.0
                };
                if cpu_pct >= OPENCODE_SLEEP_CPU_PCT_MAX
                    || disk_delta >= OPENCODE_SLEEP_DISK_BYTES_MAX
                {
                    activity_reason = Some(format!(
                        "pid {} active (cpu_pct={cpu_pct:.2}%, disk_delta={disk_delta}B)",
                        p.pid
                    ));
                    break;
                }
            } else {
                all_had_prev = false;
                if !self.prev_samples.is_empty() && p.pid != serve.pid {
                    activity_reason = Some(format!("new child pid {} spawned", p.pid));
                    break;
                }
            }
        }

        self.record_samples(&subtree, now_epoch_secs);

        if let Some(reason) = activity_reason {
            self.idle_since_epoch_secs = None;
            self.first_confirm_at = None;
            return OpenCodeSleepDecision::Blocked(
                OpenCodeSleepBlockReason::ActivityDetectedReset { reason },
            );
        }

        if all_had_prev && self.idle_since_epoch_secs.is_none() {
            self.idle_since_epoch_secs = Some(earliest_prev_ts.unwrap_or(now_epoch_secs));
        }

        // Condition 5: Zero opencode_bridge.py or interactive opencode CLI in last 5 minutes (300s).
        if let Some(last_seen) = self.last_bridge_or_cli_seen_at {
            let age = now_epoch_secs.saturating_sub(last_seen);
            if age < OPENCODE_BRIDGE_WINDOW_SECS {
                self.first_confirm_at = None;
                return OpenCodeSleepDecision::Blocked(
                    OpenCodeSleepBlockReason::BridgeOrInteractiveCliRecent {
                        last_seen_secs_ago: age,
                    },
                );
            }
        }

        let required_secs = (self.config.idle_minutes as u64).saturating_mul(60);
        let idle_elapsed = self
            .idle_since_epoch_secs
            .map(|since| now_epoch_secs.saturating_sub(since))
            .unwrap_or(0);

        if idle_elapsed < required_secs {
            self.first_confirm_at = None;
            return OpenCodeSleepDecision::Blocked(OpenCodeSleepBlockReason::WarmingIdleWindow {
                elapsed_secs: idle_elapsed,
                required_secs,
            });
        }

        // 2 consecutive qualifying confirmation passes >= 60s apart.
        match self.first_confirm_at {
            None => {
                self.first_confirm_at = Some(now_epoch_secs);
                OpenCodeSleepDecision::PendingConfirm {
                    serve_pid: serve.pid,
                    serve_start_abstime: serve.start_abstime,
                    first_confirmed_at: now_epoch_secs,
                    time_wait_sockets,
                }
            }
            Some(first_at)
                if now_epoch_secs.saturating_sub(first_at) < OPENCODE_CONFIRM_GAP_SECS =>
            {
                OpenCodeSleepDecision::PendingConfirm {
                    serve_pid: serve.pid,
                    serve_start_abstime: serve.start_abstime,
                    first_confirmed_at: first_at,
                    time_wait_sockets,
                }
            }
            Some(_) => {
                if self.config.dry_run {
                    OpenCodeSleepDecision::ReadyDryRun {
                        serve_pid: serve.pid,
                        serve_start_abstime: serve.start_abstime,
                        child_pids,
                        time_wait_sockets,
                    }
                } else {
                    OpenCodeSleepDecision::ReadyToSleep {
                        serve_pid: serve.pid,
                        serve_start_abstime: serve.start_abstime,
                        child_pids,
                        time_wait_sockets,
                    }
                }
            }
        }
    }

    fn record_samples(&mut self, subtree: &[&RawProcess], now_epoch_secs: u64) {
        let mut live_keys = HashSet::with_capacity(subtree.len());
        for p in subtree {
            let key = (p.pid, p.start_abstime);
            live_keys.insert(key);
            self.prev_samples.insert(
                key,
                ProcActivitySnapshot {
                    cpu_ns: p.user_time_ns.saturating_add(p.sys_time_ns),
                    disk_bytes: p.disk_read_bytes.saturating_add(p.disk_write_bytes),
                    observed_at_secs: now_epoch_secs,
                },
            );
        }
        self.prev_samples.retain(|k, _| live_keys.contains(k));
    }

    fn reset_idle(&mut self) {
        self.tracked_serve = None;
        self.prev_samples.clear();
        self.idle_since_epoch_secs = None;
        self.first_confirm_at = None;
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SleepReport {
    pub dry_run: bool,
    pub serve_pid: u32,
    pub serve_killed: bool,
    pub planned_pids: Vec<u32>,
    pub late_children_caught: Vec<u32>,
    pub children_kill_report: Option<KillReport>,
    pub freed_bytes: u64,
    pub freed_mb: u64,
}

/// Identifies surviving pre-snapshot children OR newly spawned MCP children after `SIGTERM serve`
/// (`start_abstime >= pre_snapshot_abstime` + MCP fingerprint + `ppid == 1` or `ppid == serve_pid`, H3).
pub fn find_late_spawned_children(
    serve_pid: u32,
    pre_snapshot_abstime: u64,
    pre_snapshot_children: &[ProcessIdentity],
    rescanned_procs: &[RawProcess],
) -> Vec<ProcessIdentity> {
    let pre_keys: HashSet<(u32, u64)> = pre_snapshot_children
        .iter()
        .map(|c| (c.pid, c.start_abstime))
        .collect();
    let self_pid = std::process::id();
    let mut seen: HashSet<(u32, u64)> = HashSet::new();
    let mut survivors = Vec::new();

    for p in rescanned_procs {
        if p.pid <= 1 || p.pid == serve_pid || p.pid == self_pid {
            continue;
        }
        if is_mcp_pulse_self(p)
            || is_system_process(p)
            || is_protected_ai_host_fields(&p.exe_path, &p.comm, &p.args)
        {
            continue;
        }

        let key = (p.pid, p.start_abstime);
        let in_pre = pre_keys.contains(&key);
        let direct_child = p.ppid == serve_pid;
        let reparented_late_mcp =
            p.ppid == 1 && p.start_abstime >= pre_snapshot_abstime && is_mcp_fingerprint(p);

        if (in_pre || direct_child || reparented_late_mcp) && seen.insert(key) {
            survivors.push(ProcessIdentity {
                pid: p.pid,
                ppid: p.ppid,
                pgid: p.pgid,
                uid: p.uid,
                start_abstime: p.start_abstime,
                exe_path: p.exe_path.clone(),
                args_sha256: hash_args(&p.args),
            });
        }
    }

    survivors
}

/// Executes guarded `opencode-cli serve` sleep sequence (H3):
/// 1. Verify `serve_pid` matches `serve_start_abstime`;
/// 2. Send `SIGTERM` to `serve` FIRST (so it cannot spawn new children), wait up to 3s (`SIGKILL` if stuck);
/// 3. Re-scan process table for surviving pre-snapshot children + late-spawned MCPs (`find_late_spawned_children`);
/// 4. Terminate all survivors leaf-first via `execute_leaf_first_kill` (`start_abstime` re-verified!).
pub fn execute_opencode_sleep(
    serve_pid: u32,
    serve_start_abstime: u64,
    pre_snapshot_children: &[ProcessIdentity],
    dry_run: bool,
) -> SleepReport {
    let mut planned_pids = Vec::new();
    let mut freed_bytes = 0u64;

    if dry_run {
        if let Ok(Some(actual)) = verify_pid_identity(serve_pid) {
            if actual.start_abstime == serve_start_abstime {
                planned_pids.push(serve_pid);
                freed_bytes = freed_bytes
                    .saturating_add(read_process_footprint_bytes(serve_pid).unwrap_or(0));
            }
        }
        let child_report = execute_leaf_first_kill(pre_snapshot_children, false, true);
        planned_pids.extend(child_report.planned_pids.iter().copied());
        freed_bytes = freed_bytes.saturating_add(child_report.freed_bytes);
        return SleepReport {
            dry_run: true,
            serve_pid,
            serve_killed: false,
            planned_pids,
            late_children_caught: Vec::new(),
            children_kill_report: Some(child_report),
            freed_bytes,
            freed_mb: bytes_to_mb_round(freed_bytes),
        };
    }

    let pre_snapshot_abstime = current_mach_abstime();
    let mut serve_killed = false;

    if serve_pid > 1 && serve_pid != std::process::id() {
        if let Ok(Some(actual)) = verify_pid_identity(serve_pid) {
            if actual.start_abstime == serve_start_abstime {
                planned_pids.push(serve_pid);
                let serve_bytes = read_process_footprint_bytes(serve_pid).unwrap_or(0);
                let rc = unsafe { libc::kill(serve_pid as libc::c_int, libc::SIGTERM) };
                if rc == 0 {
                    for _ in 0..SERVE_SIGTERM_WAIT_POLLS {
                        if !is_pid_alive_non_zombie(serve_pid) {
                            serve_killed = true;
                            break;
                        }
                        thread::sleep(SERVE_WAIT_INTERVAL);
                        if !is_pid_alive_non_zombie(serve_pid) {
                            serve_killed = true;
                            break;
                        }
                    }
                    if !serve_killed {
                        if let Ok(Some(recheck)) = verify_pid_identity(serve_pid) {
                            if recheck.start_abstime == serve_start_abstime {
                                let kill_rc =
                                    unsafe { libc::kill(serve_pid as libc::c_int, libc::SIGKILL) };
                                if kill_rc == 0 {
                                    for _ in 0..10 {
                                        if !is_pid_alive_non_zombie(serve_pid) {
                                            break;
                                        }
                                        thread::sleep(Duration::from_millis(50));
                                    }
                                    serve_killed = true;
                                }
                            }
                        } else {
                            serve_killed = true;
                        }
                    }
                    if serve_killed {
                        freed_bytes = freed_bytes.saturating_add(serve_bytes);
                    }
                }
            }
        }
    }

    // 2nd process re-scan catching any late-spawned MCP child after `SIGTERM serve`.
    let rescanned = collect_all_processes().unwrap_or_default();
    let pre_set: HashSet<(u32, u64)> = pre_snapshot_children
        .iter()
        .map(|c| (c.pid, c.start_abstime))
        .collect();
    let survivors = find_late_spawned_children(
        serve_pid,
        pre_snapshot_abstime,
        pre_snapshot_children,
        &rescanned,
    );
    let late_children_caught: Vec<u32> = survivors
        .iter()
        .filter(|s| !pre_set.contains(&(s.pid, s.start_abstime)))
        .map(|s| s.pid)
        .collect();

    let children_kill_report = if survivors.is_empty() {
        None
    } else {
        let rep = execute_leaf_first_kill(&survivors, false, false);
        planned_pids.extend(rep.planned_pids.iter().copied());
        freed_bytes = freed_bytes.saturating_add(rep.freed_bytes);
        Some(rep)
    };

    SleepReport {
        dry_run: false,
        serve_pid,
        serve_killed,
        planned_pids,
        late_children_caught,
        children_kill_report,
        freed_bytes,
        freed_mb: bytes_to_mb_round(freed_bytes),
    }
}

fn is_opencode_app(proc: &RawProcess) -> bool {
    let exe_lower = proc.exe_path.to_ascii_lowercase();
    let comm_lower = proc.comm.to_ascii_lowercase();
    exe_lower.contains("/opencode.app/")
        || (comm_lower == "opencode" && exe_lower.contains(".app/"))
}

fn is_bridge_process(proc: &RawProcess) -> bool {
    let exe_lower = proc.exe_path.to_ascii_lowercase();
    let comm_lower = proc.comm.to_ascii_lowercase();
    exe_lower.contains("opencode_bridge")
        || comm_lower.contains("opencode_bridge")
        || proc
            .args
            .iter()
            .any(|a| a.to_ascii_lowercase().contains("opencode_bridge"))
}

fn is_opencode_executable_with_cache(
    proc: &RawProcess,
    cache: Option<&mut HashMap<String, (std::time::Instant, String)>>,
) -> bool {
    if is_opencode_app(proc) || is_bridge_process(proc) {
        return false;
    }
    let exe_base = file_name_lower(&proc.exe_path);
    let comm_lower = proc.comm.to_ascii_lowercase();
    let arg0_base = proc
        .args
        .first()
        .map(|a| file_name_lower(a))
        .unwrap_or_default();

    if matches!(exe_base.as_str(), "opencode" | "opencode-cli")
        || matches!(comm_lower.as_str(), "opencode" | "opencode-cli")
        || matches!(arg0_base.as_str(), "opencode" | "opencode-cli")
    {
        return true;
    }

    if proc.exe_path.is_empty()
        || proc.exe_path.starts_with("/System/")
        || proc.exe_path.starts_with("/usr/libexec/")
        || proc.exe_path.starts_with("/usr/sbin/")
    {
        return false;
    }

    let resolved_base = if let Some(cache) = cache {
        const TTL: std::time::Duration = std::time::Duration::from_secs(30);
        let now = std::time::Instant::now();
        if let Some((ts, cached)) = cache.get(&proc.exe_path) {
            if now.duration_since(*ts) < TTL {
                cached.clone()
            } else {
                let fresh = resolve_exe_basename(&proc.exe_path);
                cache.insert(proc.exe_path.clone(), (now, fresh.clone()));
                fresh
            }
        } else {
            let fresh = resolve_exe_basename(&proc.exe_path);
            if cache.len() >= 1024 {
                cache.retain(|_, (ts, _)| now.duration_since(*ts) < TTL);
                if cache.len() >= 1024 {
                    cache.clear();
                }
            }
            cache.insert(proc.exe_path.clone(), (now, fresh.clone()));
            fresh
        }
    } else {
        resolve_exe_basename(&proc.exe_path)
    };

    matches!(resolved_base.as_str(), "opencode" | "opencode-cli")
}

fn resolve_exe_basename(exe_path: &str) -> String {
    std::fs::canonicalize(exe_path)
        .ok()
        .and_then(|p| {
            p.file_name()
                .and_then(|s| s.to_str())
                .map(|s| s.to_ascii_lowercase())
        })
        .unwrap_or_default()
}

fn is_opencode_executable(proc: &RawProcess) -> bool {
    is_opencode_executable_with_cache(proc, None)
}

fn has_semantic_serve_subcommand(proc: &RawProcess) -> bool {
    if proc.args.is_empty() {
        return false;
    }
    let exe_base = file_name_lower(&proc.exe_path);
    let first_base = file_name_lower(&proc.args[0]);
    let start_idx = if proc.args[0] == proc.exe_path
        || matches!(first_base.as_str(), "opencode" | "opencode-cli")
        || (!exe_base.is_empty() && first_base == exe_base)
    {
        1
    } else {
        0
    };

    let mut i = start_idx;
    while i < proc.args.len() {
        let arg = proc.args[i].trim();
        if arg.is_empty() {
            i += 1;
            continue;
        }
        if matches!(
            arg,
            "--port" | "-p" | "--hostname" | "--host" | "--dir" | "--cwd" | "--config"
        ) {
            i += 2;
            continue;
        }
        if arg.starts_with('-') {
            i += 1;
            continue;
        }
        return arg == "serve";
    }
    false
}

/// Broadened OpenCode sidecar matcher (`F-10`, `SPEC_V2_3.md §6.3`):
/// matches resolved executable (`opencode` / `opencode-cli`) + semantic `serve` subcommand,
/// excluding `OpenCode.app` and `opencode_bridge.py`.
pub fn is_opencode_sidecar_serve(proc: &RawProcess) -> bool {
    has_semantic_serve_subcommand(proc) && is_opencode_executable(proc)
}

fn is_opencode_sidecar_serve_cached(
    proc: &RawProcess,
    cache: &mut HashMap<String, (std::time::Instant, String)>,
) -> bool {
    has_semantic_serve_subcommand(proc) && is_opencode_executable_with_cache(proc, Some(cache))
}

fn is_non_serve_opencode_cli_cached(
    proc: &RawProcess,
    cache: &mut HashMap<String, (std::time::Instant, String)>,
) -> bool {
    if is_opencode_app(proc)
        || is_bridge_process(proc)
        || is_opencode_sidecar_serve_cached(proc, cache)
    {
        return false;
    }
    !proc.args.is_empty() && is_opencode_executable_with_cache(proc, Some(cache))
}

fn find_opencode_sidecar_serve_cached<'a>(
    procs: &'a [RawProcess],
    cache: &mut HashMap<String, (std::time::Instant, String)>,
) -> Option<&'a RawProcess> {
    procs
        .iter()
        .find(|p| is_opencode_sidecar_serve_cached(p, cache))
}

fn is_bridge_or_interactive_cli(proc: &RawProcess) -> bool {
    if is_opencode_app(proc) || is_opencode_sidecar_serve(proc) {
        return false;
    }
    if is_bridge_process(proc) {
        return true;
    }

    let comm_lower = proc.comm.to_ascii_lowercase();
    let base = file_name_lower(&proc.exe_path);
    base == "opencode"
        || base == "opencode-cli"
        || comm_lower == "opencode"
        || comm_lower == "opencode-cli"
}

fn shell_parent_name(parent: &RawProcess) -> Option<String> {
    for candidate in [
        file_name_lower(&parent.exe_path),
        parent.comm.to_ascii_lowercase(),
        parent
            .args
            .first()
            .map(|a| file_name_lower(a))
            .unwrap_or_default(),
    ] {
        let stripped = candidate.trim_start_matches('-');
        if matches!(stripped, "zsh" | "bash" | "fish" | "sh") {
            return Some(stripped.to_string());
        }
    }
    None
}

fn collect_descendant_procs<'a>(
    serve: &'a RawProcess,
    procs: &'a [RawProcess],
) -> Vec<&'a RawProcess> {
    let mut children_map: HashMap<u32, Vec<&RawProcess>> = HashMap::new();
    for p in procs {
        if p.pid != p.ppid && p.ppid > 0 {
            children_map.entry(p.ppid).or_default().push(p);
        }
    }

    let mut out = vec![serve];
    let mut seen = HashSet::new();
    seen.insert(serve.pid);
    let mut queue = VecDeque::new();
    queue.push_back(serve.pid);

    while let Some(cur) = queue.pop_front() {
        if let Some(kids) = children_map.get(&cur) {
            for &kid in kids {
                if seen.insert(kid.pid)
                    && !is_mcp_pulse_self(kid)
                    && !is_system_process(kid)
                    && !is_protected_ai_host_fields(&kid.exe_path, &kid.comm, &kid.args)
                {
                    out.push(kid);
                    queue.push_back(kid.pid);
                }
            }
        }
    }
    out
}

fn is_mcp_fingerprint(proc: &RawProcess) -> bool {
    detect_heuristic_mcp_name(proc).is_some()
        || proc
            .env_pairs_redacted_handle
            .iter()
            .any(|(k, _)| k.starts_with("MCP_"))
}

fn file_name_lower(path: &str) -> String {
    Path::new(path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
}

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::macos::fd_probe::{FdProbeCapabilities, FdSummary};
use crate::macos::proc_collect::RawProcess;
use crate::model::McpTransport;

pub const ORPHAN_IDLE_SAMPLES_REQUIRED: usize = 5;
pub const ORPHAN_IDLE_CPU_PCT_MAX: f64 = 0.1;
pub const ORPHAN_IDLE_DISK_BYTES_MAX: u64 = 4096;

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
    pub fn from_process_delta(prev: &RawProcess, curr: &RawProcess, elapsed_ns: u64) -> Self {
        let cpu_ns = curr
            .user_time_ns
            .saturating_sub(prev.user_time_ns)
            .saturating_add(curr.sys_time_ns.saturating_sub(prev.sys_time_ns));
        let cpu_pct = if elapsed_ns > 0 {
            (cpu_ns as f64 / elapsed_ns as f64) * 100.0
        } else {
            0.0
        };
        let disk_io_delta_bytes = curr
            .disk_read_bytes
            .saturating_sub(prev.disk_read_bytes)
            .saturating_add(curr.disk_write_bytes.saturating_sub(prev.disk_write_bytes));
        Self {
            cpu_pct,
            disk_io_delta_bytes,
        }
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
}

#[derive(Debug, Default)]
pub struct LineageTracker {
    entries: HashMap<(u32, u64), LineageEntry>,
    latest_by_pid: HashMap<u32, u64>,
    host_hints: HashMap<(u32, u64), &'static str>,
    seq: u64,
}

impl LineageTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn observe(&mut self, procs: &[RawProcess]) {
        self.seq = self.seq.saturating_add(1);
        let cur_seq = self.seq;

        for proc in procs {
            let key = (proc.pid, proc.start_abstime);
            self.latest_by_pid.insert(proc.pid, proc.start_abstime);
            if let Some(host_sig) = crate::model::classifier::match_host_signature(proc) {
                self.host_hints.insert(key, host_sig);
            }
            self.entries
                .entry(key)
                .and_modify(|e| {
                    e.latest_ppid = proc.ppid;
                    e.last_seen_seq = cur_seq;
                })
                .or_insert(LineageEntry {
                    first_seen_ppid: proc.ppid,
                    latest_ppid: proc.ppid,
                    last_seen_seq: cur_seq,
                });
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

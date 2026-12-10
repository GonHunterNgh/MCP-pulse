use std::collections::{HashMap, HashSet};
use std::thread;
use std::time::Duration;

use crate::macos::proc_collect::{
    is_pid_alive_non_zombie, read_process_footprint_bytes, verify_pid_identity, ProcessIdentity,
};

const SIGTERM_GRACE_POLLS: usize = 25; // 25 * 200ms = 5s
const POLL_INTERVAL: Duration = Duration::from_millis(200);
const SIGKILL_WAIT_POLLS: usize = 10; // up to 500ms at 50ms
const SIGKILL_WAIT_INTERVAL: Duration = Duration::from_millis(50);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KillPidOutcome {
    DryRunPlanned,
    KilledSigterm,
    KilledSigkill,
    AlreadyExited,
    PidReused,
    RefusedProtected,
    Failed(i32),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KillReport {
    pub dry_run: bool,
    pub planned_pids: Vec<u32>,
    pub killed_pids: Vec<u32>,
    pub freed_bytes: u64,
    pub freed_mb: u64,
    pub outcomes: HashMap<u32, KillPidOutcome>,
}

/// Executes a leaf-first, root-last process kill across `subtree`.
/// - NEVER signals a PGID (positive PID only).
/// - Re-verifies `verify_pid_identity` (`start_abstime + exe_path + args_sha256`) immediately
///   before `SIGTERM` AND immediately before `SIGKILL` (after 5s poll at 200ms).
/// - If `dry_run == true`, returns exact preview of subtree PIDs and estimated `freed_mb`.
pub fn execute_leaf_first_kill(
    subtree: &[ProcessIdentity],
    force: bool,
    dry_run: bool,
) -> KillReport {
    let ordered = order_leaf_first(subtree);
    let mut planned_pids = Vec::with_capacity(ordered.len());
    let mut killed_pids = Vec::new();
    let mut freed_bytes = 0u64;
    let mut outcomes = HashMap::with_capacity(ordered.len());

    if dry_run {
        for target in &ordered {
            if target.pid <= 1 || target.pid == std::process::id() {
                outcomes.insert(target.pid, KillPidOutcome::RefusedProtected);
                continue;
            }
            match verify_pid_identity(target.pid) {
                Ok(Some(actual)) if identities_match(target, &actual) => {
                    planned_pids.push(target.pid);
                    freed_bytes = freed_bytes
                        .saturating_add(read_process_footprint_bytes(target.pid).unwrap_or(0));
                    outcomes.insert(target.pid, KillPidOutcome::DryRunPlanned);
                }
                Ok(Some(_)) => {
                    outcomes.insert(target.pid, KillPidOutcome::PidReused);
                }
                Ok(None) | Err(_) => {
                    outcomes.insert(target.pid, KillPidOutcome::AlreadyExited);
                }
            }
        }
        return KillReport {
            dry_run: true,
            planned_pids,
            killed_pids,
            freed_bytes,
            freed_mb: bytes_to_mb_round(freed_bytes),
            outcomes,
        };
    }

    for target in &ordered {
        let pid = target.pid;
        if pid <= 1 || pid == std::process::id() {
            outcomes.insert(pid, KillPidOutcome::RefusedProtected);
            continue;
        }
        planned_pids.push(pid);

        // Step 1: Verify full PID identity IMMEDIATELY before SIGTERM/SIGKILL.
        let Ok(Some(actual_before)) = verify_pid_identity(pid) else {
            outcomes.insert(pid, KillPidOutcome::AlreadyExited);
            continue;
        };
        if !identities_match(target, &actual_before) {
            outcomes.insert(pid, KillPidOutcome::PidReused);
            continue;
        }
        if !is_pid_alive_non_zombie(pid) {
            outcomes.insert(pid, KillPidOutcome::AlreadyExited);
            continue;
        }

        let estimated_bytes = read_process_footprint_bytes(pid).unwrap_or(0);

        if !force {
            // Send SIGTERM to individual PID (never PGID).
            if let Err(errno) = send_positive_signal(pid, libc::SIGTERM) {
                if errno == libc::ESRCH {
                    outcomes.insert(pid, KillPidOutcome::AlreadyExited);
                } else {
                    outcomes.insert(pid, KillPidOutcome::Failed(errno));
                }
                continue;
            }

            // Poll at 200ms up to 5s for graceful termination.
            let mut exited = false;
            for _ in 0..SIGTERM_GRACE_POLLS {
                if !is_pid_alive_non_zombie(pid) {
                    exited = true;
                    break;
                }
                thread::sleep(POLL_INTERVAL);
                if !is_pid_alive_non_zombie(pid) {
                    exited = true;
                    break;
                }
            }

            if exited {
                killed_pids.push(pid);
                freed_bytes = freed_bytes.saturating_add(estimated_bytes);
                outcomes.insert(pid, KillPidOutcome::KilledSigterm);
                continue;
            }
        }

        // Step 2: Re-verify full PID identity IMMEDIATELY before SIGKILL!
        let Ok(Some(actual_before_kill)) = verify_pid_identity(pid) else {
            killed_pids.push(pid);
            freed_bytes = freed_bytes.saturating_add(estimated_bytes);
            outcomes.insert(pid, KillPidOutcome::KilledSigterm);
            continue;
        };
        if !identities_match(target, &actual_before_kill) {
            outcomes.insert(pid, KillPidOutcome::PidReused);
            continue;
        }
        if !is_pid_alive_non_zombie(pid) {
            killed_pids.push(pid);
            freed_bytes = freed_bytes.saturating_add(estimated_bytes);
            outcomes.insert(pid, KillPidOutcome::KilledSigterm);
            continue;
        }

        match send_positive_signal(pid, libc::SIGKILL) {
            Ok(()) => {
                for _ in 0..SIGKILL_WAIT_POLLS {
                    if !is_pid_alive_non_zombie(pid) {
                        break;
                    }
                    thread::sleep(SIGKILL_WAIT_INTERVAL);
                }
                killed_pids.push(pid);
                freed_bytes = freed_bytes.saturating_add(estimated_bytes);
                outcomes.insert(pid, KillPidOutcome::KilledSigkill);
            }
            Err(libc::ESRCH) => {
                killed_pids.push(pid);
                freed_bytes = freed_bytes.saturating_add(estimated_bytes);
                outcomes.insert(pid, KillPidOutcome::KilledSigterm);
            }
            Err(errno) => {
                outcomes.insert(pid, KillPidOutcome::Failed(errno));
            }
        }
    }

    KillReport {
        dry_run: false,
        planned_pids,
        killed_pids,
        freed_bytes,
        freed_mb: bytes_to_mb_round(freed_bytes),
        outcomes,
    }
}

pub fn order_leaf_first(subtree: &[ProcessIdentity]) -> Vec<ProcessIdentity> {
    let mut by_pid: HashMap<u32, &ProcessIdentity> = HashMap::with_capacity(subtree.len());
    for p in subtree {
        by_pid.insert(p.pid, p);
    }

    let mut depth_by_pid: HashMap<u32, usize> = HashMap::with_capacity(subtree.len());
    for p in subtree {
        let mut depth = 0usize;
        let mut cur_ppid = p.ppid;
        let mut seen = HashSet::new();
        seen.insert(p.pid);
        while cur_ppid > 1 && by_pid.contains_key(&cur_ppid) && seen.insert(cur_ppid) {
            depth += 1;
            cur_ppid = by_pid[&cur_ppid].ppid;
            if depth >= subtree.len() {
                break;
            }
        }
        depth_by_pid.insert(p.pid, depth);
    }

    let mut ordered = subtree.to_vec();
    ordered.sort_by(|a, b| {
        let da = depth_by_pid.get(&a.pid).copied().unwrap_or(0);
        let db = depth_by_pid.get(&b.pid).copied().unwrap_or(0);
        db.cmp(&da).then_with(|| b.pid.cmp(&a.pid))
    });
    ordered
}

fn identities_match(expected: &ProcessIdentity, actual: &ProcessIdentity) -> bool {
    expected.pid == actual.pid
        && expected.start_abstime == actual.start_abstime
        && expected.exe_path == actual.exe_path
        && expected.args_sha256 == actual.args_sha256
}

fn send_positive_signal(pid: u32, sig: libc::c_int) -> std::result::Result<(), i32> {
    debug_assert!(pid > 1);
    let ipid = i32::try_from(pid).map_err(|_| libc::EINVAL)?;
    if ipid <= 1 {
        return Err(libc::EPERM);
    }
    let rc = unsafe { libc::kill(ipid, sig) };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EPERM))
    }
}

pub fn bytes_to_mb_round(bytes: u64) -> u64 {
    bytes.saturating_add(524_288) / 1_048_576
}

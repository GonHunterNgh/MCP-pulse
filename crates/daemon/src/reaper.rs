use std::collections::{HashMap, HashSet, VecDeque};

use mcp_pulse_core::model::orphan::{is_idle_across_samples, ActivitySample, OrphanVerdict};
use mcp_pulse_core::model::{ClassifiedSnapshot, McpStatus};
use mcp_pulse_core::policy::circuit_breaker::CircuitBreaker;
use mcp_pulse_core::policy::denylist::CallerKind;
use mcp_pulse_ipc::protocol::{AutoReapConfigDto, Command, RequestEnvelope};
use tokio::sync::mpsc;
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReapReason {
    AutoOrphan,
    AutoIdle,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReapCandidate {
    pub pid: u32,
    pub start_abstime: u64,
    pub server_key: String,
    pub reason: ReapReason,
    pub estimated_free_mb: u64,
}

/// Evaluates eligible Auto-Orphan and Auto-Idle candidates.
/// - Auto-Orphan strictly requires `OrphanVerdict::VerifiedOrphan` (PoC-gated; `SuspectedOrphan`
///   is NEVER auto-killed!).
/// - Auto-Idle is strictly paused when `foreground_state_unknown == true`.
/// - Respects `is_shared_daemon`, `protected_apps`, `Protected` status, and `CircuitBreaker`.
pub fn evaluate_reap_candidates(
    snapshot: &ClassifiedSnapshot,
    auto_reap: &AutoReapConfigDto,
    foreground_state_unknown: bool,
    foreground_bundle_id: Option<&str>,
    breaker: &CircuitBreaker,
    activity_history: &HashMap<(u32, u64), VecDeque<ActivitySample>>,
) -> Vec<ReapCandidate> {
    let mut candidates = Vec::new();
    let mut seen_pids = HashSet::new();

    let protected_set: HashSet<String> = auto_reap
        .protected_apps
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .collect();

    let idle_samples_needed = ((auto_reap.idle_minutes.max(1) as usize) * 30).max(5);

    for mcp in &snapshot.mcps {
        if mcp.is_shared_daemon || mcp.status == McpStatus::Protected {
            continue;
        }
        let server_key = format!(
            "{}:{}",
            mcp.client.map(|c| c.slug()).unwrap_or("unmanaged"),
            mcp.server_name
        );
        if breaker.is_locked(&server_key) {
            continue;
        }
        if protected_set.contains(&mcp.server_name.to_ascii_lowercase()) {
            continue;
        }

        let estimated_free_mb = mcp.self_phys_footprint_bytes.saturating_add(524_288) / 1_048_576;

        // 1. Auto-Orphan (PoC-gated: strictly VerifiedOrphan only).
        if auto_reap.auto_clean_orphans
            && mcp.orphan_verdict == OrphanVerdict::VerifiedOrphan
            && seen_pids.insert(mcp.root_pid)
        {
            candidates.push(ReapCandidate {
                pid: mcp.root_pid,
                start_abstime: mcp.start_abstime,
                server_key: server_key.clone(),
                reason: ReapReason::AutoOrphan,
                estimated_free_mb,
            });
            continue;
        }

        // 2. Auto-Idle (heartbeat-gated + per-process activity samples).
        if auto_reap.auto_idle_enabled && !foreground_state_unknown {
            if let Some(fg) = foreground_bundle_id {
                let fg_lower = fg.to_ascii_lowercase();
                if fg_lower.contains(&mcp.server_name.to_ascii_lowercase()) {
                    continue;
                }
            }
            if let Some(samples) = activity_history.get(&(mcp.root_pid, mcp.start_abstime)) {
                let slice: Vec<ActivitySample> = samples.iter().copied().collect();
                if is_idle_across_samples(&slice, idle_samples_needed)
                    && seen_pids.insert(mcp.root_pid)
                {
                    candidates.push(ReapCandidate {
                        pid: mcp.root_pid,
                        start_abstime: mcp.start_abstime,
                        server_key,
                        reason: ReapReason::AutoIdle,
                        estimated_free_mb,
                    });
                }
            }
        }
    }

    candidates
}

/// Submits reap kill requests through the exact same `control_tx` actor queue using
/// `CallerKind::AutoReaper` (never bypassing `PolicyEngine` or `Semaphore(8)`).
pub fn submit_reap_candidates<T, F>(
    candidates: &[ReapCandidate],
    seq: u64,
    control_tx: &mpsc::Sender<T>,
    build_msg: F,
) where
    F: Fn(RequestEnvelope, CallerKind, ReapReason) -> T,
{
    for c in candidates {
        let req = RequestEnvelope {
            request_id: Uuid::new_v4(),
            idempotency_key: Some(format!("auto-reap:{}:{}:{}", c.pid, c.start_abstime, seq)),
            command: Command::KillProcess {
                pid: c.pid,
                start_abstime: c.start_abstime,
                force: false,
                dry_run: false,
                confirm_nonce: None,
            },
        };
        let msg = build_msg(req, CallerKind::AutoReaper, c.reason.clone());
        let _ = control_tx.try_send(msg);
    }
}

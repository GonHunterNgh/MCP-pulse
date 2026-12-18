use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::macos::bundle::{extract_outermost_app_root, map_bundle_id_to_host, resolve_bundle_id};
use crate::macos::code_sign::{read_proc_start_abstime, static_signing_identifier};
use crate::macos::port_probe::{
    BindExposure, DevPortGroup, DevPortOwner, IpFamily, ListeningPortScanResult, PortEndpoint,
    ProcessTreeNode, RuntimeHint, ScannedProcessMeta,
};
use crate::macos::proc_collect::read_process_pidpath;
use crate::policy::denylist::is_protected_ai_host_fields;
use crate::{CoreError, Result};

pub const ANCESTOR_WALK_DEPTH_CAP: usize = 32;
pub const MAX_LAUNCH_AGENT_PLISTS: usize = 256;
pub const MAX_LAUNCH_AGENT_PLIST_BYTES: usize = 256 * 1024;
pub const LAUNCH_AGENT_DISCOVERY_DEADLINE_MS: u64 = 500;

/// Pure process-instance identity `(pid, start_abstime)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PortOwnerId {
    pub pid: u32,
    pub start_abstime: u64,
}

/// Severity-ordered protection tier (`Unprotected < ProtectedOverrideableByUi < AbsoluteHardDeny`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionTier {
    AbsoluteHardDeny,
    ProtectedOverrideableByUi,
    Unprotected,
}

impl ProtectionTier {
    pub const fn severity(self) -> u8 {
        match self {
            Self::Unprotected => 0,
            Self::ProtectedOverrideableByUi => 1,
            Self::AbsoluteHardDeny => 2,
        }
    }
}

impl PartialOrd for ProtectionTier {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ProtectionTier {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.severity().cmp(&other.severity())
    }
}

/// Severity-ordered protection completeness (`Complete < CollateralUnknown < IdentityOrRegistryUnknown`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionCompleteness {
    Complete,
    CollateralUnknown,
    IdentityOrRegistryUnknown,
}

impl ProtectionCompleteness {
    pub const fn severity(self) -> u8 {
        match self {
            Self::Complete => 0,
            Self::CollateralUnknown => 1,
            Self::IdentityOrRegistryUnknown => 2,
        }
    }
}

impl PartialOrd for ProtectionCompleteness {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ProtectionCompleteness {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.severity().cmp(&other.severity())
    }
}

/// Severity-ordered `ppid == 1` supervisor tier (`Normal < OrphanDevCandidate < SuspectedSupervisor < ConfirmedSupervisor`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SupervisorTier {
    ConfirmedSupervisor,
    SuspectedSupervisor,
    OrphanDevCandidate,
    Normal,
}

impl SupervisorTier {
    pub const fn severity(self) -> u8 {
        match self {
            Self::Normal => 0,
            Self::OrphanDevCandidate => 1,
            Self::SuspectedSupervisor => 2,
            Self::ConfirmedSupervisor => 3,
        }
    }
}

impl PartialOrd for SupervisorTier {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for SupervisorTier {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.severity().cmp(&other.severity())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownProcessIdentity {
    pub pid: u32,
    pub start_abstime: u64,
    pub canonical_exe_path: Option<String>,
    pub exe_dev: Option<u64>,
    pub exe_ino: Option<u64>,
    pub bundle_or_signing_id: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManagedMcpRegistryState {
    Verified,
    StaleOrUnreadable,
}

#[derive(Debug, Clone)]
pub struct PortPolicyContext {
    pub current_euid: u32,
    pub self_identities: Vec<KnownProcessIdentity>,
    pub self_canonical_exes: BTreeSet<String>,
    pub self_inodes: BTreeSet<(u64, u64)>,
    pub self_signing_ids: BTreeSet<String>,
    /// Peer processes (daemon, broker, connected UI, requesting CLI) whose ancestors up to depth 32 are `AbsoluteHardDeny`.
    pub protected_peer_roots: Vec<PortOwnerId>,
    /// Daemon and broker processes whose descendants are `AbsoluteHardDeny`.
    pub self_descendant_roots: Vec<PortOwnerId>,
    /// Managed / wrapped MCP root PIDs `(pid, start_abstime)` whose trees (root + ALL descendants) are `AbsoluteHardDeny`.
    pub managed_mcp_roots: BTreeSet<(u32, u64)>,
    pub managed_registry_state: ManagedMcpRegistryState,
    pub user_protected_apps: BTreeSet<String>,
    /// Generic runtime exe basenames/paths matched in LaunchAgent plists (never script paths).
    pub launch_agent_generic_runtime_exes: BTreeSet<String>,
    pub confirmed_launchd_service_pids: BTreeSet<(u32, u64)>,
    pub confirmed_launchd_service_exes: BTreeSet<String>,
}

impl Default for PortPolicyContext {
    fn default() -> Self {
        let self_signing_ids = [
            "dev.mcppulse.app",
            "dev.mcppulse.daemon",
            "dev.mcppulse.broker",
            "dev.mcppulse.cli",
        ]
        .into_iter()
        .map(str::to_string)
        .collect();

        Self {
            current_euid: unsafe { libc::geteuid() },
            self_identities: Vec::new(),
            self_canonical_exes: BTreeSet::new(),
            self_inodes: BTreeSet::new(),
            self_signing_ids,
            protected_peer_roots: Vec::new(),
            self_descendant_roots: Vec::new(),
            managed_mcp_roots: BTreeSet::new(),
            managed_registry_state: ManagedMcpRegistryState::Verified,
            user_protected_apps: BTreeSet::new(),
            launch_agent_generic_runtime_exes: BTreeSet::new(),
            confirmed_launchd_service_pids: BTreeSet::new(),
            confirmed_launchd_service_exes: BTreeSet::new(),
        }
    }
}

impl PortPolicyContext {
    pub fn set_user_protected_apps<I, S>(&mut self, apps: I)
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.user_protected_apps = apps
            .into_iter()
            .map(|s| s.as_ref().trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnerPolicyEvaluation {
    pub protection: ProtectionTier,
    pub protection_reason_code: Option<String>,
    pub protection_completeness: ProtectionCompleteness,
    pub supervisor_tier: SupervisorTier,
    pub supervisor_hint_code: Option<String>,
    pub protected_collateral_ports: Vec<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvaluatedDevPortOwner {
    pub pid: u32,
    pub start_abstime: u64,
    pub ppid: u32,
    pub parent_in_same_port_group: Option<u32>,
    pub exe_basename: String,
    pub bundle_id: Option<String>,
    pub host_app_name: Option<String>,
    pub rss_mb: u64,
    pub uptime_secs: u64,
    pub runtime_hint: RuntimeHint,
    pub protection: ProtectionTier,
    pub protection_reason_code: Option<String>,
    pub protection_completeness: ProtectionCompleteness,
    pub supervisor_tier: SupervisorTier,
    pub supervisor_hint_code: Option<String>,
    pub collateral_ports_count: usize,
    pub other_listening_ports: Vec<u16>,
    pub other_listening_ports_truncated: bool,
    pub cwd_snippet: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvaluatedDevPortSocket {
    pub bind_addr: String,
    pub family: IpFamily,
    pub exposure: BindExposure,
    pub owners: Vec<EvaluatedDevPortOwner>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvaluatedDevPortGroup {
    pub port: u16,
    pub sockets: Vec<EvaluatedDevPortSocket>,
    pub total_rss_mb: u64,
    pub any_lan_exposed: bool,
    pub is_known_dev_port_hint: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPortOwner {
    pub pid: u32,
    pub start_abstime: u64,
    pub exe_basename: String,
    pub bundle_id: Option<String>,
    pub host_app_name: Option<String>,
    pub runtime_hint: RuntimeHint,
    pub rss_mb: u64,
    pub target_endpoints: Vec<PortEndpoint>,
    pub protection: ProtectionTier,
    pub protection_reason_code: Option<String>,
    pub protection_completeness: ProtectionCompleteness,
    pub supervisor_tier: SupervisorTier,
    pub supervisor_hint_code: Option<String>,
    pub collateral_ports_count: usize,
    pub other_listening_ports: Vec<u16>,
    pub other_listening_ports_truncated: bool,
    pub protected_collateral_ports: Vec<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KillPortPlan {
    pub port: u16,
    pub immediate_kill: bool,
    pub verified_owners: Vec<VerifiedPortOwner>,
    pub aggregate_protection: ProtectionTier,
    pub protection_completeness: ProtectionCompleteness,
    pub subset_leaves_remaining_owners: bool,
    pub risk_digest: String,
    pub warning_code: Option<String>,
    pub supervisor_hint_code: Option<String>,
    pub target_rss_mb: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsentedOwnerSnapshot {
    pub exe_dev: u64,
    pub exe_ino: u64,
    pub target_endpoints: BTreeSet<(String, IpFamily)>,
    pub protection: ProtectionTier,
    pub protection_reason_code: Option<String>,
    pub supervisor_tier: SupervisorTier,
    pub completeness: ProtectionCompleteness,
    pub collateral_endpoints: BTreeSet<(u16, String, IpFamily)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedKillPlanEvaluation {
    pub plan: KillPortPlan,
    pub per_owner_consent: BTreeMap<(u32, u64), ConsentedOwnerSnapshot>,
    pub subset_leaves_remaining_owners: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CurrentOwnerSnapshot {
    pub exe_dev: Option<u64>,
    pub exe_ino: Option<u64>,
    pub target_endpoints: BTreeSet<(String, IpFamily)>,
    pub target_probe_complete: bool,
    pub protection: ProtectionTier,
    pub protection_reason_code: Option<String>,
    pub supervisor_tier: SupervisorTier,
    pub completeness: ProtectionCompleteness,
    pub collateral_endpoints: BTreeSet<(u16, String, IpFamily)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CurrentOwnerProbeState {
    Exited,
    TransientProbeBusy,
    Alive(CurrentOwnerSnapshot),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnerConsentVerdict {
    Proceed,
    ExcludeAlreadyExited,
    ExcludeSocketClosedBeforeKill,
    AbortProtected { reason: String },
    AbortPartialScan { reason: String },
    AbortBusyRetryable { reason: String },
    AbortOwnerChanged { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanConsentVerdict {
    Proceed {
        eligible_owners: BTreeSet<(u32, u64)>,
        excluded_exited: BTreeSet<(u32, u64)>,
        excluded_socket_closed: BTreeSet<(u32, u64)>,
    },
    AbortProtected {
        reason: String,
    },
    AbortOwnerChanged {
        reason: String,
    },
    AbortPartialScan {
        reason: String,
    },
    AbortBusyRetryable {
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerAncestryCache {
    pub protected_ancestors: BTreeSet<(u32, u64)>,
    pub peer_ancestry_unknown: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum AncestryWalkResult {
    Complete(BTreeSet<(u32, u64)>),
    BrokenOrCapped,
}

/// Canonicalizes `PortOwnerId` entries into a strictly deduplicated `BTreeSet<(pid, start_abstime)>`.
pub fn canonicalize_owner_ids(owners: &[PortOwnerId]) -> BTreeSet<(u32, u64)> {
    owners.iter().map(|o| (o.pid, o.start_abstime)).collect()
}

/// Precomputes the bounded-depth (`<= 32`) ancestor union across all protected peer roots
/// (`daemon`, `broker`, `ui_peer`, `cli_peer`). Any broken/cyclic/depth-capped chain fails closed.
pub fn build_peer_ancestry_cache(
    ctx: &PortPolicyContext,
    process_tree: &BTreeMap<u32, ProcessTreeNode>,
) -> PeerAncestryCache {
    let mut protected_ancestors = BTreeSet::new();
    let mut peer_ancestry_unknown = false;

    for peer in &ctx.protected_peer_roots {
        if peer.pid <= 1 {
            continue;
        }
        let Some(node) = process_tree.get(&peer.pid) else {
            peer_ancestry_unknown = true;
            continue;
        };
        if node.start_abstime != peer.start_abstime {
            peer_ancestry_unknown = true;
            continue;
        }
        protected_ancestors.insert((peer.pid, peer.start_abstime));
        match walk_ancestors_bounded(peer.pid, node.ppid, node.start_abstime, process_tree) {
            AncestryWalkResult::Complete(ancs) => {
                protected_ancestors.extend(ancs);
            }
            AncestryWalkResult::BrokenOrCapped => {
                peer_ancestry_unknown = true;
            }
        }
    }

    PeerAncestryCache {
        protected_ancestors,
        peer_ancestry_unknown,
    }
}

fn walk_ancestors_bounded(
    start_pid: u32,
    start_ppid: u32,
    start_abstime: u64,
    process_tree: &BTreeMap<u32, ProcessTreeNode>,
) -> AncestryWalkResult {
    let mut ancestors = BTreeSet::new();
    let mut visited = HashSet::new();
    visited.insert(start_pid);

    let mut cur_ppid = start_ppid;
    let mut cur_start = start_abstime;

    for _ in 0..ANCESTOR_WALK_DEPTH_CAP {
        if cur_ppid <= 1 {
            return AncestryWalkResult::Complete(ancestors);
        }
        if !visited.insert(cur_ppid) {
            return AncestryWalkResult::BrokenOrCapped;
        }
        let Some(parent) = process_tree.get(&cur_ppid) else {
            return AncestryWalkResult::BrokenOrCapped;
        };
        if parent.start_abstime > 0 && cur_start > 0 && parent.start_abstime > cur_start {
            return AncestryWalkResult::BrokenOrCapped;
        }
        ancestors.insert((parent.pid, parent.start_abstime));
        cur_ppid = parent.ppid;
        cur_start = parent.start_abstime;
    }

    AncestryWalkResult::BrokenOrCapped
}

/// Evaluates full per-owner protection, `protection_completeness`, `supervisor_tier`,
/// and uncapped collateral-port protection (`SPEC_V2_4.md §3.1-3.3`).
pub fn evaluate_owner_policy(
    meta: &ScannedProcessMeta,
    all_listening_endpoints: &BTreeSet<(u16, String, IpFamily)>,
    target_port: u16,
    scan_truncated_globally: bool,
    process_tree: &BTreeMap<u32, ProcessTreeNode>,
    peer_ancestry: &PeerAncestryCache,
    ctx: &PortPolicyContext,
) -> OwnerPolicyEvaluation {
    evaluate_owner_policy_inner(
        meta,
        all_listening_endpoints,
        target_port,
        scan_truncated_globally,
        process_tree,
        None,
        peer_ancestry,
        ctx,
    )
}

#[allow(clippy::too_many_arguments)]
fn evaluate_owner_policy_inner(
    meta: &ScannedProcessMeta,
    all_listening_endpoints: &BTreeSet<(u16, String, IpFamily)>,
    target_port: u16,
    scan_truncated_globally: bool,
    process_tree: &BTreeMap<u32, ProcessTreeNode>,
    processes_by_pid: Option<&BTreeMap<u32, ScannedProcessMeta>>,
    peer_ancestry: &PeerAncestryCache,
    ctx: &PortPolicyContext,
) -> OwnerPolicyEvaluation {
    let owner_ref = (meta.pid, meta.start_abstime);
    let self_descendant_set: BTreeSet<(u32, u64)> = ctx
        .self_descendant_roots
        .iter()
        .map(|r| (r.pid, r.start_abstime))
        .collect();

    let owner_ancestry = if meta.pid <= 1 {
        AncestryWalkResult::Complete(BTreeSet::new())
    } else {
        walk_ancestors_bounded(meta.pid, meta.ppid, meta.start_abstime, process_tree)
    };

    let identity_or_registry_unknown = ctx.managed_registry_state
        == ManagedMcpRegistryState::StaleOrUnreadable
        || !meta.exe_identity_readable
        || peer_ancestry.peer_ancestry_unknown
        || matches!(owner_ancestry, AncestryWalkResult::BrokenOrCapped);

    let collateral_unknown = meta.fd_truncated || scan_truncated_globally;

    let mut protection_completeness = if identity_or_registry_unknown {
        ProtectionCompleteness::IdentityOrRegistryUnknown
    } else if collateral_unknown {
        ProtectionCompleteness::CollateralUnknown
    } else {
        ProtectionCompleteness::Complete
    };

    let is_control_center = is_control_center_process(meta);
    let protected_collateral_ports: Vec<u16> = all_listening_endpoints
        .iter()
        .map(|(p, _, _)| *p)
        .filter(|&p| p != target_port && is_protected_port(p, is_control_center))
        .collect::<BTreeSet<u16>>()
        .into_iter()
        .collect();

    // 1. AbsoluteHardDeny checks (never overrideable by CLI or UI).
    if meta.pid <= 1 || meta.uid == 0 || meta.uid != ctx.current_euid {
        return OwnerPolicyEvaluation {
            protection: ProtectionTier::AbsoluteHardDeny,
            protection_reason_code: Some("system_or_other_uid".into()),
            protection_completeness,
            supervisor_tier: SupervisorTier::Normal,
            supervisor_hint_code: None,
            protected_collateral_ports,
        };
    }

    if is_system_binary_meta(meta) {
        return OwnerPolicyEvaluation {
            protection: ProtectionTier::AbsoluteHardDeny,
            protection_reason_code: Some("system_binary".into()),
            protection_completeness,
            supervisor_tier: SupervisorTier::Normal,
            supervisor_hint_code: None,
            protected_collateral_ports,
        };
    }

    if is_self_identity(meta, ctx) {
        return OwnerPolicyEvaluation {
            protection: ProtectionTier::AbsoluteHardDeny,
            protection_reason_code: Some("self_protection".into()),
            protection_completeness,
            supervisor_tier: SupervisorTier::Normal,
            supervisor_hint_code: None,
            protected_collateral_ports,
        };
    }

    if ctx.managed_mcp_roots.contains(&owner_ref) {
        return OwnerPolicyEvaluation {
            protection: ProtectionTier::AbsoluteHardDeny,
            protection_reason_code: Some("managed_mcp_use_mcp_tab".into()),
            protection_completeness,
            supervisor_tier: SupervisorTier::Normal,
            supervisor_hint_code: None,
            protected_collateral_ports,
        };
    }

    if let AncestryWalkResult::Complete(ref ancestors) = owner_ancestry {
        if ancestors.iter().any(|a| ctx.managed_mcp_roots.contains(a)) {
            return OwnerPolicyEvaluation {
                protection: ProtectionTier::AbsoluteHardDeny,
                protection_reason_code: Some("managed_mcp_use_mcp_tab".into()),
                protection_completeness,
                supervisor_tier: SupervisorTier::Normal,
                supervisor_hint_code: None,
                protected_collateral_ports,
            };
        }
        if self_descendant_set.contains(&owner_ref)
            || ancestors.iter().any(|a| self_descendant_set.contains(a))
        {
            return OwnerPolicyEvaluation {
                protection: ProtectionTier::AbsoluteHardDeny,
                protection_reason_code: Some("self_descendant".into()),
                protection_completeness,
                supervisor_tier: SupervisorTier::Normal,
                supervisor_hint_code: None,
                protected_collateral_ports,
            };
        }
    }

    if peer_ancestry.protected_ancestors.contains(&owner_ref) {
        return OwnerPolicyEvaluation {
            protection: ProtectionTier::AbsoluteHardDeny,
            protection_reason_code: Some("protected_peer_ancestor".into()),
            protection_completeness,
            supervisor_tier: SupervisorTier::Normal,
            supervisor_hint_code: None,
            protected_collateral_ports,
        };
    }

    // Fail-closed on IdentityOrRegistryUnknown: NEITHER CLI NOR UI may override.
    if protection_completeness == ProtectionCompleteness::IdentityOrRegistryUnknown {
        let reason = if ctx.managed_registry_state == ManagedMcpRegistryState::StaleOrUnreadable {
            "managed_registry_unreadable"
        } else if !meta.exe_identity_readable {
            "identity_unreadable"
        } else {
            "ancestry_unverified"
        };
        return OwnerPolicyEvaluation {
            protection: ProtectionTier::AbsoluteHardDeny,
            protection_reason_code: Some(reason.into()),
            protection_completeness,
            supervisor_tier: SupervisorTier::Normal,
            supervisor_hint_code: None,
            protected_collateral_ports,
        };
    }

    let all_target_loopback = all_listening_endpoints
        .iter()
        .filter(|(p, _, _)| *p == target_port)
        .all(|(_, addr, _)| is_loopback_str(addr));
    let (supervisor_tier, mut supervisor_hint_code) =
        classify_supervisor_tier(meta, all_target_loopback, ctx);

    // 2. ProtectedOverrideableByUi checks (process identity + target + ALL uncapped collateral ports).
    let mut protection = ProtectionTier::Unprotected;
    let mut protection_reason_code: Option<String> = None;

    if is_ai_host_meta(meta) || has_ai_host_ancestor(meta, process_tree, processes_by_pid, ctx) {
        protection = ProtectionTier::ProtectedOverrideableByUi;
        protection_reason_code = Some("protected_ai_host".into());
    } else if is_user_protected_app(meta, &ctx.user_protected_apps) {
        protection = ProtectionTier::ProtectedOverrideableByUi;
        protection_reason_code = Some("user_protected_app".into());
    } else if is_ide_or_language_server(meta) {
        protection = ProtectionTier::ProtectedOverrideableByUi;
        protection_reason_code = Some("ide_or_language_server".into());
    } else if is_browser_meta(meta) {
        protection = ProtectionTier::ProtectedOverrideableByUi;
        protection_reason_code = Some("browser_or_debug_port".into());
    } else if is_container_runtime(meta) {
        protection = ProtectionTier::ProtectedOverrideableByUi;
        protection_reason_code = Some("container_runtime".into());
        supervisor_hint_code = Some("use_docker_stop".into());
    } else if is_database_server(meta) {
        protection = ProtectionTier::ProtectedOverrideableByUi;
        protection_reason_code = Some("database_server".into());
        supervisor_hint_code = Some("use_brew_services_stop".into());
    } else if is_shell_or_terminal(meta) {
        protection = ProtectionTier::ProtectedOverrideableByUi;
        protection_reason_code = Some("shell_or_terminal".into());
    } else if supervisor_tier == SupervisorTier::ConfirmedSupervisor {
        protection = ProtectionTier::ProtectedOverrideableByUi;
        protection_reason_code = Some("confirmed_supervisor".into());
        if supervisor_hint_code.is_none() {
            supervisor_hint_code = Some("use_launchctl_bootout".into());
        }
    }

    let mut any_debug_9222 = false;
    let mut any_priv_or_sys_port = false;
    for &(ep_port, _, _) in all_listening_endpoints {
        if ep_port == 9222 {
            any_debug_9222 = true;
        } else if is_privileged_or_system_port(ep_port, is_control_center) {
            any_priv_or_sys_port = true;
        }
    }
    if any_debug_9222 || any_priv_or_sys_port {
        protection = ProtectionTier::ProtectedOverrideableByUi;
        if protection_reason_code.is_none() {
            protection_reason_code = Some(if any_debug_9222 {
                "browser_or_debug_port".into()
            } else {
                "privileged_or_system_port".into()
            });
        }
    }

    if collateral_unknown {
        protection_completeness = ProtectionCompleteness::CollateralUnknown;
    }

    OwnerPolicyEvaluation {
        protection,
        protection_reason_code,
        protection_completeness,
        supervisor_tier,
        supervisor_hint_code,
        protected_collateral_ports,
    }
}

/// Evaluates all groups in a `ListeningPortScanResult` with full per-owner policy fields.
pub fn evaluate_scan_groups(
    scan: &ListeningPortScanResult,
    ctx: &PortPolicyContext,
) -> Vec<EvaluatedDevPortGroup> {
    let peer_ancestry = build_peer_ancestry_cache(ctx, &scan.process_tree);
    let mut eval_cache: BTreeMap<(u32, u64, u16), OwnerPolicyEvaluation> = BTreeMap::new();

    scan.groups
        .iter()
        .map(|g| evaluate_single_group(g, scan, &peer_ancestry, ctx, &mut eval_cache))
        .collect()
}

fn evaluate_single_group(
    group: &DevPortGroup,
    scan: &ListeningPortScanResult,
    peer_ancestry: &PeerAncestryCache,
    ctx: &PortPolicyContext,
    eval_cache: &mut BTreeMap<(u32, u64, u16), OwnerPolicyEvaluation>,
) -> EvaluatedDevPortGroup {
    let sockets = group
        .sockets
        .iter()
        .map(|sock| {
            let owners = sock
                .owners
                .iter()
                .map(|o| {
                    let eval = eval_cache
                        .entry((o.pid, o.start_abstime, group.port))
                        .or_insert_with(|| {
                            evaluate_owner_policy_inner(
                                &o.meta,
                                &o.all_listening_endpoints,
                                group.port,
                                scan.scan_truncated_globally,
                                &scan.process_tree,
                                Some(&scan.processes_by_pid),
                                peer_ancestry,
                                ctx,
                            )
                        });
                    EvaluatedDevPortOwner {
                        pid: o.pid,
                        start_abstime: o.start_abstime,
                        ppid: o.ppid,
                        parent_in_same_port_group: o.parent_in_same_port_group,
                        exe_basename: o.meta.exe_basename.clone(),
                        bundle_id: o.meta.bundle_id.clone(),
                        host_app_name: o.meta.host_app_name.clone(),
                        rss_mb: o.meta.rss_mb,
                        uptime_secs: o.meta.uptime_secs,
                        runtime_hint: o.runtime_hint,
                        protection: eval.protection,
                        protection_reason_code: eval.protection_reason_code.clone(),
                        protection_completeness: eval.protection_completeness,
                        supervisor_tier: eval.supervisor_tier,
                        supervisor_hint_code: eval.supervisor_hint_code.clone(),
                        collateral_ports_count: o.collateral_ports_count,
                        other_listening_ports: o.other_listening_ports.clone(),
                        other_listening_ports_truncated: o.other_listening_ports_truncated,
                        cwd_snippet: o.cwd_snippet.clone(),
                    }
                })
                .collect();

            EvaluatedDevPortSocket {
                bind_addr: sock.bind_addr.clone(),
                family: sock.family,
                exposure: sock.exposure,
                owners,
            }
        })
        .collect();

    EvaluatedDevPortGroup {
        port: group.port,
        sockets,
        total_rss_mb: group.total_rss_mb,
        any_lan_exposed: group.any_lan_exposed,
        is_known_dev_port_hint: group.is_known_dev_port_hint,
    }
}

/// Filters `EvaluatedDevPortGroup` list for default `Dev & Debug` view (`include_all == false`).
/// Excludes consumer desktop GUI `.app` bundles (e.g., cloud-sync/chat/browser/media apps without
/// a dev runtime hint) from the default view; they remain visible under `include_all == true`.
pub fn filter_default_dev_groups(groups: Vec<EvaluatedDevPortGroup>) -> Vec<EvaluatedDevPortGroup> {
    groups
        .into_iter()
        .filter(|g| {
            g.sockets.iter().any(|s| {
                s.owners.iter().any(|o| {
                    let consumer_gui = is_consumer_gui_app_without_dev_hint(o);
                    (o.protection == ProtectionTier::Unprotected
                        && o.protection_completeness
                            != ProtectionCompleteness::IdentityOrRegistryUnknown
                        && !consumer_gui)
                        || (o.protection != ProtectionTier::AbsoluteHardDeny
                            && (g.port == 9222
                                || (g.is_known_dev_port_hint && !consumer_gui)
                                || matches!(
                                    o.protection_reason_code.as_deref(),
                                    Some("database_server") | Some("container_runtime")
                                )))
                })
            })
        })
        .collect()
}

fn is_known_consumer_bundle_id(bid_l: &str) -> bool {
    bid_l.starts_with("com.google.drivefs")
        || bid_l.starts_with("com.getdropbox.")
        || bid_l.starts_with("com.microsoft.onedrive")
        || bid_l.starts_with("com.box.desktop")
        || bid_l.starts_with("com.apple.cloudd")
        || bid_l.starts_with("com.apple.controlcenter")
        || bid_l.starts_with("com.apple.airplay")
        || bid_l.starts_with("com.apple.music")
        || bid_l.starts_with("com.apple.podcasts")
        || bid_l.starts_with("com.tinyspeck.slackmacgap")
        || bid_l.starts_with("com.hnc.discord")
        || bid_l.starts_with("us.zoom.xos")
        || bid_l.starts_with("ru.keepcoder.telegram")
        || bid_l.starts_with("net.whatsapp.")
        || bid_l.starts_with("com.microsoft.teams")
        || bid_l.starts_with("com.viber.")
        || bid_l.starts_with("com.spotify.")
        || bid_l.starts_with("com.figma.")
        || bid_l == "notion.id"
        || bid_l.starts_with("com.1password.")
        || bid_l.starts_with("com.agilebits.onepassword")
        || bid_l.starts_with("com.raycast.")
        || bid_l.starts_with("com.adobe.")
        || bid_l.starts_with("com.logi.")
        || bid_l.starts_with("com.logitech.")
        || bid_l.starts_with("com.google.chrome")
        || bid_l.starts_with("org.chromium.")
        || bid_l.starts_with("com.microsoft.edgemac")
        || bid_l.starts_with("com.apple.safari")
        || bid_l.starts_with("org.mozilla.firefox")
        || bid_l == "company.thebrowser.browser"
        || bid_l.starts_with("com.brave.browser")
        || bid_l.starts_with("com.operasoftware.")
        || bid_l.starts_with("com.vivaldi.")
}

fn is_consumer_gui_app_without_dev_hint(o: &EvaluatedDevPortOwner) -> bool {
    if !matches!(o.runtime_hint, RuntimeHint::Unknown | RuntimeHint::Chrome) {
        return false;
    }
    if o.bundle_id
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .is_some_and(|b| is_known_consumer_bundle_id(&b))
    {
        return true;
    }
    o.host_app_name.is_some()
}

/// Builds a `PreparedKillPlanEvaluation` (`KillPortPlan` + per-owner `ConsentedOwnerSnapshot` + canonical `risk_digest`)
/// from a `ListeningPortScanResult` for `port` and canonical `selected_owners`.
pub fn evaluate_kill_port_plan(
    port: u16,
    selected_owners: &BTreeSet<(u32, u64)>,
    immediate_kill: bool,
    scan: &ListeningPortScanResult,
    ctx: &PortPolicyContext,
) -> Result<PreparedKillPlanEvaluation> {
    if selected_owners.is_empty() {
        return Err(CoreError::InvalidState(
            "selected_owners must not be empty".into(),
        ));
    }

    let group = scan.groups.iter().find(|g| g.port == port).ok_or_else(|| {
        CoreError::InvalidState(format!("no listening owners found on port {port}"))
    })?;

    let mut all_group_owner_ids: BTreeSet<(u32, u64)> = BTreeSet::new();
    let mut owner_meta_map: BTreeMap<(u32, u64), &DevPortOwner> = BTreeMap::new();
    let mut target_endpoints_by_owner: BTreeMap<(u32, u64), BTreeSet<PortEndpoint>> =
        BTreeMap::new();

    for sock in &group.sockets {
        for owner in &sock.owners {
            let key = (owner.pid, owner.start_abstime);
            all_group_owner_ids.insert(key);
            owner_meta_map.entry(key).or_insert(owner);
            target_endpoints_by_owner
                .entry(key)
                .or_default()
                .insert(PortEndpoint {
                    bind_addr: sock.bind_addr.clone(),
                    family: sock.family,
                    exposure: sock.exposure,
                });
        }
    }

    for &sel in selected_owners {
        if !all_group_owner_ids.contains(&sel) {
            return Err(CoreError::InvalidState(format!(
                "owner {}:{} not found on port {port}",
                sel.0, sel.1
            )));
        }
    }

    let subset_leaves_remaining_owners = all_group_owner_ids
        .iter()
        .any(|id| !selected_owners.contains(id));

    let peer_ancestry = build_peer_ancestry_cache(ctx, &scan.process_tree);
    let mut verified_owners = Vec::with_capacity(selected_owners.len());
    let mut per_owner_consent = BTreeMap::new();
    let mut aggregate_protection = ProtectionTier::Unprotected;
    let mut protection_completeness = ProtectionCompleteness::Complete;
    let mut target_rss_mb = 0u64;
    let mut first_warning_reason: Option<String> = None;
    let mut any_suspected_supervisor = false;
    let mut supervisor_hint_code: Option<String> = None;

    for &owner_key in selected_owners {
        let owner = owner_meta_map[&owner_key];
        let eval = evaluate_owner_policy_inner(
            &owner.meta,
            &owner.all_listening_endpoints,
            port,
            scan.scan_truncated_globally,
            &scan.process_tree,
            Some(&scan.processes_by_pid),
            &peer_ancestry,
            ctx,
        );

        if eval.protection > aggregate_protection {
            aggregate_protection = eval.protection;
        }
        if eval.protection_completeness > protection_completeness {
            protection_completeness = eval.protection_completeness;
        }
        if eval.supervisor_tier == SupervisorTier::SuspectedSupervisor {
            any_suspected_supervisor = true;
        }
        if supervisor_hint_code.is_none() {
            supervisor_hint_code = eval.supervisor_hint_code.clone();
        }
        if first_warning_reason.is_none() && eval.protection != ProtectionTier::Unprotected {
            first_warning_reason = eval.protection_reason_code.clone();
        }

        target_rss_mb = target_rss_mb.saturating_add(owner.meta.rss_mb);

        let ep_set = target_endpoints_by_owner
            .get(&owner_key)
            .cloned()
            .unwrap_or_default();
        let target_endpoints_vec: Vec<PortEndpoint> = ep_set.iter().cloned().collect();
        let consented_target_endpoints: BTreeSet<(String, IpFamily)> = ep_set
            .iter()
            .map(|e| (e.bind_addr.clone(), e.family))
            .collect();
        let collateral_endpoints: BTreeSet<(u16, String, IpFamily)> = owner
            .all_listening_endpoints
            .iter()
            .filter(|(p, _, _)| *p != port)
            .cloned()
            .collect();

        per_owner_consent.insert(
            owner_key,
            ConsentedOwnerSnapshot {
                exe_dev: owner.meta.exe_dev.unwrap_or(0),
                exe_ino: owner.meta.exe_ino.unwrap_or(0),
                target_endpoints: consented_target_endpoints,
                protection: eval.protection,
                protection_reason_code: eval.protection_reason_code.clone(),
                supervisor_tier: eval.supervisor_tier,
                completeness: eval.protection_completeness,
                collateral_endpoints,
            },
        );

        verified_owners.push(VerifiedPortOwner {
            pid: owner.pid,
            start_abstime: owner.start_abstime,
            exe_basename: owner.meta.exe_basename.clone(),
            bundle_id: owner.meta.bundle_id.clone(),
            host_app_name: owner.meta.host_app_name.clone(),
            runtime_hint: owner.runtime_hint,
            rss_mb: owner.meta.rss_mb,
            target_endpoints: target_endpoints_vec,
            protection: eval.protection,
            protection_reason_code: eval.protection_reason_code,
            protection_completeness: eval.protection_completeness,
            supervisor_tier: eval.supervisor_tier,
            supervisor_hint_code: eval.supervisor_hint_code,
            collateral_ports_count: owner.collateral_ports_count,
            other_listening_ports: owner.other_listening_ports.clone(),
            other_listening_ports_truncated: owner.other_listening_ports_truncated,
            protected_collateral_ports: eval.protected_collateral_ports,
        });
    }

    let risk_digest = compute_port_risk_digest(
        port,
        immediate_kill,
        aggregate_protection,
        protection_completeness,
        &per_owner_consent,
    );

    let warning_code =
        if protection_completeness == ProtectionCompleteness::IdentityOrRegistryUnknown {
            Some("identity_or_registry_unknown".into())
        } else if protection_completeness == ProtectionCompleteness::CollateralUnknown {
            Some("collateral_ports_unknown".into())
        } else if any_suspected_supervisor {
            Some("suspected_supervisor".into())
        } else if subset_leaves_remaining_owners {
            Some("subset_leaves_remaining_owners".into())
        } else {
            first_warning_reason
        };

    let plan = KillPortPlan {
        port,
        immediate_kill,
        verified_owners,
        aggregate_protection,
        protection_completeness,
        subset_leaves_remaining_owners,
        risk_digest,
        warning_code,
        supervisor_hint_code,
        target_rss_mb,
    };

    Ok(PreparedKillPlanEvaluation {
        plan,
        per_owner_consent,
        subset_leaves_remaining_owners,
    })
}

/// Computes the canonical 16-char lowercase hex SHA-256 `risk_digest` over length-prefixed
/// `(port, immediate_kill, aggregate_protection, protection_completeness, sorted_per_owner[...])`
/// per `SPEC_V2_4.md §4.4`.
pub fn compute_port_risk_digest(
    port: u16,
    immediate_kill: bool,
    aggregate_protection: ProtectionTier,
    protection_completeness: ProtectionCompleteness,
    per_owner: &BTreeMap<(u32, u64), ConsentedOwnerSnapshot>,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"mcp-pulse-port-risk-v1");
    hasher.update(port.to_be_bytes());
    hasher.update([u8::from(immediate_kill)]);
    hasher.update([aggregate_protection.severity()]);
    hasher.update([protection_completeness.severity()]);
    hasher.update((per_owner.len() as u64).to_be_bytes());

    for (&(pid, start_abstime), snap) in per_owner {
        hasher.update(pid.to_be_bytes());
        hasher.update(start_abstime.to_be_bytes());
        hasher.update(snap.exe_dev.to_be_bytes());
        hasher.update(snap.exe_ino.to_be_bytes());

        hasher.update((snap.target_endpoints.len() as u64).to_be_bytes());
        for (bind_addr, family) in &snap.target_endpoints {
            update_len_str(&mut hasher, bind_addr);
            hasher.update([family_tag(*family)]);
        }

        hasher.update([snap.protection.severity()]);
        update_opt_len_str(&mut hasher, snap.protection_reason_code.as_deref());
        hasher.update([snap.supervisor_tier.severity()]);
        hasher.update([snap.completeness.severity()]);

        hasher.update((snap.collateral_endpoints.len() as u64).to_be_bytes());
        for (cport, bind_addr, family) in &snap.collateral_endpoints {
            hasher.update(cport.to_be_bytes());
            update_len_str(&mut hasher, bind_addr);
            hasher.update([family_tag(*family)]);
        }
    }

    let digest = hasher.finalize();
    hex::encode(&digest[..8])
}

/// Pure helper enforcing `SPEC_V2_4.md §4.4` per-owner consent regression in exact precedence order:
/// 1. Definitive `ESRCH` (`Exited`) -> `ExcludeAlreadyExited`
/// 2. Identity, protection & collateral checked BEFORE `target_endpoints`:
///    - `AbsoluteHardDeny`, `IdentityOrRegistryUnknown`, or escalated `protection` -> `AbortProtected`
///    - `(exe_dev, exe_ino)` changed (`execve` detection) -> `AbortOwnerChanged`
///    - `supervisor_tier` / `completeness` worsened OR `protection_reason_code` swapped -> `AbortOwnerChanged`
///    - `CollateralUnknown` when `!allow_collateral_unknown_override` -> `AbortPartialScan`
///    - `!(current_collateral ⊆ consented_collateral)` -> `AbortOwnerChanged`
/// 3. `target_endpoints` (ONLY from complete probe!):
///    - empty & complete -> `ExcludeSocketClosedBeforeKill`
///    - exact equality -> `Proceed`
///    - mismatch -> `AbortOwnerChanged` (or `AbortPartialScan` if probe incomplete and subset)
pub fn check_per_owner_consent_regression(
    consented: &ConsentedOwnerSnapshot,
    current: &CurrentOwnerProbeState,
    allow_collateral_unknown_override: bool,
) -> OwnerConsentVerdict {
    let cur = match current {
        CurrentOwnerProbeState::Exited => return OwnerConsentVerdict::ExcludeAlreadyExited,
        CurrentOwnerProbeState::TransientProbeBusy => {
            return OwnerConsentVerdict::AbortBusyRetryable {
                reason: "per-owner revalidation probe timed out or busy".into(),
            };
        }
        CurrentOwnerProbeState::Alive(c) => c,
    };

    // 2a. Any AbsoluteHardDeny or IdentityOrRegistryUnknown -> whole-plan ERR_PORT_PROTECTED.
    if cur.protection == ProtectionTier::AbsoluteHardDeny
        || cur.completeness == ProtectionCompleteness::IdentityOrRegistryUnknown
    {
        return OwnerConsentVerdict::AbortProtected {
            reason: cur
                .protection_reason_code
                .clone()
                .unwrap_or_else(|| "target_became_protected_or_unverified".into()),
        };
    }

    // 2b. Exe inode `(exe_dev, exe_ino)` change (catches `execve` keeping socket open OR closing it!).
    if cur.exe_dev != Some(consented.exe_dev) || cur.exe_ino != Some(consented.exe_ino) {
        return OwnerConsentVerdict::AbortOwnerChanged {
            reason: "executable identity (dev/ino) changed since PrepareKillPort".into(),
        };
    }

    // 2c. Per-owner protection escalation fails closed as AbortProtected; supervisor_tier, completeness, or reason swap -> AbortOwnerChanged.
    if cur.protection > consented.protection {
        return OwnerConsentVerdict::AbortProtected {
            reason: cur
                .protection_reason_code
                .clone()
                .unwrap_or_else(|| "owner protection tier escalated since PrepareKillPort".into()),
        };
    }
    if cur.supervisor_tier > consented.supervisor_tier {
        return OwnerConsentVerdict::AbortOwnerChanged {
            reason: "owner supervisor tier escalated since PrepareKillPort".into(),
        };
    }
    if cur.completeness > consented.completeness {
        return OwnerConsentVerdict::AbortOwnerChanged {
            reason: "owner protection completeness degraded since PrepareKillPort".into(),
        };
    }
    if cur.protection != ProtectionTier::Unprotected
        && cur.protection_reason_code != consented.protection_reason_code
    {
        return OwnerConsentVerdict::AbortOwnerChanged {
            reason: "owner protection reason changed since PrepareKillPort".into(),
        };
    }

    if cur.completeness == ProtectionCompleteness::CollateralUnknown
        && !allow_collateral_unknown_override
    {
        return OwnerConsentVerdict::AbortPartialScan {
            reason: "collateral listening ports could not be fully enumerated".into(),
        };
    }

    // 2d. Collateral subset invariant: current_collateral ⊆ consented_collateral.
    if !cur
        .collateral_endpoints
        .is_subset(&consented.collateral_endpoints)
    {
        return OwnerConsentVerdict::AbortOwnerChanged {
            reason: "owner collateral listening endpoints expanded or changed".into(),
        };
    }

    // 3. Target endpoints check (never infer SocketClosedBeforeKill or Proceed from an incomplete probe).
    if !cur.target_probe_complete {
        if !cur.target_endpoints.is_subset(&consented.target_endpoints) {
            return OwnerConsentVerdict::AbortOwnerChanged {
                reason: "owner listening endpoints on target port expanded".into(),
            };
        }
        return OwnerConsentVerdict::AbortPartialScan {
            reason: "target socket probe incomplete during pre-signal revalidation".into(),
        };
    }

    if cur.target_endpoints.is_empty() {
        return OwnerConsentVerdict::ExcludeSocketClosedBeforeKill;
    }

    if cur.target_endpoints == consented.target_endpoints {
        OwnerConsentVerdict::Proceed
    } else {
        OwnerConsentVerdict::AbortOwnerChanged {
            reason: "owner listening endpoints on target port changed since PrepareKillPort".into(),
        }
    }
}

/// Evaluates `check_per_owner_consent_regression` across all consented owners in a plan,
/// enforcing whole-plan abort precedence (`AbortProtected > AbortOwnerChanged > AbortPartialScan > AbortBusyRetryable`).
pub fn evaluate_plan_consent_regression(
    consented_owners: &BTreeMap<(u32, u64), ConsentedOwnerSnapshot>,
    current_owners: &BTreeMap<(u32, u64), CurrentOwnerProbeState>,
    allow_collateral_unknown_override: bool,
) -> PlanConsentVerdict {
    let mut eligible_owners = BTreeSet::new();
    let mut excluded_exited = BTreeSet::new();
    let mut excluded_socket_closed = BTreeSet::new();

    let mut abort_protected: Option<String> = None;
    let mut abort_owner_changed: Option<String> = None;
    let mut abort_partial_scan: Option<String> = None;
    let mut abort_busy_retryable: Option<String> = None;

    for (&owner_ref, consented) in consented_owners {
        let Some(current) = current_owners.get(&owner_ref) else {
            abort_busy_retryable.get_or_insert_with(|| {
                format!(
                    "missing probe state for owner {}:{}",
                    owner_ref.0, owner_ref.1
                )
            });
            continue;
        };
        match check_per_owner_consent_regression(
            consented,
            current,
            allow_collateral_unknown_override,
        ) {
            OwnerConsentVerdict::Proceed => {
                eligible_owners.insert(owner_ref);
            }
            OwnerConsentVerdict::ExcludeAlreadyExited => {
                excluded_exited.insert(owner_ref);
            }
            OwnerConsentVerdict::ExcludeSocketClosedBeforeKill => {
                excluded_socket_closed.insert(owner_ref);
            }
            OwnerConsentVerdict::AbortProtected { reason } => {
                abort_protected.get_or_insert(reason);
            }
            OwnerConsentVerdict::AbortOwnerChanged { reason } => {
                abort_owner_changed.get_or_insert(reason);
            }
            OwnerConsentVerdict::AbortPartialScan { reason } => {
                abort_partial_scan.get_or_insert(reason);
            }
            OwnerConsentVerdict::AbortBusyRetryable { reason } => {
                abort_busy_retryable.get_or_insert(reason);
            }
        }
    }

    if let Some(reason) = abort_protected {
        return PlanConsentVerdict::AbortProtected { reason };
    }
    if let Some(reason) = abort_owner_changed {
        return PlanConsentVerdict::AbortOwnerChanged { reason };
    }
    if let Some(reason) = abort_partial_scan {
        return PlanConsentVerdict::AbortPartialScan { reason };
    }
    if let Some(reason) = abort_busy_retryable {
        return PlanConsentVerdict::AbortBusyRetryable { reason };
    }

    PlanConsentVerdict::Proceed {
        eligible_owners,
        excluded_exited,
        excluded_socket_closed,
    }
}

/// Scans LaunchAgent plist directories (`~/Library/LaunchAgents`, `/Library/LaunchAgents`) for XML
/// `Program` / `ProgramArguments[0]` executables. Returns `(generic_runtime_basenames, confirmed_service_exes)`
/// WITHOUT ever storing or exposing script paths.
pub fn discover_launch_agent_hints_in_dirs(dirs: &[&Path]) -> (BTreeSet<String>, BTreeSet<String>) {
    discover_launch_agent_hints_in_dirs_bounded(
        dirs,
        Duration::from_millis(LAUNCH_AGENT_DISCOVERY_DEADLINE_MS),
    )
    .unwrap_or_default()
}

/// Non-blocking, wall-clock-bounded LaunchAgent plist discovery.
/// Uses `O_NONBLOCK` (without `O_NOFOLLOW`, preserving Homebrew service symlinks) and verifies
/// `file.metadata()?.is_file()` on the opened FD so FIFOs/sockets/devices never block.
pub fn discover_launch_agent_hints_in_dirs_bounded(
    dirs: &[&Path],
    deadline: Duration,
) -> std::result::Result<(BTreeSet<String>, BTreeSet<String>), String> {
    let start = Instant::now();
    let mut generic_runtimes = BTreeSet::new();
    let mut confirmed_exes = BTreeSet::new();
    let mut inspected_plists = 0usize;

    'dirs: for dir in dirs {
        if start.elapsed() > deadline {
            return Err(format!(
                "LaunchAgent policy discovery exceeded {}ms deadline",
                deadline.as_millis()
            ));
        }
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            if start.elapsed() > deadline {
                return Err(format!(
                    "LaunchAgent policy discovery exceeded {}ms deadline",
                    deadline.as_millis()
                ));
            }
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("plist") {
                continue;
            }
            if inspected_plists >= MAX_LAUNCH_AGENT_PLISTS {
                break 'dirs;
            }
            inspected_plists += 1;

            let Ok(file) = fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(&path)
            else {
                continue;
            };
            if !file.metadata().is_ok_and(|m| m.is_file()) {
                continue;
            }
            let mut buf = Vec::new();
            if file
                .take((MAX_LAUNCH_AGENT_PLIST_BYTES + 1) as u64)
                .read_to_end(&mut buf)
                .is_err()
            {
                continue;
            }
            if buf.len() > MAX_LAUNCH_AGENT_PLIST_BYTES {
                continue;
            }
            let Ok(content) = String::from_utf8(buf) else {
                continue;
            };
            let Some(program) = extract_plist_program_executable(&content) else {
                continue;
            };
            let base_l = Path::new(&program)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if base_l.is_empty() {
                continue;
            }
            if is_generic_runtime_basename(&base_l) {
                generic_runtimes.insert(base_l);
            } else if let Ok(canon) = fs::canonicalize(&program) {
                confirmed_exes.insert(canon.to_string_lossy().into_owned());
            } else {
                confirmed_exes.insert(program);
            }
        }
    }

    Ok((generic_runtimes, confirmed_exes))
}

fn extract_plist_program_executable(xml: &str) -> Option<String> {
    if let Some(prog) = crate::macos::bundle::parse_plist_string_key(xml, "Program") {
        return Some(prog);
    }
    let key_pos = xml.find("<key>ProgramArguments</key>")?;
    let rest = &xml[key_pos + "<key>ProgramArguments</key>".len()..];
    let array_pos = rest.find("<array>")?;
    let after_array = &rest[array_pos + "<array>".len()..];
    let first_open = after_array.find("<string>")?;
    let after_open = &after_array[first_open + "<string>".len()..];
    let close = after_open.find("</string>")?;
    let val = after_open[..close].trim();
    if val.is_empty() {
        None
    } else {
        Some(val.to_string())
    }
}

fn update_len_str(h: &mut Sha256, s: &str) {
    h.update((s.len() as u64).to_be_bytes());
    h.update(s.as_bytes());
}

fn update_opt_len_str(h: &mut Sha256, opt: Option<&str>) {
    match opt {
        None => h.update([0u8]),
        Some(s) => {
            h.update([1u8]);
            update_len_str(h, s);
        }
    }
}

fn family_tag(family: IpFamily) -> u8 {
    match family {
        IpFamily::Ipv4 => 4,
        IpFamily::Ipv6 => 6,
    }
}

fn is_loopback_str(addr: &str) -> bool {
    addr.parse::<std::net::IpAddr>().is_ok_and(|ip| match ip {
        std::net::IpAddr::V4(v4) => v4.is_loopback(),
        std::net::IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    })
}

fn is_control_center_process(meta: &ScannedProcessMeta) -> bool {
    let bid_l = meta
        .bundle_id
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase());
    let base_l = meta.exe_basename.to_ascii_lowercase();
    let exe_l = meta.exe_path.to_ascii_lowercase();
    let canon_l = meta
        .canonical_exe_path
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase();

    bid_l.as_deref() == Some("com.apple.controlcenter")
        || base_l == "controlcenter"
        || exe_l.contains("/controlcenter.app/")
        || canon_l.contains("/controlcenter.app/")
}

fn is_privileged_or_system_port(port: u16, is_control_center: bool) -> bool {
    port < 1024 || port == 5353 || ((port == 5000 || port == 7000) && is_control_center)
}

fn is_protected_port(port: u16, is_control_center: bool) -> bool {
    port == 9222 || is_privileged_or_system_port(port, is_control_center)
}

fn is_system_binary_meta(meta: &ScannedProcessMeta) -> bool {
    let comm_l = meta.comm.to_ascii_lowercase();
    let base_l = meta.exe_basename.to_ascii_lowercase();
    let exe_l = meta.exe_path.to_ascii_lowercase();
    let canon_l = meta
        .canonical_exe_path
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase();

    exe_l.starts_with("/system/")
        || canon_l.starts_with("/system/")
        || exe_l.starts_with("/usr/libexec/")
        || canon_l.starts_with("/usr/libexec/")
        || matches!(
            comm_l.as_str(),
            "kernel_task" | "launchd" | "windowserver" | "loginwindow"
        )
        || matches!(
            base_l.as_str(),
            "kernel_task" | "launchd" | "windowserver" | "loginwindow"
        )
}

fn is_self_identity(meta: &ScannedProcessMeta, ctx: &PortPolicyContext) -> bool {
    let exe_l = meta.exe_path.to_ascii_lowercase();
    let canon_l = meta
        .canonical_exe_path
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase();
    let base_l = meta.exe_basename.to_ascii_lowercase();
    let comm_l = meta.comm.to_ascii_lowercase();

    for ident in &ctx.self_identities {
        if ident.pid == meta.pid && ident.start_abstime == meta.start_abstime {
            return true;
        }
        if let (Some(ref c), Some(ref mc)) = (&ident.canonical_exe_path, &meta.canonical_exe_path) {
            if c == mc {
                return true;
            }
        }
        if let (Some(ed), Some(ei), Some(md), Some(mi)) =
            (ident.exe_dev, ident.exe_ino, meta.exe_dev, meta.exe_ino)
        {
            if ed == md && ei == mi {
                return true;
            }
        }
        if let Some(ref sid) = ident.bundle_or_signing_id {
            if meta.bundle_id.as_deref() == Some(sid.as_str())
                || meta.signing_id.as_deref() == Some(sid.as_str())
            {
                return true;
            }
        }
    }

    if let Some(ref canon) = meta.canonical_exe_path {
        if ctx.self_canonical_exes.contains(canon) {
            return true;
        }
    }
    if let (Some(d), Some(i)) = (meta.exe_dev, meta.exe_ino) {
        if ctx.self_inodes.contains(&(d, i)) {
            return true;
        }
    }
    for id in [meta.bundle_id.as_deref(), meta.signing_id.as_deref()]
        .into_iter()
        .flatten()
    {
        if ctx.self_signing_ids.contains(id) || id.starts_with("dev.mcppulse.") {
            return true;
        }
    }

    if exe_l.contains("/mcppulse.app/") || canon_l.contains("/mcppulse.app/") {
        return true;
    }

    matches!(
        base_l.as_str(),
        "mcp-pulsed" | "mcp-pulse-broker" | "mcp-pulse" | "mcppulse"
    ) || matches!(
        comm_l.as_str(),
        "mcp-pulsed" | "mcp-pulse-broker" | "mcp-pulse" | "mcppulse"
    )
}

fn is_ai_host_bundle_or_signing_id(id: &str) -> bool {
    let trimmed = id.trim();
    let lower = trimmed.to_ascii_lowercase();
    map_bundle_id_to_host(trimmed).is_some()
        || lower == "com.nousresearch.hermes"
        || lower.starts_with("com.nousresearch.hermes.")
        || matches!(
            trimmed,
            "com.anthropic.claudefordesktop"
                | "com.microsoft.VSCode"
                | "com.microsoft.VSCodeInsiders"
        )
}

fn is_ai_host_meta(meta: &ScannedProcessMeta) -> bool {
    if meta
        .bundle_id
        .as_deref()
        .is_some_and(is_ai_host_bundle_or_signing_id)
        || meta
            .signing_id
            .as_deref()
            .is_some_and(is_ai_host_bundle_or_signing_id)
    {
        return true;
    }
    if is_protected_ai_host_fields(&meta.exe_path, &meta.comm, &[]) {
        return true;
    }
    let exe_l = meta.exe_path.to_ascii_lowercase();
    let canon_l = meta
        .canonical_exe_path
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase();
    let base_l = meta.exe_basename.to_ascii_lowercase();
    let comm_l = meta.comm.to_ascii_lowercase();
    exe_l.contains("/visual studio code")
        || canon_l.contains("/visual studio code")
        || exe_l.contains("/orca.app/")
        || exe_l.contains("/chatgpt.app/")
        || exe_l.contains("/.hermes/")
        || canon_l.contains("/.hermes/")
        || matches!(
            base_l.as_str(),
            "orca" | "chatgpt" | "code" | "code helper" | "hermes"
        )
        || matches!(comm_l.as_str(), "orca" | "chatgpt" | "hermes")
}

fn is_live_ancestor_ai_host(exe_path: &str) -> bool {
    if exe_path.is_empty() {
        return false;
    }
    let base = Path::new(exe_path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    if is_protected_ai_host_fields(exe_path, base, &[]) {
        return true;
    }
    let exe_l = exe_path.to_ascii_lowercase();
    let base_l = base.to_ascii_lowercase();
    if exe_l.contains("/visual studio code")
        || exe_l.contains("/orca.app/")
        || exe_l.contains("/chatgpt.app/")
        || exe_l.contains("/.hermes/")
        || matches!(
            base_l.as_str(),
            "orca" | "chatgpt" | "code" | "code helper" | "hermes"
        )
    {
        return true;
    }
    if (exe_path.contains(".app/") || exe_path.ends_with(".app"))
        && extract_outermost_app_root(exe_path)
            .and_then(|(_, root)| resolve_bundle_id(Path::new(&root)))
            .as_deref()
            .is_some_and(is_ai_host_bundle_or_signing_id)
    {
        return true;
    }
    static_signing_identifier(Path::new(exe_path))
        .as_deref()
        .is_some_and(is_ai_host_bundle_or_signing_id)
}

fn is_live_ancestor_shell_or_terminal(exe_path: &str) -> bool {
    let exe_l = exe_path.to_ascii_lowercase();
    if exe_l.contains("/terminal.app/")
        || exe_l.contains("/iterm.app/")
        || exe_l.contains("/ghostty.app/")
        || exe_l.contains("/warp.app/")
        || exe_l.contains("/wezterm.app/")
        || exe_l.contains("/alacritty.app/")
    {
        return true;
    }
    let base_l = Path::new(exe_path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    matches!(
        base_l.as_str(),
        "zsh"
            | "bash"
            | "fish"
            | "sh"
            | "dash"
            | "ksh"
            | "tcsh"
            | "csh"
            | "tmux"
            | "screen"
            | "terminal"
            | "iterm2"
            | "ghostty"
            | "warp"
            | "wezterm"
            | "wezterm-gui"
            | "wezterm-mux-server"
            | "alacritty"
            | "kitty"
    )
}

/// Walks the bounded child-to-parent chain to detect headless AI host child servers (e.g.,
/// Hermes's managed Python children or IDE internal language/helper servers). Interactive
/// PTY processes (`has_controlling_tty`), processes beneath a shell/terminal, and processes
/// spawned by the requesting CLI peer itself do not inherit `protected_ai_host` from an IDE
/// ancestor so developer servers started inside IDE terminals remain killable dev ports.
fn has_ai_host_ancestor(
    meta: &ScannedProcessMeta,
    process_tree: &BTreeMap<u32, ProcessTreeNode>,
    processes_by_pid: Option<&BTreeMap<u32, ScannedProcessMeta>>,
    ctx: &PortPolicyContext,
) -> bool {
    if meta.pid <= 1 || meta.has_controlling_tty {
        return false;
    }
    let mut visited = HashSet::new();
    visited.insert(meta.pid);
    let mut cur_ppid = meta.ppid;
    let mut cur_start = meta.start_abstime;

    for _ in 0..ANCESTOR_WALK_DEPTH_CAP {
        if cur_ppid <= 1 || !visited.insert(cur_ppid) {
            return false;
        }
        let Some(parent) = process_tree.get(&cur_ppid) else {
            return false;
        };
        if parent.start_abstime > 0 && cur_start > 0 && parent.start_abstime > cur_start {
            return false;
        }
        if ctx
            .protected_peer_roots
            .iter()
            .any(|p| p.pid == parent.pid && p.start_abstime == parent.start_abstime)
        {
            return false;
        }
        if let Some(pm) = processes_by_pid
            .and_then(|map| map.get(&parent.pid))
            .filter(|m| m.start_abstime == parent.start_abstime)
        {
            if is_ai_host_meta(pm) {
                return true;
            }
            if is_shell_or_terminal(pm) {
                return false;
            }
        } else if parent.start_abstime > 0
            && read_proc_start_abstime(parent.pid) == Some(parent.start_abstime)
        {
            if let Some(exe_path) = read_process_pidpath(parent.pid) {
                if is_live_ancestor_ai_host(&exe_path) {
                    return true;
                }
                if is_live_ancestor_shell_or_terminal(&exe_path) {
                    return false;
                }
            }
        }
        cur_ppid = parent.ppid;
        cur_start = parent.start_abstime;
    }
    false
}

fn is_user_protected_app(meta: &ScannedProcessMeta, protected_apps: &BTreeSet<String>) -> bool {
    if protected_apps.is_empty() {
        return false;
    }
    let comm_l = meta.comm.to_ascii_lowercase();
    let exe_l = meta.exe_path.to_ascii_lowercase();
    let canon_l = meta
        .canonical_exe_path
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase();
    let base_l = meta.exe_basename.to_ascii_lowercase();
    let app_l = meta.host_app_name.as_deref().map(str::to_ascii_lowercase);
    let bid_l = meta.bundle_id.as_deref().map(str::to_ascii_lowercase);

    protected_apps.iter().any(|p| {
        comm_l == *p
            || base_l == *p
            || exe_l.contains(p)
            || canon_l.contains(p)
            || app_l.as_deref() == Some(p.as_str())
            || bid_l.as_deref() == Some(p.as_str())
    })
}

fn is_ide_or_language_server(meta: &ScannedProcessMeta) -> bool {
    let bid_l = meta
        .bundle_id
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase());
    let exe_l = meta.exe_path.to_ascii_lowercase();
    let canon_l = meta
        .canonical_exe_path
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase();
    let base_l = meta.exe_basename.to_ascii_lowercase();

    if bid_l.as_deref().is_some_and(|b| {
        b.starts_with("com.apple.dt.xcode")
            || b.starts_with("com.jetbrains.")
            || b.starts_with("com.microsoft.vscode")
    }) {
        return true;
    }

    if exe_l.contains("/xcode.app/")
        || canon_l.contains("/xcode.app/")
        || exe_l.contains("/jetbrains")
        || canon_l.contains("/jetbrains")
        || exe_l.contains("/.vscode/extensions/")
        || exe_l.contains("/.cursor/extensions/")
        || exe_l.contains("/.windsurf/extensions/")
        || exe_l.contains("/.antigravity/extensions/")
    {
        return true;
    }

    matches!(
        base_l.as_str(),
        "xcode"
            | "sourcekit-lsp"
            | "rust-analyzer"
            | "typescript-language-server"
            | "tsserver"
            | "pyright"
            | "pyright-langserver"
            | "pylsp"
            | "clangd"
            | "gopls"
            | "lua-language-server"
            | "jdtls"
            | "solargraph"
            | "ruby-lsp"
            | "intelephense"
            | "kotlin-language-server"
            | "zls"
            | "omnisharp"
            | "intellij"
            | "idea"
            | "pycharm"
            | "webstorm"
            | "rustrover"
            | "goland"
            | "clion"
            | "phpstorm"
            | "datagrip"
            | "rider"
            | "rubymine"
    )
}

fn is_browser_meta(meta: &ScannedProcessMeta) -> bool {
    let bid_l = meta
        .bundle_id
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase());
    let exe_l = meta.exe_path.to_ascii_lowercase();
    let canon_l = meta
        .canonical_exe_path
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase();
    let base_l = meta.exe_basename.to_ascii_lowercase();
    let comm_l = meta.comm.to_ascii_lowercase();

    if exe_l.contains("chrome-devtools-mcp") || comm_l.contains("chrome-devtools-mcp") {
        return false;
    }

    if bid_l.as_deref().is_some_and(|b| {
        b.starts_with("com.google.chrome")
            || b == "org.chromium.chromium"
            || b.starts_with("com.microsoft.edgemac")
            || b.starts_with("com.apple.safari")
            || b.starts_with("org.mozilla.firefox")
            || b == "company.thebrowser.browser"
            || b.starts_with("com.brave.browser")
    }) {
        return true;
    }

    exe_l.contains("/google chrome")
        || canon_l.contains("/google chrome")
        || exe_l.contains("/chromium")
        || exe_l.contains("/microsoft edge")
        || exe_l.contains("/safari.app/")
        || exe_l.contains("/firefox.app/")
        || exe_l.contains("/arc.app/")
        || exe_l.contains("/brave browser")
        || matches!(
            base_l.as_str(),
            "google chrome"
                | "google chrome canary"
                | "google chrome beta"
                | "chrome"
                | "chromium"
                | "microsoft edge"
                | "msedge"
                | "safari"
                | "firefox"
                | "arc"
                | "brave browser"
                | "google chrome helper"
                | "chromium helper"
        )
}

fn is_container_runtime(meta: &ScannedProcessMeta) -> bool {
    let bid_l = meta
        .bundle_id
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase());
    let sid_l = meta
        .signing_id
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase());
    let exe_l = meta.exe_path.to_ascii_lowercase();
    let canon_l = meta
        .canonical_exe_path
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase();
    let base_l = meta.exe_basename.to_ascii_lowercase();

    if bid_l.as_deref().is_some_and(|b| {
        b.starts_with("com.docker.")
            || b.starts_with("dev.orbstack.")
            || b.starts_with("com.utmapp.")
    }) || sid_l
        .as_deref()
        .is_some_and(|s| s.starts_with("com.docker.") || s.starts_with("dev.orbstack."))
    {
        return true;
    }

    if exe_l.contains("/docker.app/")
        || canon_l.contains("/docker.app/")
        || exe_l.contains("/orbstack.app/")
        || canon_l.contains("/orbstack.app/")
    {
        return true;
    }

    matches!(
        base_l.as_str(),
        "docker"
            | "dockerd"
            | "com.docker.backend"
            | "com.docker.hyperkit"
            | "com.docker.virtualization"
            | "vpnkit"
            | "orbstack"
            | "orbstack-helper"
            | "colima"
            | "limactl"
            | "containerd"
            | "podman"
    )
}

fn is_database_server(meta: &ScannedProcessMeta) -> bool {
    let base_l = meta.exe_basename.to_ascii_lowercase();
    let comm_l = meta.comm.to_ascii_lowercase();
    matches!(
        base_l.as_str(),
        "postgres"
            | "postmaster"
            | "mysqld"
            | "mariadbd"
            | "mongod"
            | "mongos"
            | "redis-server"
            | "valkey-server"
            | "memcached"
            | "clickhouse-server"
    ) || matches!(
        comm_l.as_str(),
        "postgres"
            | "mysqld"
            | "mariadbd"
            | "mongod"
            | "redis-server"
            | "valkey-server"
            | "memcached"
            | "clickhouse-server"
    ) || base_l.starts_with("postgres-")
}

fn is_shell_or_terminal(meta: &ScannedProcessMeta) -> bool {
    let bid_l = meta
        .bundle_id
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase());
    let base_l = meta.exe_basename.to_ascii_lowercase();
    let exe_l = meta.exe_path.to_ascii_lowercase();

    if bid_l.as_deref().is_some_and(|b| {
        matches!(
            b,
            "com.apple.terminal"
                | "com.googlecode.iterm2"
                | "com.mitchellh.ghostty"
                | "dev.warp.warp-stable"
                | "dev.warp.warp"
                | "com.github.wez.wezterm"
                | "org.alacritty"
                | "net.kovidgoyal.kitty"
        )
    }) {
        return true;
    }

    if exe_l.contains("/terminal.app/")
        || exe_l.contains("/iterm.app/")
        || exe_l.contains("/ghostty.app/")
        || exe_l.contains("/warp.app/")
        || exe_l.contains("/wezterm.app/")
        || exe_l.contains("/alacritty.app/")
    {
        return true;
    }

    matches!(
        base_l.as_str(),
        "zsh"
            | "bash"
            | "fish"
            | "sh"
            | "dash"
            | "ksh"
            | "tcsh"
            | "csh"
            | "tmux"
            | "screen"
            | "terminal"
            | "iterm2"
            | "ghostty"
            | "warp"
            | "wezterm"
            | "wezterm-gui"
            | "wezterm-mux-server"
            | "alacritty"
            | "kitty"
    )
}

fn classify_supervisor_tier(
    meta: &ScannedProcessMeta,
    all_target_loopback: bool,
    ctx: &PortPolicyContext,
) -> (SupervisorTier, Option<String>) {
    let owner_ref = (meta.pid, meta.start_abstime);
    let canon_str = meta.canonical_exe_path.as_deref().unwrap_or(&meta.exe_path);
    let canon_l = canon_str.to_ascii_lowercase();
    let base_l = meta.exe_basename.to_ascii_lowercase();

    if ctx.confirmed_launchd_service_pids.contains(&owner_ref)
        || ctx.confirmed_launchd_service_exes.contains(canon_str)
        || (meta.ppid == 1 && is_confirmed_service_path_or_daemon(&canon_l, &base_l))
    {
        return (
            SupervisorTier::ConfirmedSupervisor,
            Some("use_launchctl_bootout".into()),
        );
    }

    if meta.ppid > 1 {
        return (SupervisorTier::Normal, None);
    }

    // `ppid == 1` branch:
    let launch_agent_generic = ctx.launch_agent_generic_runtime_exes.contains(&base_l)
        || ctx.launch_agent_generic_runtime_exes.contains(&canon_l);
    let generic_rt = is_generic_runtime_basename(&base_l);
    let dev_rt = is_dev_runtime(meta);

    if launch_agent_generic || (!meta.has_controlling_tty && generic_rt) {
        return (
            SupervisorTier::SuspectedSupervisor,
            Some("suspected_supervisor".into()),
        );
    }

    if dev_rt && all_target_loopback {
        return (
            SupervisorTier::OrphanDevCandidate,
            Some("orphan_or_background_process".into()),
        );
    }

    if !meta.has_controlling_tty {
        (
            SupervisorTier::SuspectedSupervisor,
            Some("suspected_supervisor".into()),
        )
    } else {
        (SupervisorTier::Normal, None)
    }
}

fn is_confirmed_service_path_or_daemon(canon_l: &str, base_l: &str) -> bool {
    if canon_l.starts_with("/library/")
        || canon_l.starts_with("/sbin/")
        || canon_l.starts_with("/usr/sbin/")
        || canon_l.starts_with("/opt/homebrew/sbin/")
        || canon_l.starts_with("/usr/local/sbin/")
    {
        return true;
    }

    let in_brew_or_local =
        canon_l.starts_with("/opt/homebrew/") || canon_l.starts_with("/usr/local/");
    in_brew_or_local
        && matches!(
            base_l,
            "nginx"
                | "caddy"
                | "traefik"
                | "httpd"
                | "dnsmasq"
                | "unbound"
                | "haproxy"
                | "prometheus"
                | "grafana-server"
                | "consul"
                | "vault"
                | "minio"
                | "ollama"
                | "php-fpm"
                | "syncthing"
                | "tailscaled"
                | "postgres"
                | "mysqld"
                | "mariadbd"
                | "mongod"
                | "redis-server"
                | "valkey-server"
                | "memcached"
                | "clickhouse-server"
        )
}

fn is_generic_runtime_basename(base_l: &str) -> bool {
    matches!(base_l, "node" | "nodejs" | "ruby" | "java" | "python")
        || base_l.starts_with("python3")
}

fn is_dev_runtime(meta: &ScannedProcessMeta) -> bool {
    if !matches!(
        meta.runtime_hint,
        RuntimeHint::Unknown | RuntimeHint::Chrome
    ) {
        return true;
    }
    let base_l = meta.exe_basename.to_ascii_lowercase();
    is_generic_runtime_basename(&base_l)
        || matches!(
            base_l.as_str(),
            "bun" | "deno" | "go" | "php" | "cargo" | "uvicorn" | "gunicorn" | "vite" | "tsx"
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::macos::port_probe::{DevPortSocket, VerificationCompleteness};

    #[allow(clippy::too_many_arguments)]
    fn make_meta(
        pid: u32,
        ppid: u32,
        start_abstime: u64,
        exe_path: &str,
        exe_basename: &str,
        bundle_id: Option<&str>,
        host_app_name: Option<&str>,
        runtime_hint: RuntimeHint,
    ) -> ScannedProcessMeta {
        ScannedProcessMeta {
            pid,
            ppid,
            uid: unsafe { libc::geteuid() },
            start_abstime,
            comm: exe_basename.to_string(),
            exe_path: exe_path.to_string(),
            canonical_exe_path: Some(exe_path.to_string()),
            exe_basename: exe_basename.to_string(),
            exe_dev: Some(1),
            exe_ino: Some(u64::from(pid)),
            exe_identity_readable: true,
            bundle_id: bundle_id.map(str::to_string),
            host_app_name: host_app_name.map(str::to_string),
            signing_id: bundle_id.map(str::to_string),
            rss_mb: 32,
            uptime_secs: 60,
            has_controlling_tty: false,
            runtime_hint,
            fd_truncated: false,
        }
    }

    fn make_owner(meta: ScannedProcessMeta, port: u16) -> DevPortOwner {
        DevPortOwner {
            pid: meta.pid,
            start_abstime: meta.start_abstime,
            ppid: meta.ppid,
            parent_in_same_port_group: None,
            runtime_hint: meta.runtime_hint,
            all_listening_endpoints: BTreeSet::from([(port, "127.0.0.1".into(), IpFamily::Ipv4)]),
            collateral_ports_count: 0,
            other_listening_ports: vec![],
            other_listening_ports_truncated: false,
            cwd_snippet: None,
            meta,
        }
    }

    #[test]
    fn test_hermes_and_ai_host_ancestor_protection_respects_shell_boundary() {
        let hermes_parent = make_meta(
            4100,
            1,
            100,
            "/Users/dev/.hermes/python/bin/python3",
            "python3",
            Some("com.nousresearch.hermes.managed-python"),
            None,
            RuntimeHint::Python,
        );
        let hermes_child = make_meta(
            4101,
            4100,
            200,
            "/opt/homebrew/bin/node",
            "node",
            None,
            None,
            RuntimeHint::Node,
        );
        let ide_app = make_meta(
            4200,
            1,
            100,
            "/Applications/Antigravity.app/Contents/MacOS/Antigravity",
            "Antigravity",
            None,
            Some("Antigravity"),
            RuntimeHint::Unknown,
        );
        let ide_internal_child = make_meta(
            4201,
            4200,
            200,
            "/opt/homebrew/bin/python3",
            "python3",
            None,
            None,
            RuntimeHint::Python,
        );
        let ide_shell = make_meta(
            4210,
            4200,
            150,
            "/bin/zsh",
            "zsh",
            None,
            None,
            RuntimeHint::Unknown,
        );
        let user_vite = make_meta(
            4211,
            4210,
            250,
            "/opt/homebrew/bin/node",
            "node",
            None,
            None,
            RuntimeHint::Vite,
        );
        let mut pty_dev_server = make_meta(
            4212,
            4200,
            260,
            "/opt/homebrew/bin/node",
            "node",
            None,
            None,
            RuntimeHint::Node,
        );
        pty_dev_server.has_controlling_tty = true;

        let metas = [
            &hermes_parent,
            &hermes_child,
            &ide_app,
            &ide_internal_child,
            &ide_shell,
            &user_vite,
            &pty_dev_server,
        ];
        let process_tree: BTreeMap<u32, ProcessTreeNode> = metas
            .iter()
            .map(|m| {
                (
                    m.pid,
                    ProcessTreeNode {
                        pid: m.pid,
                        ppid: m.ppid,
                        uid: m.uid,
                        start_abstime: m.start_abstime,
                    },
                )
            })
            .collect();
        let processes_by_pid: BTreeMap<u32, ScannedProcessMeta> =
            metas.iter().map(|m| (m.pid, (*m).clone())).collect();

        let make_group = |port: u16, m: &ScannedProcessMeta| DevPortGroup {
            port,
            sockets: vec![DevPortSocket {
                bind_addr: "127.0.0.1".into(),
                family: IpFamily::Ipv4,
                exposure: BindExposure::Loopback,
                owners: vec![make_owner(m.clone(), port)],
            }],
            total_rss_mb: 32,
            any_lan_exposed: false,
            is_known_dev_port_hint: false,
        };

        let scan = ListeningPortScanResult {
            groups: vec![
                make_group(8765, &hermes_parent),
                make_group(8766, &hermes_child),
                make_group(8767, &ide_internal_child),
                make_group(5173, &user_vite),
                make_group(3001, &pty_dev_server),
            ],
            verification_completeness: VerificationCompleteness::SameUidComplete,
            partial_reasons: vec![],
            other_uid_pids_skipped: 0,
            total_listeners_observed: 5,
            scan_truncated_globally: false,
            processes_by_pid,
            process_tree,
        };

        let evaluated = evaluate_scan_groups(&scan, &PortPolicyContext::default());
        let by_port =
            |p: u16| &evaluated.iter().find(|g| g.port == p).unwrap().sockets[0].owners[0];

        assert_eq!(
            by_port(8765).protection,
            ProtectionTier::ProtectedOverrideableByUi
        );
        assert_eq!(
            by_port(8765).protection_reason_code.as_deref(),
            Some("protected_ai_host")
        );

        assert_eq!(
            by_port(8766).protection,
            ProtectionTier::ProtectedOverrideableByUi
        );
        assert_eq!(
            by_port(8766).protection_reason_code.as_deref(),
            Some("protected_ai_host")
        );

        assert_eq!(
            by_port(8767).protection,
            ProtectionTier::ProtectedOverrideableByUi
        );
        assert_eq!(
            by_port(8767).protection_reason_code.as_deref(),
            Some("protected_ai_host")
        );

        // User Vite dev server inside IDE integrated terminal shell or interactive PTY stays Unprotected.
        assert_eq!(by_port(5173).protection, ProtectionTier::Unprotected);
        assert_eq!(by_port(3001).protection, ProtectionTier::Unprotected);
    }

    #[test]
    fn test_filter_default_dev_groups_excludes_consumer_gui_apps_but_keeps_dev_and_debug() {
        let make_eval_group =
            |port: u16, known_dev: bool, owner: EvaluatedDevPortOwner| EvaluatedDevPortGroup {
                port,
                sockets: vec![EvaluatedDevPortSocket {
                    bind_addr: "127.0.0.1".into(),
                    family: IpFamily::Ipv4,
                    exposure: BindExposure::Loopback,
                    owners: vec![owner],
                }],
                total_rss_mb: 32,
                any_lan_exposed: false,
                is_known_dev_port_hint: known_dev,
            };

        let base_owner = |pid: u32,
                          exe: &str,
                          bundle_id: Option<&str>,
                          host_app: Option<&str>,
                          hint: RuntimeHint,
                          prot: ProtectionTier,
                          reason: Option<&str>| EvaluatedDevPortOwner {
            pid,
            start_abstime: 100,
            ppid: 1,
            parent_in_same_port_group: None,
            exe_basename: exe.into(),
            bundle_id: bundle_id.map(str::to_string),
            host_app_name: host_app.map(str::to_string),
            rss_mb: 32,
            uptime_secs: 60,
            runtime_hint: hint,
            protection: prot,
            protection_reason_code: reason.map(str::to_string),
            protection_completeness: ProtectionCompleteness::Complete,
            supervisor_tier: SupervisorTier::Normal,
            supervisor_hint_code: None,
            collateral_ports_count: 0,
            other_listening_ports: vec![],
            other_listening_ports_truncated: false,
            cwd_snippet: None,
        };

        let groups = vec![
            // Google DriveFS consumer GUI app -> excluded in default view
            make_eval_group(
                54321,
                false,
                base_owner(
                    10,
                    "Google Drive",
                    Some("com.google.drivefs"),
                    Some("Google Drive"),
                    RuntimeHint::Unknown,
                    ProtectionTier::Unprotected,
                    None,
                ),
            ),
            // Consumer chat app with no dev runtime hint -> excluded even on high port
            make_eval_group(
                6463,
                false,
                base_owner(
                    11,
                    "Discord",
                    Some("com.hnc.discord"),
                    Some("Discord"),
                    RuntimeHint::Unknown,
                    ProtectionTier::Unprotected,
                    None,
                ),
            ),
            // Chrome remote debugging on 9222 -> KEPT
            make_eval_group(
                9222,
                true,
                base_owner(
                    12,
                    "Google Chrome",
                    Some("com.google.Chrome"),
                    Some("Google Chrome"),
                    RuntimeHint::Chrome,
                    ProtectionTier::ProtectedOverrideableByUi,
                    Some("browser_or_debug_port"),
                ),
            ),
            // Local Node dev server -> KEPT
            make_eval_group(
                3000,
                true,
                base_owner(
                    13,
                    "node",
                    None,
                    None,
                    RuntimeHint::Node,
                    ProtectionTier::Unprotected,
                    None,
                ),
            ),
            // Custom compiled CLI dev binary -> KEPT
            make_eval_group(
                44444,
                false,
                base_owner(
                    14,
                    "my-dev-api",
                    None,
                    None,
                    RuntimeHint::Unknown,
                    ProtectionTier::Unprotected,
                    None,
                ),
            ),
            // Docker Desktop container runtime -> KEPT
            make_eval_group(
                2375,
                false,
                base_owner(
                    15,
                    "com.docker.backend",
                    Some("com.docker.docker"),
                    Some("Docker"),
                    RuntimeHint::Docker,
                    ProtectionTier::ProtectedOverrideableByUi,
                    Some("container_runtime"),
                ),
            ),
        ];

        let filtered = filter_default_dev_groups(groups);
        let ports: Vec<u16> = filtered.iter().map(|g| g.port).collect();
        assert_eq!(ports, vec![9222, 3000, 44444, 2375]);
    }
}

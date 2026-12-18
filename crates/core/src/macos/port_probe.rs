use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs;
use std::mem::size_of;
use std::net::IpAddr;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use secrecy::zeroize::Zeroize;
use serde::{Deserialize, Serialize};

use crate::macos::bundle::{extract_outermost_app_root, resolve_bundle_id};
use crate::macos::code_sign::static_signing_identifier;
use crate::macos::fd_probe::probe_process_listening_tcp_fds;
use crate::macos::proc_collect::{
    mach_ticks_to_ns, query_argmax, read_bsdinfo_result, read_pidpath, read_procargs2,
    read_process_cwd, read_rusage_v4, read_taskinfo,
};
use crate::model::fingerprint::redact_log_line;
use crate::{CoreError, Result};

pub const MAX_FDS_PER_PID: usize = 4096;
pub const MAX_TOTAL_LISTENERS: usize = 1024;
pub const SCAN_TIMEOUT_MS: u64 = 2000;
pub const DISPLAY_OTHER_PORTS_CAP: usize = 16;
pub const MAX_CWD_SNIPPET_CHARS: usize = 80;

const PROC_UID_ONLY: u32 = 4;
const SZOMB: u32 = 5;
const PROC_FLAG_CTTY: u32 = 0x40;
const PROC_FLAG_CONTROLT: u32 = 0x80;

pub static DEV_PORT_SCAN_COUNT: AtomicU64 = AtomicU64::new(0);

/// Returns the total number of Dev Ports kernel scans executed.
/// Used in tests to verify zero background polling when the Ports tab is closed.
pub fn dev_port_scan_count() -> u64 {
    DEV_PORT_SCAN_COUNT.load(Ordering::Relaxed)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpFamily {
    Ipv4,
    Ipv6,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BindExposure {
    Loopback,
    AllInterfaces,
    SpecificInterface,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationCompleteness {
    SameUidComplete,
    SameUidPartial,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PartialScanReason {
    SameUidEperm,
    FdCapExceeded,
    ListenerCapExceeded,
    ScanTimeout,
    ProcessExitedDuringScan,
}

/// Closed static allowlist for process runtime hint (arbitrary script basenames are NEVER emitted).
#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeHint {
    Node,
    Bun,
    Deno,
    Python,
    Ruby,
    Java,
    Go,
    Php,
    Vite,
    Next,
    Nuxt,
    Webpack,
    Esbuild,
    Tsx,
    Uvicorn,
    Gunicorn,
    Django,
    Flask,
    Fastapi,
    Rails,
    Cargo,
    Spring,
    Postgres,
    Mysql,
    Redis,
    Mongo,
    Docker,
    Chrome,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PortEndpoint {
    pub bind_addr: String,
    pub family: IpFamily,
    pub exposure: BindExposure,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessTreeNode {
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub start_abstime: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScannedProcessMeta {
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub start_abstime: u64,
    pub comm: String,
    pub exe_path: String,
    pub canonical_exe_path: Option<String>,
    pub exe_basename: String,
    pub exe_dev: Option<u64>,
    pub exe_ino: Option<u64>,
    pub exe_identity_readable: bool,
    pub bundle_id: Option<String>,
    pub host_app_name: Option<String>,
    pub signing_id: Option<String>,
    pub rss_mb: u64,
    pub uptime_secs: u64,
    pub has_controlling_tty: bool,
    pub runtime_hint: RuntimeHint,
    pub fd_truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevPortOwner {
    pub pid: u32,
    pub start_abstime: u64,
    pub ppid: u32,
    pub parent_in_same_port_group: Option<u32>,
    pub meta: ScannedProcessMeta,
    pub runtime_hint: RuntimeHint,
    /// Full uncapped listening endpoints across ALL ports owned by this process `(port, bind_addr, family)`.
    pub all_listening_endpoints: BTreeSet<(u16, String, IpFamily)>,
    /// Full uncapped count of distinct listening ports OTHER than this group's port.
    pub collateral_ports_count: usize,
    /// Display-capped (`<= 16`) sorted distinct listening ports OTHER than this group's port.
    pub other_listening_ports: Vec<u16>,
    pub other_listening_ports_truncated: bool,
    /// Sanitized home-relative or last-2-component CWD snippet (`<= 80` chars, zero secrets).
    pub cwd_snippet: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevPortSocket {
    pub bind_addr: String,
    pub family: IpFamily,
    pub exposure: BindExposure,
    pub owners: Vec<DevPortOwner>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevPortGroup {
    pub port: u16,
    pub sockets: Vec<DevPortSocket>,
    pub total_rss_mb: u64,
    pub any_lan_exposed: bool,
    pub is_known_dev_port_hint: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListeningPortScanResult {
    pub groups: Vec<DevPortGroup>,
    pub verification_completeness: VerificationCompleteness,
    pub partial_reasons: Vec<PartialScanReason>,
    pub other_uid_pids_skipped: usize,
    pub total_listeners_observed: usize,
    pub scan_truncated_globally: bool,
    pub processes_by_pid: BTreeMap<u32, ScannedProcessMeta>,
    pub process_tree: BTreeMap<u32, ProcessTreeNode>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreSignalBaseline {
    pub port: u16,
    pub target_owners: BTreeSet<(u32, u64)>,
    pub baseline_unselected_owners: BTreeSet<(u32, u64, String, IpFamily)>,
    pub baseline_target_descendants: BTreeSet<(u32, u64)>,
    pub baseline_completeness: VerificationCompleteness,
    pub partial_reasons: Vec<PartialScanReason>,
    pub other_uid_pids_skipped: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum SingleProcessProbeOutcome {
    Exited,
    PermissionDenied,
    Alive {
        meta: ScannedProcessMeta,
        all_listening_endpoints: BTreeSet<(u16, String, IpFamily)>,
        fd_truncated: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ListenerEndpoint {
    port: u16,
    bind_addr: String,
    family: IpFamily,
    exposure: BindExposure,
}

/// Scans all same-UID TCP `LISTEN` ports using native `proc_listallpids` + `proc_pidinfo`.
/// Increments `DEV_PORT_SCAN_COUNT`. Zero subprocesses (`lsof`/`ps`) are ever spawned.
pub fn scan_listening_tcp_ports(deadline: Instant) -> Result<ListeningPortScanResult> {
    scan_listening_tcp_ports_with_limits(deadline, MAX_FDS_PER_PID, MAX_TOTAL_LISTENERS)
}

/// Scans same-UID TCP `LISTEN` ports using explicit `max_fds_per_pid` / `max_total_listeners` bounds.
pub fn scan_listening_tcp_ports_with_limits(
    deadline: Instant,
    max_fds_per_pid: usize,
    max_total_listeners: usize,
) -> Result<ListeningPortScanResult> {
    DEV_PORT_SCAN_COUNT.fetch_add(1, Ordering::SeqCst);
    scan_ports_internal(None, deadline, max_fds_per_pid, max_total_listeners)
}

/// Scans same-UID TCP `LISTEN` sockets on `port` (while recording full collateral endpoints
/// for every owner listening on `port` and full same-UID process tree for lineage checks).
pub fn scan_port_listeners(port: u16, deadline: Instant) -> Result<ListeningPortScanResult> {
    scan_port_listeners_with_limits(port, deadline, MAX_FDS_PER_PID, MAX_TOTAL_LISTENERS)
}

pub fn scan_port_listeners_with_limits(
    port: u16,
    deadline: Instant,
    max_fds_per_pid: usize,
    max_total_listeners: usize,
) -> Result<ListeningPortScanResult> {
    DEV_PORT_SCAN_COUNT.fetch_add(1, Ordering::SeqCst);
    scan_ports_internal(Some(port), deadline, max_fds_per_pid, max_total_listeners)
}

/// Captures `PreSignalBaseline` on `port` prior to Step 8b final revalidation (`SPEC_V2_4.md §4.5 Step 8a`).
pub fn capture_pre_signal_baseline(
    port: u16,
    target_owners: &BTreeSet<(u32, u64)>,
    deadline: Instant,
) -> Result<PreSignalBaseline> {
    let scan = scan_port_listeners(port, deadline)?;
    Ok(build_pre_signal_baseline_from_scan(
        port,
        target_owners,
        &scan,
    ))
}

/// Pure helper constructing `PreSignalBaseline` from a scanned `ListeningPortScanResult`.
pub fn build_pre_signal_baseline_from_scan(
    port: u16,
    target_owners: &BTreeSet<(u32, u64)>,
    scan: &ListeningPortScanResult,
) -> PreSignalBaseline {
    let mut baseline_unselected_owners = BTreeSet::new();
    if let Some(group) = scan.groups.iter().find(|g| g.port == port) {
        for sock in &group.sockets {
            for owner in &sock.owners {
                if !target_owners.contains(&(owner.pid, owner.start_abstime)) {
                    baseline_unselected_owners.insert((
                        owner.pid,
                        owner.start_abstime,
                        sock.bind_addr.clone(),
                        sock.family,
                    ));
                }
            }
        }
    }

    let baseline_target_descendants =
        collect_live_descendants_from_tree(&scan.process_tree, target_owners);

    PreSignalBaseline {
        port,
        target_owners: target_owners.clone(),
        baseline_unselected_owners,
        baseline_target_descendants,
        baseline_completeness: scan.verification_completeness,
        partial_reasons: scan.partial_reasons.clone(),
        other_uid_pids_skipped: scan.other_uid_pids_skipped,
    }
}

/// Collects live descendant `(pid, start_abstime)` pairs of `target_owners` using `(pid, ppid, start_abstime)`
/// tree links, eliminating PID-reuse false `InheritedSocketOwner` attribution.
pub fn collect_live_descendants_from_tree(
    process_tree: &BTreeMap<u32, ProcessTreeNode>,
    target_owners: &BTreeSet<(u32, u64)>,
) -> BTreeSet<(u32, u64)> {
    let mut children_map: HashMap<u32, Vec<(u32, u64)>> = HashMap::new();
    for node in process_tree.values() {
        if node.ppid > 1 && node.ppid != node.pid {
            if let Some(parent) = process_tree.get(&node.ppid) {
                if parent.start_abstime <= node.start_abstime {
                    children_map
                        .entry(node.ppid)
                        .or_default()
                        .push((node.pid, node.start_abstime));
                }
            }
        }
    }

    let mut descendants = BTreeSet::new();
    let mut seen = HashSet::new();
    let mut queue = VecDeque::new();

    for &(t_pid, t_start) in target_owners {
        if let Some(node) = process_tree.get(&t_pid) {
            if node.start_abstime == t_start && seen.insert((t_pid, t_start)) {
                queue.push_back((t_pid, t_start));
            }
        }
    }

    while let Some((cur_pid, _)) = queue.pop_front() {
        if let Some(kids) = children_map.get(&cur_pid) {
            for &(kid_pid, kid_start) in kids {
                if seen.insert((kid_pid, kid_start)) {
                    if !target_owners.contains(&(kid_pid, kid_start)) {
                        descendants.insert((kid_pid, kid_start));
                    }
                    queue.push_back((kid_pid, kid_start));
                }
            }
        }
    }

    descendants
}

/// Captures the live same-UID process tree `(pid -> ProcessTreeNode)` plus `other_uid_pids_skipped`.
pub fn collect_same_uid_process_tree() -> Result<(BTreeMap<u32, ProcessTreeNode>, usize)> {
    let euid = unsafe { libc::geteuid() };
    let all_pids = list_all_pids_via_proc_listallpids()?;
    let same_uid_pids = list_uid_pids(euid)?;

    let mut other_uid_pids_skipped = all_pids.difference(&same_uid_pids).count();
    let mut tree = BTreeMap::new();
    for pid in same_uid_pids {
        let Ok(bsd) = read_bsdinfo_result(pid as libc::c_int) else {
            continue;
        };
        if bsd.pbi_uid != euid {
            other_uid_pids_skipped += 1;
            continue;
        }
        if bsd.pbi_status == SZOMB {
            continue;
        }
        let start_abstime = read_rusage_v4(pid as libc::c_int)
            .map(|r| r.ri_proc_start_abstime)
            .unwrap_or(0);
        tree.insert(
            pid,
            ProcessTreeNode {
                pid,
                ppid: bsd.pbi_ppid,
                uid: bsd.pbi_uid,
                start_abstime,
            },
        );
    }
    Ok((tree, other_uid_pids_skipped))
}

/// Direct per-PID fresh probe used in Step 8b / Step 10 (no full 400-process scan, no inter-scan cache!).
/// Always reads fresh `proc_pidpath` and `fs::metadata` `(exe_dev, exe_ino)` to catch `execve`.
pub fn probe_process_listening_meta(
    pid: u32,
    expected_start_abstime: Option<u64>,
) -> SingleProcessProbeOutcome {
    probe_process_listening_meta_with_limits(pid, expected_start_abstime, MAX_FDS_PER_PID)
}

pub fn probe_process_listening_meta_with_limits(
    pid: u32,
    expected_start_abstime: Option<u64>,
    max_fds: usize,
) -> SingleProcessProbeOutcome {
    if pid <= 1 || pid > i32::MAX as u32 {
        return SingleProcessProbeOutcome::Exited;
    }
    let ipid = pid as libc::c_int;
    let euid = unsafe { libc::geteuid() };

    let bsd = match read_bsdinfo_result(ipid) {
        Ok(b) => b,
        Err(err) => {
            return if err.raw_os_error() == Some(libc::EPERM) {
                SingleProcessProbeOutcome::PermissionDenied
            } else {
                SingleProcessProbeOutcome::Exited
            };
        }
    };
    if bsd.pbi_uid != euid {
        return SingleProcessProbeOutcome::PermissionDenied;
    }
    if bsd.pbi_status == SZOMB {
        return SingleProcessProbeOutcome::Exited;
    }

    let rusage = read_rusage_v4(ipid);
    let start_abstime = rusage.map(|r| r.ri_proc_start_abstime).unwrap_or(0);
    if let Some(exp) = expected_start_abstime {
        if start_abstime == 0 || start_abstime != exp {
            return SingleProcessProbeOutcome::Exited;
        }
    }

    let fd_probe = match probe_process_listening_tcp_fds(pid, max_fds) {
        Ok(p) => p,
        Err(CoreError::Io(err)) => {
            return if err.raw_os_error() == Some(libc::EPERM) {
                SingleProcessProbeOutcome::PermissionDenied
            } else {
                SingleProcessProbeOutcome::Exited
            };
        }
        Err(_) => return SingleProcessProbeOutcome::Exited,
    };

    let now_abstime = read_mach_absolute_time();
    let mut scratch_args_buf = Vec::new();
    let meta = build_scanned_process_meta(
        pid,
        &bsd,
        rusage.as_ref(),
        now_abstime,
        fd_probe.truncated,
        !fd_probe.sockets.is_empty(),
        &mut scratch_args_buf,
    );
    scratch_args_buf.zeroize();

    let mut all_listening_endpoints = BTreeSet::new();
    for sock in &fd_probe.sockets {
        if let (Some(port), Some(addr)) = (sock.local_port, sock.local_addr) {
            let family = match addr {
                IpAddr::V4(_) => IpFamily::Ipv4,
                IpAddr::V6(_) => IpFamily::Ipv6,
            };
            all_listening_endpoints.insert((port, addr.to_string(), family));
        }
    }

    SingleProcessProbeOutcome::Alive {
        meta,
        all_listening_endpoints,
        fd_truncated: fd_probe.truncated,
    }
}

fn scan_ports_internal(
    filter_port: Option<u16>,
    deadline: Instant,
    max_fds_per_pid: usize,
    max_total_listeners: usize,
) -> Result<ListeningPortScanResult> {
    let euid = unsafe { libc::geteuid() };
    let all_pids = list_all_pids_via_proc_listallpids()?;
    let same_uid_pids = list_uid_pids(euid)?;

    let mut other_uid_pids_skipped = all_pids.difference(&same_uid_pids).count();
    let mut partial_reasons = Vec::new();
    let mut verification_completeness = VerificationCompleteness::SameUidComplete;
    let mut total_listeners_observed = 0usize;
    let mut scan_truncated_globally = false;

    let mut process_tree: BTreeMap<u32, ProcessTreeNode> = BTreeMap::new();
    let mut processes_by_pid: BTreeMap<u32, ScannedProcessMeta> = BTreeMap::new();
    // Per-scan local cache keyed by `(pid, start_abstime)` to avoid duplicate metadata work within one scan.
    let mut meta_cache: HashMap<(u32, u64), ScannedProcessMeta> = HashMap::new();
    let mut cwd_snippets_by_pid: HashMap<u32, Option<String>> = HashMap::new();
    let home_dir = std::env::var("HOME").ok();
    let mut scratch_args_buf: Vec<u8> = Vec::new();

    // (pid, start_abstime) -> BTreeSet<ListenerEndpoint>
    let mut owner_endpoints: BTreeMap<(u32, u64), BTreeSet<ListenerEndpoint>> = BTreeMap::new();
    let mut listener_pids_to_include: BTreeSet<(u32, u64)> = BTreeSet::new();
    let now_abstime = read_mach_absolute_time();

    for pid in same_uid_pids {
        if Instant::now() >= deadline {
            verification_completeness = VerificationCompleteness::SameUidPartial;
            push_unique_reason(&mut partial_reasons, PartialScanReason::ScanTimeout);
            scan_truncated_globally = true;
            break;
        }

        let bsd = match read_bsdinfo_result(pid as libc::c_int) {
            Ok(b) => b,
            Err(err) => {
                if err.raw_os_error() == Some(libc::EPERM) {
                    verification_completeness = VerificationCompleteness::SameUidPartial;
                    push_unique_reason(&mut partial_reasons, PartialScanReason::SameUidEperm);
                } else {
                    push_unique_reason(
                        &mut partial_reasons,
                        PartialScanReason::ProcessExitedDuringScan,
                    );
                }
                continue;
            }
        };

        if bsd.pbi_uid != euid {
            other_uid_pids_skipped += 1;
            continue;
        }
        if bsd.pbi_status == SZOMB {
            continue;
        }

        let rusage = read_rusage_v4(pid as libc::c_int);
        let start_abstime = rusage.map(|r| r.ri_proc_start_abstime).unwrap_or(0);
        process_tree.insert(
            pid,
            ProcessTreeNode {
                pid,
                ppid: bsd.pbi_ppid,
                uid: bsd.pbi_uid,
                start_abstime,
            },
        );

        let probe = match probe_process_listening_tcp_fds(pid, max_fds_per_pid) {
            Ok(res) => res,
            Err(CoreError::Io(err)) => {
                if err.raw_os_error() == Some(libc::EPERM) {
                    verification_completeness = VerificationCompleteness::SameUidPartial;
                    push_unique_reason(&mut partial_reasons, PartialScanReason::SameUidEperm);
                } else {
                    push_unique_reason(
                        &mut partial_reasons,
                        PartialScanReason::ProcessExitedDuringScan,
                    );
                }
                continue;
            }
            Err(_) => continue,
        };

        if probe.truncated {
            verification_completeness = VerificationCompleteness::SameUidPartial;
            push_unique_reason(&mut partial_reasons, PartialScanReason::FdCapExceeded);
        }

        if probe.sockets.is_empty() {
            continue;
        }

        let mut pid_endpoints = BTreeSet::new();
        let mut matches_filter = filter_port.is_none();
        for sock in &probe.sockets {
            let (Some(port), Some(ip)) = (sock.local_port, sock.local_addr) else {
                continue;
            };
            if total_listeners_observed >= max_total_listeners {
                verification_completeness = VerificationCompleteness::SameUidPartial;
                push_unique_reason(&mut partial_reasons, PartialScanReason::ListenerCapExceeded);
                scan_truncated_globally = true;
                break;
            }
            total_listeners_observed += 1;
            if filter_port == Some(port) {
                matches_filter = true;
            }
            let family = match ip {
                IpAddr::V4(_) => IpFamily::Ipv4,
                IpAddr::V6(_) => IpFamily::Ipv6,
            };
            let exposure = classify_bind_exposure(ip);
            pid_endpoints.insert(ListenerEndpoint {
                port,
                bind_addr: ip.to_string(),
                family,
                exposure,
            });
        }

        if matches_filter && !pid_endpoints.is_empty() {
            let meta = meta_cache
                .entry((pid, start_abstime))
                .or_insert_with(|| {
                    build_scanned_process_meta(
                        pid,
                        &bsd,
                        rusage.as_ref(),
                        now_abstime,
                        probe.truncated,
                        true,
                        &mut scratch_args_buf,
                    )
                })
                .clone();
            processes_by_pid.insert(pid, meta);
            cwd_snippets_by_pid.entry(pid).or_insert_with(|| {
                read_process_cwd(pid)
                    .and_then(|raw| sanitize_cwd_snippet(&raw, home_dir.as_deref()))
            });
            owner_endpoints.insert((pid, start_abstime), pid_endpoints);
            listener_pids_to_include.insert((pid, start_abstime));
        }

        if scan_truncated_globally {
            break;
        }
    }

    scratch_args_buf.zeroize();

    let groups = build_port_groups(
        filter_port,
        &owner_endpoints,
        &listener_pids_to_include,
        &processes_by_pid,
        &cwd_snippets_by_pid,
    );

    Ok(ListeningPortScanResult {
        groups,
        verification_completeness,
        partial_reasons,
        other_uid_pids_skipped,
        total_listeners_observed,
        scan_truncated_globally,
        processes_by_pid,
        process_tree,
    })
}

type OwnerKey = (u32, u64);
type SocketKey = (String, IpFamily, BindExposure);
type PortSocketOwnerMap = BTreeMap<u16, BTreeMap<SocketKey, BTreeSet<OwnerKey>>>;
type OwnerAllEndpointsMap = BTreeMap<OwnerKey, BTreeSet<(u16, String, IpFamily)>>;

fn build_port_groups(
    filter_port: Option<u16>,
    owner_endpoints: &BTreeMap<OwnerKey, BTreeSet<ListenerEndpoint>>,
    listener_pids: &BTreeSet<OwnerKey>,
    processes_by_pid: &BTreeMap<u32, ScannedProcessMeta>,
    cwd_snippets_by_pid: &HashMap<u32, Option<String>>,
) -> Vec<DevPortGroup> {
    let mut by_port: PortSocketOwnerMap = BTreeMap::new();

    // Per-owner full uncapped endpoints across all ports.
    let mut owner_all_endpoints: OwnerAllEndpointsMap = BTreeMap::new();

    for &(pid, start_abstime) in listener_pids {
        let Some(eps) = owner_endpoints.get(&(pid, start_abstime)) else {
            continue;
        };
        let full_set = owner_all_endpoints.entry((pid, start_abstime)).or_default();
        for ep in eps {
            full_set.insert((ep.port, ep.bind_addr.clone(), ep.family));
            if filter_port.is_none() || filter_port == Some(ep.port) {
                by_port
                    .entry(ep.port)
                    .or_default()
                    .entry((ep.bind_addr.clone(), ep.family, ep.exposure))
                    .or_default()
                    .insert((pid, start_abstime));
            }
        }
    }

    let mut groups = Vec::with_capacity(by_port.len());
    for (port, socket_map) in by_port {
        let mut group_owners_by_pid: HashMap<u32, u64> = HashMap::new();
        for owners in socket_map.values() {
            for &(pid, start_abstime) in owners {
                group_owners_by_pid.insert(pid, start_abstime);
            }
        }

        let mut unique_group_owners: BTreeSet<(u32, u64)> = BTreeSet::new();
        let mut any_lan_exposed = false;
        let mut sockets = Vec::with_capacity(socket_map.len());

        for ((bind_addr, family, exposure), owner_ids) in socket_map {
            if exposure != BindExposure::Loopback {
                any_lan_exposed = true;
            }
            let mut owners = Vec::with_capacity(owner_ids.len());
            for (pid, start_abstime) in owner_ids {
                unique_group_owners.insert((pid, start_abstime));
                let Some(meta) = processes_by_pid.get(&pid) else {
                    continue;
                };
                let parent_in_same_port_group = if meta.ppid > 1 && meta.ppid != pid {
                    group_owners_by_pid
                        .get(&meta.ppid)
                        .filter(|&&parent_start| parent_start <= start_abstime)
                        .map(|_| meta.ppid)
                } else {
                    None
                };

                let all_listening_endpoints = owner_all_endpoints
                    .get(&(pid, start_abstime))
                    .cloned()
                    .unwrap_or_default();
                let other_ports: BTreeSet<u16> = all_listening_endpoints
                    .iter()
                    .map(|(p, _, _)| *p)
                    .filter(|&p| p != port)
                    .collect();
                let collateral_ports_count = other_ports.len();
                let other_listening_ports: Vec<u16> = other_ports
                    .iter()
                    .copied()
                    .take(DISPLAY_OTHER_PORTS_CAP)
                    .collect();
                let other_listening_ports_truncated =
                    collateral_ports_count > DISPLAY_OTHER_PORTS_CAP;

                owners.push(DevPortOwner {
                    pid,
                    start_abstime,
                    ppid: meta.ppid,
                    parent_in_same_port_group,
                    meta: meta.clone(),
                    runtime_hint: meta.runtime_hint,
                    all_listening_endpoints,
                    collateral_ports_count,
                    other_listening_ports,
                    other_listening_ports_truncated,
                    cwd_snippet: cwd_snippets_by_pid.get(&pid).and_then(Clone::clone),
                });
            }

            sockets.push(DevPortSocket {
                bind_addr,
                family,
                exposure,
                owners,
            });
        }

        // `sockets` sorted strictly by `(bind_addr, family)`.
        sockets.sort_by(|a, b| {
            a.bind_addr
                .cmp(&b.bind_addr)
                .then_with(|| a.family.cmp(&b.family))
        });

        let mut total_rss_mb = 0u64;
        for (pid, _) in unique_group_owners {
            if let Some(meta) = processes_by_pid.get(&pid) {
                total_rss_mb = total_rss_mb.saturating_add(meta.rss_mb);
            }
        }

        groups.push(DevPortGroup {
            port,
            sockets,
            total_rss_mb,
            any_lan_exposed,
            is_known_dev_port_hint: is_known_dev_port(port),
        });
    }

    groups
}

fn build_scanned_process_meta(
    pid: u32,
    bsd: &libc::proc_bsdinfo,
    rusage: Option<&libc::rusage_info_v4>,
    now_abstime: u64,
    fd_truncated: bool,
    inspect_runtime_hint: bool,
    scratch_args_buf: &mut Vec<u8>,
) -> ScannedProcessMeta {
    let ipid = pid as libc::c_int;
    let start_abstime = rusage.map(|r| r.ri_proc_start_abstime).unwrap_or(0);
    let rss_bytes = if let Some(r) = rusage {
        r.ri_phys_footprint
    } else {
        read_taskinfo(ipid)
            .map(|t| t.pti_resident_size)
            .unwrap_or(0)
    };
    let rss_mb = rss_bytes.saturating_add(524_288) / 1_048_576;

    let uptime_secs = if start_abstime > 0 && now_abstime >= start_abstime {
        mach_ticks_to_ns(now_abstime - start_abstime) / 1_000_000_000
    } else {
        0
    };

    let has_controlling_tty = (bsd.pbi_flags & (PROC_FLAG_CTTY | PROC_FLAG_CONTROLT)) != 0
        || (bsd.e_tdev != 0 && bsd.e_tdev != u32::MAX);

    let comm = crate::macos::c_char_array_to_string(&bsd.pbi_comm);
    let exe_path = read_pidpath(ipid);
    let exe_basename = if !exe_path.is_empty() {
        Path::new(&exe_path)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(&comm)
            .to_string()
    } else {
        comm.clone()
    };

    let (canonical_exe_path, exe_dev, exe_ino, exe_identity_readable) = if exe_path.is_empty() {
        (None, None, None, false)
    } else {
        match fs::canonicalize(&exe_path) {
            Ok(canon) => match fs::metadata(&canon) {
                Ok(meta) => (
                    Some(canon.to_string_lossy().into_owned()),
                    Some(meta.dev()),
                    Some(meta.ino()),
                    true,
                ),
                Err(_) => (None, None, None, false),
            },
            Err(_) => match fs::metadata(&exe_path) {
                Ok(meta) => (
                    Some(exe_path.clone()),
                    Some(meta.dev()),
                    Some(meta.ino()),
                    true,
                ),
                Err(_) => (None, None, None, false),
            },
        }
    };

    let signing_target = canonical_exe_path.as_deref().unwrap_or(&exe_path);
    let signing_id = if !signing_target.is_empty() {
        static_signing_identifier(Path::new(signing_target))
    } else {
        None
    };

    let (host_app_name, bundle_id) = if exe_path.contains(".app/") || exe_path.ends_with(".app") {
        if let Some((app_name, app_root)) = extract_outermost_app_root(&exe_path) {
            let bid = resolve_bundle_id(Path::new(&app_root)).or_else(|| signing_id.clone());
            (Some(app_name), bid)
        } else {
            (
                None,
                signing_id.as_ref().filter(|s| s.contains('.')).cloned(),
            )
        }
    } else {
        (
            None,
            signing_id.as_ref().filter(|s| s.contains('.')).cloned(),
        )
    };

    let runtime_hint = if inspect_runtime_hint {
        compute_runtime_hint_for_pid(
            ipid,
            &exe_basename,
            &comm,
            bundle_id.as_deref(),
            scratch_args_buf,
        )
    } else {
        classify_runtime_hint_from_tokens(&exe_basename, &comm, bundle_id.as_deref(), &[])
    };

    ScannedProcessMeta {
        pid,
        ppid: bsd.pbi_ppid,
        uid: bsd.pbi_uid,
        start_abstime,
        comm,
        exe_path,
        canonical_exe_path,
        exe_basename,
        exe_dev,
        exe_ino,
        exe_identity_readable,
        bundle_id,
        host_app_name,
        signing_id,
        rss_mb,
        uptime_secs,
        has_controlling_tty,
        runtime_hint,
        fd_truncated,
    }
}

fn compute_runtime_hint_for_pid(
    ipid: libc::c_int,
    exe_basename: &str,
    comm: &str,
    bundle_id: Option<&str>,
    scratch_args_buf: &mut Vec<u8>,
) -> RuntimeHint {
    let base_hint = classify_runtime_hint_from_tokens(exe_basename, comm, bundle_id, &[]);
    if !matches!(
        base_hint,
        RuntimeHint::Node
            | RuntimeHint::Bun
            | RuntimeHint::Deno
            | RuntimeHint::Python
            | RuntimeHint::Ruby
            | RuntimeHint::Java
            | RuntimeHint::Go
            | RuntimeHint::Php
    ) {
        return base_hint;
    }

    // Transiently inspect argv ONLY for generic interpreters that actually own a listening TCP socket,
    // extracting only static allowlist matches and immediately zeroizing scratch memory.
    let argmax = query_argmax();
    if scratch_args_buf.len() < argmax {
        scratch_args_buf.resize(argmax, 0);
    }
    let (args, _) = read_procargs2(ipid, scratch_args_buf, false);
    let mut matched = Vec::new();
    for arg in &args {
        if let Some(token) = match_allowlisted_framework_arg(arg) {
            matched.push(token);
        }
    }
    let result = classify_runtime_hint_from_tokens(exe_basename, comm, bundle_id, &matched);
    scratch_args_buf.zeroize();
    result
}

const ALLOWLISTED_FRAMEWORK_TOKENS: &[(&str, RuntimeHint)] = &[
    ("vite", RuntimeHint::Vite),
    ("next", RuntimeHint::Next),
    ("next-server", RuntimeHint::Next),
    ("nuxt", RuntimeHint::Nuxt),
    ("nuxi", RuntimeHint::Nuxt),
    ("webpack", RuntimeHint::Webpack),
    ("webpack-dev-server", RuntimeHint::Webpack),
    ("esbuild", RuntimeHint::Esbuild),
    ("tsx", RuntimeHint::Tsx),
    ("uvicorn", RuntimeHint::Uvicorn),
    ("gunicorn", RuntimeHint::Gunicorn),
    ("django", RuntimeHint::Django),
    ("django-admin", RuntimeHint::Django),
    ("flask", RuntimeHint::Flask),
    ("fastapi", RuntimeHint::Fastapi),
    ("rails", RuntimeHint::Rails),
    ("spring", RuntimeHint::Spring),
    ("spring-boot", RuntimeHint::Spring),
];

fn match_allowlisted_framework_arg(raw_arg: &str) -> Option<&'static str> {
    let trimmed = raw_arg.trim();
    if trimmed.is_empty() || trimmed.starts_with('-') {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    let candidate = Path::new(&lower)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(&lower);
    let stem = candidate
        .strip_suffix(".js")
        .or_else(|| candidate.strip_suffix(".mjs"))
        .or_else(|| candidate.strip_suffix(".cjs"))
        .or_else(|| candidate.strip_suffix(".py"))
        .unwrap_or(candidate);

    for &(tok, _) in ALLOWLISTED_FRAMEWORK_TOKENS {
        if stem == tok || lower.contains(&format!("/{tok}/")) {
            return Some(tok);
        }
    }
    if lower.contains("spring-boot") {
        return Some("spring-boot");
    }
    None
}

/// Computes closed-allowlist `RuntimeHint` strictly from exe basename, comm, bundle_id,
/// and allowlisted static framework tokens. Arbitrary script basenames are NEVER emitted.
pub fn classify_runtime_hint_from_tokens(
    exe_basename: &str,
    comm: &str,
    bundle_id: Option<&str>,
    allowlisted_tokens: &[&str],
) -> RuntimeHint {
    let base_l = exe_basename.trim().to_ascii_lowercase();
    let comm_l = comm.trim().to_ascii_lowercase();
    let bid_l = bundle_id.map(|b| b.trim().to_ascii_lowercase());

    // 1. Specific framework tokens (highest specificity for interpreters)
    for tok in allowlisted_tokens {
        let tl = tok.trim().to_ascii_lowercase();
        for &(known, hint) in ALLOWLISTED_FRAMEWORK_TOKENS {
            if tl == known {
                return hint;
            }
        }
    }

    // 2. Direct framework / database / container / browser executable basenames
    for &(known, hint) in ALLOWLISTED_FRAMEWORK_TOKENS {
        if base_l == known || comm_l == known {
            return hint;
        }
    }

    if matches!(base_l.as_str(), "postgres" | "postmaster") || base_l.starts_with("postgres-") {
        return RuntimeHint::Postgres;
    }
    if matches!(base_l.as_str(), "mysqld" | "mariadbd" | "mysql") {
        return RuntimeHint::Mysql;
    }
    if matches!(base_l.as_str(), "redis-server" | "valkey-server" | "redis") {
        return RuntimeHint::Redis;
    }
    if matches!(base_l.as_str(), "mongod" | "mongos" | "mongo") {
        return RuntimeHint::Mongo;
    }
    if matches!(
        base_l.as_str(),
        "docker" | "dockerd" | "com.docker.backend" | "orbstack" | "colima" | "limactl"
    ) || bid_l
        .as_deref()
        .is_some_and(|b| b.starts_with("com.docker.") || b.starts_with("dev.orbstack."))
    {
        return RuntimeHint::Docker;
    }
    if (matches!(
        base_l.as_str(),
        "google chrome"
            | "google chrome canary"
            | "google chrome beta"
            | "chrome"
            | "chromium"
            | "google chrome helper"
            | "chromium helper"
    ) || bid_l
        .as_deref()
        .is_some_and(|b| b.starts_with("com.google.chrome") || b == "org.chromium.chromium"))
        && !comm_l.contains("chrome-devtools-mcp")
    {
        return RuntimeHint::Chrome;
    }

    if base_l == "cargo" || comm_l == "cargo" {
        return RuntimeHint::Cargo;
    }
    if matches!(base_l.as_str(), "node" | "nodejs") || comm_l == "node" {
        return RuntimeHint::Node;
    }
    if base_l == "bun" || comm_l == "bun" {
        return RuntimeHint::Bun;
    }
    if base_l == "deno" || comm_l == "deno" {
        return RuntimeHint::Deno;
    }
    if base_l == "python"
        || base_l.starts_with("python3")
        || comm_l == "python"
        || comm_l.starts_with("python3")
    {
        return RuntimeHint::Python;
    }
    if base_l == "ruby" || comm_l == "ruby" {
        return RuntimeHint::Ruby;
    }
    if base_l == "java" || comm_l == "java" {
        return RuntimeHint::Java;
    }
    if base_l == "go" || comm_l == "go" {
        return RuntimeHint::Go;
    }
    if base_l == "php" || base_l == "php-fpm" || comm_l == "php" {
        return RuntimeHint::Php;
    }

    RuntimeHint::Unknown
}

pub fn classify_bind_exposure(ip: IpAddr) -> BindExposure {
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_loopback() {
                BindExposure::Loopback
            } else if v4.is_unspecified() {
                BindExposure::AllInterfaces
            } else {
                BindExposure::SpecificInterface
            }
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() {
                BindExposure::Loopback
            } else if v6.is_unspecified() {
                BindExposure::AllInterfaces
            } else if let Some(v4) = v6.to_ipv4_mapped() {
                if v4.is_loopback() {
                    BindExposure::Loopback
                } else if v4.is_unspecified() {
                    BindExposure::AllInterfaces
                } else {
                    BindExposure::SpecificInterface
                }
            } else {
                BindExposure::SpecificInterface
            }
        }
    }
}

/// Sanitizes a raw process CWD path into a compact, secret-free display snippet:
/// - Inside `$HOME`: `~` or `~/...` (compacting to `~/…/<parent>/<leaf>` when exceeding 80 chars).
/// - Outside `$HOME`: NEVER returns a full absolute OS path (`SECURITY.md §6`): returns `None`
///   for bare `/`, `…/<leaf>` for 1–2 component paths (e.g., `/opt/app` -> `…/app`, `/tmp` -> `…/tmp`),
///   and `…/<parent>/<leaf>` for deeper paths.
/// - Strips control chars, redacts secret-looking path segments in full, and clamps to `<= 80` chars.
pub fn sanitize_cwd_snippet(raw: &str, home: Option<&str>) -> Option<String> {
    let cleaned: String = raw.trim().chars().filter(|c| !c.is_control()).collect();
    if cleaned.is_empty() {
        return None;
    }

    let normalized = if cleaned == "/" {
        "/".to_string()
    } else {
        let stripped = cleaned.trim_end_matches('/');
        if stripped.is_empty() {
            "/".to_string()
        } else {
            stripped.to_string()
        }
    };

    let home_norm = home
        .map(|h| h.trim().trim_end_matches('/'))
        .filter(|h| !h.is_empty() && *h != "/");

    let candidate = if let Some(h) = home_norm {
        if normalized == h {
            "~".to_string()
        } else if let Some(rel) = normalized
            .strip_prefix(h)
            .and_then(|rest| rest.strip_prefix('/'))
        {
            let parts: Vec<String> = rel
                .split('/')
                .filter(|seg| !seg.is_empty() && *seg != ".")
                .map(sanitize_cwd_segment)
                .collect();
            if parts.is_empty() {
                "~".to_string()
            } else {
                let full_rel = format!("~/{}", parts.join("/"));
                if full_rel.chars().count() <= MAX_CWD_SNIPPET_CHARS || parts.len() <= 2 {
                    full_rel
                } else {
                    let n = parts.len();
                    format!("~/…/{}/{}", parts[n - 2], parts[n - 1])
                }
            }
        } else {
            format_non_home_path(&normalized)
        }
    } else {
        format_non_home_path(&normalized)
    };

    let clamped = clamp_cwd_tail(&candidate, MAX_CWD_SNIPPET_CHARS);
    if clamped.is_empty() {
        None
    } else {
        Some(clamped)
    }
}

fn format_non_home_path(normalized: &str) -> String {
    if normalized == "/" {
        return String::new();
    }
    let parts: Vec<String> = normalized
        .split('/')
        .filter(|seg| !seg.is_empty() && *seg != ".")
        .map(sanitize_cwd_segment)
        .collect();
    match parts.as_slice() {
        [] => String::new(),
        [a] => format!("…/{a}"),
        [_, b] => format!("…/{b}"),
        many => {
            let n = many.len();
            format!("…/{}/{}", many[n - 2], many[n - 1])
        }
    }
}

fn sanitize_cwd_segment(seg: &str) -> String {
    let redacted = redact_log_line(seg, "");
    if redacted != seg || segment_contains_sensitive_marker(seg) {
        "[REDACTED]".to_string()
    } else {
        redacted
    }
}

fn segment_contains_sensitive_marker(seg: &str) -> bool {
    const SECRET_PREFIXES: &[&str] = &[
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "glpat-",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "xoxr-",
        "xoxs-",
        "AIza",
        "AKIA",
        "ASIA",
        "hf_",
        "npm_",
        "pypi-",
        "sk_live_",
        "sk_test_",
    ];
    if SECRET_PREFIXES.iter().any(|p| seg.contains(p)) {
        return true;
    }
    let lower = seg.to_ascii_lowercase();
    for sep in ['=', ':'] {
        for (idx, _) in lower.match_indices(sep) {
            let lhs = lower[..idx].trim_end();
            let key_start = lhs
                .char_indices()
                .rev()
                .find(|&(_, c)| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
                .map(|(i, c)| i + c.len_utf8())
                .unwrap_or(0);
            let key = &lhs[key_start..];
            let rhs = lower[idx + 1..].trim();
            if rhs.is_empty() || key.is_empty() {
                continue;
            }
            if matches!(
                key,
                "key"
                    | "apikey"
                    | "api_key"
                    | "api-key"
                    | "token"
                    | "secret"
                    | "password"
                    | "passwd"
                    | "pwd"
                    | "credential"
                    | "authorization"
            ) || [
                "_key",
                "-key",
                "_token",
                "-token",
                "_secret",
                "-secret",
                "_password",
                "-password",
                "_passwd",
                "-passwd",
                "_credential",
                "-credential",
            ]
            .iter()
            .any(|suf| key.ends_with(suf))
            {
                return true;
            }
        }
    }
    false
}

fn clamp_cwd_tail(s: &str, max_chars: usize) -> String {
    let total = s.chars().count();
    if total <= max_chars {
        return s.to_string();
    }
    if max_chars == 0 {
        return String::new();
    }
    if max_chars == 1 {
        return "…".to_string();
    }
    let keep = max_chars - 1;
    let tail: String = s.chars().skip(total - keep).collect();
    format!("…{tail}")
}

/// Pure display hint ONLY — NEVER treated as safety evidence (`SPEC_V2_4.md §3.1`).
pub fn is_known_dev_port(port: u16) -> bool {
    matches!(
        port,
        3000 | 3001
            | 3002
            | 3003
            | 3333
            | 4000
            | 4173
            | 4200
            | 4321
            | 5173
            | 5174
            | 5500
            | 6006
            | 7070
            | 8000
            | 8001
            | 8008
            | 8080
            | 8081
            | 8443
            | 8787
            | 8888
            | 9000
            | 9090
            | 9229
    )
}

fn push_unique_reason(reasons: &mut Vec<PartialScanReason>, reason: PartialScanReason) {
    if !reasons.contains(&reason) {
        reasons.push(reason);
    }
}

fn classify_proc_list_result(
    ret: libc::c_int,
    errno: libc::c_int,
) -> std::result::Result<usize, std::io::Error> {
    if ret < 0 || (ret == 0 && errno != 0) {
        return Err(std::io::Error::from_raw_os_error(if errno != 0 {
            errno
        } else {
            libc::EIO
        }));
    }
    Ok(ret as usize)
}

fn list_all_pids_via_proc_listallpids() -> Result<BTreeSet<u32>> {
    unsafe {
        *libc::__error() = 0;
    }
    let needed = unsafe { libc::proc_listallpids(ptr::null_mut(), 0) };
    let err = unsafe { *libc::__error() };
    let needed_count = classify_proc_list_result(needed, err)?;
    if needed_count == 0 {
        return Ok(BTreeSet::new());
    }
    let mut cap = needed_count.saturating_add(64).max(128);
    let mut buf = Vec::new();
    let mut actual = 0usize;

    for attempt in 0..3 {
        buf.resize(cap, 0 as libc::pid_t);
        unsafe {
            *libc::__error() = 0;
        }
        let ret = unsafe {
            libc::proc_listallpids(
                buf.as_mut_ptr() as *mut libc::c_void,
                (buf.len() * size_of::<libc::pid_t>()) as libc::c_int,
            )
        };
        let err = unsafe { *libc::__error() };
        actual = classify_proc_list_result(ret, err)?;
        if actual < cap || attempt == 2 {
            break;
        }
        cap = cap.saturating_mul(2);
    }

    let mut out = BTreeSet::new();
    for &pid in &buf[..actual.min(buf.len())] {
        if pid > 1 {
            out.insert(pid as u32);
        }
    }
    Ok(out)
}

fn list_uid_pids(euid: u32) -> Result<BTreeSet<u32>> {
    unsafe {
        *libc::__error() = 0;
    }
    let bytes_needed = unsafe { libc::proc_listpids(PROC_UID_ONLY, euid, ptr::null_mut(), 0) };
    let err = unsafe { *libc::__error() };
    let bytes_needed = classify_proc_list_result(bytes_needed, err)?;
    if bytes_needed == 0 {
        return Ok(BTreeSet::new());
    }
    let mut cap = (bytes_needed / size_of::<libc::pid_t>())
        .saturating_add(64)
        .max(128);
    let mut buf = Vec::new();
    let mut actual = 0usize;

    for attempt in 0..3 {
        buf.resize(cap, 0 as libc::pid_t);
        unsafe {
            *libc::__error() = 0;
        }
        let bytes = unsafe {
            libc::proc_listpids(
                PROC_UID_ONLY,
                euid,
                buf.as_mut_ptr() as *mut libc::c_void,
                (buf.len() * size_of::<libc::pid_t>()) as libc::c_int,
            )
        };
        let err = unsafe { *libc::__error() };
        let bytes_read = classify_proc_list_result(bytes, err)?;
        actual = bytes_read / size_of::<libc::pid_t>();
        if actual < cap || attempt == 2 {
            break;
        }
        cap = cap.saturating_mul(2);
    }

    let mut out = BTreeSet::new();
    for &pid in &buf[..actual.min(buf.len())] {
        if pid > 1 {
            out.insert(pid as u32);
        }
    }
    Ok(out)
}

fn read_mach_absolute_time() -> u64 {
    extern "C" {
        fn mach_absolute_time() -> u64;
    }
    unsafe { mach_absolute_time() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_classify_proc_list_result_handles_darwin_zero_errno_and_valid_empty() {
        let err_zero = classify_proc_list_result(0, libc::EPERM).unwrap_err();
        assert_eq!(err_zero.raw_os_error(), Some(libc::EPERM));

        let err_neg = classify_proc_list_result(-1, libc::EPERM).unwrap_err();
        assert_eq!(err_neg.raw_os_error(), Some(libc::EPERM));

        let err_neg_zero_errno = classify_proc_list_result(-1, 0).unwrap_err();
        assert_eq!(err_neg_zero_errno.raw_os_error(), Some(libc::EIO));

        assert_eq!(classify_proc_list_result(0, 0).unwrap(), 0);
        assert_eq!(classify_proc_list_result(64, 0).unwrap(), 64);
    }

    #[test]
    fn test_sanitize_cwd_snippet_home_relative_non_home_clamp_and_redaction() {
        let home = Some("/Users/example");

        assert_eq!(sanitize_cwd_snippet("", home), None);
        assert_eq!(sanitize_cwd_snippet("   \n\t ", home), None);
        assert_eq!(sanitize_cwd_snippet("/", home), None);
        assert_eq!(
            sanitize_cwd_snippet("/Users/example", home).as_deref(),
            Some("~")
        );
        assert_eq!(
            sanitize_cwd_snippet("/Users/example/", home).as_deref(),
            Some("~")
        );
        assert_eq!(
            sanitize_cwd_snippet("/Users/example/dev/webapp/", home).as_deref(),
            Some("~/dev/webapp")
        );

        // Sibling prefix `/Users/example-other/...` must NOT match `/Users/example`
        assert_eq!(
            sanitize_cwd_snippet("/Users/example-other/work/my-service", home).as_deref(),
            Some("…/work/my-service")
        );

        // Outside $HOME: never returns full absolute paths; 1-2 components shorten to `…/<leaf>`, >=3 to `…/<parent>/<leaf>`
        assert_eq!(sanitize_cwd_snippet("/tmp", home).as_deref(), Some("…/tmp"));
        assert_eq!(
            sanitize_cwd_snippet("/opt/app", home).as_deref(),
            Some("…/app")
        );
        assert_eq!(
            sanitize_cwd_snippet("/opt/homebrew/var/www/frontend", home).as_deref(),
            Some("…/www/frontend")
        );

        // Long path inside $HOME (>80 chars) compacts to `~/…/<parent>/<leaf>`
        let deep_home = "/Users/example/very/long/workspace/hierarchy/with/many/deeply/nested/subfolders/services/billing-api";
        let deep_snip = sanitize_cwd_snippet(deep_home, home).unwrap();
        assert_eq!(deep_snip, "~/…/services/billing-api");
        assert!(deep_snip.chars().count() <= MAX_CWD_SNIPPET_CHARS);

        // Overlong single leaf clamps to <= 80 chars safely (including multibyte UTF-8)
        let long_utf8 = format!("/Users/example/{}", "đ".repeat(120));
        let clamped = sanitize_cwd_snippet(&long_utf8, home).unwrap();
        assert_eq!(clamped.chars().count(), MAX_CWD_SNIPPET_CHARS);
        assert!(clamped.starts_with('…'));

        // Secret-looking segments are redacted and control chars stripped
        let secret_dir = "/Users/example/dev/token=supersecret99/sk-live123456\n/app";
        let redacted = sanitize_cwd_snippet(secret_dir, home).unwrap();
        assert!(!redacted.contains("supersecret99"));
        assert!(!redacted.contains("sk-live123456"));
        assert!(!redacted.contains('\n'));
        assert!(redacted.ends_with("/app"));

        // Live PROC_PIDVNODEPATHINFO read on current process succeeds and sanitizes cleanly
        let self_cwd = read_process_cwd(std::process::id()).expect("current process cwd");
        let self_home = std::env::var("HOME").ok();
        let self_snip = sanitize_cwd_snippet(&self_cwd, self_home.as_deref()).unwrap();
        assert!(!self_snip.is_empty());
        assert!(self_snip.chars().count() <= MAX_CWD_SNIPPET_CHARS);
    }

    #[test]
    fn test_sanitize_cwd_snippet_redacts_entire_sensitive_dir_with_spaces_in_both_branches() {
        let home = Some("/home/dev");

        // Home-relative branch: `password=demo value` must redact the ENTIRE directory component
        // so `value` after the space is NEVER leaked.
        let home_secret = sanitize_cwd_snippet("/home/dev/password=demo value/app", home).unwrap();
        assert_eq!(home_secret, "~/[REDACTED]/app");
        assert!(!home_secret.contains("demo"));
        assert!(!home_secret.contains("value"));

        // Non-home branch: same full-component redaction guarantee.
        let non_home_secret =
            sanitize_cwd_snippet("/opt/work/password=demo value/app", home).unwrap();
        assert_eq!(non_home_secret, "…/[REDACTED]/app");
        assert!(!non_home_secret.contains("demo"));
        assert!(!non_home_secret.contains("value"));

        let non_home_colon = sanitize_cwd_snippet("/opt/token: secret tail", None).unwrap();
        assert_eq!(non_home_colon, "…/[REDACTED]");
        assert!(!non_home_colon.contains("secret"));
        assert!(!non_home_colon.contains("tail"));

        // Ordinary directory names containing spaces MUST be preserved in both branches.
        assert_eq!(
            sanitize_cwd_snippet("/home/dev/My Cool Project/sub dir", home).as_deref(),
            Some("~/My Cool Project/sub dir")
        );
        assert_eq!(
            sanitize_cwd_snippet("/opt/My Workspace", home).as_deref(),
            Some("…/My Workspace")
        );

        // Multibyte UTF-8 characters before `=` or `:` MUST NOT panic on slice boundary (both branches).
        assert_eq!(
            sanitize_cwd_snippet("/tmp/đproject=demo", home).as_deref(),
            Some("…/đproject=demo")
        );
        assert_eq!(
            sanitize_cwd_snippet("/home/dev/đproject=demo/app", home).as_deref(),
            Some("~/đproject=demo/app")
        );
        assert_eq!(
            sanitize_cwd_snippet("/home/dev/đtoken=secret/app", home).as_deref(),
            Some("~/[REDACTED]/app")
        );
        assert_eq!(
            sanitize_cwd_snippet("/opt/work/🚀password=secret/app", None).as_deref(),
            Some("…/[REDACTED]/app")
        );
    }
}
